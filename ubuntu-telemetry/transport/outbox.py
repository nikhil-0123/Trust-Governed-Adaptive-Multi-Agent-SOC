import hashlib
import sqlite3
import json
import logging
import os
import random
import re
import time
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple
from contextlib import closing

from canonical import canonicalize_tgam_rcc_v1, generate_outbox_conflict_id

TRANSIENT_NETWORK_PATTERNS = (
    re.compile(r"connection\s+refused", re.IGNORECASE),
    re.compile(r"errno\s*111", re.IGNORECASE),
    re.compile(r"timed?\s*out", re.IGNORECASE),
    re.compile(r"network\s+is\s+unreachable", re.IGNORECASE),
    re.compile(r"host\s+is\s+unreachable", re.IGNORECASE),
    re.compile(r"temporary\s+failure\s+in\s+name\s+resolution", re.IGNORECASE),
    re.compile(r"connection\s+reset", re.IGNORECASE),
    re.compile(r"remote\s+end\s+closed", re.IGNORECASE),
    re.compile(r"broken\s+pipe", re.IGNORECASE),
    re.compile(r"urlopen\s+error", re.IGNORECASE),
    re.compile(r"dns\s+resolution", re.IGNORECASE),
)


def is_transient_network_error(error: Optional[str]) -> bool:
    """Returns True when an error string matches a confirmed transient network failure."""
    if not error:
        return False
    text = str(error)
    return any(pat.search(text) for pat in TRANSIENT_NETWORK_PATTERNS)


def classify_delivery_failure(
    status_code: Optional[int] = None,
    error: Optional[str] = None,
    explicit_class: Optional[str] = None,
) -> str:
    """
    Classifies a delivery failure into an explicit handling category:
    - transient_network / rate_limited / server_error: retryable indefinitely with bounded backoff
    - auth_failure: operator-attention state ('auth_blocked'), never hammered in retry loop
    - permanent_validation / integrity_error: immediate terminal state ('permanent_failed')
    - unknown: falls back to legacy bounded max_retries -> 'exhausted'
    """
    if explicit_class:
        return str(explicit_class).strip().lower()

    code = int(status_code) if (isinstance(status_code, int) and not isinstance(status_code, bool)) else None
    err_text = str(error or "")
    err_lower = err_text.lower()

    if code in (401, 403):
        return "auth_failure"
    if code in (400, 422):
        return "permanent_validation"
    if code == 409:
        return "integrity_error"
    if code == 429:
        return "rate_limited"
    if code is not None and 500 <= code <= 599:
        return "server_error"
    if "json parse error" in err_lower or "payload conflict" in err_lower or "integrity" in err_lower:
        return "integrity_error"
    if "http 401" in err_lower or "http 403" in err_lower:
        return "auth_failure"
    if "http 400" in err_lower or "http 422" in err_lower:
        return "permanent_validation"
    if "http 409" in err_lower:
        return "integrity_error"
    if "http 429" in err_lower:
        return "rate_limited"
    if re.search(r"\bhttp\s+5\d\d\b", err_lower):
        return "server_error"
    if code == 0 and is_transient_network_error(err_text):
        return "transient_network"
    if is_transient_network_error(err_text):
        return "transient_network"
    return "unknown"


def compute_retry_backoff(
    attempts: int,
    base_seconds: float = 2.0,
    max_seconds: float = 60.0,
    jitter_ratio: float = 0.2,
    rng: Optional[random.Random] = None,
) -> float:
    """Computes bounded exponential backoff delay in seconds with symmetric jitter."""
    exp = max(0, int(attempts) - 1)
    raw = min(max_seconds, base_seconds * (2 ** min(exp, 16)))
    rand_src = rng if rng is not None else random
    jitter = rand_src.uniform(-jitter_ratio, jitter_ratio)
    delay = raw * (1.0 + jitter)
    upper_bound = max_seconds * (1.0 + jitter_ratio)
    return max(0.1, min(upper_bound, round(delay, 3)))


RETRYABLE_FAILURE_CLASSES = frozenset({"transient_network", "rate_limited", "server_error"})


class OutboxFullError(RuntimeError):
    """Raised when the persistent outbox reaches capacity and must fail closed."""


class OutboxPayloadConflictError(Exception):
    """Raised when the same detection_event_id arrives with an unequal payload hash."""
    def __init__(self, message: str, event_id: str, conflict_id: str, existing_hash: str, incoming_hash: str):
        super().__init__(message)
        self.event_id = event_id
        self.conflict_id = conflict_id
        self.existing_hash = existing_hash
        self.incoming_hash = incoming_hash


class Outbox:
    """
    SQLite-backed persistent outbox providing durable at-least-once delivery semantics.
    Enforces canonical payload deduplication, durable conflict auditing, and fail-closed capacity.
    """
    def __init__(
        self,
        db_path: str,
        logger: Optional[logging.Logger] = None,
        max_queue_size: int = 10000,
        max_retries: int = 10,
        fail_on_full: bool = False,
        base_backoff_seconds: float = 2.0,
        max_backoff_seconds: float = 60.0,
        jitter_ratio: float = 0.2,
        rng: Optional[random.Random] = None,
    ):
        self.db_path = db_path
        self.logger = logger or logging.getLogger("Outbox")
        self.max_queue_size = max_queue_size
        self.max_retries = max_retries
        self.fail_on_full = fail_on_full
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.max_backoff_seconds = float(max_backoff_seconds)
        self.jitter_ratio = float(jitter_ratio)
        self._rng = rng
        self._init_db()

    def _init_db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS outbox (
                        detection_event_id TEXT PRIMARY KEY,
                        event_data TEXT NOT NULL,
                        payload_hash TEXT,
                        status TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        attempts INTEGER DEFAULT 0,
                        last_attempt TIMESTAMP,
                        last_error TEXT,
                        next_attempt_at REAL DEFAULT 0,
                        failure_class TEXT,
                        recovery_count INTEGER DEFAULT 0,
                        last_recovered_at TEXT,
                        recovery_reason TEXT
                    )
                """)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(outbox)").fetchall()}
                migrations = [
                    ("payload_hash", "TEXT"),
                    ("next_attempt_at", "REAL DEFAULT 0"),
                    ("failure_class", "TEXT"),
                    ("recovery_count", "INTEGER DEFAULT 0"),
                    ("last_recovered_at", "TEXT"),
                    ("recovery_reason", "TEXT"),
                ]
                for col_name, col_def in migrations:
                    if col_name not in cols:
                        conn.execute(f"ALTER TABLE outbox ADD COLUMN {col_name} {col_def}")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS outbox_conflicts (
                        conflict_id TEXT PRIMARY KEY,
                        detection_event_id TEXT NOT NULL,
                        payload_a TEXT NOT NULL,
                        payload_a_hash TEXT NOT NULL,
                        payload_b TEXT NOT NULL,
                        payload_b_hash TEXT NOT NULL,
                        detected_at TEXT NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS outbox_recovery_audit (
                        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        detection_event_id TEXT NOT NULL,
                        previous_status TEXT NOT NULL,
                        previous_attempts INTEGER NOT NULL,
                        previous_last_error TEXT,
                        previous_failure_class TEXT,
                        recovery_reason TEXT NOT NULL,
                        recovered_at TEXT NOT NULL
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_status ON outbox(status, created_at)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox(status, next_attempt_at, created_at)")

    def add_event(self, event: Dict[str, Any], *, fail_on_full: Optional[bool] = None) -> bool:
        """
        Adds a detection event durably to the outbox.
        Returns True if accepted/idempotent, raises OutboxPayloadConflictError on unequal collision,
        and fails closed (raises OutboxFullError if strict, else returns False) when at capacity.
        """
        event_id = event.get("detection_event_id")
        if not event_id:
            raise ValueError("Event missing detection_event_id")

        strict_full = self.fail_on_full if fail_on_full is None else fail_on_full
        incoming_canonical = canonicalize_tgam_rcc_v1(event)
        incoming_hash = hashlib.sha256(incoming_canonical).hexdigest()

        conflict_info: Optional[Tuple[str, str, str]] = None
        at_capacity = False

        try:
            with closing(sqlite3.connect(self.db_path)) as conn:
                conn.row_factory = sqlite3.Row
                with conn:
                    cur_existing = conn.execute(
                        "SELECT event_data, payload_hash FROM outbox WHERE detection_event_id = ?",
                        (event_id,)
                    )
                    existing = cur_existing.fetchone()
                    if existing is not None:
                        existing_hash = existing["payload_hash"]
                        if not existing_hash:
                            existing_canon = canonicalize_tgam_rcc_v1(json.loads(existing["event_data"]))
                            existing_hash = hashlib.sha256(existing_canon).hexdigest()
                        else:
                            existing_canon = canonicalize_tgam_rcc_v1(json.loads(existing["event_data"]))
                        if incoming_hash == existing_hash:
                            return True
                        if existing_hash < incoming_hash:
                            ha, pa = existing_hash, existing_canon.decode("utf-8")
                            hb, pb = incoming_hash, incoming_canonical.decode("utf-8")
                        else:
                            ha, pa = incoming_hash, incoming_canonical.decode("utf-8")
                            hb, pb = existing_hash, existing_canon.decode("utf-8")
                        conflict_id = generate_outbox_conflict_id(event_id=event_id, hash_min=ha, hash_max=hb)
                        conn.execute("""
                            INSERT OR IGNORE INTO outbox_conflicts (
                                conflict_id, detection_event_id, payload_a, payload_a_hash,
                                payload_b, payload_b_hash, detected_at
                            ) VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                        """, (conflict_id, event_id, pa, ha, pb, hb))
                        conflict_info = (conflict_id, existing_hash, incoming_hash)
                    else:
                        cur_count = conn.execute("SELECT count(*) as c FROM outbox WHERE status = 'pending'")
                        if cur_count.fetchone()[0] >= self.max_queue_size:
                            at_capacity = True
                        else:
                            conn.execute("""
                                INSERT INTO outbox (detection_event_id, event_data, payload_hash, status)
                                VALUES (?, ?, ?, 'pending')
                            """, (event_id, json.dumps(event), incoming_hash))
        except Exception as e:
            self.logger.error(f"Failed to add event {event_id} to outbox: {e}")
            raise

        if conflict_info is not None:
            cid, eh, ih = conflict_info
            msg = (
                f"Outbox payload conflict detected for detection_event_id '{event_id}': "
                f"existing_hash={eh}, incoming_hash={ih}, conflict_id={cid}"
            )
            self.logger.error(msg)
            raise OutboxPayloadConflictError(msg, event_id, cid, eh, ih)

        if at_capacity:
            msg = f"Outbox queue capacity ({self.max_queue_size}) reached; failing closed for {event_id}."
            self.logger.warning(msg)
            if strict_full:
                raise OutboxFullError(msg)
            return False

        return True

    def get_conflict(self, conflict_id: str) -> Optional[Dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT conflict_id, detection_event_id, payload_a, payload_a_hash, payload_b, payload_b_hash, detected_at "
                "FROM outbox_conflicts WHERE conflict_id = ?",
                (conflict_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_pending_count(self) -> int:
        with closing(sqlite3.connect(self.db_path)) as conn:
            return int(conn.execute("SELECT count(*) FROM outbox WHERE status = 'pending'").fetchone()[0])

    def get_pending_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieves pending events in FIFO order, including backoff-deferred transient retries."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT detection_event_id, event_data, attempts, next_attempt_at, failure_class
                FROM outbox
                WHERE status = 'pending'
                ORDER BY created_at ASC LIMIT ?
            """, (limit,))
            rows = [dict(row) for row in cursor.fetchall()]
            cursor.close()
            return rows

    def get_due_events(self, limit: int = 50, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Retrieves pending events whose persisted next_attempt_at schedule is due."""
        now_ts = time.time() if now is None else float(now)
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT detection_event_id, event_data, attempts, next_attempt_at, failure_class
                FROM outbox
                WHERE status = 'pending' AND COALESCE(next_attempt_at, 0) <= ?
                ORDER BY created_at ASC LIMIT ?
            """, (now_ts, limit))
            rows = [dict(row) for row in cursor.fetchall()]
            cursor.close()
            return rows

    def mark_delivered(self, event_id: str):
        """Marks event as successfully delivered and purges older delivered records to bound disk usage."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    UPDATE outbox
                    SET status = 'delivered', last_attempt = CURRENT_TIMESTAMP, next_attempt_at = 0
                    WHERE detection_event_id = ?
                """, (event_id,))
                self.purge_delivered(conn, max_keep=500)

    def mark_failed(
        self,
        event_id: str,
        error: str,
        *,
        status_code: Optional[int] = None,
        failure_class: Optional[str] = None,
        now: Optional[float] = None,
        retry_delay: Optional[float] = None,
    ) -> str:
        """
        Records delivery failure using explicit classification and persisted exponential backoff.
        Transient network, rate-limit, and server errors remain 'pending' indefinitely.
        Auth failures transition to 'auth_blocked'. Validation and integrity failures transition
        immediately to 'permanent_failed'. Unclassified errors fall back to max_retries -> 'exhausted'.
        """
        now_ts = time.time() if now is None else float(now)
        fclass = classify_delivery_failure(status_code=status_code, error=error, explicit_class=failure_class)

        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                cur = conn.execute("SELECT attempts FROM outbox WHERE detection_event_id = ?", (event_id,))
                row = cur.fetchone()
                current_attempts = int(row[0]) if row else 0
                new_attempts = current_attempts + 1

                if fclass in RETRYABLE_FAILURE_CLASSES:
                    delay = (
                        float(retry_delay)
                        if retry_delay is not None
                        else compute_retry_backoff(
                            new_attempts,
                            base_seconds=self.base_backoff_seconds,
                            max_seconds=self.max_backoff_seconds,
                            jitter_ratio=self.jitter_ratio,
                            rng=self._rng,
                        )
                    )
                    new_status = "pending"
                    next_attempt_at = now_ts + max(0.0, delay)
                elif fclass == "auth_failure":
                    new_status = "auth_blocked"
                    next_attempt_at = 0.0
                elif fclass in ("permanent_validation", "integrity_error"):
                    new_status = "permanent_failed"
                    next_attempt_at = 0.0
                else:
                    if new_attempts >= self.max_retries:
                        new_status = "exhausted"
                        next_attempt_at = 0.0
                    else:
                        delay = (
                            float(retry_delay)
                            if retry_delay is not None
                            else compute_retry_backoff(
                                new_attempts,
                                base_seconds=self.base_backoff_seconds,
                                max_seconds=self.max_backoff_seconds,
                                jitter_ratio=self.jitter_ratio,
                                rng=self._rng,
                            )
                        )
                        new_status = "pending"
                        next_attempt_at = now_ts + max(0.0, delay)

                conn.execute("""
                    UPDATE outbox SET
                        attempts = ?,
                        status = ?,
                        last_attempt = CURRENT_TIMESTAMP,
                        last_error = ?,
                        next_attempt_at = ?,
                        failure_class = ?
                    WHERE detection_event_id = ?
                """, (new_attempts, new_status, str(error), next_attempt_at, fclass, event_id))
                return new_status

    def recover_exhausted_transient_events(
        self,
        *,
        event_ids: Optional[List[str]] = None,
        reason: str = "manual_transient_network_recovery",
        now: Optional[float] = None,
    ) -> List[str]:
        """
        Explicitly and auditedly re-queues 'exhausted' events whose last_error is a confirmed
        transient network failure. Preserves detection_event_id, event_data, payload_hash,
        attempts history, and records an immutable row in outbox_recovery_audit.
        """
        now_ts = time.time() if now is None else float(now)
        now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
        recovered: List[str] = []

        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                if event_ids is not None:
                    clean_ids = [str(eid) for eid in event_ids if eid]
                    if not clean_ids:
                        return []
                    placeholders = ",".join("?" for _ in clean_ids)
                    rows = conn.execute(
                        f"SELECT detection_event_id, status, attempts, last_error, failure_class "
                        f"FROM outbox WHERE status = 'exhausted' AND detection_event_id IN ({placeholders})",
                        clean_ids,
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT detection_event_id, status, attempts, last_error, failure_class "
                        "FROM outbox WHERE status = 'exhausted'"
                    ).fetchall()

                for row in rows:
                    last_err = row["last_error"] or ""
                    fclass = classify_delivery_failure(error=last_err, explicit_class=row["failure_class"])
                    if fclass not in RETRYABLE_FAILURE_CLASSES and not is_transient_network_error(last_err):
                        continue
                    eid = row["detection_event_id"]
                    conn.execute("""
                        INSERT INTO outbox_recovery_audit (
                            detection_event_id, previous_status, previous_attempts,
                            previous_last_error, previous_failure_class, recovery_reason, recovered_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        eid,
                        row["status"],
                        int(row["attempts"] or 0),
                        last_err,
                        row["failure_class"],
                        reason,
                        now_iso,
                    ))
                    conn.execute("""
                        UPDATE outbox SET
                            status = 'pending',
                            failure_class = 'transient_network',
                            next_attempt_at = ?,
                            recovery_count = COALESCE(recovery_count, 0) + 1,
                            last_recovered_at = ?,
                            recovery_reason = ?
                        WHERE detection_event_id = ?
                    """, (now_ts, now_iso, reason, eid))
                    recovered.append(eid)

        if recovered:
            self.logger.info(
                f"Recovered {len(recovered)} exhausted transient outbox event(s) (reason={reason})."
            )
        return recovered

    def purge_delivered(self, conn: sqlite3.Connection, max_keep: int = 500):
        """Deletes excess delivered events beyond max_keep to prevent unbounded disk growth."""
        try:
            conn.execute("""
                DELETE FROM outbox WHERE detection_event_id IN (
                    SELECT detection_event_id FROM outbox
                    WHERE status = 'delivered'
                    ORDER BY last_attempt DESC
                    LIMIT -1 OFFSET ?
                )
            """, (max_keep,))
        except Exception as e:
            self.logger.debug(f"Outbox purge delivered skipped: {e}")


class TransitionOutbox:
    """
    SQLite-backed durable outbox for ChannelTransition envelopes targeting POST /api/v1/events/transition.
    """
    def __init__(
        self,
        db_path: str,
        logger: Optional[logging.Logger] = None,
        max_retries: int = 10,
        base_backoff_seconds: float = 2.0,
        max_backoff_seconds: float = 60.0,
        jitter_ratio: float = 0.2,
        rng: Optional[random.Random] = None,
    ):
        self.db_path = db_path
        self.logger = logger or logging.getLogger("TransitionOutbox")
        self.max_retries = max_retries
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.max_backoff_seconds = float(max_backoff_seconds)
        self.jitter_ratio = float(jitter_ratio)
        self._rng = rng
        self._init_db()

    def _init_db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS transition_outbox (
                        transition_id TEXT PRIMARY KEY,
                        transition_data TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        attempts INTEGER DEFAULT 0,
                        last_attempt TIMESTAMP,
                        last_error TEXT,
                        next_attempt_at REAL DEFAULT 0,
                        failure_class TEXT,
                        recovery_count INTEGER DEFAULT 0,
                        last_recovered_at TEXT,
                        recovery_reason TEXT
                    )
                """)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(transition_outbox)").fetchall()}
                for col_name, col_def in (
                    ("next_attempt_at", "REAL DEFAULT 0"),
                    ("failure_class", "TEXT"),
                    ("recovery_count", "INTEGER DEFAULT 0"),
                    ("last_recovered_at", "TEXT"),
                    ("recovery_reason", "TEXT"),
                ):
                    if col_name not in cols:
                        conn.execute(f"ALTER TABLE transition_outbox ADD COLUMN {col_name} {col_def}")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS transition_recovery_audit (
                        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        transition_id TEXT NOT NULL,
                        previous_status TEXT NOT NULL,
                        previous_attempts INTEGER NOT NULL,
                        previous_last_error TEXT,
                        previous_failure_class TEXT,
                        recovery_reason TEXT NOT NULL,
                        recovered_at TEXT NOT NULL
                    )
                """)

    def add_transition(self, transition: Dict[str, Any]) -> None:
        tid = transition.get("transition_id")
        if not tid:
            raise ValueError("Transition missing transition_id")
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    INSERT OR IGNORE INTO transition_outbox (transition_id, transition_data, status)
                    VALUES (?, ?, 'pending')
                """, (tid, json.dumps(transition, sort_keys=True)))

    def has_blocking_transitions(self) -> bool:
        """Returns True if any transition is not yet delivered (pending, deferred, auth_blocked, failed, or exhausted)."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute(
                "SELECT 1 FROM transition_outbox WHERE status != 'delivered' LIMIT 1"
            ).fetchone()
            return row is not None

    def get_pending_transitions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT transition_id, transition_data, attempts, next_attempt_at, failure_class
                FROM transition_outbox
                WHERE status = 'pending'
                ORDER BY created_at ASC LIMIT ?
            """, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_due_transitions(self, limit: int = 50, now: Optional[float] = None) -> List[Dict[str, Any]]:
        now_ts = time.time() if now is None else float(now)
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT transition_id, transition_data, attempts, next_attempt_at, failure_class
                FROM transition_outbox
                WHERE status = 'pending' AND COALESCE(next_attempt_at, 0) <= ?
                ORDER BY created_at ASC LIMIT ?
            """, (now_ts, limit)).fetchall()
            return [dict(r) for r in rows]

    def mark_delivered(self, transition_id: str) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    UPDATE transition_outbox
                    SET status = 'delivered', last_attempt = CURRENT_TIMESTAMP, next_attempt_at = 0
                    WHERE transition_id = ?
                """, (transition_id,))

    def mark_failed(
        self,
        transition_id: str,
        error: str,
        *,
        status_code: Optional[int] = None,
        failure_class: Optional[str] = None,
        now: Optional[float] = None,
        retry_delay: Optional[float] = None,
    ) -> str:
        now_ts = time.time() if now is None else float(now)
        fclass = classify_delivery_failure(status_code=status_code, error=error, explicit_class=failure_class)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                cur = conn.execute("SELECT attempts FROM transition_outbox WHERE transition_id = ?", (transition_id,))
                row = cur.fetchone()
                new_attempts = (int(row[0]) if row else 0) + 1
                if fclass in RETRYABLE_FAILURE_CLASSES:
                    delay = (
                        float(retry_delay)
                        if retry_delay is not None
                        else compute_retry_backoff(
                            new_attempts,
                            base_seconds=self.base_backoff_seconds,
                            max_seconds=self.max_backoff_seconds,
                            jitter_ratio=self.jitter_ratio,
                            rng=self._rng,
                        )
                    )
                    new_status = "pending"
                    next_attempt_at = now_ts + max(0.0, delay)
                elif fclass == "auth_failure":
                    new_status = "auth_blocked"
                    next_attempt_at = 0.0
                elif fclass in ("permanent_validation", "integrity_error"):
                    new_status = "permanent_failed"
                    next_attempt_at = 0.0
                else:
                    new_status = "exhausted" if new_attempts >= self.max_retries else "pending"
                    next_attempt_at = (
                        0.0
                        if new_status == "exhausted"
                        else now_ts
                        + (
                            float(retry_delay)
                            if retry_delay is not None
                            else compute_retry_backoff(
                                new_attempts,
                                base_seconds=self.base_backoff_seconds,
                                max_seconds=self.max_backoff_seconds,
                                jitter_ratio=self.jitter_ratio,
                                rng=self._rng,
                            )
                        )
                    )
                conn.execute("""
                    UPDATE transition_outbox
                    SET attempts = ?, status = ?, last_attempt = CURRENT_TIMESTAMP,
                        last_error = ?, next_attempt_at = ?, failure_class = ?
                    WHERE transition_id = ?
                """, (new_attempts, new_status, str(error), next_attempt_at, fclass, transition_id))
                return new_status

    def recover_exhausted_transient_transitions(
        self,
        *,
        transition_ids: Optional[List[str]] = None,
        reason: str = "manual_transient_transition_recovery",
        now: Optional[float] = None,
    ) -> List[str]:
        """
        Explicitly and auditedly re-queues 'exhausted' transitions whose last_error is a
        confirmed transient network failure, preserving attempts history and audit trail.
        """
        now_ts = time.time() if now is None else float(now)
        now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
        recovered: List[str] = []

        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                if transition_ids is not None:
                    clean_ids = [str(tid) for tid in transition_ids if tid]
                    if not clean_ids:
                        return []
                    placeholders = ",".join("?" for _ in clean_ids)
                    rows = conn.execute(
                        f"SELECT transition_id, status, attempts, last_error, failure_class "
                        f"FROM transition_outbox WHERE status = 'exhausted' AND transition_id IN ({placeholders})",
                        clean_ids,
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT transition_id, status, attempts, last_error, failure_class "
                        "FROM transition_outbox WHERE status = 'exhausted'"
                    ).fetchall()

                for row in rows:
                    last_err = row["last_error"] or ""
                    fclass = classify_delivery_failure(error=last_err, explicit_class=row["failure_class"])
                    if fclass not in RETRYABLE_FAILURE_CLASSES and not is_transient_network_error(last_err):
                        continue
                    tid = row["transition_id"]
                    conn.execute("""
                        INSERT INTO transition_recovery_audit (
                            transition_id, previous_status, previous_attempts,
                            previous_last_error, previous_failure_class, recovery_reason, recovered_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        tid,
                        row["status"],
                        int(row["attempts"] or 0),
                        last_err,
                        row["failure_class"],
                        reason,
                        now_iso,
                    ))
                    conn.execute("""
                        UPDATE transition_outbox SET
                            status = 'pending',
                            failure_class = 'transient_network',
                            next_attempt_at = ?,
                            recovery_count = COALESCE(recovery_count, 0) + 1,
                            last_recovered_at = ?,
                            recovery_reason = ?
                        WHERE transition_id = ?
                    """, (now_ts, now_iso, reason, tid))
                    recovered.append(tid)

        if recovered:
            self.logger.info(
                f"Recovered {len(recovered)} exhausted transient transition(s) (reason={reason})."
            )
        return recovered
