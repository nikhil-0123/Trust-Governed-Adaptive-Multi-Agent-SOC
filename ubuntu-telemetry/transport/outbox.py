import hashlib
import sqlite3
import json
import logging
import os
from typing import List, Dict, Any, Optional, Tuple
from contextlib import closing

from canonical import canonicalize_tgam_rcc_v1, generate_outbox_conflict_id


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
    ):
        self.db_path = db_path
        self.logger = logger or logging.getLogger("Outbox")
        self.max_queue_size = max_queue_size
        self.max_retries = max_retries
        self.fail_on_full = fail_on_full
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
                        last_error TEXT
                    )
                """)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(outbox)").fetchall()}
                if "payload_hash" not in cols:
                    conn.execute("ALTER TABLE outbox ADD COLUMN payload_hash TEXT")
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
                conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_status ON outbox(status, created_at)")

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
        """Retrieves pending events in FIFO order, excluding retry-exhausted events."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT detection_event_id, event_data FROM outbox
                WHERE status = 'pending' AND attempts < ?
                ORDER BY created_at ASC LIMIT ?
            """, (self.max_retries, limit))
            rows = [dict(row) for row in cursor.fetchall()]
            cursor.close()
            return rows

    def mark_delivered(self, event_id: str):
        """Marks event as successfully delivered and purges older delivered records to bound disk usage."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    UPDATE outbox SET status = 'delivered', last_attempt = CURRENT_TIMESTAMP
                    WHERE detection_event_id = ?
                """, (event_id,))
                self.purge_delivered(conn, max_keep=500)

    def mark_failed(self, event_id: str, error: str):
        """Records delivery attempt failure, transitioning to 'exhausted' if retries exceeded."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                # Check current attempts
                cur = conn.execute("SELECT attempts FROM outbox WHERE detection_event_id = ?", (event_id,))
                row = cur.fetchone()
                current_attempts = row[0] if row else 0
                new_status = "exhausted" if (current_attempts + 1) >= self.max_retries else "pending"

                conn.execute("""
                    UPDATE outbox SET
                        attempts = attempts + 1,
                        status = ?,
                        last_attempt = CURRENT_TIMESTAMP,
                        last_error = ?
                    WHERE detection_event_id = ?
                """, (new_status, error, event_id))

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
    def __init__(self, db_path: str, logger: Optional[logging.Logger] = None, max_retries: int = 10):
        self.db_path = db_path
        self.logger = logger or logging.getLogger("TransitionOutbox")
        self.max_retries = max_retries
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
                        last_error TEXT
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

    def get_pending_transitions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT transition_id, transition_data FROM transition_outbox
                WHERE status = 'pending' AND attempts < ?
                ORDER BY created_at ASC LIMIT ?
            """, (self.max_retries, limit)).fetchall()
            return [dict(r) for r in rows]

    def mark_delivered(self, transition_id: str) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    UPDATE transition_outbox SET status = 'delivered', last_attempt = CURRENT_TIMESTAMP
                    WHERE transition_id = ?
                """, (transition_id,))

    def mark_failed(self, transition_id: str, error: str) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                cur = conn.execute("SELECT attempts FROM transition_outbox WHERE transition_id = ?", (transition_id,))
                row = cur.fetchone()
                attempts = row[0] if row else 0
                new_status = "exhausted" if (attempts + 1) >= self.max_retries else "pending"
                conn.execute("""
                    UPDATE transition_outbox SET attempts = attempts + 1, status = ?, last_attempt = CURRENT_TIMESTAMP, last_error = ?
                    WHERE transition_id = ?
                """, (new_status, error, transition_id))
