"""
Isolated durable SQLite outbox (`ml_outbox.db`) for Native Windows ML 53-feature
vectors and collection/transport gap accounting (Slice W1-D.2).

Operational boundary guarantees:
- Completely isolated from operational `outbox.db` and `OutboxLock`.
- Queue saturation, conflicts, quarantine, or delivery failures in `MLOutbox` NEVER
  stall deterministic rule detection, `detections.jsonl`, operational `outbox.db`,
  or collector checkpoints.
- Vector eviction records `ml_transport_queue_eviction` gaps locally and NEVER
  calls back into `WindowsNativeFeatureExtractor.notify_source_gap`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
import sqlite3
import threading
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

from canonical import canonicalize_tgam_rcc_v1
from detection.native_features import (
    WindowsNativeFeatureVector,
    compute_windows_observation_id,
    validate_native_feature_types_and_invariants,
)

_HEX64 = frozenset("0123456789abcdef")

ALLOWED_GAP_KINDS = frozenset(
    {
        "source_collection_gap",
        "ml_transport_queue_eviction",
        "ml_transport_rejected",
        "restart_recovery",
        "state_truncation",
    }
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_vector_payload_hash(payload_core: Dict[str, Any]) -> str:
    """Compute canonical TGAM-RCC-v1 SHA-256 digest over wire vector core fields."""
    return hashlib.sha256(canonicalize_tgam_rcc_v1(payload_core)).hexdigest()


def build_wire_observation(
    vec: WindowsNativeFeatureVector,
    *,
    rule_triggered: bool = False,
    rule_detection_types: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Convert a `WindowsNativeFeatureVector` to the strict `MLVectorObservationV1` wire dict,
    preserving exact `extractor_revision`, `observation_id`, and canonical `payload_hash`.
    """
    obs_id = vec.observation_id or compute_windows_observation_id(
        vec.agent_id,
        vec.source_event_id,
        detection_event_id=vec.detection_event_id,
    )
    expected_obs_id = compute_windows_observation_id(
        vec.agent_id,
        vec.source_event_id,
        detection_event_id=vec.detection_event_id,
    )
    if obs_id != expected_obs_id:
        raise ValueError(
            f"Vector observation_id mismatch: got {obs_id!r}, expected {expected_obs_id!r}"
        )

    ext_rev = str(vec.extractor_revision or "").strip().lower()
    if len(ext_rev) != 64 or not all(ch in _HEX64 for ch in ext_rev):
        raise ValueError(f"Invalid feature_extractor_revision digest: {vec.extractor_revision!r}")

    validate_native_feature_types_and_invariants(
        vec.feature_values,
        vec.availability_flags,
        vec.unavailable_reasons,
    )

    cleaned_det_types = [
        str(dt).strip()[:64]
        for dt in (rule_detection_types or [])
        if str(dt).strip()
    ][:10]

    payload_core: Dict[str, Any] = {
        "availability_flags": {str(k): int(v) for k, v in vec.availability_flags.items()},
        "can_predict": bool(vec.can_predict),
        "channel": str(vec.channel),
        "channel_epoch": int(vec.channel_epoch) if vec.channel_epoch is not None else None,
        "detection_event_id": str(vec.detection_event_id) if vec.detection_event_id else None,
        "event_family": str(vec.event_family),
        "feature_extractor_revision": ext_rev,
        "feature_schema_version": str(vec.feature_schema_version),
        "feature_values": {
            str(k): (float(v) if v is not None else None) for k, v in vec.feature_values.items()
        },
        "observation_id": obs_id,
        "observation_kind": str(vec.observation_kind),
        "observed_at_utc": str(vec.observed_at_utc),
        "observed_epoch": float(vec.observed_epoch),
        "rule_detection_types": cleaned_det_types,
        "rule_triggered": bool(rule_triggered),
        "source_event_id": str(vec.source_event_id),
        "unavailable_reasons": {str(k): str(v) for k, v in vec.unavailable_reasons.items()},
    }
    payload_hash = compute_vector_payload_hash(payload_core)
    return {
        **payload_core,
        "payload_hash": payload_hash,
    }


class MLOutbox:
    """
    Thread-safe, WAL-backed durable SQLite outbox strictly isolated to `ml_outbox.db`.

    Bound semantics:
    - `max_pending`, `max_delivered_rows`, `max_quarantined_rows`, and `max_gaps` are
      strict row-count limits enforced transactionally on enqueue and ACK.
    - `max_db_bytes` is a best-effort SQLite file-size threshold enforced via
      non-pending purging, incremental vacuuming, and pending tail-drop eviction when
      `db_bytes + wal_bytes` exceeds the budget.
    """

    def __init__(
        self,
        db_path: str,
        logger: logging.Logger,
        *,
        max_pending: int = 10000,
        max_db_bytes: int = 64 * 1024 * 1024,
        max_gaps: int = 2000,
        retention_hours: int = 24,
        max_delivered_rows: int = 10000,
        max_quarantined_rows: int = 2000,
        busy_timeout_ms: int = 5000,
        synchronous_mode: str = "NORMAL",
        wal_autocheckpoint: int = 500,
        max_wal_bytes: int = 8 * 1024 * 1024,
    ):
        self.db_path = os.path.abspath(db_path)
        self.logger = logger
        self.max_pending = max(10, int(max_pending))
        self.max_db_bytes = max(262144, int(max_db_bytes))
        self.max_gaps = max(5, int(max_gaps))
        self.retention_hours = max(1, int(retention_hours))
        self.max_delivered_rows = max(50, int(max_delivered_rows))
        self.max_quarantined_rows = max(10, int(max_quarantined_rows))
        self.busy_timeout_ms = max(1000, int(busy_timeout_ms))
        self.synchronous_mode = synchronous_mode if synchronous_mode in ("NORMAL", "FULL") else "NORMAL"
        self.wal_autocheckpoint = max(10, int(wal_autocheckpoint))
        self.max_wal_bytes = max(65536, int(max_wal_bytes))
        self._lock = threading.RLock()

        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=self.busy_timeout_ms / 1000.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        conn.execute(f"PRAGMA synchronous = {self.synchronous_mode}")
        conn.execute(f"PRAGMA wal_autocheckpoint = {self.wal_autocheckpoint}")
        conn.execute("PRAGMA temp_store = MEMORY")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                has_tables = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                ).fetchone()[0]
                if has_tables == 0:
                    conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
                conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS ml_vector_outbox (
                        seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        observation_id TEXT NOT NULL UNIQUE,
                        source_event_id TEXT NOT NULL,
                        observation_kind TEXT NOT NULL CHECK(observation_kind IN ('routine_source', 'derived_detection')),
                        detection_event_id TEXT,
                        channel TEXT NOT NULL,
                        observed_at_utc TEXT NOT NULL,
                        observed_epoch REAL NOT NULL,
                        feature_extractor_revision TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'delivered', 'quarantined')),
                        attempts INTEGER NOT NULL DEFAULT 0,
                        next_attempt_at TEXT,
                        last_error TEXT,
                        quarantine_reason TEXT,
                        created_at TEXT NOT NULL,
                        delivered_at TEXT,
                        quarantined_at TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_ml_vec_status_next_seq
                        ON ml_vector_outbox (status, next_attempt_at, observed_epoch, seq_id);
                    CREATE INDEX IF NOT EXISTS idx_ml_vec_delivered
                        ON ml_vector_outbox (status, delivered_at) WHERE status = 'delivered';
                    CREATE INDEX IF NOT EXISTS idx_ml_vec_quarantined
                        ON ml_vector_outbox (status, quarantined_at) WHERE status = 'quarantined';

                    CREATE TABLE IF NOT EXISTS ml_vector_conflicts (
                        conflict_id TEXT PRIMARY KEY,
                        observation_id TEXT NOT NULL,
                        existing_hash TEXT NOT NULL,
                        incoming_hash TEXT NOT NULL,
                        existing_payload_json TEXT NOT NULL,
                        incoming_payload_json TEXT NOT NULL,
                        recorded_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_ml_conflicts_recorded
                        ON ml_vector_conflicts (recorded_at);

                    CREATE TABLE IF NOT EXISTS ml_transport_gaps (
                        seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        gap_id TEXT NOT NULL UNIQUE,
                        channel TEXT NOT NULL,
                        gap_kind TEXT NOT NULL CHECK(gap_kind IN (
                            'source_collection_gap',
                            'ml_transport_queue_eviction',
                            'ml_transport_rejected',
                            'restart_recovery',
                            'state_truncation'
                        )),
                        gap_start_utc TEXT,
                        gap_end_utc TEXT,
                        dropped_count INTEGER NOT NULL DEFAULT 0 CHECK(dropped_count >= 0),
                        reason TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'delivered', 'quarantined')),
                        attempts INTEGER NOT NULL DEFAULT 0,
                        next_attempt_at TEXT,
                        last_error TEXT,
                        created_at TEXT NOT NULL,
                        delivered_at TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_ml_gaps_status_next_seq
                        ON ml_transport_gaps (status, next_attempt_at, seq_id);

                    CREATE TABLE IF NOT EXISTS ml_loss_accounting (
                        id INTEGER PRIMARY KEY CHECK(id = 1),
                        enqueued_total INTEGER NOT NULL DEFAULT 0,
                        delivered_total INTEGER NOT NULL DEFAULT 0,
                        duplicate_skipped_total INTEGER NOT NULL DEFAULT 0,
                        conflict_total INTEGER NOT NULL DEFAULT 0,
                        quarantined_total INTEGER NOT NULL DEFAULT 0,
                        evicted_pending_total INTEGER NOT NULL DEFAULT 0,
                        source_gaps_recorded_total INTEGER NOT NULL DEFAULT 0,
                        transport_gaps_recorded_total INTEGER NOT NULL DEFAULT 0,
                        gap_events_delivered_total INTEGER NOT NULL DEFAULT 0,
                        gap_events_evicted_total INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                now = utc_now_iso()
                conn.execute(
                    "INSERT OR IGNORE INTO ml_loss_accounting (id, updated_at) VALUES (1, ?)",
                    (now,),
                )
            finally:
                conn.close()

    def _file_sizes(self) -> Tuple[int, int]:
        db_bytes = 0
        wal_bytes = 0
        try:
            db_bytes = os.path.getsize(self.db_path)
        except OSError:
            pass
        try:
            wal_bytes = os.path.getsize(self.db_path + "-wal")
        except OSError:
            pass
        return db_bytes, wal_bytes

    def _bump_counters(self, conn: sqlite3.Connection, **deltas: int) -> None:
        valid_cols = {
            "enqueued_total",
            "delivered_total",
            "duplicate_skipped_total",
            "conflict_total",
            "quarantined_total",
            "evicted_pending_total",
            "source_gaps_recorded_total",
            "transport_gaps_recorded_total",
            "gap_events_delivered_total",
            "gap_events_evicted_total",
        }
        parts = []
        vals: List[Any] = []
        for k, v in deltas.items():
            if k not in valid_cols:
                raise ValueError(f"Unknown ML accounting column {k}")
            if v:
                parts.append(f"{k} = {k} + ?")
                vals.append(int(v))
        if not parts:
            return
        parts.append("updated_at = ?")
        vals.append(utc_now_iso())
        conn.execute(f"UPDATE ml_loss_accounting SET {', '.join(parts)} WHERE id = 1", vals)

    def _insert_gap_tx(
        self,
        conn: sqlite3.Connection,
        *,
        channel: str,
        gap_kind: str,
        reason: str,
        gap_start_utc: Optional[str] = None,
        gap_end_utc: Optional[str] = None,
        dropped_count: int = 0,
        gap_id: Optional[str] = None,
    ) -> str:
        if gap_kind not in ALLOWED_GAP_KINDS:
            raise ValueError(f"Unsupported gap_kind: {gap_kind!r}")
        gid = (gap_id or f"gap-{uuid.uuid4().hex}").strip()[:128]
        existing = conn.execute("SELECT gap_id FROM ml_transport_gaps WHERE gap_id = ?", (gid,)).fetchone()
        if existing:
            return "duplicate"

        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO ml_transport_gaps (
                gap_id, channel, gap_kind, gap_start_utc, gap_end_utc,
                dropped_count, reason, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                gid,
                str(channel or "*")[:128],
                gap_kind,
                gap_start_utc,
                gap_end_utc,
                max(0, int(dropped_count)),
                str(reason or gap_kind)[:256],
                now,
            ),
        )
        if gap_kind == "source_collection_gap":
            self._bump_counters(conn, source_gaps_recorded_total=1)
        else:
            self._bump_counters(conn, transport_gaps_recorded_total=1)

        self._enforce_gap_table_bound_tx(conn)
        return "recorded"

    def _enforce_gap_table_bound_tx(self, conn: sqlite3.Connection) -> None:
        total_gaps = conn.execute("SELECT COUNT(*) FROM ml_transport_gaps").fetchone()[0]
        if total_gaps <= self.max_gaps:
            return

        excess = total_gaps - self.max_gaps
        del_rows = conn.execute(
            """
            SELECT seq_id FROM ml_transport_gaps
            WHERE status IN ('delivered', 'quarantined')
            ORDER BY seq_id ASC LIMIT ?
            """,
            (excess,),
        ).fetchall()
        if del_rows:
            conn.executemany(
                "DELETE FROM ml_transport_gaps WHERE seq_id = ?",
                [(r["seq_id"],) for r in del_rows],
            )
            excess -= len(del_rows)

        if excess <= 0:
            return

        # Coalesce oldest pending gaps into one summary record so dropped-count accounting is preserved
        evict_count = excess + 1
        pending_old = conn.execute(
            """
            SELECT seq_id, channel, gap_start_utc, gap_end_utc, dropped_count
            FROM ml_transport_gaps
            WHERE status = 'pending'
            ORDER BY seq_id ASC LIMIT ?
            """,
            (evict_count,),
        ).fetchall()
        if len(pending_old) < 2:
            return

        coalesced_dropped = sum(max(1, int(r["dropped_count"] or 0)) for r in pending_old)
        starts = [r["gap_start_utc"] for r in pending_old if r["gap_start_utc"]]
        ends = [r["gap_end_utc"] for r in pending_old if r["gap_end_utc"]]
        channels = {r["channel"] for r in pending_old}
        sum_channel = next(iter(channels)) if len(channels) == 1 else "Security"

        conn.executemany(
            "DELETE FROM ml_transport_gaps WHERE seq_id = ?",
            [(r["seq_id"],) for r in pending_old],
        )
        summary_id = f"gap-coalesced-{uuid.uuid4().hex[:24]}"
        conn.execute(
            """
            INSERT INTO ml_transport_gaps (
                gap_id, channel, gap_kind, gap_start_utc, gap_end_utc,
                dropped_count, reason, status, created_at
            ) VALUES (?, ?, 'state_truncation', ?, ?, ?, ?, 'pending', ?)
            """,
            (
                summary_id,
                sum_channel[:128],
                min(starts) if starts else None,
                max(ends) if ends else None,
                coalesced_dropped,
                f"coalesced_{len(pending_old)}_pending_gap_records",
                utc_now_iso(),
            ),
        )
        self._bump_counters(conn, gap_events_evicted_total=len(pending_old))

    def _purge_non_pending_tx(self, conn: sqlite3.Connection, *, aggressive: bool = False) -> int:
        deleted = 0
        cutoff_iso = (
            datetime.now(timezone.utc) - timedelta(hours=self.retention_hours)
        ).isoformat().replace("+00:00", "Z")

        cur = conn.execute(
            "DELETE FROM ml_vector_outbox WHERE status = 'delivered' AND delivered_at < ?",
            (cutoff_iso,),
        )
        deleted += cur.rowcount
        cur = conn.execute(
            "DELETE FROM ml_vector_outbox WHERE status = 'quarantined' AND quarantined_at < ?",
            (cutoff_iso,),
        )
        deleted += cur.rowcount

        del_cnt = conn.execute(
            "SELECT COUNT(*) FROM ml_vector_outbox WHERE status = 'delivered'"
        ).fetchone()[0]
        if del_cnt > self.max_delivered_rows:
            cur = conn.execute(
                """
                DELETE FROM ml_vector_outbox WHERE seq_id IN (
                    SELECT seq_id FROM ml_vector_outbox
                    WHERE status = 'delivered'
                    ORDER BY seq_id ASC LIMIT ?
                )
                """,
                (del_cnt - self.max_delivered_rows,),
            )
            deleted += cur.rowcount

        quar_cnt = conn.execute(
            "SELECT COUNT(*) FROM ml_vector_outbox WHERE status = 'quarantined'"
        ).fetchone()[0]
        if quar_cnt > self.max_quarantined_rows:
            cur = conn.execute(
                """
                DELETE FROM ml_vector_outbox WHERE seq_id IN (
                    SELECT seq_id FROM ml_vector_outbox
                    WHERE status = 'quarantined'
                    ORDER BY seq_id ASC LIMIT ?
                )
                """,
                (quar_cnt - self.max_quarantined_rows,),
            )
            deleted += cur.rowcount

        conf_cnt = conn.execute("SELECT COUNT(*) FROM ml_vector_conflicts").fetchone()[0]
        if conf_cnt > self.max_quarantined_rows:
            conn.execute(
                """
                DELETE FROM ml_vector_conflicts WHERE conflict_id IN (
                    SELECT conflict_id FROM ml_vector_conflicts
                    ORDER BY recorded_at ASC LIMIT ?
                )
                """,
                (conf_cnt - self.max_quarantined_rows,),
            )

        if aggressive:
            cur = conn.execute(
                """
                DELETE FROM ml_vector_outbox WHERE seq_id IN (
                    SELECT seq_id FROM ml_vector_outbox
                    WHERE status IN ('delivered', 'quarantined')
                    ORDER BY seq_id ASC LIMIT 1000
                )
                """
            )
            deleted += cur.rowcount
        return deleted

    def _reclaim_storage_if_needed(self, conn: sqlite3.Connection, *, reclaim_all: bool = False) -> None:
        db_bytes, wal_bytes = self._file_sizes()
        if db_bytes + wal_bytes <= self.max_db_bytes:
            return
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            if reclaim_all:
                conn.execute("PRAGMA incremental_vacuum")
            else:
                conn.execute("PRAGMA incremental_vacuum(200)")
        except sqlite3.DatabaseError:
            pass

    def record_gap(
        self,
        *,
        channel: str,
        gap_kind: str,
        reason: str,
        gap_start_utc: Optional[str] = None,
        gap_end_utc: Optional[str] = None,
        dropped_count: int = 0,
        gap_id: Optional[str] = None,
    ) -> str:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = self._insert_gap_tx(
                    conn,
                    channel=channel,
                    gap_kind=gap_kind,
                    reason=reason,
                    gap_start_utc=gap_start_utc,
                    gap_end_utc=gap_end_utc,
                    dropped_count=dropped_count,
                    gap_id=gap_id,
                )
                conn.execute("COMMIT")
                return res
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()

    def enqueue_vector(self, wire_obs: Dict[str, Any]) -> str:
        """
        Transactionally enqueue a validated wire vector into `ml_vector_outbox`.
        Returns `'enqueued'`, `'duplicate'`, or `'conflict'`.
        """
        obs_id = str(wire_obs["observation_id"]).strip().lower()
        p_hash = str(wire_obs["payload_hash"]).strip().lower()
        payload_json = json.dumps(wire_obs, sort_keys=True, separators=(",", ":"), allow_nan=False)
        now = utc_now_iso()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT payload_hash, payload_json FROM ml_vector_outbox WHERE observation_id = ?",
                    (obs_id,),
                ).fetchone()
                if existing is not None:
                    ex_hash = str(existing["payload_hash"]).lower()
                    if ex_hash == p_hash:
                        self._bump_counters(conn, duplicate_skipped_total=1)
                        conn.execute("COMMIT")
                        return "duplicate"

                    hash_min, hash_max = (ex_hash, p_hash) if ex_hash <= p_hash else (p_hash, ex_hash)
                    conflict_manifest = {
                        "conflict_type": "ml_vector_payload_collision",
                        "hash_max": hash_max,
                        "hash_min": hash_min,
                        "observation_id": obs_id,
                    }
                    conflict_id = hashlib.sha256(canonicalize_tgam_rcc_v1(conflict_manifest)).hexdigest()
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO ml_vector_conflicts (
                            conflict_id, observation_id, existing_hash, incoming_hash,
                            existing_payload_json, incoming_payload_json, recorded_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            conflict_id,
                            obs_id,
                            ex_hash,
                            p_hash,
                            existing["payload_json"],
                            payload_json,
                            now,
                        ),
                    )
                    self._bump_counters(conn, conflict_total=1)
                    conn.execute("COMMIT")
                    return "conflict"

                # Enforce pending & DB size bounds deterministically (never crash caller)
                self._purge_non_pending_tx(conn, aggressive=False)
                pending_cnt = conn.execute(
                    "SELECT COUNT(*) FROM ml_vector_outbox WHERE status = 'pending'"
                ).fetchone()[0]

                db_bytes, wal_bytes = self._file_sizes()
                over_bytes = (db_bytes + wal_bytes) >= self.max_db_bytes
                if over_bytes:
                    purged_aggr = self._purge_non_pending_tx(conn, aggressive=True)
                    if purged_aggr > 0:
                        conn.execute("COMMIT")
                        self._reclaim_storage_if_needed(conn, reclaim_all=True)
                        conn.execute("BEGIN IMMEDIATE")
                        pending_cnt = conn.execute(
                            "SELECT COUNT(*) FROM ml_vector_outbox WHERE status = 'pending'"
                        ).fetchone()[0]
                        db_bytes, wal_bytes = self._file_sizes()
                        over_bytes = (db_bytes + wal_bytes) >= self.max_db_bytes

                evict_n = 0
                if pending_cnt >= self.max_pending:
                    evict_n = (pending_cnt - self.max_pending) + 1
                elif over_bytes and pending_cnt > 0:
                    evict_n = min(pending_cnt, max(1, min(64, pending_cnt // 10 or 1)))

                if evict_n > 0:
                    ev_rows = conn.execute(
                        """
                        SELECT seq_id, channel, observed_at_utc
                        FROM ml_vector_outbox
                        WHERE status = 'pending'
                        ORDER BY observed_epoch ASC, seq_id ASC
                        LIMIT ?
                        """,
                        (evict_n,),
                    ).fetchall()
                    if ev_rows:
                        conn.executemany(
                            "DELETE FROM ml_vector_outbox WHERE seq_id = ?",
                            [(r["seq_id"],) for r in ev_rows],
                        )
                        self._bump_counters(conn, evicted_pending_total=len(ev_rows))
                        channels = {r["channel"] for r in ev_rows}
                        gap_ch = next(iter(channels)) if len(channels) == 1 else "Security"
                        gap_ts = [r["observed_at_utc"] for r in ev_rows if r["observed_at_utc"]]
                        self._insert_gap_tx(
                            conn,
                            channel=gap_ch,
                            gap_kind="ml_transport_queue_eviction",
                            gap_start_utc=min(gap_ts) if gap_ts else None,
                            gap_end_utc=max(gap_ts) if gap_ts else None,
                            dropped_count=len(ev_rows),
                            reason="ml_outbox_capacity_or_bytes_bound",
                        )

                conn.execute(
                    """
                    INSERT INTO ml_vector_outbox (
                        observation_id, source_event_id, observation_kind, detection_event_id,
                        channel, observed_at_utc, observed_epoch, feature_extractor_revision,
                        payload_hash, payload_json, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (
                        obs_id,
                        str(wire_obs["source_event_id"]),
                        str(wire_obs["observation_kind"]),
                        wire_obs.get("detection_event_id"),
                        str(wire_obs["channel"]),
                        str(wire_obs["observed_at_utc"]),
                        float(wire_obs["observed_epoch"]),
                        str(wire_obs["feature_extractor_revision"]).lower(),
                        p_hash,
                        payload_json,
                        now,
                    ),
                )
                self._bump_counters(conn, enqueued_total=1)
                conn.execute("COMMIT")
                self._reclaim_storage_if_needed(conn)
                return "enqueued"
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()

    def get_pending_vectors(self, limit: int = 50, now_iso: Optional[str] = None) -> List[Dict[str, Any]]:
        now_s = now_iso or utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT observation_id, payload_hash, payload_json, attempts
                    FROM ml_vector_outbox
                    WHERE status = 'pending'
                      AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
                    ORDER BY observed_epoch ASC, seq_id ASC
                    LIMIT ?
                    """,
                    (now_s, max(1, int(limit))),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def get_pending_gaps(self, limit: int = 25, now_iso: Optional[str] = None) -> List[Dict[str, Any]]:
        now_s = now_iso or utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT gap_id, channel, gap_kind, gap_start_utc, gap_end_utc,
                           dropped_count, reason, attempts
                    FROM ml_transport_gaps
                    WHERE status = 'pending'
                      AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
                    ORDER BY seq_id ASC
                    LIMIT ?
                    """,
                    (now_s, max(1, int(limit))),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def apply_verified_batch_ack(
        self,
        *,
        submitted_vectors: List[Tuple[str, str]],
        ack_items: List[Dict[str, Any]],
        submitted_gap_ids: List[str],
        ack_gap_items: Optional[List[Dict[str, Any]]] = None,
        error_note: str = "",
    ) -> Dict[str, Any]:
        """
        Apply ONLY strictly verified per-item acknowledgements matching both
        `observation_id` and stored `payload_hash`, plus exact per-`gap_id`
        acknowledgements (`gap_results`). A count alone never marks gaps delivered.
        """
        submitted_map = {obs_id.lower(): p_hash.lower() for obs_id, p_hash in submitted_vectors}
        ack_by_id: Dict[str, Dict[str, Any]] = {}
        for item in ack_items:
            if not isinstance(item, dict):
                continue
            oid = str(item.get("observation_id") or "").strip().lower()
            ph = str(item.get("payload_hash") or "").strip().lower()
            st = str(item.get("status") or "").strip().upper()
            if oid in submitted_map and ph == submitted_map[oid] and st in (
                "INGESTED",
                "DUPLICATE",
                "CONFLICT",
                "REJECTED",
            ):
                ack_by_id[oid] = {"payload_hash": ph, "status": st}

        submitted_gap_set = {str(gid).strip() for gid in submitted_gap_ids if str(gid).strip()}
        gap_ack_by_id: Dict[str, str] = {}
        for gitem in ack_gap_items or ():
            if not isinstance(gitem, dict):
                continue
            gid = str(gitem.get("gap_id") or "").strip()
            gst = str(gitem.get("status") or "").strip().upper()
            if gid in submitted_gap_set and gst in ("RECORDED", "DUPLICATE", "REJECTED"):
                gap_ack_by_id[gid] = gst

        now = utc_now_iso()
        delivered_obs = 0
        quarantined_obs = 0
        delivered_gaps = 0
        quarantined_gaps = 0
        unverified_obs_ids: List[str] = []
        unverified_gap_ids: List[str] = []

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for oid, expected_hash in submitted_map.items():
                    matched = ack_by_id.get(oid)
                    if matched is None:
                        unverified_obs_ids.append(oid)
                        continue
                    st = matched["status"]
                    if st in ("INGESTED", "DUPLICATE"):
                        cur = conn.execute(
                            """
                            UPDATE ml_vector_outbox
                            SET status = 'delivered', delivered_at = ?, last_error = NULL
                            WHERE observation_id = ? AND payload_hash = ? AND status = 'pending'
                            """,
                            (now, oid, expected_hash),
                        )
                        if cur.rowcount == 1:
                            delivered_obs += 1
                        else:
                            unverified_obs_ids.append(oid)
                    else:
                        reason = f"server_{st.lower()}"
                        cur = conn.execute(
                            """
                            UPDATE ml_vector_outbox
                            SET status = 'quarantined', quarantine_reason = ?,
                                quarantined_at = ?, last_error = ?
                            WHERE observation_id = ? AND payload_hash = ? AND status = 'pending'
                            """,
                            (reason, now, error_note[:500] or reason, oid, expected_hash),
                        )
                        if cur.rowcount == 1:
                            quarantined_obs += 1
                        else:
                            unverified_obs_ids.append(oid)

                for gid in submitted_gap_ids:
                    gst = gap_ack_by_id.get(gid)
                    if gst in ("RECORDED", "DUPLICATE"):
                        cur = conn.execute(
                            """
                            UPDATE ml_transport_gaps
                            SET status = 'delivered', delivered_at = ?, last_error = NULL
                            WHERE gap_id = ? AND status = 'pending'
                            """,
                            (now, gid),
                        )
                        if cur.rowcount == 1:
                            delivered_gaps += 1
                        else:
                            unverified_gap_ids.append(gid)
                    elif gst == "REJECTED":
                        cur = conn.execute(
                            """
                            UPDATE ml_transport_gaps
                            SET status = 'quarantined', last_error = ?
                            WHERE gap_id = ? AND status = 'pending'
                            """,
                            (error_note[:500] or "server_gap_rejected", gid),
                        )
                        if cur.rowcount == 1:
                            quarantined_gaps += 1
                        else:
                            unverified_gap_ids.append(gid)
                    else:
                        unverified_gap_ids.append(gid)

                self._bump_counters(
                    conn,
                    delivered_total=delivered_obs,
                    quarantined_total=quarantined_obs,
                    gap_events_delivered_total=delivered_gaps,
                )
                if delivered_obs > 0:
                    del_cnt = conn.execute(
                        "SELECT COUNT(*) FROM ml_vector_outbox WHERE status = 'delivered'"
                    ).fetchone()[0]
                    if del_cnt > self.max_delivered_rows:
                        conn.execute(
                            """
                            DELETE FROM ml_vector_outbox WHERE seq_id IN (
                                SELECT seq_id FROM ml_vector_outbox
                                WHERE status = 'delivered'
                                ORDER BY seq_id ASC LIMIT ?
                            )
                            """,
                            (del_cnt - self.max_delivered_rows,),
                        )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()

        return {
            "delivered_obs": delivered_obs,
            "quarantined_obs": quarantined_obs,
            "delivered_gaps": delivered_gaps,
            "quarantined_gaps": quarantined_gaps,
            "unverified_obs_ids": unverified_obs_ids,
            "unverified_gap_ids": unverified_gap_ids,
        }

    def mark_vectors_retry(
        self,
        observation_ids: Sequence[str],
        *,
        error_msg: str,
        next_attempt_at: str,
        max_retries: int,
        count_attempt: bool = True,
    ) -> int:
        if not observation_ids:
            return 0
        now = utc_now_iso()
        err = (error_msg or "")[:500]
        quarantined = 0
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for oid in observation_ids:
                    row = conn.execute(
                        "SELECT attempts FROM ml_vector_outbox WHERE observation_id = ? AND status = 'pending'",
                        (oid,),
                    ).fetchone()
                    if row is None:
                        continue
                    next_attempts = int(row["attempts"]) + (1 if count_attempt else 0)
                    if count_attempt and next_attempts >= max_retries:
                        conn.execute(
                            """
                            UPDATE ml_vector_outbox
                            SET status = 'quarantined', attempts = ?, quarantine_reason = 'max_retries_exceeded',
                                quarantined_at = ?, last_error = ?
                            WHERE observation_id = ? AND status = 'pending'
                            """,
                            (next_attempts, now, err, oid),
                        )
                        quarantined += 1
                    else:
                        conn.execute(
                            """
                            UPDATE ml_vector_outbox
                            SET attempts = ?, next_attempt_at = ?, last_error = ?
                            WHERE observation_id = ? AND status = 'pending'
                            """,
                            (next_attempts, next_attempt_at, err, oid),
                        )
                if quarantined:
                    self._bump_counters(conn, quarantined_total=quarantined)
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()
        return quarantined

    def quarantine_vectors(self, observation_ids: Sequence[str], reason: str, error_msg: str) -> int:
        if not observation_ids:
            return 0
        now = utc_now_iso()
        quarantined = 0
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for oid in observation_ids:
                    cur = conn.execute(
                        """
                        UPDATE ml_vector_outbox
                        SET status = 'quarantined', quarantine_reason = ?,
                            quarantined_at = ?, last_error = ?
                        WHERE observation_id = ? AND status = 'pending'
                        """,
                        (reason[:128], now, (error_msg or "")[:500], oid),
                    )
                    quarantined += cur.rowcount
                if quarantined:
                    self._bump_counters(conn, quarantined_total=quarantined)
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()
        return quarantined

    def mark_gaps_retry(
        self,
        gap_ids: Sequence[str],
        *,
        error_msg: str,
        next_attempt_at: str,
        max_retries: int,
        count_attempt: bool = True,
    ) -> None:
        if not gap_ids:
            return
        err = (error_msg or "")[:500]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for gid in gap_ids:
                    row = conn.execute(
                        "SELECT attempts FROM ml_transport_gaps WHERE gap_id = ? AND status = 'pending'",
                        (gid,),
                    ).fetchone()
                    if row is None:
                        continue
                    next_attempts = int(row["attempts"]) + (1 if count_attempt else 0)
                    if count_attempt and next_attempts >= max_retries:
                        conn.execute(
                            """
                            UPDATE ml_transport_gaps
                            SET status = 'quarantined', attempts = ?, last_error = ?
                            WHERE gap_id = ? AND status = 'pending'
                            """,
                            (next_attempts, err, gid),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE ml_transport_gaps
                            SET attempts = ?, next_attempt_at = ?, last_error = ?
                            WHERE gap_id = ? AND status = 'pending'
                            """,
                            (next_attempts, next_attempt_at, err, gid),
                        )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()

    def quarantine_gaps(self, gap_ids: Sequence[str], error_msg: str) -> int:
        if not gap_ids:
            return 0
        quarantined = 0
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for gid in gap_ids:
                    cur = conn.execute(
                        """
                        UPDATE ml_transport_gaps
                        SET status = 'quarantined', last_error = ?
                        WHERE gap_id = ? AND status = 'pending'
                        """,
                        ((error_msg or "")[:500], gid),
                    )
                    quarantined += cur.rowcount
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
                raise
            finally:
                conn.close()
        return quarantined

    def maintain(self) -> Dict[str, int]:
        """Run bounded retention cleanup and WAL truncation when `-wal` exceeds cap."""
        with self._lock:
            conn = self._connect()
            purged = 0
            try:
                conn.execute("BEGIN IMMEDIATE")
                purged = self._purge_non_pending_tx(conn, aggressive=False)
                conn.execute("COMMIT")
                db_bytes, wal_bytes = self._file_sizes()
                if (db_bytes + wal_bytes) > self.max_db_bytes:
                    self._reclaim_storage_if_needed(conn, reclaim_all=True)
                elif wal_bytes >= self.max_wal_bytes:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    conn.execute("PRAGMA incremental_vacuum(200)")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.DatabaseError:
                    pass
            finally:
                conn.close()
        return {"purged_rows": purged}

    def checkpoint(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()

    def get_metrics(self) -> Dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                counts = {
                    r["status"]: int(r["cnt"])
                    for r in conn.execute(
                        "SELECT status, COUNT(*) AS cnt FROM ml_vector_outbox GROUP BY status"
                    ).fetchall()
                }
                gap_counts = {
                    r["status"]: int(r["cnt"])
                    for r in conn.execute(
                        "SELECT status, COUNT(*) AS cnt FROM ml_transport_gaps GROUP BY status"
                    ).fetchall()
                }
                conflicts = conn.execute("SELECT COUNT(*) FROM ml_vector_conflicts").fetchone()[0]
                acc_row = conn.execute("SELECT * FROM ml_loss_accounting WHERE id = 1").fetchone()
                accounting = dict(acc_row) if acc_row else {}
                accounting.pop("id", None)
            finally:
                conn.close()
        db_bytes, wal_bytes = self._file_sizes()
        return {
            "pending_vectors": counts.get("pending", 0),
            "delivered_vectors": counts.get("delivered", 0),
            "quarantined_vectors": counts.get("quarantined", 0),
            "pending_gaps": gap_counts.get("pending", 0),
            "delivered_gaps": gap_counts.get("delivered", 0),
            "quarantined_gaps": gap_counts.get("quarantined", 0),
            "conflicts": int(conflicts),
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "accounting": accounting,
        }
