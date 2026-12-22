"""
Isolated Ubuntu native ML feature vector outbox, authenticated HTTP client,
and background delivery worker (W10-B).

Guarantees:
- Separate SQLite DB (`ml_outbox.db`), never shares operational `outbox.db`.
- Canonical SHA-256 `payload_hash` deduplication and conflict auditing.
- Bounded queue capacity and delivered-row retention trimming.
- Persisted exponential backoff with jitter for transient network outages.
- Per-agent bearer token authentication and TLS enforcement outside loopback.
- Strict per-item `(observation_id, payload_hash)` acknowledgment validation.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import random
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from canonical import canonicalize_tgam_rcc_v1
from detection.native_features import (
    DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
    UBUNTU_NATIVE_SCHEMA_VERSION,
    UbuntuNativeFeatureVector,
    compute_ubuntu_observation_id,
    validate_ubuntu_native_feature_types_and_invariants,
)
from transport.outbox import (
    RETRYABLE_FAILURE_CLASSES,
    classify_delivery_failure,
    compute_retry_backoff,
)


def _canonical_payload_hash(payload: Dict[str, Any]) -> str:
    unsigned = {k: v for k, v in payload.items() if k != "payload_hash"}
    return hashlib.sha256(canonicalize_tgam_rcc_v1(unsigned)).hexdigest()


def build_ubuntu_ml_observation_payload(
    vec: UbuntuNativeFeatureVector,
    *,
    observation_kind: str = "routine_source",
    rule_triggered: bool = False,
    rule_detection_types: Optional[List[str]] = None,
    extractor_revision: str = DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
) -> Dict[str, Any]:
    """Builds a validated, canonically hashed `ubuntu_native_features_v1` observation envelope."""
    if observation_kind not in ("routine_source", "derived_detection"):
        raise ValueError(f"Unsupported observation_kind '{observation_kind}'")
    if observation_kind == "derived_detection" and not vec.detection_event_id:
        raise ValueError("derived_detection observation requires detection_event_id")
    if observation_kind == "routine_source" and vec.detection_event_id is not None:
        raise ValueError("routine_source observation cannot specify detection_event_id")

    ok, err = validate_ubuntu_native_feature_types_and_invariants(
        vec.feature_values, vec.availability_flags
    )
    if not ok:
        raise ValueError(f"Ubuntu ML feature validation failed: {err}")

    obs_id = compute_ubuntu_observation_id(
        agent_id=vec.agent_id,
        channel=vec.channel,
        source_event_id=vec.source_event_id,
        detection_event_id=vec.detection_event_id if observation_kind == "derived_detection" else None,
        observation_role=observation_kind,
    )
    payload: Dict[str, Any] = {
        "observation_id": obs_id,
        "source_event_id": vec.source_event_id,
        "observation_kind": observation_kind,
        "detection_event_id": vec.detection_event_id if observation_kind == "derived_detection" else None,
        "channel": vec.channel,
        "channel_epoch": vec.channel_epoch,
        "observed_at_utc": vec.observed_at_utc,
        "observed_epoch": float(vec.observed_epoch),
        "event_family": vec.event_family,
        "feature_schema_version": UBUNTU_NATIVE_SCHEMA_VERSION,
        "feature_extractor_revision": extractor_revision,
        "can_predict": bool(vec.can_predict),
        "rule_triggered": bool(rule_triggered),
        "rule_detection_types": list(rule_detection_types or [])[:10],
        "feature_values": dict(vec.feature_values),
        "availability_flags": dict(vec.availability_flags),
        "unavailable_reasons": dict(vec.unavailable_reasons),
    }
    payload["payload_hash"] = _canonical_payload_hash(payload)
    return payload


class UbuntuMLOutbox:
    """Isolated SQLite outbox storing bounded Ubuntu ML feature vector observations."""

    def __init__(
        self,
        db_path: str,
        logger: Optional[logging.Logger] = None,
        max_pending: int = 5000,
        max_delivered: int = 5000,
        base_backoff_seconds: float = 2.0,
        max_backoff_seconds: float = 60.0,
        jitter_ratio: float = 0.2,
        rng: Optional[random.Random] = None,
    ):
        self.db_path = db_path
        self.logger = logger or logging.getLogger("UbuntuMLOutbox")
        self.max_pending = max(1, int(max_pending))
        self.max_delivered = max(1, int(max_delivered))
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.max_backoff_seconds = float(max_backoff_seconds)
        self.jitter_ratio = float(jitter_ratio)
        self._rng = rng
        self.dropped_backpressure_count = 0
        self._init_db()

    def _init_db(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ml_vector_outbox (
                        observation_id TEXT PRIMARY KEY,
                        payload_json TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        attempts INTEGER DEFAULT 0,
                        next_attempt_at REAL DEFAULT 0,
                        failure_class TEXT,
                        last_error TEXT
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ml_vector_conflicts (
                        conflict_id TEXT PRIMARY KEY,
                        observation_id TEXT NOT NULL,
                        existing_hash TEXT NOT NULL,
                        incoming_hash TEXT NOT NULL,
                        detected_at TEXT NOT NULL
                    )
                """)
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_ubu_ml_due ON ml_vector_outbox(status, next_attempt_at, created_at)"
                )

    def enqueue(self, payload: Dict[str, Any], *, now: Optional[float] = None) -> str:
        obs_id = str(payload.get("observation_id") or "").strip()
        p_hash = str(payload.get("payload_hash") or "").strip()
        if not obs_id or not p_hash:
            raise ValueError("ML observation payload requires observation_id and payload_hash")
        now_ts = time.time() if now is None else float(now)

        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                existing = conn.execute(
                    "SELECT payload_hash FROM ml_vector_outbox WHERE observation_id = ?",
                    (obs_id,),
                ).fetchone()
                if existing is not None:
                    if existing["payload_hash"] == p_hash:
                        return "duplicate"
                    ha, hb = sorted((existing["payload_hash"], p_hash))
                    cid = hashlib.sha256(f"{obs_id}|{ha}|{hb}".encode("utf-8")).hexdigest()
                    conn.execute(
                        "INSERT OR IGNORE INTO ml_vector_conflicts (conflict_id, observation_id, existing_hash, incoming_hash, detected_at) VALUES (?, ?, ?, ?, ?)",
                        (cid, obs_id, existing["payload_hash"], p_hash, datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()),
                    )
                    return "conflict"

                pending_count = int(
                    conn.execute("SELECT COUNT(*) FROM ml_vector_outbox WHERE status = 'pending'").fetchone()[0]
                )
                if pending_count >= self.max_pending:
                    self.dropped_backpressure_count += 1
                    return "backpressure_dropped"

                conn.execute(
                    "INSERT INTO ml_vector_outbox (observation_id, payload_json, payload_hash, status, created_at, attempts, next_attempt_at) VALUES (?, ?, ?, 'pending', ?, 0, 0)",
                    (obs_id, json.dumps(payload, separators=(",", ":")), p_hash, now_ts),
                )
                return "enqueued"

    def get_due_batch(self, limit: int = 25, now: Optional[float] = None) -> List[Dict[str, Any]]:
        now_ts = time.time() if now is None else float(now)
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT observation_id, payload_json, payload_hash, attempts "
                "FROM ml_vector_outbox WHERE status = 'pending' AND COALESCE(next_attempt_at, 0) <= ? "
                "ORDER BY created_at ASC LIMIT ?",
                (now_ts, max(1, int(limit))),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_counts(self) -> Dict[str, int]:
        with closing(sqlite3.connect(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) FROM ml_vector_outbox GROUP BY status"
            ).fetchall()
            out = {str(r[0]): int(r[1]) for r in rows}
            out["conflicts"] = int(conn.execute("SELECT COUNT(*) FROM ml_vector_conflicts").fetchone()[0])
            out["dropped_backpressure"] = self.dropped_backpressure_count
            return out

    def mark_delivered(self, observation_id: str) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute(
                    "UPDATE ml_vector_outbox SET status = 'delivered', next_attempt_at = 0 WHERE observation_id = ?",
                    (observation_id,),
                )
                conn.execute(
                    """
                    DELETE FROM ml_vector_outbox WHERE observation_id IN (
                        SELECT observation_id FROM ml_vector_outbox
                        WHERE status = 'delivered'
                        ORDER BY created_at DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (self.max_delivered,),
                )

    def mark_failed(
        self,
        observation_id: str,
        error: str,
        *,
        status_code: Optional[int] = None,
        now: Optional[float] = None,
    ) -> str:
        now_ts = time.time() if now is None else float(now)
        fclass = classify_delivery_failure(status_code=status_code, error=error)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                row = conn.execute(
                    "SELECT attempts FROM ml_vector_outbox WHERE observation_id = ?",
                    (observation_id,),
                ).fetchone()
                new_attempts = (int(row[0]) if row else 0) + 1
                if fclass in RETRYABLE_FAILURE_CLASSES:
                    delay = compute_retry_backoff(
                        new_attempts,
                        base_seconds=self.base_backoff_seconds,
                        max_seconds=self.max_backoff_seconds,
                        jitter_ratio=self.jitter_ratio,
                        rng=self._rng,
                    )
                    new_status = "pending"
                    next_at = now_ts + delay
                elif fclass == "auth_failure":
                    new_status = "auth_blocked"
                    next_at = 0.0
                else:
                    new_status = "permanent_failed"
                    next_at = 0.0
                conn.execute(
                    "UPDATE ml_vector_outbox SET attempts = ?, status = ?, next_attempt_at = ?, failure_class = ?, last_error = ? WHERE observation_id = ?",
                    (new_attempts, new_status, next_at, fclass, str(error)[:500], observation_id),
                )
                return new_status


class UbuntuMLTransportClient:
    """Authenticated HTTP client delivering Ubuntu ML vector batches to /api/v1/ml/observations."""

    def __init__(
        self,
        endpoint_url: str,
        agent_id: str,
        token: str,
        environment: str = "development",
        logger: Optional[logging.Logger] = None,
        timeout: float = 10.0,
    ):
        clean_token = str(token or "").strip()
        if not clean_token:
            raise ValueError("UbuntuMLTransportClient requires a non-empty per-agent token")
        parsed = urllib.parse.urlparse(endpoint_url)
        host = (parsed.hostname or "").lower()
        is_loopback = host in ("127.0.0.1", "localhost", "::1", "testserver")
        if parsed.scheme.lower() == "http" and not is_loopback and environment not in ("development", "test"):
            raise ValueError(f"Insecure HTTP ML transport rejected for non-loopback host '{host}'")

        self.endpoint_url = endpoint_url
        self.agent_id = agent_id
        self.token = clean_token
        self.timeout = float(timeout)
        self.logger = logger or logging.getLogger("UbuntuMLTransportClient")

    def send_batch(self, observations: List[Dict[str, Any]]) -> Tuple[int, Dict[str, Any], str]:
        body = json.dumps(
            {
                "agent_id": self.agent_id,
                "schema_version": UBUNTU_NATIVE_SCHEMA_VERSION,
                "observations": observations,
                "gaps": [],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        req = urllib.request.Request(self.endpoint_url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return int(resp.status), json.loads(raw) if raw else {}, ""
        except urllib.error.HTTPError as exc:
            try:
                err_txt = exc.read().decode("utf-8")
            except Exception:
                err_txt = str(exc)
            return int(exc.code), {}, f"HTTP {exc.code}: {err_txt[:300]}"
        except Exception as exc:
            return 0, {}, str(exc)[:300]


class UbuntuMLDeliveryManager:
    """Flushes due Ubuntu ML vector batches with strict per-item ACK verification."""

    def __init__(
        self,
        outbox: UbuntuMLOutbox,
        client: UbuntuMLTransportClient,
        logger: Optional[logging.Logger] = None,
        batch_size: int = 25,
    ):
        self.outbox = outbox
        self.client = client
        self.batch_size = max(1, int(batch_size))
        self.logger = logger or logging.getLogger("UbuntuMLDeliveryManager")

    def process_once(self, now: Optional[float] = None) -> int:
        now_ts = time.time() if now is None else float(now)
        due = self.outbox.get_due_batch(limit=self.batch_size, now=now_ts)
        if not due:
            return 0

        payloads: List[Dict[str, Any]] = []
        hash_by_id: Dict[str, str] = {}
        for row in due:
            try:
                p = json.loads(row["payload_json"])
                payloads.append(p)
                hash_by_id[row["observation_id"]] = row["payload_hash"]
            except Exception as exc:
                self.outbox.mark_failed(row["observation_id"], f"JSON parse error: {exc}", now=now_ts)

        if not payloads:
            return 0

        status_code, resp_json, err = self.client.send_batch(payloads)
        if status_code not in (200, 201):
            for p in payloads:
                self.outbox.mark_failed(p["observation_id"], err or f"HTTP {status_code}", status_code=status_code, now=now_ts)
            return 0

        results = resp_json.get("results") or []
        acked = 0
        ack_map = {str(r.get("observation_id")): r for r in results if isinstance(r, dict)}
        for p in payloads:
            oid = p["observation_id"]
            item = ack_map.get(oid)
            if (
                item
                and item.get("status") in ("accepted", "duplicate")
                and item.get("payload_hash") == hash_by_id.get(oid)
            ):
                self.outbox.mark_delivered(oid)
                acked += 1
            else:
                reason = (item or {}).get("reason") or "missing_or_mismatched_ack"
                self.outbox.mark_failed(
                    oid,
                    f"Unverified ML ACK (integrity_error): {reason}",
                    status_code=status_code,
                    now=now_ts,
                )
        return acked


class UbuntuMLDeliveryWorker(threading.Thread):
    """Background daemon flushing the isolated Ubuntu ML outbox without blocking detection."""

    def __init__(
        self,
        manager: UbuntuMLDeliveryManager,
        poll_interval: float = 5.0,
        clock: Optional[Callable[[], float]] = None,
        logger: Optional[logging.Logger] = None,
    ):
        super().__init__(daemon=True, name="UbuntuMLDeliveryWorker")
        self.manager = manager
        self.poll_interval = max(0.1, float(poll_interval))
        self._clock = clock or time.time
        self.logger = logger or logging.getLogger("UbuntuMLDeliveryWorker")
        self._stop_event = threading.Event()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.manager.process_once(now=self._clock())
            except Exception as exc:
                self.logger.warning(f"UbuntuMLDeliveryWorker error: {exc}")
            self._stop_event.wait(self.poll_interval)

    def stop(self) -> None:
        self._stop_event.set()
