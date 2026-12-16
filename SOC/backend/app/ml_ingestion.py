"""
Central SOC Native ML Vector Ingestion, Bounded Storage & Replay Protection (Slice W1-D.3).

Security and reliability guarantees:
- Strict per-agent identity enforcement (`derive_authenticated_agent` + body `agent_id` check).
- Streaming 262144-byte limit BEFORE unbounded request body allocation.
- TLS enforcement without trusting arbitrary `X-Forwarded-*` headers.
- Duplicate JSON key, non-finite number, and strict `extra='forbid'` schema rejection.
- Canonical `TGAM-RCC-v1` `payload_hash` verification, replay horizon enforcement, and
  monotonic dedup-prune watermarks preventing re-ingestion/re-scoring after retention pruning.
- Enforceable row/watermark bounds + best-effort SQLite WAL maintenance + disk pressure guards
  protecting operational SOC `events`, `incidents`, `governance`, and `commands`.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from pydantic import ValidationError

from app.canonical import (
    DuplicateKeyError,
    TGAMCanonicalizationError,
    compute_payload_hash,
    parse_raw_json,
)
from app.models import (
    MLGapItemAckV1,
    MLVectorBatchRequestV1,
    MLVectorBatchResponseV1,
    MLVectorItemAckV1,
    MLVectorObservationV1,
)

logger = logging.getLogger(__name__)

MAX_ML_INGEST_BYTES = 262_144
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


@dataclass(frozen=True)
class MLIngestionLimits:
    replay_horizon_seconds: float
    max_future_skew_seconds: float
    agent_rpm: int
    global_rpm: int
    rate_limit_max_agents: int
    max_vector_rows: int
    max_dedup_rows: int
    max_conflict_rows: int
    max_gap_rows: int
    max_shadow_score_rows: int
    max_storage_bytes: int
    min_free_disk_mb: float


def load_ml_ingestion_limits() -> MLIngestionLimits:
    return MLIngestionLimits(
        replay_horizon_seconds=max(60.0, float(os.getenv("SOC_ML_REPLAY_HORIZON_SECONDS", "86400"))),
        max_future_skew_seconds=max(0.0, float(os.getenv("SOC_ML_MAX_FUTURE_SKEW_SECONDS", "300"))),
        agent_rpm=max(1, int(os.getenv("SOC_ML_INGEST_AGENT_RPM", "120"))),
        global_rpm=max(1, int(os.getenv("SOC_ML_INGEST_GLOBAL_RPM", "600"))),
        rate_limit_max_agents=max(16, int(os.getenv("SOC_ML_RATE_LIMIT_MAX_AGENTS", "1024"))),
        max_vector_rows=max(5, int(os.getenv("SOC_ML_MAX_VECTOR_ROWS", "100000"))),
        max_dedup_rows=max(5, int(os.getenv("SOC_ML_MAX_DEDUP_ROWS", "200000"))),
        max_conflict_rows=max(2, int(os.getenv("SOC_ML_MAX_CONFLICT_ROWS", "5000"))),
        max_gap_rows=max(5, int(os.getenv("SOC_ML_MAX_GAP_ROWS", "10000"))),
        max_shadow_score_rows=max(5, int(os.getenv("SOC_ML_MAX_SHADOW_SCORE_ROWS", "100000"))),
        max_storage_bytes=max(65536, int(os.getenv("SOC_ML_MAX_STORAGE_BYTES", str(256 * 1024 * 1024)))),
        min_free_disk_mb=max(1.0, float(os.getenv("SOC_ML_MIN_FREE_DISK_MB", "100.0"))),
    )


class BoundedMLRateLimiter:
    """Thread-safe bounded sliding-window rate limiter for per-agent and global ML ingestion."""

    def __init__(self, window_seconds: float = 60.0):
        self.window_seconds = float(window_seconds)
        self._lock = threading.Lock()
        self._global_hits: Deque[float] = deque()
        self._agent_hits: OrderedDict[str, Deque[float]] = OrderedDict()

    def reset(self) -> None:
        with self._lock:
            self._global_hits.clear()
            self._agent_hits.clear()

    def check_and_record(
        self,
        agent_id: str,
        *,
        agent_limit: int,
        global_limit: int,
        max_tracked_agents: int,
        now_mono: Optional[float] = None,
    ) -> Tuple[bool, int, str]:
        now = time.monotonic() if now_mono is None else float(now_mono)
        cutoff = now - self.window_seconds
        with self._lock:
            while self._global_hits and self._global_hits[0] <= cutoff:
                self._global_hits.popleft()
            if len(self._global_hits) >= global_limit:
                retry_after = max(1, int(self.window_seconds - (now - self._global_hits[0])) + 1)
                return False, retry_after, "global_ml_ingestion_rate_limit_exceeded"

            bucket = self._agent_hits.get(agent_id)
            if bucket is None:
                while len(self._agent_hits) >= max_tracked_agents:
                    self._agent_hits.popitem(last=False)
                bucket = deque()
                self._agent_hits[agent_id] = bucket
            else:
                self._agent_hits.move_to_end(agent_id)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= agent_limit:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after, "agent_ml_ingestion_rate_limit_exceeded"

            bucket.append(now)
            self._global_hits.append(now)
            return True, 0, ""


ml_ingestion_rate_limiter = BoundedMLRateLimiter(window_seconds=60.0)


def enforce_ml_transport_security(request: Any) -> None:
    """
    Require HTTPS outside genuine direct loopback non-PRODUCTION dev/test connections.
    Never trusts arbitrary `X-Forwarded-Proto` or `X-Forwarded-For` headers.
    """
    raw_mode = (os.getenv("EXECUTION_MODE") or os.getenv("SOC_EXECUTION_MODE") or "").strip().upper()
    require_tls = os.getenv("SOC_ML_REQUIRE_TLS", "").strip().lower() == "true"

    url_obj = getattr(request, "url", None)
    scheme = str(getattr(url_obj, "scheme", "") or "").strip().lower()
    if scheme == "https":
        return

    client_obj = getattr(request, "client", None)
    client_host = str(getattr(client_obj, "host", "") or "").strip().lower()
    if require_tls or raw_mode == "PRODUCTION":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="HTTPS is required for ML vector ingestion",
        )
    if client_host not in _LOOPBACK_HOSTS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="HTTPS is required for non-loopback ML ingestion; forwarded headers are not trusted",
        )


async def read_bounded_request_body(request: Any, max_bytes: int = MAX_ML_INGEST_BYTES) -> bytes:
    """
    Enforce the 262144-byte ingestion ceiling BEFORE unbounded memory buffering.
    """
    headers = getattr(request, "headers", None)
    if headers is not None:
        raw_cl = headers.get("content-length")
        if raw_cl is not None and str(raw_cl).strip():
            try:
                cl_val = int(str(raw_cl).strip())
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid Content-Length header") from exc
            if cl_val < 0:
                raise HTTPException(status_code=400, detail="Negative Content-Length header")
            if cl_val > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"ML ingestion payload exceeds maximum {max_bytes} bytes",
                )

    if hasattr(request, "stream") and callable(request.stream):
        chunks: List[bytes] = []
        total = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"ML ingestion payload exceeds maximum {max_bytes} bytes",
                )
            chunks.append(chunk)
        return b"".join(chunks)

    # Fallback for direct non-ASGI test invocations
    if isinstance(request, (bytes, bytearray)):
        raw = bytes(request)
    elif isinstance(request, str):
        raw = request.encode("utf-8")
    elif isinstance(request, dict):
        raw = json.dumps(request).encode("utf-8")
    elif hasattr(request, "body"):
        b = request.body() if callable(request.body) else request.body
        raw = await b if hasattr(b, "__await__") else b
    else:
        raw = b""
    if len(raw) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"ML ingestion payload exceeds maximum {max_bytes} bytes",
        )
    return raw


def _resolve_db_file_path(conn: sqlite3.Connection) -> Optional[str]:
    try:
        rows = conn.execute("PRAGMA database_list").fetchall()
        for r in rows:
            if str(r[1]) == "main" and r[2]:
                return str(r[2])
    except sqlite3.Error:
        pass
    return None


def _measure_sqlite_storage_bytes(db_file: Optional[str]) -> int:
    if not db_file:
        return 0
    total = 0
    for suffix in ("", "-wal"):
        try:
            total += os.path.getsize(db_file + suffix)
        except OSError:
            pass
    return total


def check_disk_headroom(conn: sqlite3.Connection, limits: MLIngestionLimits) -> None:
    db_file = _resolve_db_file_path(conn)
    probe_dir = os.path.dirname(os.path.abspath(db_file)) if db_file else os.getcwd()
    try:
        free_bytes = shutil.disk_usage(probe_dir).free
    except OSError:
        return
    if free_bytes < int(limits.min_free_disk_mb * 1024 * 1024):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Insufficient disk headroom for routine ML ingestion; operational SOC preserved",
            headers={"Retry-After": "30"},
        )


def compute_observation_wire_hash(obs: MLVectorObservationV1) -> str:
    """Compute canonical TGAM-RCC-v1 digest matching endpoint `build_wire_observation`."""
    payload_core: Dict[str, Any] = {
        "availability_flags": dict(obs.availability_flags),
        "can_predict": bool(obs.can_predict),
        "channel": str(obs.channel),
        "channel_epoch": obs.channel_epoch,
        "detection_event_id": obs.detection_event_id,
        "event_family": str(obs.event_family),
        "feature_extractor_revision": str(obs.feature_extractor_revision),
        "feature_schema_version": str(obs.feature_schema_version),
        "feature_values": dict(obs.feature_values),
        "observation_id": str(obs.observation_id),
        "observation_kind": str(obs.observation_kind),
        "observed_at_utc": str(obs.observed_at_utc),
        "observed_epoch": float(obs.observed_epoch),
        "rule_detection_types": list(obs.rule_detection_types),
        "rule_triggered": bool(obs.rule_triggered),
        "source_event_id": str(obs.source_event_id),
        "unavailable_reasons": dict(obs.unavailable_reasons),
    }
    return compute_payload_hash(payload_core)


def _prune_bounded_ml_tables_tx(
    conn: sqlite3.Connection,
    limits: MLIngestionLimits,
    now_iso: str,
) -> Tuple[Optional[float], bool]:
    """
    Enforce deterministic row & watermark bounds inside the active write transaction.
    Returns `(pruned_replay_floor_epoch, pending_vectors_saturated)`.
    """
    # 1. Bound conflicts
    c_cnt = conn.execute("SELECT COUNT(*) FROM ml_vector_conflicts").fetchone()[0]
    if c_cnt > limits.max_conflict_rows:
        conn.execute(
            """
            DELETE FROM ml_vector_conflicts WHERE conflict_id IN (
                SELECT conflict_id FROM ml_vector_conflicts
                ORDER BY detected_at ASC, conflict_id ASC LIMIT ?
            )
            """,
            (c_cnt - limits.max_conflict_rows,),
        )

    # 2. Bound transport gaps
    g_cnt = conn.execute("SELECT COUNT(*) FROM ml_transport_gaps").fetchone()[0]
    if g_cnt > limits.max_gap_rows:
        conn.execute(
            """
            DELETE FROM ml_transport_gaps WHERE rowid IN (
                SELECT rowid FROM ml_transport_gaps
                ORDER BY reported_at_utc ASC, rowid ASC LIMIT ?
            )
            """,
            (g_cnt - limits.max_gap_rows,),
        )

    # 3. Bound ml_shadow_scores while preserving ALL rows referenced by ml_analyst_feedback
    s_cnt = conn.execute("SELECT COUNT(*) FROM ml_shadow_scores").fetchone()[0]
    if s_cnt > limits.max_shadow_score_rows:
        conn.execute(
            """
            DELETE FROM ml_shadow_scores WHERE shadow_id IN (
                SELECT s.shadow_id FROM ml_shadow_scores s
                WHERE NOT EXISTS (
                    SELECT 1 FROM ml_analyst_feedback f
                    WHERE f.detection_event_id = s.detection_event_id
                )
                ORDER BY s.created_at ASC, s.shadow_id ASC LIMIT ?
            )
            """,
            (s_cnt - limits.max_shadow_score_rows,),
        )

    # 4. Bound ml_feature_vectors: prune already-handled vectors first
    v_cnt = conn.execute("SELECT COUNT(*) FROM ml_feature_vectors").fetchone()[0]
    if v_cnt >= limits.max_vector_rows:
        excess = max(1, v_cnt - limits.max_vector_rows + 1)
        conn.execute(
            """
            DELETE FROM ml_feature_vectors WHERE observation_id IN (
                SELECT observation_id FROM ml_feature_vectors
                WHERE shadow_status IN ('PROCESSED', 'SKIPPED_INVALID_COVERAGE', 'SKIPPED_NOT_VECTOR_ENROLLED')
                ORDER BY observed_epoch ASC, updated_at ASC LIMIT ?
            )
            """,
            (excess,),
        )
    v_cnt_after = conn.execute("SELECT COUNT(*) FROM ml_feature_vectors").fetchone()[0]
    vectors_saturated = v_cnt_after >= limits.max_vector_rows

    # 5. Bound ml_vector_dedup_ledger & advance durable replay floor so pruned observations CANNOT replay
    d_cnt = conn.execute("SELECT COUNT(*) FROM ml_vector_dedup_ledger").fetchone()[0]
    if d_cnt >= limits.max_dedup_rows:
        to_prune = max(1, d_cnt - limits.max_dedup_rows + 1)
        victims = conn.execute(
            """
            SELECT observation_id, observed_epoch FROM ml_vector_dedup_ledger
            ORDER BY observed_epoch ASC, first_seen_at ASC LIMIT ?
            """,
            (to_prune,),
        ).fetchall()
        if victims:
            max_evicted_epoch = max(float(r["observed_epoch"]) for r in victims)
            conn.executemany(
                "DELETE FROM ml_vector_dedup_ledger WHERE observation_id = ?",
                [(r["observation_id"],) for r in victims],
            )
            conn.execute(
                """
                INSERT INTO ml_storage_watermarks (scope, min_accepted_observed_epoch, updated_at)
                VALUES ('dedup_prune', ?, ?)
                ON CONFLICT(scope) DO UPDATE SET
                    min_accepted_observed_epoch = MAX(
                        ml_storage_watermarks.min_accepted_observed_epoch,
                        excluded.min_accepted_observed_epoch
                    ),
                    updated_at = excluded.updated_at
                """,
                (max_evicted_epoch, now_iso),
            )

    wm_row = conn.execute(
        "SELECT min_accepted_observed_epoch FROM ml_storage_watermarks WHERE scope = 'dedup_prune'"
    ).fetchone()
    pruned_floor = float(wm_row["min_accepted_observed_epoch"]) if wm_row else None
    return pruned_floor, vectors_saturated


def ingest_ml_batch_transactional(
    conn: sqlite3.Connection,
    raw_bytes: bytes,
    *,
    authenticated_agent_id: str,
    now_epoch: Optional[float] = None,
    limits: Optional[MLIngestionLimits] = None,
) -> Tuple[int, Dict[str, Any]]:
    """
    Validate, authenticate agent ownership, enforce storage/replay bounds, and persist
    an ML vector/gap batch transactionally BEFORE returning exact per-item acknowledgements.
    """
    eff_limits = limits or load_ml_ingestion_limits()
    check_disk_headroom(conn, eff_limits)

    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="Request body must be valid UTF-8") from exc

    try:
        parsed = parse_raw_json(raw_bytes)
    except DuplicateKeyError as exc:
        raise HTTPException(status_code=400, detail=f"Duplicate JSON key rejected: {exc}") from exc
    except TGAMCanonicalizationError as exc:
        raise HTTPException(status_code=400, detail=f"Canonicalization check failed: {exc}") from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Malformed JSON payload: {exc}") from exc

    if not isinstance(parsed, dict):
        raise HTTPException(status_code=422, detail="Payload root must be a JSON object")

    try:
        batch = MLVectorBatchRequestV1(**parsed)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc

    if batch.agent_id != authenticated_agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Authenticated agent identity '{authenticated_agent_id}' does not match "
                f"batch agent_id '{batch.agent_id}'"
            ),
        )

    eff_now = time.time() if now_epoch is None else float(now_epoch)
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    db_file = _resolve_db_file_path(conn)

    item_acks: List[MLVectorItemAckV1] = []
    gap_acks: List[MLGapItemAckV1] = []
    ingested_count = 0
    duplicate_count = 0
    conflict_count = 0
    rejected_count = 0
    gaps_recorded = 0

    try:
        conn.execute("BEGIN IMMEDIATE")
        pruned_floor, vectors_saturated = _prune_bounded_ml_tables_tx(conn, eff_limits, now_iso)
        if batch.observations and (
            vectors_saturated or _measure_sqlite_storage_bytes(db_file) > eff_limits.max_storage_bytes
        ):
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Central ML vector storage capacity bound reached; retry later",
                headers={"Retry-After": "15"},
            )

        replay_floor = eff_now - eff_limits.replay_horizon_seconds
        future_ceiling = eff_now + eff_limits.max_future_skew_seconds

        for obs in batch.observations:
            # 1. Verify payload integrity hash against canonical wire representation
            expected_hash = compute_observation_wire_hash(obs)
            if obs.payload_hash.lower() != expected_hash.lower():
                item_acks.append(
                    MLVectorItemAckV1(
                        observation_id=obs.observation_id,
                        payload_hash=obs.payload_hash,
                        status="REJECTED",
                    )
                )
                rejected_count += 1
                continue

            # 2. Check dedup ledger FIRST so lost-ACK retries within retention return idempotent DUPLICATE
            existing = conn.execute(
                "SELECT agent_id, payload_hash FROM ml_vector_dedup_ledger WHERE observation_id = ?",
                (obs.observation_id,),
            ).fetchone()
            if existing is not None:
                ex_hash = str(existing["payload_hash"]).lower()
                if ex_hash == obs.payload_hash.lower() and str(existing["agent_id"]) == authenticated_agent_id:
                    item_acks.append(
                        MLVectorItemAckV1(
                            observation_id=obs.observation_id,
                            payload_hash=obs.payload_hash,
                            status="DUPLICATE",
                        )
                    )
                    duplicate_count += 1
                    continue

                ex_row = conn.execute(
                    "SELECT feature_vector_json FROM ml_feature_vectors WHERE observation_id = ?",
                    (obs.observation_id,),
                ).fetchone()
                ex_payload_str = str(ex_row["feature_vector_json"]) if ex_row else "{}"
                inc_payload_str = obs.model_dump_json()
                hash_min, hash_max = (ex_hash, obs.payload_hash) if ex_hash <= obs.payload_hash else (obs.payload_hash, ex_hash)
                conflict_id = hashlib.sha256(
                    f"ml_vector_collision|{authenticated_agent_id}|{obs.observation_id}|{hash_min}|{hash_max}".encode("utf-8")
                ).hexdigest()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ml_vector_conflicts (
                        conflict_id, observation_id, agent_id,
                        payload_a, payload_a_hash, payload_b, payload_b_hash, detected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        conflict_id,
                        obs.observation_id,
                        authenticated_agent_id,
                        ex_payload_str,
                        ex_hash,
                        inc_payload_str,
                        obs.payload_hash,
                        now_iso,
                    ),
                )
                item_acks.append(
                    MLVectorItemAckV1(
                        observation_id=obs.observation_id,
                        payload_hash=obs.payload_hash,
                        status="CONFLICT",
                    )
                )
                conflict_count += 1
                continue

            # 3. Enforce replay horizon & monotonic pruned-watermark floor (no post-prune replay!)
            if (
                obs.observed_epoch < replay_floor
                or obs.observed_epoch > future_ceiling
                or (pruned_floor is not None and obs.observed_epoch <= pruned_floor)
            ):
                item_acks.append(
                    MLVectorItemAckV1(
                        observation_id=obs.observation_id,
                        payload_hash=obs.payload_hash,
                        status="REJECTED",
                    )
                )
                rejected_count += 1
                continue

            # 4. Atomic persistence into ml_feature_vectors and ml_vector_dedup_ledger
            conn.execute(
                """
                INSERT INTO ml_feature_vectors (
                    observation_id, agent_id, source_event_id, detection_event_id,
                    observation_kind, feature_schema_version, extractor_revision,
                    channel, channel_epoch, observed_at_utc, observed_epoch, event_family,
                    can_predict, rule_triggered, rule_detection_types_json,
                    feature_vector_json, availability_flags_json, unavailable_reasons_json,
                    telemetry_origin_assertion, execution_mode_assertion, payload_hash,
                    batch_id, shadow_status, attempts, last_error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, NULL, ?, ?)
                """,
                (
                    obs.observation_id,
                    authenticated_agent_id,
                    obs.source_event_id,
                    obs.detection_event_id,
                    obs.observation_kind,
                    obs.feature_schema_version,
                    obs.feature_extractor_revision,
                    obs.channel,
                    obs.channel_epoch,
                    obs.observed_at_utc,
                    float(obs.observed_epoch),
                    obs.event_family,
                    1 if obs.can_predict else 0,
                    1 if obs.rule_triggered else 0,
                    json.dumps(list(obs.rule_detection_types)),
                    json.dumps(obs.feature_values, sort_keys=True),
                    json.dumps(obs.availability_flags, sort_keys=True),
                    json.dumps(obs.unavailable_reasons, sort_keys=True),
                    batch.telemetry_origin,
                    batch.execution_mode,
                    obs.payload_hash,
                    batch.batch_id,
                    now_iso,
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO ml_vector_dedup_ledger (
                    observation_id, agent_id, payload_hash, observed_epoch, first_seen_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    obs.observation_id,
                    authenticated_agent_id,
                    obs.payload_hash,
                    float(obs.observed_epoch),
                    now_iso,
                ),
            )
            item_acks.append(
                MLVectorItemAckV1(
                    observation_id=obs.observation_id,
                    payload_hash=obs.payload_hash,
                    status="INGESTED",
                )
            )
            ingested_count += 1

        for gap in batch.gap_events:
            ex_gap = conn.execute(
                "SELECT gap_id FROM ml_transport_gaps WHERE agent_id = ? AND gap_id = ?",
                (authenticated_agent_id, gap.gap_id),
            ).fetchone()
            if ex_gap is not None:
                gap_acks.append(MLGapItemAckV1(gap_id=gap.gap_id, status="DUPLICATE"))
                continue

            conn.execute(
                """
                INSERT INTO ml_transport_gaps (
                    gap_id, agent_id, channel, gap_kind, gap_start_utc, gap_end_utc,
                    dropped_count, reason, reported_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    gap.gap_id,
                    authenticated_agent_id,
                    gap.channel,
                    gap.gap_kind,
                    gap.gap_start_utc,
                    gap.gap_end_utc,
                    int(gap.dropped_count),
                    gap.reason,
                    now_iso,
                ),
            )
            gap_acks.append(MLGapItemAckV1(gap_id=gap.gap_id, status="RECORDED"))
            gaps_recorded += 1

        # Transaction MUST commit before building/sending acknowledgements
        conn.commit()
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"ML ingestion database transaction failed: {exc}",
        ) from exc

    # Best-effort WAL maintenance outside write transaction
    try:
        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    except sqlite3.Error:
        pass

    accepted = (ingested_count + duplicate_count + gaps_recorded) > 0 or (
        rejected_count == 0 and conflict_count == 0
    )
    resp = MLVectorBatchResponseV1(
        accepted=accepted,
        batch_id=batch.batch_id,
        agent_id=authenticated_agent_id,
        total_received=len(batch.observations),
        ingested_count=ingested_count,
        duplicate_count=duplicate_count,
        conflict_count=conflict_count,
        rejected_count=rejected_count,
        gaps_recorded=gaps_recorded,
        results=item_acks,
        gap_results=gap_acks,
    )
    return status.HTTP_200_OK, resp.model_dump()
