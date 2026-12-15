"""
Phase 3D-6 & 3D-7: Central SOC Asynchronous ML Shadow Inference, Drift Monitoring,
and Analyst Feedback Governance.

Isolation & Safety Guarantees:
1. Never creates, modifies, or escalates incidents, assessments, governance decisions,
   or endpoint containment commands.
2. Stores all shadow outputs exclusively in `ml_shadow_scores` (separated from events/incidents).
3. Fails closed if ML dependencies, registry, or verified model artifacts are unavailable,
   corrupted, schema-mismatched, or unapproved — never interrupting deterministic rules/fusion.
4. Supports restart durability and idempotent duplicate handling via `ml_shadow_event_state`
   and UNIQUE(detection_event_id, model_id, model_version).
5. Analyst feedback rejects LLM/automated pseudo-labels (`autonomous_llm` etc.).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import sys
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from app.database import get_db_connection

logger = logging.getLogger(__name__)

SHADOW_POLL_INTERVAL_SECONDS = int(os.getenv("SOC_ML_SHADOW_POLL_SECONDS", "5"))
MAX_RETRIES = 3

FORBIDDEN_FEEDBACK_SOURCES = ("llm", "autonomous_ai", "model_auto", "self_learning")


def _ensure_repo_ml_on_path() -> None:
    repo_root = str(Path(__file__).resolve().parents[3])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)


def _normalize_os_key(raw_os: Optional[str]) -> Optional[str]:
    low = str(raw_os or "").strip().lower()
    if low == "windows":
        return "windows"
    if low in ("ubuntu", "linux"):
        return "ubuntu"
    return None


class ShadowMLScorer:
    """
    Bounded asynchronous central shadow scorer consuming verified registered models
    from `ml.native_ml.NativeModelRegistry` without altering rule or incident paths.
    """

    def __init__(self, registry_dir: Optional[str] = None, timeout_ms: Optional[float] = None):
        self.mode = os.getenv("SOC_ML_MODE", "shadow").strip().lower() or "shadow"
        env_timeout = os.getenv("SOC_ML_INFERENCE_TIMEOUT_MS", "250").strip()
        self.timeout_ms = float(timeout_ms if timeout_ms is not None else (env_timeout or "250"))
        self.registry_dir = Path(registry_dir or os.getenv("SOC_ML_REGISTRY_DIR", "")).resolve() if (
            registry_dir or os.getenv("SOC_ML_REGISTRY_DIR", "").strip()
        ) else None
        self.extractors: Dict[str, Any] = {}
        self.models_by_os: Dict[str, List[Any]] = {"windows": [], "ubuntu": []}
        self.load_errors: List[str] = []
        self._native_ml_mod: Any = None
        if self.mode != "disabled":
            self._init_extractors_and_models()

    def _init_extractors_and_models(self) -> None:
        try:
            _ensure_repo_ml_on_path()
            from ml import native_ml

            self._native_ml_mod = native_ml
            self.extractors["windows"] = native_ml.WindowsNativeFeatureExtractor()
            self.extractors["ubuntu"] = native_ml.UbuntuNativeFeatureExtractor()
        except Exception as e:
            self.load_errors.append(f"native_ml_unavailable:{e}")
            logger.warning(f"Phase 3D native ML unavailable for SOC shadow scorer: {e}")
            return

        if not self.registry_dir or not (self.registry_dir / "registry.json").is_file():
            return

        try:
            registry = self._native_ml_mod.NativeModelRegistry(self.registry_dir)
            idx = json.loads((self.registry_dir / "registry.json").read_text(encoding="utf-8"))
            for key, rec in sorted((idx.get("models") or {}).items()):
                permitted = str(rec.get("permitted_execution_mode") or "disabled").lower()
                if permitted == "disabled":
                    continue
                try:
                    loaded = registry.load_verified_model(
                        Path(rec["manifest_path"]),
                        expected_os=rec.get("os"),
                        min_execution_mode="shadow",
                    )
                    self.models_by_os.setdefault(loaded.os_name, []).append(loaded)
                except Exception as me:
                    err_msg = f"model_load_failed:{key}:{me}"
                    self.load_errors.append(err_msg)
                    logger.warning(f"Shadow model skipped ({key}): {me}")
        except Exception as re_err:
            self.load_errors.append(f"registry_error:{re_err}")
            logger.warning(f"SOC ML registry failed fail-closed verification: {re_err}")

    def reload_models(self) -> None:
        self.models_by_os = {"windows": [], "ubuntu": []}
        self.load_errors.clear()
        self._init_extractors_and_models()

    def score_event_row(self, conn: sqlite3.Connection, detection_event_id: str) -> str:
        """
        Extract OS-specific native features and evaluate any verified shadow models.
        Never mutates incidents, assessments, governance, or commands.
        """
        row = conn.execute(
            """
            SELECT detection_event_id, data, quarantine_status, classification
            FROM events
            WHERE detection_event_id = ?
            """,
            (detection_event_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"Event {detection_event_id} not found")

        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            ev_data = json.loads(row["data"])
            if not isinstance(ev_data, dict):
                raise ValueError("Event JSON payload must be an object")
        except Exception as parse_err:
            self._insert_status_row(
                conn,
                detection_event_id=detection_event_id,
                source_event_id=detection_event_id,
                agent_id="unknown",
                hostname="unknown",
                os_name="unknown",
                feature_schema_version="unavailable",
                model_id="none",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="EXPERIMENTAL",
                status="INVALID_FEATURES",
                error_detail=f"Malformed event payload: {parse_err}",
                rule_triggered=0,
                created_at=now_iso,
            )
            return "INVALID_FEATURES"

        os_key = _normalize_os_key(ev_data.get("os"))
        agent_id = str(ev_data.get("agent_id") or "unknown")
        hostname = str(ev_data.get("hostname") or "unknown")
        source_eid = str(ev_data.get("source_event_id") or ev_data.get("event_id") or detection_event_id)
        rule_triggered = 1 if ev_data.get("detection_type") is not None else 0
        quarantine_status = str(row["quarantine_status"] or "UNKNOWN")
        classification = str(row["classification"] or "PRIMARY_DETECTION")

        if self.mode == "disabled":
            self._insert_status_row(
                conn,
                detection_event_id=detection_event_id,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name=os_key or str(ev_data.get("os") or "unknown"),
                feature_schema_version="disabled",
                model_id="none",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="DISABLED",
                status="DISABLED",
                error_detail="SOC_ML_MODE=disabled",
                rule_triggered=rule_triggered,
                created_at=now_iso,
            )
            return "DISABLED"

        if quarantine_status not in ("ACTIVE_VERIFIED", "RELEASED"):
            self._insert_status_row(
                conn,
                detection_event_id=detection_event_id,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name=os_key or str(ev_data.get("os") or "unknown"),
                feature_schema_version=f"{os_key}_native_features_v1" if os_key else "unavailable",
                model_id="none",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="QUARANTINED",
                status="EPOCH_INELIGIBLE",
                error_detail=f"Stale or unverified epoch status: {quarantine_status}",
                rule_triggered=rule_triggered,
                created_at=now_iso,
            )
            return "EPOCH_INELIGIBLE"

        if not self._native_ml_mod or os_key not in self.extractors:
            self._insert_status_row(
                conn,
                detection_event_id=detection_event_id,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name=os_key or str(ev_data.get("os") or "unknown"),
                feature_schema_version="unavailable",
                model_id="none",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="EXPERIMENTAL",
                status="UNAVAILABLE",
                error_detail="Native ML extractor unavailable for OS",
                rule_triggered=rule_triggered,
                created_at=now_iso,
            )
            return "UNAVAILABLE"

        extractor = self.extractors[os_key]
        try:
            raw_ts = ev_data.get("timestamp")
            if not raw_ts or not isinstance(raw_ts, str):
                raise ValueError("Missing or non-string event timestamp")
            datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            vec = extractor.process_event(ev_data)
            ordered_dict = vec.to_ordered_feature_dict()
        except Exception as fe_err:
            self._insert_status_row(
                conn,
                detection_event_id=detection_event_id,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name=os_key,
                feature_schema_version=f"{os_key}_native_features_v1",
                model_id="none",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="EXPERIMENTAL",
                status="INVALID_FEATURES",
                error_detail=str(fe_err),
                rule_triggered=rule_triggered,
                created_at=now_iso,
            )
            return "INVALID_FEATURES"

        models = self.models_by_os.get(os_key, [])
        if not models:
            self._insert_status_row(
                conn,
                detection_event_id=detection_event_id,
                source_event_id=vec.source_event_id,
                agent_id=vec.agent_id,
                hostname=vec.hostname,
                os_name=os_key,
                feature_schema_version=vec.feature_schema_version,
                model_id="no_active_shadow_model",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="EXPERIMENTAL",
                status="NO_MODEL_REGISTERED",
                error_detail="; ".join(self.load_errors) if self.load_errors else None,
                rule_triggered=rule_triggered,
                created_at=now_iso,
            )
            return "NO_MODEL"

        scored_any = False
        for model in models:
            t0 = time.perf_counter()
            try:
                if model.feature_schema != vec.feature_schema_version:
                    raise ValueError(
                        f"Schema mismatch: model '{model.model_id}' expects '{model.feature_schema}', "
                        f"extractor produced '{vec.feature_schema_version}'"
                    )
                score, pred, missing, contribs = model.score_feature_dict(ordered_dict)
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                if self.timeout_ms > 0 and latency_ms > self.timeout_ms:
                    self._insert_status_row(
                        conn,
                        detection_event_id=detection_event_id,
                        source_event_id=vec.source_event_id,
                        agent_id=vec.agent_id,
                        hostname=vec.hostname,
                        os_name=os_key,
                        feature_schema_version=vec.feature_schema_version,
                        model_id=model.model_id,
                        model_version=model.model_version,
                        model_type=model.model_type,
                        threshold_id=model.threshold_id,
                        qualification_state=model.validation_status,
                        lifecycle_state=model.lifecycle_state.value,
                        status="TIMEOUT",
                        error_detail=f"Bounded inference timeout exceeded ({latency_ms:.2f}ms > {self.timeout_ms:.2f}ms)",
                        rule_triggered=rule_triggered,
                        latency_ms=latency_ms,
                        created_at=now_iso,
                    )
                    continue

                shadow_id = hashlib.sha256(
                    f"{detection_event_id}|{model.model_id}|{model.model_version}".encode("utf-8")
                ).hexdigest()
                replay_note = (
                    "classification=HISTORICAL_RE_EVALUATION"
                    if classification == "HISTORICAL_RE_EVALUATION"
                    else None
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ml_shadow_scores (
                        shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                        feature_schema_version, model_id, model_version, model_type,
                        model_score, predicted_anomaly, threshold_id, threshold_value,
                        qualification_state, lifecycle_state, scoring_latency_ms,
                        missing_feature_count, missing_features_json, feature_contributions_json,
                        rule_triggered, status, error_detail, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        shadow_id,
                        detection_event_id,
                        vec.source_event_id,
                        vec.agent_id,
                        vec.hostname,
                        os_key,
                        vec.feature_schema_version,
                        model.model_id,
                        model.model_version,
                        model.model_type,
                        score,
                        1 if pred else 0,
                        model.threshold_id,
                        model.threshold_value,
                        model.validation_status,
                        model.lifecycle_state.value,
                        latency_ms,
                        len(missing),
                        json.dumps(missing),
                        json.dumps(contribs, sort_keys=True),
                        rule_triggered,
                        "SCORED",
                        replay_note,
                        now_iso,
                    ),
                )
                scored_any = True
            except Exception as me:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                self._insert_status_row(
                    conn,
                    detection_event_id=detection_event_id,
                    source_event_id=vec.source_event_id,
                    agent_id=vec.agent_id,
                    hostname=vec.hostname,
                    os_name=os_key,
                    feature_schema_version=vec.feature_schema_version,
                    model_id=model.model_id,
                    model_version=model.model_version,
                    model_type=model.model_type,
                    threshold_id=model.threshold_id,
                    qualification_state=model.validation_status,
                    lifecycle_state=model.lifecycle_state.value,
                    status="ERROR",
                    error_detail=str(me),
                    rule_triggered=rule_triggered,
                    latency_ms=latency_ms,
                    created_at=now_iso,
                )
        return "SCORED" if scored_any else "NO_VALID_SCORE"

    @staticmethod
    def _insert_status_row(
        conn: sqlite3.Connection,
        *,
        detection_event_id: str,
        source_event_id: str,
        agent_id: str,
        hostname: str,
        os_name: str,
        feature_schema_version: str,
        model_id: str,
        model_version: str,
        model_type: str,
        threshold_id: str,
        qualification_state: str,
        lifecycle_state: str,
        status: str,
        error_detail: Optional[str],
        rule_triggered: int,
        created_at: str,
        latency_ms: Optional[float] = None,
    ) -> None:
        shadow_id = hashlib.sha256(
            f"{detection_event_id}|{model_id}|{model_version}".encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT OR IGNORE INTO ml_shadow_scores (
                shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                feature_schema_version, model_id, model_version, model_type,
                model_score, predicted_anomaly, threshold_id, threshold_value,
                qualification_state, lifecycle_state, scoring_latency_ms,
                missing_feature_count, missing_features_json, feature_contributions_json,
                rule_triggered, status, error_detail, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                shadow_id,
                detection_event_id,
                source_event_id,
                agent_id,
                hostname,
                os_name,
                feature_schema_version,
                model_id,
                model_version,
                model_type,
                None,
                0,
                threshold_id,
                None,
                qualification_state,
                lifecycle_state,
                latency_ms,
                0,
                "[]",
                "{}",
                rule_triggered,
                status,
                error_detail,
                created_at,
            ),
        )


class ShadowMLWorker(threading.Thread):
    """Bounded asynchronous worker scoring ACTIVE_VERIFIED/RELEASED events in shadow mode only."""

    def __init__(
        self,
        registry_dir: Optional[str] = None,
        timeout_ms: Optional[float] = None,
        stale_processing_seconds: int = 300,
    ):
        super().__init__(daemon=True, name="ShadowMLWorker")
        self._stop_event = threading.Event()
        self.stale_processing_seconds = max(1, int(stale_processing_seconds))
        self.scorer = ShadowMLScorer(registry_dir=registry_dir, timeout_ms=timeout_ms)

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        logger.info("ShadowMLWorker started (shadow-only isolation).")
        while not self._stop_event.is_set():
            try:
                self.process_batch()
            except Exception as e:
                logger.error(f"Unexpected error in ShadowMLWorker loop: {e}")
            self._stop_event.wait(SHADOW_POLL_INTERVAL_SECONDS)
        logger.info("ShadowMLWorker stopped.")

    def process_batch(self) -> int:
        processed_count = 0
        with get_db_connection() as conn:
            has_unseeded = conn.execute(
                """
                SELECT 1
                FROM events e
                WHERE e.quarantine_status IN ('ACTIVE_VERIFIED', 'RELEASED')
                  AND NOT EXISTS (
                      SELECT 1 FROM ml_shadow_event_state s
                      WHERE s.detection_event_id = e.detection_event_id
                  )
                LIMIT 1
                """
            ).fetchone()
            if has_unseeded is not None:
                conn.execute(
                    """
                    INSERT INTO ml_shadow_event_state (detection_event_id, status, updated_at)
                    SELECT detection_event_id, 'PENDING', CURRENT_TIMESTAMP
                    FROM events
                    WHERE quarantine_status IN ('ACTIVE_VERIFIED', 'RELEASED')
                      AND detection_event_id NOT IN (SELECT detection_event_id FROM ml_shadow_event_state)
                    """
                )
                conn.commit()

            stale_window = f"-{self.stale_processing_seconds} seconds"
            has_actionable = conn.execute(
                """
                SELECT 1
                FROM ml_shadow_event_state s
                INNER JOIN events e ON s.detection_event_id = e.detection_event_id
                WHERE (s.status IN ('PENDING', 'FAILED')
                       OR (s.status = 'PROCESSING' AND datetime(s.updated_at) < datetime('now', ?)))
                  AND s.attempts < ?
                  AND e.quarantine_status IN ('ACTIVE_VERIFIED', 'RELEASED')
                LIMIT 1
                """,
                (stale_window, MAX_RETRIES),
            ).fetchone()
            if has_actionable is None:
                return 0

            rows = conn.execute(
                """
                SELECT s.detection_event_id
                FROM ml_shadow_event_state s
                INNER JOIN events e ON s.detection_event_id = e.detection_event_id
                WHERE (s.status IN ('PENDING', 'FAILED')
                       OR (s.status = 'PROCESSING' AND datetime(s.updated_at) < datetime('now', ?)))
                  AND s.attempts < ?
                  AND e.quarantine_status IN ('ACTIVE_VERIFIED', 'RELEASED')
                ORDER BY COALESCE(
                    CASE WHEN json_valid(e.data) THEN json_extract(e.data, '$.timestamp') ELSE NULL END,
                    e.ingested_at,
                    s.updated_at
                ) ASC, s.detection_event_id ASC LIMIT 100
                """,
                (stale_window, MAX_RETRIES),
            ).fetchall()

            for row in rows:
                eid = row["detection_event_id"]
                now_sql = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                try:
                    conn.execute(
                        """
                        UPDATE ml_shadow_event_state
                        SET status = 'PROCESSING', updated_at = ?, attempts = attempts + 1
                        WHERE detection_event_id = ?
                        """,
                        (now_sql, eid),
                    )
                    conn.commit()

                    conn.execute("BEGIN IMMEDIATE")
                    self.scorer.score_event_row(conn, eid)
                    conn.execute(
                        """
                        UPDATE ml_shadow_event_state
                        SET status = 'PROCESSED', updated_at = ?, last_error = NULL
                        WHERE detection_event_id = ?
                        """,
                        (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), eid),
                    )
                    conn.commit()
                    processed_count += 1
                except Exception as exc:
                    try:
                        conn.rollback()
                    except sqlite3.Error:
                        pass
                    conn.execute(
                        """
                        UPDATE ml_shadow_event_state
                        SET status = 'FAILED', updated_at = ?, last_error = ?
                        WHERE detection_event_id = ?
                        """,
                        (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), str(exc), eid),
                    )
                    conn.commit()
        return processed_count


def record_analyst_feedback(
    conn: sqlite3.Connection,
    *,
    detection_event_id: str,
    confirmed_label: int,
    analyst_id: str,
    source_ref: str,
    incident_id: Optional[str] = None,
    notes: Optional[str] = None,
    authorized_principal: Optional[str] = None,
) -> Dict[str, Any]:
    """
    WP 3D-7: Store append-only analyst-confirmed ground-truth feedback.
    Rejects automated/LLM self-labeling sources to prevent autonomous poisoning.
    """
    if confirmed_label not in (0, 1) or isinstance(confirmed_label, bool):
        raise ValueError("confirmed_label must be integer 0 or 1")
    if not analyst_id or not analyst_id.strip():
        raise ValueError("analyst_id is required")
    if not source_ref or not source_ref.strip():
        raise ValueError("source_ref is required")
    low_src = f"{analyst_id} {source_ref}".lower()
    if any(tok in low_src for tok in FORBIDDEN_FEEDBACK_SOURCES):
        raise ValueError("Autonomous/LLM feedback sources are prohibited for threat-memory training labels")

    ev_row = conn.execute(
        "SELECT data FROM events WHERE detection_event_id = ?", (detection_event_id,)
    ).fetchone()
    if not ev_row:
        raise ValueError(f"Event '{detection_event_id}' not found")
    os_name = _normalize_os_key(json.loads(ev_row["data"]).get("os")) or "unknown"

    fid = f"fb-{uuid.uuid4()}"
    created_at = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO ml_analyst_feedback (
            feedback_id, detection_event_id, incident_id, os,
            confirmed_label, analyst_id, source_ref, notes, authorized_principal, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            fid,
            detection_event_id,
            incident_id,
            os_name,
            int(confirmed_label),
            analyst_id.strip(),
            source_ref.strip(),
            notes,
            authorized_principal,
            created_at,
        ),
    )
    conn.commit()
    return {
        "feedback_id": fid,
        "detection_event_id": detection_event_id,
        "incident_id": incident_id,
        "os": os_name,
        "confirmed_label": int(confirmed_label),
        "analyst_id": analyst_id.strip(),
        "source_ref": source_ref.strip(),
        "authorized_principal": authorized_principal,
        "created_at": created_at,
    }


def _resolve_schema_feature_count(os_name: Any, schema_version: Any, features_mod: Any) -> Optional[int]:
    """
    Resolve predictor feature count exclusively from canonical OS/schema specs.
    Returns None when schema metadata is missing, unknown, or inconsistent with OS.
    """
    norm_os = _normalize_os_key(os_name)
    raw_schema = str(schema_version or "").strip()
    if not norm_os or not raw_schema:
        return None
    try:
        expected_schema, ordered_cols = features_mod.get_schema_spec(norm_os)
    except Exception:
        return None
    if raw_schema != expected_schema or not ordered_cols:
        return None
    return len(ordered_cols)


def compute_soc_drift_summary(
    conn: sqlite3.Connection,
    os_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute monitoring and drift summary across stored shadow scores cleanly."""
    query = (
        "SELECT os, feature_schema_version, model_score, predicted_anomaly, rule_triggered, missing_feature_count "
        "FROM ml_shadow_scores WHERE status = 'SCORED'"
    )
    params: List[Any] = []
    norm_filter: Optional[str] = None
    if os_name is not None:
        norm_filter = _normalize_os_key(os_name)
        if norm_filter is None:
            raise ValueError(f"Unsupported os_name filter '{os_name}'; expected 'windows' or 'ubuntu'")
        query += " AND os = ?"
        params.append(norm_filter)

    rows = [dict(r) for r in conn.execute(query, params).fetchall()]
    _ensure_repo_ml_on_path()
    from ml.native_ml import features as native_features_mod
    from ml.native_ml.registry import evaluate_drift_and_review_gate

    schema_feature_counts: Dict[str, int] = {}
    unknown_schemas: set[str] = set()
    unknown_schema_count = 0
    valid_schema_count = 0

    for r in rows:
        schema_ver = str(r.get("feature_schema_version") or "").strip()
        total_cols = _resolve_schema_feature_count(r.get("os"), schema_ver, native_features_mod)
        if total_cols is None or total_cols <= 0:
            r["missing_feature_ratio"] = None
            unknown_schema_count += 1
            unknown_schemas.add(schema_ver or "<missing>")
        else:
            valid_schema_count += 1
            schema_feature_counts[schema_ver] = total_cols
            miss_cnt = r.get("missing_feature_count", 0)
            r["missing_feature_ratio"] = float(miss_cnt if miss_cnt is not None else 0) / float(total_cols)

    summary = evaluate_drift_and_review_gate(rows)
    summary["os_filter"] = norm_filter or "all"
    summary["schema_feature_counts"] = dict(sorted(schema_feature_counts.items()))
    summary["unknown_schema_count"] = unknown_schema_count
    summary["unknown_schemas"] = sorted(unknown_schemas)
    summary["schema_metadata_valid"] = unknown_schema_count == 0
    if rows and valid_schema_count == 0:
        summary["missing_rate"] = None
        summary["missing_shift"] = None
    if unknown_schema_count > 0:
        reasons = list(summary.get("trigger_reasons") or [])
        if "unknown_schema_metadata" not in reasons:
            reasons.append("unknown_schema_metadata")
        summary["trigger_reasons"] = reasons
        summary["review_triggered"] = True
        summary["drift_status"] = "REVIEW_REQUIRED"
    feedback_count = conn.execute("SELECT COUNT(*) FROM ml_analyst_feedback").fetchone()[0]
    summary["analyst_feedback_count"] = int(feedback_count)
    return summary
