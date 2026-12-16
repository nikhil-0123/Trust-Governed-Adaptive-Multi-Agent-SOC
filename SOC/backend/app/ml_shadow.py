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
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple
import uuid

from app.database import get_db_connection

logger = logging.getLogger(__name__)

SHADOW_POLL_INTERVAL_SECONDS = int(os.getenv("SOC_ML_SHADOW_POLL_SECONDS", "5"))
MAX_RETRIES = 3

FORBIDDEN_FEEDBACK_SOURCES = ("llm", "autonomous_ai", "model_auto", "self_learning")

_INVALID_COVERAGE_REASON_MAP = {
    "DUPLICATE_EVENT": "DUPLICATE_EVENT",
    "LATE_OUT_OF_ORDER_EVENT": "LATE_OUT_OF_ORDER",
    "TELEMETRY_GAP_DETECTED": "SOURCE_GAP_INVALID",
    "DEDUPLICATION_COMPLETENESS_LOST": "STATE_TRUNCATED",
    "HISTORY_TRUNCATED_MEMORY_LIMIT": "STATE_TRUNCATED",
    "INSUFFICIENT_HISTORICAL_COVERAGE": "PARTIAL_WARMUP",
}

_FAMILY_REQUIRED_FEATURES: Dict[str, Tuple[str, ...]] = {
    "auth": (
        "win_fail_1m",
        "win_fail_5m",
        "win_fail_15m",
        "win_fail_rate_1m",
        "win_fail_rate_5m",
        "win_succ_1m",
        "win_succ_5m",
        "win_succ_15m",
        "win_succ_rate_5m",
        "win_distinct_src_ip_15m",
        "win_distinct_dst_acct_15m",
        "win_succ_after_fail_5m",
        "win_new_src_ip_for_acct_15m",
        "win_prior_detections_15m",
    ),
    "priv_acct": ("win_priv_acct_ops_15m", "win_prior_detections_15m"),
    "sysmon_proc": ("win_proc_exec_5m", "win_new_proc_15m", "win_prior_detections_15m"),
    "sysmon_net": ("win_outbound_conn_5m", "win_distinct_dst_ip_15m", "win_prior_detections_15m"),
    "sysmon_dns": ("win_dns_query_5m", "win_prior_detections_15m"),
    "detection": ("win_prior_detections_15m",),
    "other": ("win_prior_detections_15m",),
}


def parse_vector_enabled_agents(raw: Optional[str] = None) -> FrozenSet[str]:
    """
    Parse trusted server-side vector-stream enrollment list (`SOC_ML_VECTOR_ENABLED_AGENTS`).
    Supports JSON array (`["agt-1"]`) or comma-separated IDs (`agt-1,agt-2` or `*`).
    Never trusts client-supplied payload assertions for scoring-source selection.
    """
    text = os.getenv("SOC_ML_VECTOR_ENABLED_AGENTS", "") if raw is None else str(raw)
    cleaned = text.strip()
    if not cleaned:
        return frozenset()
    if cleaned.startswith("["):
        try:
            items = json.loads(cleaned)
            if isinstance(items, list):
                return frozenset(str(x).strip() for x in items if str(x).strip())
        except Exception:
            return frozenset()
    return frozenset(part.strip() for part in cleaned.split(",") if part.strip())


def _evaluate_vector_coverage(
    event_family: str,
    can_predict: bool,
    availability_flags: Dict[str, Any],
    unavailable_reasons: Dict[str, Any],
) -> Tuple[bool, str, Optional[str]]:
    if not can_predict:
        for reason in unavailable_reasons.values():
            mapped = _INVALID_COVERAGE_REASON_MAP.get(str(reason))
            if mapped:
                return False, mapped, f"Vector flagged non-predictable ({reason})"
        return False, "LATE_OR_DUPLICATE", "Vector flagged can_predict=false"

    for col in _FAMILY_REQUIRED_FEATURES.get(event_family, ("win_prior_detections_15m",)):
        if int(availability_flags.get(f"{col}_available", 0)) != 1:
            reason = str(unavailable_reasons.get(col) or "INSUFFICIENT_HISTORICAL_COVERAGE")
            mapped = _INVALID_COVERAGE_REASON_MAP.get(reason, "PARTIAL_COVERAGE")
            return False, mapped, f"Required feature '{col}' unavailable: {reason}"

    for col, raw_reason in unavailable_reasons.items():
        reason = str(raw_reason)
        if reason in _INVALID_COVERAGE_REASON_MAP:
            return False, _INVALID_COVERAGE_REASON_MAP[reason], f"Feature '{col}' invalid coverage: {reason}"

    return True, "FULL_COVERAGE", None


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

    def __init__(
        self,
        registry_dir: Optional[str] = None,
        timeout_ms: Optional[float] = None,
        vector_enabled_agents: Optional[Iterable[str]] = None,
    ):
        self.mode = os.getenv("SOC_ML_MODE", "shadow").strip().lower() or "shadow"
        env_timeout = os.getenv("SOC_ML_INFERENCE_TIMEOUT_MS", "250").strip()
        self.timeout_ms = float(timeout_ms if timeout_ms is not None else (env_timeout or "250"))
        self.registry_dir = Path(registry_dir or os.getenv("SOC_ML_REGISTRY_DIR", "")).resolve() if (
            registry_dir or os.getenv("SOC_ML_REGISTRY_DIR", "").strip()
        ) else None
        if vector_enabled_agents is not None:
            self.vector_enabled_agents: FrozenSet[str] = frozenset(
                str(a).strip() for a in vector_enabled_agents if str(a).strip()
            )
        else:
            self.vector_enabled_agents = parse_vector_enabled_agents()
        self.extractors: Dict[str, Any] = {}
        self.models_by_os: Dict[str, List[Any]] = {"windows": [], "ubuntu": []}
        self.load_errors: List[str] = []
        self._native_ml_mod: Any = None
        if self.mode != "disabled":
            self._init_extractors_and_models()

    def is_vector_enrolled(self, agent_id: Optional[str]) -> bool:
        clean = str(agent_id or "").strip()
        if not clean:
            return False
        return "*" in self.vector_enabled_agents or clean in self.vector_enabled_agents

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

        if os_key == "windows" and self.is_vector_enrolled(agent_id):
            # Enrolled vector-mode agents must score strictly via `ml_feature_vectors`,
            # never via incomplete detection-only fallback on `events`.
            return "DEFERRED_TO_VECTOR_STREAM"

        obs_id: Optional[str] = None
        if os_key == "windows" and self._native_ml_mod is not None and agent_id != "unknown" and source_eid:
            try:
                obs_id = self._native_ml_mod.compute_windows_observation_id(
                    agent_id,
                    source_eid,
                    detection_event_id=detection_event_id,
                )
            except Exception:
                obs_id = None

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
                observation_id=obs_id,
                scoring_source="detection_event_fallback",
                coverage_status="DEGRADED_DETECTION_ONLY",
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
                observation_id=obs_id,
                scoring_source="detection_event_fallback",
                coverage_status="DEGRADED_DETECTION_ONLY",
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
                observation_id=obs_id,
                scoring_source="detection_event_fallback",
                coverage_status="DEGRADED_DETECTION_ONLY",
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
                observation_id=obs_id,
                scoring_source="detection_event_fallback",
                coverage_status="DEGRADED_DETECTION_ONLY",
            )
            return "INVALID_FEATURES"

        vec_ext_rev = getattr(vec, "extractor_revision", None)
        vec_obs_id = getattr(vec, "observation_id", None) or obs_id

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
                observation_id=vec_obs_id,
                extractor_revision=vec_ext_rev,
                scoring_source="detection_event_fallback",
                coverage_status="DEGRADED_DETECTION_ONLY",
            )
            return "NO_MODEL"

        scored_any = False
        for model in models:
            t0 = time.perf_counter()
            model_rev = str(getattr(model, "artifact_hash", "") or "")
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
                        observation_id=vec_obs_id,
                        model_revision=model_rev,
                        extractor_revision=vec_ext_rev,
                        scoring_source="detection_event_fallback",
                        coverage_status="DEGRADED_DETECTION_ONLY",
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
                        rule_triggered, status, error_detail, created_at,
                        observation_id, model_revision, extractor_revision,
                        scoring_source, coverage_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        vec_obs_id,
                        model_rev,
                        vec_ext_rev,
                        "detection_event_fallback",
                        "DEGRADED_DETECTION_ONLY",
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
                    observation_id=vec_obs_id,
                    model_revision=model_rev,
                    extractor_revision=vec_ext_rev,
                    scoring_source="detection_event_fallback",
                    coverage_status="DEGRADED_DETECTION_ONLY",
                )
        return "SCORED" if scored_any else "NO_VALID_SCORE"

    def score_vector_row(self, conn: sqlite3.Connection, observation_id: str) -> str:
        """
        Score an endpoint-transmitted 53-feature vector from `ml_feature_vectors` cleanly
        against verified Windows models. Never mutates operational incidents/governance/commands.
        """
        row = conn.execute(
            "SELECT * FROM ml_feature_vectors WHERE observation_id = ?",
            (observation_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"ML feature vector '{observation_id}' not found")

        agent_id = str(row["agent_id"])
        source_eid = str(row["source_event_id"])
        det_eid = str(row["detection_event_id"]) if row["detection_event_id"] else None
        eff_det_eid = det_eid if det_eid else f"obs:{observation_id}"
        rule_triggered = int(row["rule_triggered"] or 0)
        schema_ver = str(row["feature_schema_version"])
        ext_rev = str(row["extractor_revision"])
        event_family = str(row["event_family"])
        now_iso = datetime.now(timezone.utc).isoformat()

        ep_row = conn.execute(
            "SELECT hostname FROM endpoints WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        hostname = str(ep_row["hostname"]) if ep_row and ep_row["hostname"] else agent_id

        if not self.is_vector_enrolled(agent_id):
            return "SKIPPED_NOT_VECTOR_ENROLLED"

        if self.mode == "disabled":
            self._insert_status_row(
                conn,
                detection_event_id=eff_det_eid,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name="windows",
                feature_schema_version=schema_ver,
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
                observation_id=observation_id,
                extractor_revision=ext_rev,
                scoring_source="endpoint_feature_vector",
                coverage_status="FULL_COVERAGE",
            )
            return "DISABLED"

        try:
            fvals = json.loads(row["feature_vector_json"])
            avail = json.loads(row["availability_flags_json"])
            reasons = json.loads(row["unavailable_reasons_json"])
            if not isinstance(fvals, dict) or not isinstance(avail, dict) or not isinstance(reasons, dict):
                raise ValueError("Vector JSON fields must be objects")
        except Exception as parse_err:
            self._insert_status_row(
                conn,
                detection_event_id=eff_det_eid,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name="windows",
                feature_schema_version=schema_ver,
                model_id="none",
                model_version="0.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="EXPERIMENTAL",
                status="INVALID_FEATURES",
                error_detail=f"Malformed stored vector JSON: {parse_err}",
                rule_triggered=rule_triggered,
                created_at=now_iso,
                observation_id=observation_id,
                extractor_revision=ext_rev,
                scoring_source="endpoint_feature_vector",
                coverage_status="INVALID_VECTOR",
            )
            return "INVALID_FEATURES"

        cov_ok, cov_status, cov_detail = _evaluate_vector_coverage(
            event_family=event_family,
            can_predict=bool(row["can_predict"]),
            availability_flags=avail,
            unavailable_reasons=reasons,
        )
        if not cov_ok:
            missing_cols = [c[:-10] for c, flag in avail.items() if c.endswith("_available") and int(flag) == 0]
            self._insert_status_row(
                conn,
                detection_event_id=eff_det_eid,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name="windows",
                feature_schema_version=schema_ver,
                model_id="coverage_gate",
                model_version="1.0.0",
                model_type="none",
                threshold_id="none",
                qualification_state="NOT_QUALIFIED",
                lifecycle_state="SHADOW",
                status="INSUFFICIENT_COVERAGE",
                error_detail=cov_detail,
                rule_triggered=rule_triggered,
                created_at=now_iso,
                observation_id=observation_id,
                extractor_revision=ext_rev,
                scoring_source="endpoint_feature_vector",
                coverage_status=cov_status,
                missing_features_json=json.dumps(sorted(missing_cols)),
                missing_feature_count=len(missing_cols),
            )
            return "INSUFFICIENT_COVERAGE"

        models = self.models_by_os.get("windows", [])
        if not models:
            self._insert_status_row(
                conn,
                detection_event_id=eff_det_eid,
                source_event_id=source_eid,
                agent_id=agent_id,
                hostname=hostname,
                os_name="windows",
                feature_schema_version=schema_ver,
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
                observation_id=observation_id,
                extractor_revision=ext_rev,
                scoring_source="endpoint_feature_vector",
                coverage_status=cov_status,
            )
            return "NO_MODEL"

        scored_any = False
        for model in models:
            t0 = time.perf_counter()
            model_rev = str(getattr(model, "artifact_hash", "") or "")
            model_ext_rev = getattr(model, "feature_extractor_revision", None)
            try:
                if str(getattr(model, "validation_status", "NOT_QUALIFIED")) != "QUALIFIED":
                    self._insert_status_row(
                        conn,
                        detection_event_id=eff_det_eid,
                        source_event_id=source_eid,
                        agent_id=agent_id,
                        hostname=hostname,
                        os_name="windows",
                        feature_schema_version=schema_ver,
                        model_id=model.model_id,
                        model_version=model.model_version,
                        model_type=model.model_type,
                        threshold_id=model.threshold_id,
                        qualification_state=str(model.validation_status),
                        lifecycle_state=model.lifecycle_state.value,
                        status="MODEL_UNQUALIFIED",
                        error_detail=f"Model '{model.model_id}' validation_status is '{model.validation_status}'",
                        rule_triggered=rule_triggered,
                        created_at=now_iso,
                        observation_id=observation_id,
                        model_revision=model_rev,
                        extractor_revision=ext_rev,
                        scoring_source="endpoint_feature_vector",
                        coverage_status=cov_status,
                    )
                    continue

                if model.feature_schema != schema_ver:
                    self._insert_status_row(
                        conn,
                        detection_event_id=eff_det_eid,
                        source_event_id=source_eid,
                        agent_id=agent_id,
                        hostname=hostname,
                        os_name="windows",
                        feature_schema_version=schema_ver,
                        model_id=model.model_id,
                        model_version=model.model_version,
                        model_type=model.model_type,
                        threshold_id=model.threshold_id,
                        qualification_state=model.validation_status,
                        lifecycle_state=model.lifecycle_state.value,
                        status="SCHEMA_MISMATCH",
                        error_detail=f"Model schema '{model.feature_schema}' != vector '{schema_ver}'",
                        rule_triggered=rule_triggered,
                        created_at=now_iso,
                        observation_id=observation_id,
                        model_revision=model_rev,
                        extractor_revision=ext_rev,
                        scoring_source="endpoint_feature_vector",
                        coverage_status=cov_status,
                    )
                    continue

                if not model_ext_rev or str(model_ext_rev).lower() != ext_rev.lower():
                    self._insert_status_row(
                        conn,
                        detection_event_id=eff_det_eid,
                        source_event_id=source_eid,
                        agent_id=agent_id,
                        hostname=hostname,
                        os_name="windows",
                        feature_schema_version=schema_ver,
                        model_id=model.model_id,
                        model_version=model.model_version,
                        model_type=model.model_type,
                        threshold_id=model.threshold_id,
                        qualification_state=model.validation_status,
                        lifecycle_state=model.lifecycle_state.value,
                        status="INCOMPATIBLE_EXTRACTOR",
                        error_detail=(
                            f"Extractor revision mismatch: model={model_ext_rev!r} vs vector={ext_rev!r}"
                        ),
                        rule_triggered=rule_triggered,
                        created_at=now_iso,
                        observation_id=observation_id,
                        model_revision=model_rev,
                        extractor_revision=ext_rev,
                        scoring_source="endpoint_feature_vector",
                        coverage_status=cov_status,
                    )
                    continue

                ordered_dict: Dict[str, Optional[float]] = {}
                for col in model.feature_columns:
                    if col in avail:
                        ordered_dict[col] = float(avail[col])
                    elif col in fvals:
                        val = fvals[col]
                        ordered_dict[col] = float(val) if val is not None else None
                    else:
                        raise ValueError(f"Feature column '{col}' missing in vector payload")

                score, pred, missing, contribs = model.score_feature_dict(ordered_dict)
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                if self.timeout_ms > 0 and latency_ms > self.timeout_ms:
                    self._insert_status_row(
                        conn,
                        detection_event_id=eff_det_eid,
                        source_event_id=source_eid,
                        agent_id=agent_id,
                        hostname=hostname,
                        os_name="windows",
                        feature_schema_version=schema_ver,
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
                        observation_id=observation_id,
                        model_revision=model_rev,
                        extractor_revision=ext_rev,
                        scoring_source="endpoint_feature_vector",
                        coverage_status=cov_status,
                    )
                    continue

                shadow_id = hashlib.sha256(
                    f"{observation_id}|{model.model_id}|{model.model_version}|{model_rev}".encode("utf-8")
                ).hexdigest()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ml_shadow_scores (
                        shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                        feature_schema_version, model_id, model_version, model_type,
                        model_score, predicted_anomaly, threshold_id, threshold_value,
                        qualification_state, lifecycle_state, scoring_latency_ms,
                        missing_feature_count, missing_features_json, feature_contributions_json,
                        rule_triggered, status, error_detail, created_at,
                        observation_id, model_revision, extractor_revision,
                        scoring_source, coverage_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        shadow_id,
                        eff_det_eid,
                        source_eid,
                        agent_id,
                        hostname,
                        "windows",
                        schema_ver,
                        model.model_id,
                        model.model_version,
                        model.model_type,
                        float(score),
                        1 if pred else 0,
                        model.threshold_id,
                        float(model.threshold_value),
                        model.validation_status,
                        model.lifecycle_state.value,
                        latency_ms,
                        len(missing),
                        json.dumps(missing),
                        json.dumps(contribs, sort_keys=True),
                        rule_triggered,
                        "SCORED",
                        f"observation_kind={row['observation_kind']}",
                        now_iso,
                        observation_id,
                        model_rev,
                        ext_rev,
                        "endpoint_feature_vector",
                        cov_status,
                    ),
                )
                scored_any = True
            except Exception as me:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                self._insert_status_row(
                    conn,
                    detection_event_id=eff_det_eid,
                    source_event_id=source_eid,
                    agent_id=agent_id,
                    hostname=hostname,
                    os_name="windows",
                    feature_schema_version=schema_ver,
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
                    observation_id=observation_id,
                    model_revision=model_rev,
                    extractor_revision=ext_rev,
                    scoring_source="endpoint_feature_vector",
                    coverage_status=cov_status,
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
        observation_id: Optional[str] = None,
        model_revision: Optional[str] = None,
        extractor_revision: Optional[str] = None,
        scoring_source: str = "detection_event_fallback",
        coverage_status: str = "FULL_COVERAGE",
        missing_features_json: str = "[]",
        missing_feature_count: int = 0,
    ) -> None:
        id_base = (
            f"{observation_id}|{model_id}|{model_version}|{model_revision or ''}"
            if observation_id and scoring_source == "endpoint_feature_vector"
            else f"{detection_event_id}|{model_id}|{model_version}"
        )
        shadow_id = hashlib.sha256(id_base.encode("utf-8")).hexdigest()
        conn.execute(
            """
            INSERT OR IGNORE INTO ml_shadow_scores (
                shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                feature_schema_version, model_id, model_version, model_type,
                model_score, predicted_anomaly, threshold_id, threshold_value,
                qualification_state, lifecycle_state, scoring_latency_ms,
                missing_feature_count, missing_features_json, feature_contributions_json,
                rule_triggered, status, error_detail, created_at,
                observation_id, model_revision, extractor_revision,
                scoring_source, coverage_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                int(missing_feature_count),
                missing_features_json,
                "{}",
                rule_triggered,
                status,
                error_detail,
                created_at,
                observation_id,
                model_revision,
                extractor_revision,
                scoring_source,
                coverage_status,
            ),
        )


class ShadowMLWorker(threading.Thread):
    """Bounded asynchronous worker scoring vectors & ACTIVE_VERIFIED/RELEASED events in shadow mode only."""

    def __init__(
        self,
        registry_dir: Optional[str] = None,
        timeout_ms: Optional[float] = None,
        stale_processing_seconds: int = 300,
        vector_enabled_agents: Optional[Iterable[str]] = None,
    ):
        super().__init__(daemon=True, name="ShadowMLWorker")
        self._stop_event = threading.Event()
        self.stale_processing_seconds = max(1, int(stale_processing_seconds))
        self.scorer = ShadowMLScorer(
            registry_dir=registry_dir,
            timeout_ms=timeout_ms,
            vector_enabled_agents=vector_enabled_agents,
        )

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

    def _process_vector_batch(self, conn: sqlite3.Connection) -> int:
        from datetime import timedelta

        processed_count = 0
        stale_cutoff_iso = (
            datetime.now(timezone.utc) - timedelta(seconds=self.stale_processing_seconds)
        ).isoformat().replace("+00:00", "Z")
        vec_rows = conn.execute(
            """
            SELECT observation_id FROM ml_feature_vectors
            WHERE (shadow_status IN ('PENDING', 'FAILED')
                   OR (shadow_status = 'PROCESSING' AND updated_at < ?))
              AND attempts < ?
            ORDER BY observed_epoch ASC, observation_id ASC LIMIT 100
            """,
            (stale_cutoff_iso, MAX_RETRIES),
        ).fetchall()

        for vrow in vec_rows:
            obs_id = str(vrow["observation_id"])
            now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            try:
                conn.execute("BEGIN IMMEDIATE")
                claim = conn.execute(
                    """
                    UPDATE ml_feature_vectors
                    SET shadow_status = 'PROCESSING', attempts = attempts + 1, updated_at = ?
                    WHERE observation_id = ?
                      AND (shadow_status IN ('PENDING', 'FAILED')
                           OR (shadow_status = 'PROCESSING' AND updated_at < ?))
                      AND attempts < ?
                    """,
                    (now_iso, obs_id, stale_cutoff_iso, MAX_RETRIES),
                )
                if claim.rowcount != 1:
                    conn.commit()
                    continue
                conn.commit()

                conn.execute("BEGIN IMMEDIATE")
                outcome = self.scorer.score_vector_row(conn, obs_id)
                final_status = (
                    "SKIPPED_NOT_VECTOR_ENROLLED"
                    if outcome == "SKIPPED_NOT_VECTOR_ENROLLED"
                    else (
                        "SKIPPED_INVALID_COVERAGE"
                        if outcome == "INSUFFICIENT_COVERAGE"
                        else "PROCESSED"
                    )
                )
                conn.execute(
                    """
                    UPDATE ml_feature_vectors
                    SET shadow_status = ?, updated_at = ?, last_error = NULL
                    WHERE observation_id = ?
                    """,
                    (final_status, datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), obs_id),
                )
                conn.commit()
                if outcome != "SKIPPED_NOT_VECTOR_ENROLLED":
                    processed_count += 1
            except Exception as exc:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        """
                        UPDATE ml_feature_vectors
                        SET shadow_status = 'FAILED', updated_at = ?, last_error = ?
                        WHERE observation_id = ?
                        """,
                        (datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), str(exc)[:500], obs_id),
                    )
                    conn.commit()
                except sqlite3.Error:
                    pass
        return processed_count

    def process_batch(self) -> int:
        processed_count = 0
        with get_db_connection() as conn:
            # 1. Canonical vector stream first
            processed_count += self._process_vector_batch(conn)

            # 2. Legacy events stream (explicitly skips vector-enrolled Windows agents)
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
                    INSERT OR IGNORE INTO ml_shadow_event_state (detection_event_id, status, updated_at)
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
                return processed_count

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
                    conn.execute("BEGIN IMMEDIATE")
                    claim = conn.execute(
                        """
                        UPDATE ml_shadow_event_state
                        SET status = 'PROCESSING', updated_at = ?, attempts = attempts + 1
                        WHERE detection_event_id = ?
                          AND (status IN ('PENDING', 'FAILED')
                               OR (status = 'PROCESSING' AND datetime(updated_at) < datetime('now', ?)))
                          AND attempts < ?
                        """,
                        (now_sql, eid, stale_window, MAX_RETRIES),
                    )
                    if claim.rowcount != 1:
                        conn.commit()
                        continue
                    conn.commit()

                    conn.execute("BEGIN IMMEDIATE")
                    outcome = self.scorer.score_event_row(conn, eid)
                    err_note = (
                        "canonical_vector_stream_required"
                        if outcome == "DEFERRED_TO_VECTOR_STREAM"
                        else None
                    )
                    conn.execute(
                        """
                        UPDATE ml_shadow_event_state
                        SET status = 'PROCESSED', updated_at = ?, last_error = ?
                        WHERE detection_event_id = ?
                        """,
                        (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), err_note, eid),
                    )
                    conn.commit()
                    if outcome != "DEFERRED_TO_VECTOR_STREAM":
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
