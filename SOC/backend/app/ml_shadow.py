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

_UBUNTU_FAMILY_REQUIRED_FEATURES: Dict[str, Tuple[str, ...]] = {
    "ssh_auth": (
        "ubu_ssh_fail_1m",
        "ubu_ssh_fail_5m",
        "ubu_ssh_fail_15m",
        "ubu_ssh_fail_rate_1m",
        "ubu_ssh_fail_rate_5m",
        "ubu_ssh_succ_5m",
        "ubu_ssh_succ_15m",
        "ubu_distinct_src_ip_15m",
        "ubu_distinct_users_15m",
        "ubu_prior_detections_15m",
    ),
    "sudo": ("ubu_sudo_fail_5m", "ubu_sudo_exec_15m", "ubu_prior_detections_15m"),
    "proc": ("ubu_proc_exec_5m", "ubu_new_proc_15m", "ubu_prior_detections_15m"),
    "net_socket": ("ubu_outbound_conn_5m", "ubu_distinct_remote_ip_15m", "ubu_prior_detections_15m"),
    "detection": ("ubu_prior_detections_15m",),
    "other": ("ubu_prior_detections_15m",),
}


def get_family_required_features(os_name: str, event_family: str) -> Tuple[str, ...]:
    """Return OS-specific required feature columns for coverage gating."""
    os_key = _normalize_os_key(os_name)
    if os_key == "ubuntu":
        return _UBUNTU_FAMILY_REQUIRED_FEATURES.get(event_family, ("ubu_prior_detections_15m",))
    return _FAMILY_REQUIRED_FEATURES.get(event_family, ("win_prior_detections_15m",))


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
                    from app.ai_security import inspect_ml_data_poisoning
                    dp_check = inspect_ml_data_poisoning(manifest_path=Path(rec["manifest_path"]))
                    if dp_check.get("poisoning_indicator_detected"):
                        anomalies = dp_check.get("anomalies") or []
                        tag = " (SHA-256 mismatch)" if any(a.get("type") == "ARTIFACT_HASH_TAMPERED" for a in anomalies) else ""
                        err_msg = f"model_poisoning_check_failed:{key}:{anomalies}{tag}"
                        self.load_errors.append(err_msg)
                        logger.warning(f"Shadow model skipped due to manifest/artifact integrity guard ({key}): {anomalies}")
                        continue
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

    def get_model_eligibility_summary(self) -> Dict[str, Any]:
        """Return structured OS-separated model eligibility and shadow-mode status summary."""
        families: Dict[str, List[Dict[str, Any]]] = {"windows": [], "ubuntu": []}
        for os_key in ("windows", "ubuntu"):
            for loaded in self.models_by_os.get(os_key, []):
                families[os_key].append({
                    "model_id": getattr(loaded, "model_id", None),
                    "model_version": getattr(loaded, "model_version", None),
                    "model_type": getattr(loaded, "model_type", None),
                    "feature_schema": getattr(loaded, "feature_schema", None),
                    "lifecycle_state": getattr(loaded, "lifecycle_state", None),
                    "execution_mode": self.mode,
                    "authoritative_decisions_allowed": False,
                })
        return {
            "mode": self.mode,
            "families": families,
            "load_errors": list(self.load_errors),
        }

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
    model_revision: Optional[str] = None,
    supersedes_feedback_id: Optional[str] = None,
    revoke: bool = False,
    idempotency_key: Optional[str] = None,
    related_feedback_id: Optional[str] = None,
    allow_experimental: bool = False,
) -> Dict[str, Any]:
    """
    WP 3D-7 / W6-A: Store append-only analyst-confirmed ground-truth feedback
    with server-derived provenance, evidence eligibility, correction/revocation,
    and optional detector_feedback linkage.
    """
    if not revoke and (confirmed_label not in (0, 1) or isinstance(confirmed_label, bool)):
        raise ValueError("confirmed_label must be integer 0 or 1")
    if not analyst_id or not analyst_id.strip():
        raise ValueError("analyst_id is required")
    if not source_ref or not source_ref.strip():
        raise ValueError("source_ref is required")
    if not authorized_principal or not authorized_principal.strip():
        raise ValueError("authorized_principal is required")
    if revoke and not supersedes_feedback_id:
        raise ValueError("revoke=True requires supersedes_feedback_id")

    low_src = f"{analyst_id} {source_ref} {authorized_principal}".lower()
    if any(tok in low_src for tok in FORBIDDEN_FEEDBACK_SOURCES):
        raise ValueError("Autonomous/LLM feedback sources are prohibited for threat-memory training labels")

    if idempotency_key and idempotency_key.strip():
        existing_idem = conn.execute(
            "SELECT * FROM ml_analyst_feedback WHERE idempotency_key = ?",
            (idempotency_key.strip(),),
        ).fetchone()
        if existing_idem:
            return dict(existing_idem)

    ev_row = conn.execute(
        "SELECT detection_event_id, data, quarantine_status FROM events WHERE detection_event_id = ?",
        (detection_event_id,),
    ).fetchone()
    if not ev_row:
        raise ValueError(f"Event '{detection_event_id}' not found")
    try:
        ev_data = json.loads(ev_row["data"])
    except Exception as exc:
        raise ValueError("Malformed event JSON payload") from exc
    os_name = _normalize_os_key(ev_data.get("os")) or "unknown"

    if incident_id:
        inc_link = conn.execute(
            "SELECT 1 FROM incident_evidence WHERE incident_id = ? AND detection_event_id = ?",
            (incident_id, detection_event_id),
        ).fetchone()
        if not inc_link:
            raise ValueError(f"Event '{detection_event_id}' is not linked to incident '{incident_id}'")

    from app.adaptive_trust import (
        INELIGIBLE_PROVENANCE_CLASSES,
        classify_feedback_provenance,
        classify_principal_assurance,
    )
    from app.governance_binding import compute_incident_evidence_revision

    prov = classify_feedback_provenance(
        conn,
        detection_event_id=detection_event_id,
        incident_id=incident_id,
        ev_data=ev_data,
        quarantine_status=ev_row["quarantine_status"],
    )
    if prov["provenance_class"] in INELIGIBLE_PROVENANCE_CLASSES and not allow_experimental:
        raise ValueError(f"Ineligible ML feedback provenance ({prov['provenance_class']}): {prov['reason']}")

    principal_assurance, _ = classify_principal_assurance(authorized_principal)
    ev_fingerprint = (
        compute_incident_evidence_revision(conn, incident_id)
        if incident_id
        else str(ev_data.get("payload_hash") or detection_event_id)
    )

    if related_feedback_id and related_feedback_id.strip():
        rel_row = conn.execute(
            "SELECT feedback_id, detection_event_id, incident_id FROM detector_feedback WHERE feedback_id = ?",
            (related_feedback_id.strip(),),
        ).fetchone()
        if not rel_row:
            raise ValueError(f"related_feedback_id '{related_feedback_id}' not found in detector_feedback")
        if rel_row["detection_event_id"] != detection_event_id and (
            not incident_id or rel_row["incident_id"] != incident_id
        ):
            raise ValueError("related_feedback_id does not match detection_event_id or incident_id")

    active_rows = conn.execute(
        """
        SELECT f.* FROM ml_analyst_feedback f
        WHERE f.detection_event_id = ?
          AND NOT EXISTS (
              SELECT 1 FROM ml_analyst_feedback sup WHERE sup.supersedes_feedback_id = f.feedback_id
          )
        ORDER BY f.created_at ASC
        """,
        (detection_event_id,),
    ).fetchall()

    if supersedes_feedback_id and supersedes_feedback_id.strip():
        sup_id = supersedes_feedback_id.strip()
        sup_row = conn.execute(
            "SELECT feedback_id, detection_event_id, status FROM ml_analyst_feedback WHERE feedback_id = ?",
            (sup_id,),
        ).fetchone()
        if not sup_row or sup_row["detection_event_id"] != detection_event_id:
            raise ValueError("supersedes_feedback_id does not match detection_event_id")
        if sup_row["status"] == "REVOKED":
            raise ValueError("Revoked ML feedback cannot be superseded or reactivated")
        already_sup = conn.execute(
            "SELECT 1 FROM ml_analyst_feedback WHERE supersedes_feedback_id = ?",
            (sup_id,),
        ).fetchone()
        if already_sup:
            raise ValueError("Conflicting supersession branch: supersedes_feedback_id has already been superseded")
        if revoke:
            confirmed_label = -1
    elif active_rows:
        existing = active_rows[0]
        if existing["status"] == "ACTIVE" and int(existing["confirmed_label"]) == int(confirmed_label):
            return dict(existing)
        raise ValueError(
            f"Conflicting feedback for detection_event_id '{detection_event_id}': "
            f"existing='{existing['confirmed_label']}', new='{confirmed_label}'. Use supersedes_feedback_id for correction."
        )

    fb_status = "REVOKED" if revoke else "ACTIVE"
    fid = f"fb-{uuid.uuid4()}"
    created_at = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO ml_analyst_feedback (
            feedback_id, detection_event_id, incident_id, os,
            confirmed_label, analyst_id, source_ref, notes, authorized_principal, created_at,
            provenance_class, operational_eligible, principal_assurance, evidence_eligible,
            evidence_fingerprint, model_revision, supersedes_feedback_id, idempotency_key,
            status, related_feedback_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            authorized_principal.strip(),
            created_at,
            prov["provenance_class"],
            1 if (prov["operational_eligible"] and not revoke) else 0,
            principal_assurance,
            1 if prov["evidence_eligible"] else 0,
            ev_fingerprint,
            model_revision.strip() if model_revision else None,
            supersedes_feedback_id.strip() if supersedes_feedback_id else None,
            idempotency_key.strip() if idempotency_key else None,
            fb_status,
            related_feedback_id.strip() if related_feedback_id else None,
        ),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM ml_analyst_feedback WHERE feedback_id = ?", (fid,)).fetchone())


def get_qualified_ml_feedback(
    conn: sqlite3.Connection,
    *,
    os_name: Optional[str] = None,
    as_of_iso: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return only active, non-superseded, operational-eligible ML analyst feedback records.
    Legacy unverified, synthetic, demonstration, controlled-lab, and revoked records are excluded.
    """
    params: List[Any] = []
    time_clause = ""
    sup_time_clause = ""
    if as_of_iso:
        time_clause = " AND f.created_at <= ?"
        sup_time_clause = " AND sup.created_at <= ?"
        params.append(as_of_iso)
        params.append(as_of_iso)

    os_clause = ""
    if os_name:
        norm_os = _normalize_os_key(os_name)
        if norm_os is None:
            raise ValueError(f"Unsupported os_name '{os_name}'")
        os_clause = " AND f.os = ?"
        params.append(norm_os)

    query = f"""
        SELECT f.* FROM ml_analyst_feedback f
        WHERE f.status = 'ACTIVE'
          AND f.operational_eligible = 1
          AND f.provenance_class = 'OPERATIONAL_VERIFIED'
          AND f.evidence_eligible = 1
          AND f.confirmed_label IN (0, 1)
          {time_clause}
          {os_clause}
          AND NOT EXISTS (
              SELECT 1 FROM ml_analyst_feedback sup
              WHERE sup.supersedes_feedback_id = f.feedback_id
              {sup_time_clause}
          )
        ORDER BY f.created_at ASC
    """
    return [dict(r) for r in conn.execute(query, params).fetchall()]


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


INAPPLICABLE_UNAVAILABLE_REASONS = frozenset(
    {
        "SOURCE_FAMILY_NOT_AUTH",
        "SOURCE_FAMILY_INAPPLICABLE",
        "SOURCE_FAMILY_NOT_SYSMON_PROC",
        "SOURCE_FAMILY_NOT_SYSMON_NET",
        "SOURCE_FAMILY_NOT_SYSMON_DNS",
    }
)
COLLECTION_FAILURE_REASONS = frozenset(
    {
        "LATE_OUT_OF_ORDER_EVENT",
        "TELEMETRY_GAP_DETECTED",
        "DEDUPLICATION_COMPLETENESS_LOST",
        "HISTORY_TRUNCATED_MEMORY_LIMIT",
        "INSUFFICIENT_HISTORICAL_COVERAGE",
    }
)


def register_drift_baseline(conn: sqlite3.Connection, baseline: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and persist a versioned drift_reference_baseline_v1 manifest."""
    _ensure_repo_ml_on_path()
    from ml.native_ml.registry import validate_drift_baseline_manifest

    ok, err = validate_drift_baseline_manifest(baseline)
    if not ok:
        raise ValueError(err or "Invalid drift baseline manifest")

    conn.execute(
        """
        INSERT INTO ml_drift_baselines (
            baseline_id, os, baseline_kind, feature_schema, extractor_revision,
            telemetry_provenance, created_at_utc, baseline_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(baseline_id) DO UPDATE SET
            baseline_json = excluded.baseline_json,
            created_at_utc = excluded.created_at_utc
        """,
        (
            str(baseline["baseline_id"]),
            str(baseline["os"]).strip().lower(),
            str(baseline["baseline_kind"]),
            str(baseline["feature_schema"]),
            str(baseline["extractor_revision"]),
            str(baseline["telemetry_provenance"]),
            str(baseline["created_at_utc"]),
            json.dumps(dict(baseline), sort_keys=True),
        ),
    )
    conn.commit()
    return {"baseline_id": str(baseline["baseline_id"]), "status": "REGISTERED"}


def compute_soc_drift_summary(
    conn: sqlite3.Connection,
    os_name: Optional[str] = None,
    *,
    agent_id: Optional[str] = None,
    feature_family: Optional[str] = None,
    window_hours: float = 24.0,
    max_observations: int = 2000,
    min_samples: int = 30,
    eval_dt: Optional[datetime] = None,
    baseline_id: Optional[str] = None,
    max_psi: float = 0.25,
    warn_psi: float = 0.10,
    max_missing_shift: float = 0.25,
) -> Dict[str, Any]:
    """
    Compute bounded, manifest-bound data drift, missingness/coverage drift,
    detector alert-rate drift, model score drift, and concept drift summary.
    """
    if window_hours <= 0 or window_hours > 720:
        raise ValueError("window_hours must be in (0, 720]")
    bounded_limit = max(1, min(int(max_observations), 10000))
    ref_dt = eval_dt or datetime.now(timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    ref_dt = ref_dt.astimezone(timezone.utc)
    eval_iso = ref_dt.isoformat()
    eval_epoch = ref_dt.timestamp()
    win_start_epoch = eval_epoch - (float(window_hours) * 3600.0)
    win_start_iso = datetime.fromtimestamp(win_start_epoch, tz=timezone.utc).isoformat()

    norm_filter: Optional[str] = None
    if os_name is not None:
        norm_filter = _normalize_os_key(os_name)
        if norm_filter is None:
            raise ValueError(f"Unsupported os_name filter '{os_name}'; expected 'windows' or 'ubuntu'")

    # 1. Backward-compatible shadow score summary (bounded by window + limit)
    score_query = (
        "SELECT os, agent_id, feature_schema_version, model_id, model_version, model_type, "
        "model_score, predicted_anomaly, rule_triggered, missing_feature_count, created_at "
        "FROM ml_shadow_scores WHERE status = 'SCORED'"
    )
    score_params: List[Any] = []
    if norm_filter is not None:
        score_query += " AND os = ?"
        score_params.append(norm_filter)
    if agent_id is not None:
        score_query += " AND agent_id = ?"
        score_params.append(agent_id.strip())
    score_query += " ORDER BY created_at DESC LIMIT ?"
    score_params.append(bounded_limit)

    rows = [dict(r) for r in conn.execute(score_query, score_params).fetchall()]
    _ensure_repo_ml_on_path()
    from ml.native_ml import features as native_features_mod
    from ml.native_ml.registry import (
        compute_feature_distribution_drift,
        evaluate_drift_and_review_gate,
        validate_drift_baseline_manifest,
    )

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

    # 2. Manifest-bound reference baseline lookup (without hardcoded operational defaults)
    target_os = norm_filter or "windows"
    expected_schema, _ = native_features_mod.get_schema_spec(target_os)
    expected_ext_rev = native_features_mod.get_extractor_revision(target_os)

    baseline_obj: Optional[Dict[str, Any]] = None
    baseline_status = "BASELINE_UNAVAILABLE"
    baseline_reason: Optional[str] = "No registered drift reference baseline found"
    try:
        if baseline_id:
            b_row = conn.execute(
                "SELECT baseline_json FROM ml_drift_baselines WHERE baseline_id = ?",
                (baseline_id.strip(),),
            ).fetchone()
        else:
            b_row = conn.execute(
                """
                SELECT baseline_json FROM ml_drift_baselines
                WHERE os = ? AND feature_schema = ?
                ORDER BY created_at_utc DESC LIMIT 1
                """,
                (target_os, expected_schema),
            ).fetchone()
        if b_row:
            baseline_obj = json.loads(b_row["baseline_json"])
            ok_b, b_err = validate_drift_baseline_manifest(
                baseline_obj,
                expected_os=target_os,
                expected_schema=expected_schema,
                expected_extractor_revision=expected_ext_rev,
                min_reference_count=min_samples,
            )
            if ok_b:
                baseline_status = "COMPATIBLE"
                baseline_reason = None
            else:
                baseline_status = "INSUFFICIENT_DATA" if (b_err or "").startswith("INSUFFICIENT_DATA") else "BASELINE_INCOMPATIBLE"
                baseline_reason = b_err
    except sqlite3.OperationalError:
        baseline_status = "BASELINE_UNAVAILABLE"

    # 3. Bounded recent feature vector window (excluding synthetic, demo, incompatible revisions)
    vec_query = (
        "SELECT observation_id, agent_id, observed_epoch, event_family, extractor_revision, "
        "feature_schema_version, feature_vector_json, availability_flags_json, unavailable_reasons_json, "
        "telemetry_origin_assertion, execution_mode_assertion, shadow_status "
        "FROM ml_feature_vectors WHERE observed_epoch >= ? AND observed_epoch <= ?"
    )
    vec_params: List[Any] = [win_start_epoch, eval_epoch]
    if agent_id is not None:
        vec_query += " AND agent_id = ?"
        vec_params.append(agent_id.strip())
    if feature_family is not None:
        vec_query += " AND event_family = ?"
        vec_params.append(feature_family.strip())
    vec_query += " ORDER BY observed_epoch DESC, observation_id DESC LIMIT ?"
    vec_params.append(bounded_limit)

    vec_rows = []
    try:
        vec_rows = [dict(r) for r in conn.execute(vec_query, vec_params).fetchall()]
    except sqlite3.OperationalError:
        vec_rows = []

    excluded_synthetic = 0
    excluded_demo = 0
    excluded_incompat_rev = 0
    eligible_vectors: List[Dict[str, Any]] = []
    for vr in vec_rows:
        t_orig = str(vr.get("telemetry_origin_assertion") or "").strip().lower()
        e_mode = str(vr.get("execution_mode_assertion") or "").strip().upper()
        if t_orig in ("simulated_test_fixture", "synthetic_fixture", "mock", "synthetic"):
            excluded_synthetic += 1
            continue
        if e_mode == "DEMONSTRATION" or t_orig == "demonstration":
            excluded_demo += 1
            continue
        if expected_ext_rev and str(vr.get("extractor_revision") or "").strip().lower() != expected_ext_rev.lower():
            excluded_incompat_rev += 1
            continue
        eligible_vectors.append(vr)

    # 4. Feature distribution drift & missingness/coverage drift
    cur_feature_vals: Dict[str, List[Any]] = {}
    not_applicable_cnt = 0
    unexpected_missing_cnt = 0
    collection_failure_cnt = 0
    miss_num_per_col: Dict[str, int] = {}
    miss_den_per_col: Dict[str, int] = {}

    for vr in eligible_vectors:
        try:
            fmap = json.loads(vr["feature_vector_json"]) if isinstance(vr["feature_vector_json"], str) else {}
        except Exception:
            fmap = {}
        try:
            amap = json.loads(vr["availability_flags_json"]) if isinstance(vr["availability_flags_json"], str) else {}
        except Exception:
            amap = {}
        try:
            rmap = json.loads(vr["unavailable_reasons_json"]) if isinstance(vr["unavailable_reasons_json"], str) else {}
        except Exception:
            rmap = {}

        for col, raw_v in fmap.items():
            if col.endswith("_available"):
                continue
            is_avail = amap.get(f"{col}_available", True)
            reason = str(rmap.get(col) or rmap.get(f"{col}_available") or "").strip()
            if not is_avail or raw_v is None:
                if reason in INAPPLICABLE_UNAVAILABLE_REASONS:
                    not_applicable_cnt += 1
                elif reason in COLLECTION_FAILURE_REASONS:
                    collection_failure_cnt += 1
                    miss_den_per_col[col] = miss_den_per_col.get(col, 0) + 1
                    miss_num_per_col[col] = miss_num_per_col.get(col, 0) + 1
                else:
                    unexpected_missing_cnt += 1
                    miss_den_per_col[col] = miss_den_per_col.get(col, 0) + 1
                    miss_num_per_col[col] = miss_num_per_col.get(col, 0) + 1
                continue
            miss_den_per_col[col] = miss_den_per_col.get(col, 0) + 1
            cur_feature_vals.setdefault(col, []).append(raw_v)

    gap_count = 0
    unhealthy_channels: List[Dict[str, Any]] = []
    try:
        gap_q = "SELECT COUNT(*) FROM ml_transport_gaps WHERE reported_at_utc >= ? AND reported_at_utc <= ?"
        gap_p: List[Any] = [win_start_iso, eval_iso]
        if agent_id is not None:
            gap_q += " AND agent_id = ?"
            gap_p.append(agent_id.strip())
        gap_count = int(conn.execute(gap_q, gap_p).fetchone()[0])
    except sqlite3.OperationalError:
        gap_count = 0

    try:
        ch_q = "SELECT agent_id, channel, status, current_epoch FROM agent_channel_epochs WHERE status != 'ACTIVE'"
        ch_p: List[Any] = []
        if agent_id is not None:
            ch_q += " AND agent_id = ?"
            ch_p.append(agent_id.strip())
        unhealthy_channels = [dict(r) for r in conn.execute(ch_q, ch_p).fetchall()]
    except sqlite3.OperationalError:
        unhealthy_channels = []

    if baseline_status != "COMPATIBLE" or baseline_obj is None:
        feature_drift: Dict[str, Any] = {"status": baseline_status, "reason": baseline_reason}
    elif len(eligible_vectors) < min_samples:
        feature_drift = {
            "status": "INSUFFICIENT_DATA",
            "current_count": len(eligible_vectors),
            "min_samples_required": min_samples,
        }
    else:
        feature_drift = compute_feature_distribution_drift(
            baseline_obj.get("feature_stats") or {},
            cur_feature_vals,
            warn_psi=warn_psi,
            max_psi=max_psi,
        )

    per_col_miss_rate = {
        col: round(miss_num_per_col.get(col, 0) / den, 6)
        for col, den in sorted(miss_den_per_col.items())
        if den > 0
    }
    max_miss_shift_obs = 0.0
    if baseline_status == "COMPATIBLE" and baseline_obj and per_col_miss_rate:
        ref_miss = baseline_obj.get("missingness_baseline") or {}
        for col, cur_mr in per_col_miss_rate.items():
            if col in ref_miss:
                max_miss_shift_obs = max(max_miss_shift_obs, abs(cur_mr - float(ref_miss[col])))

    cov_status = "OK"
    if unhealthy_channels or gap_count > 0 or collection_failure_cnt > 0:
        cov_status = "COVERAGE_DEGRADED"
    elif max_miss_shift_obs > max_missing_shift:
        cov_status = "REVIEW_REQUIRED"

    # 5. Detector alert-rate monitoring (forwarded only; local rates unavailable centrally)
    alert_rates: Dict[str, Any] = {
        "local_rate_status": "LOCAL_RATE_UNAVAILABLE",
        "local_rate_limitation": "Central SOC receives forwarded detections only; local-only alert counters are not transmitted.",
        "exposure_observations": len(eligible_vectors),
        "exposure_note": (
            "Normalized against eligible central ml_feature_vectors when > 0; otherwise per-hour over bounded window."
        ),
        "window_hours": float(window_hours),
        "forwarded_by_detector": {},
    }
    try:
        ev_q = "SELECT data, quarantine_status FROM events LIMIT ?"
        ev_rows = conn.execute(ev_q, (bounded_limit,)).fetchall()
        det_counts: Dict[str, int] = {}
        for er in ev_rows:
            if er["quarantine_status"] not in ("ACTIVE_VERIFIED", "RELEASED"):
                continue
            try:
                ed = json.loads(er["data"])
            except Exception:
                continue
            if agent_id and str(ed.get("agent_id") or "") != agent_id.strip():
                continue
            if ed.get("synthetic_fixture") is True:
                continue
            ts_str = str(ed.get("timestamp") or "")
            if ts_str and not (win_start_iso <= ts_str <= eval_iso):
                continue
            dtype = str(ed.get("detection_type") or "unknown")
            det_counts[dtype] = det_counts.get(dtype, 0) + 1
        denom = len(eligible_vectors)
        for dtype, cnt in sorted(det_counts.items()):
            alert_rates["forwarded_by_detector"][dtype] = {
                "forwarded_count": cnt,
                "forwarded_rate_per_1k_obs": round((cnt / denom) * 1000.0, 4) if denom > 0 else None,
                "forwarded_rate_per_hour": round(cnt / float(window_hours), 4),
            }
    except sqlite3.OperationalError:
        pass

    # 6. Model score drift (gated on matching model identity + model_validation baseline)
    score_baseline = (baseline_obj or {}).get("score_baseline") if baseline_status == "COMPATIBLE" else None
    if not rows or not score_baseline:
        model_score_drift = {
            "status": "MODEL_SCORE_DRIFT_UNAVAILABLE",
            "reason": "No compatible scored shadow observations or model_validation baseline available.",
        }
    else:
        matched_rows = [
            r for r in rows
            if r.get("model_id") == baseline_obj.get("model_id")
            and r.get("model_version") == baseline_obj.get("model_version")
            and r.get("feature_schema_version") == baseline_obj.get("feature_schema")
            and (
                not score_baseline.get("model_type")
                or str(r.get("model_type") or "").lower() == str(score_baseline.get("model_type")).lower()
            )
            and (
                not baseline_obj.get("extractor_revision")
                or not expected_ext_rev
                or str(baseline_obj.get("extractor_revision")).lower() == expected_ext_rev.lower()
            )
        ]
        if not matched_rows:
            model_score_drift = {
                "status": "MODEL_SCORE_DRIFT_UNAVAILABLE",
                "reason": "No shadow scores match the baseline model_id/model_version/schema.",
            }
        else:
            m_scores = [float(r["model_score"]) for r in matched_rows if r.get("model_score") is not None]
            m_mean = sum(m_scores) / len(m_scores) if m_scores else 0.0
            m_exc = sum(1 for r in matched_rows if r.get("predicted_anomaly")) / len(matched_rows)
            m_shift = abs(m_mean - float(score_baseline.get("mean_score", m_mean)))
            model_score_drift = {
                "status": "REVIEW_REQUIRED" if m_shift > 0.25 else "NO_DRIFT_DETECTED",
                "matched_count": len(matched_rows),
                "mean_score": round(m_mean, 6),
                "mean_score_shift": round(m_shift, 6),
                "threshold_exceedance_rate": round(m_exc, 6),
                "note": "Threshold exceedance rate is not measured FPR without verified benign labels.",
            }

    # 7. Concept drift (requires qualified operational labels)
    feedback_count = conn.execute("SELECT COUNT(*) FROM ml_analyst_feedback").fetchone()[0]
    qualified_fb = get_qualified_ml_feedback(conn, os_name=norm_filter, as_of_iso=eval_iso)
    qualified_feedback_count = len(qualified_fb)
    if qualified_feedback_count < min_samples:
        concept_drift = {
            "status": "CONCEPT_DRIFT_UNAVAILABLE",
            "qualified_label_count": qualified_feedback_count,
            "min_samples_required": min_samples,
            "reason": "Insufficient qualified operational feedback for label-backed concept drift.",
        }
    else:
        pos_prop = sum(int(f["confirmed_label"]) for f in qualified_fb) / qualified_feedback_count
        concept_drift = {
            "status": "CONCEPT_DIAGNOSTIC_READY",
            "qualified_label_count": qualified_feedback_count,
            "adjudicated_positive_proportion": round(pos_prop, 6),
            "limitation": "Conditional on analyst-selected adjudications; does not independently prove concept drift.",
        }

    # 7b. Data poisoning / label-shift guard on qualified feedback vs baseline
    from app.ai_security import inspect_ml_data_poisoning
    fb_label_counts: Dict[str, int] = {}
    for _fb in qualified_fb:
        lbl = str(int(_fb["confirmed_label"]))
        fb_label_counts[lbl] = fb_label_counts.get(lbl, 0) + 1
    ref_label_counts = baseline_obj.get("label_counts") if isinstance(baseline_obj, dict) else None
    data_poisoning_guard = inspect_ml_data_poisoning(
        label_counts=fb_label_counts or None,
        reference_label_counts=ref_label_counts if isinstance(ref_label_counts, dict) else None,
        total_rows=qualified_feedback_count,
    )

    # 8. Overall drift review policy & repeated-window deduplication
    w6c_reasons = list(summary.get("trigger_reasons") or [])
    if baseline_status in ("BASELINE_UNAVAILABLE", "BASELINE_INCOMPATIBLE") and not rows:
        overall_status = baseline_status
    elif feature_drift.get("status") == "REVIEW_REQUIRED" or cov_status == "REVIEW_REQUIRED" or model_score_drift.get("status") == "REVIEW_REQUIRED":
        overall_status = "REVIEW_REQUIRED"
        if feature_drift.get("status") == "REVIEW_REQUIRED":
            w6c_reasons.append("feature_distribution_drift")
        if cov_status == "REVIEW_REQUIRED":
            w6c_reasons.append("missingness_shift")
    elif feature_drift.get("status") == "DRIFT_WARNING" or cov_status == "COVERAGE_DEGRADED":
        overall_status = "DRIFT_WARNING"
    elif baseline_status == "COMPATIBLE" and len(eligible_vectors) < min_samples and not rows:
        overall_status = "INSUFFICIENT_DATA"
    elif baseline_status == "COMPATIBLE" and feature_drift.get("status") == "NO_DRIFT_DETECTED":
        overall_status = "NO_DRIFT_DETECTED"
    else:
        overall_status = baseline_status if baseline_status != "COMPATIBLE" else "INSUFFICIENT_DATA"

    # Deduplicate repeated evaluations of the same window
    from app.canonical import compute_payload_hash

    window_hash = compute_payload_hash(
        {
            "os": target_os,
            "agent_id": agent_id or "all",
            "feature_family": feature_family or "all",
            "window_start_utc": win_start_iso,
            "window_end_utc": eval_iso,
            "baseline_id": (baseline_obj or {}).get("baseline_id"),
            "vector_count": len(eligible_vectors),
            "overall_drift_status": overall_status,
        }
    )
    is_dup_window = False
    eval_count = 1
    try:
        existing_rev = conn.execute(
            "SELECT evaluation_count FROM ml_drift_review_ledger WHERE review_key = ?",
            (window_hash,),
        ).fetchone()
        if existing_rev:
            is_dup_window = True
            eval_count = int(existing_rev["evaluation_count"]) + 1
            conn.execute(
                "UPDATE ml_drift_review_ledger SET last_seen_at = ?, evaluation_count = ? WHERE review_key = ?",
                (eval_iso, eval_count, window_hash),
            )
        else:
            conn.execute(
                """
                INSERT INTO ml_drift_review_ledger (
                    review_key, window_hash, os, agent_id, drift_status,
                    trigger_reasons_json, first_seen_at, last_seen_at, evaluation_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (window_hash, window_hash, target_os, agent_id, overall_status, json.dumps(w6c_reasons), eval_iso, eval_iso),
            )
        conn.commit()
    except sqlite3.OperationalError:
        pass

    summary.update(
        {
            "overall_drift_status": overall_status,
            "baseline_status": baseline_status,
            "baseline_reason": baseline_reason,
            "baseline_identity": (
                {
                    "baseline_id": baseline_obj["baseline_id"],
                    "baseline_kind": baseline_obj["baseline_kind"],
                    "feature_schema": baseline_obj["feature_schema"],
                    "extractor_revision": baseline_obj["extractor_revision"],
                    "dataset_hash": baseline_obj["dataset_hash"],
                    "telemetry_provenance": baseline_obj["telemetry_provenance"],
                }
                if baseline_obj
                else None
            ),
            "evaluation_window": {
                "window_start_utc": win_start_iso,
                "window_end_utc": eval_iso,
                "window_hours": float(window_hours),
                "max_observations": bounded_limit,
                "min_samples": int(min_samples),
                "agent_id": agent_id,
                "feature_family": feature_family,
            },
            "sample_counts": {
                "raw_vectors_scanned": len(vec_rows),
                "eligible_vectors": len(eligible_vectors),
                "scored_shadow_rows": len(rows),
            },
            "eligibility_exclusions": {
                "synthetic_excluded": excluded_synthetic,
                "demonstration_excluded": excluded_demo,
                "incompatible_extractor_excluded": excluded_incompat_rev,
            },
            "feature_drift": feature_drift,
            "missingness_and_coverage": {
                "status": cov_status,
                "not_applicable_count": not_applicable_cnt,
                "unexpected_missing_count": unexpected_missing_cnt,
                "collection_failure_count": collection_failure_cnt,
                "transport_gap_count": gap_count,
                "unhealthy_channels": unhealthy_channels,
                "max_missingness_shift": round(max_miss_shift_obs, 6),
                "per_feature_missingness_rate": per_col_miss_rate,
            },
            "detector_alert_rates": alert_rates,
            "model_score_drift": model_score_drift,
            "concept_drift": concept_drift,
            "data_poisoning_guard": data_poisoning_guard,
            "review_deduplication": {
                "window_hash": window_hash,
                "is_duplicate_window_evaluation": is_dup_window,
                "evaluation_count": eval_count,
            },
            "trigger_reasons": sorted(set(w6c_reasons)),
            "advisory_only": True,
            "auto_retraining_allowed": False,
            "auto_demotion_allowed": False,
            "analyst_feedback_count": int(feedback_count),
            "qualified_analyst_feedback_count": int(qualified_feedback_count),
        }
    )
    return summary


def evaluate_hybrid_rule_ml_eligibility(
    *,
    os_name: str,
    model_family: str,
    qualification_status: str,
    lifecycle_state: str,
    shadow_only: bool = True,
) -> Dict[str, Any]:
    """
    W27-E: Strict runtime guard for hybrid rule-plus-ML integration.
    Prevents cross-OS contamination, unqualified promotion, and evidence double-counting.
    """
    norm_os = str(os_name or "").strip().lower()
    norm_family = str(model_family or "").strip().lower()
    norm_qual = str(qualification_status or "").strip().upper()
    norm_state = str(lifecycle_state or "").strip().upper()

    if norm_os and norm_family and norm_os not in norm_family:
        return {
            "eligible_for_authoritative_hybrid": False,
            "mode": "SHADOW_ONLY",
            "reason": f"cross_os_family_mismatch:{norm_os}!={norm_family}",
            "double_counting_prevented": True,
        }
    qualified = norm_qual == "QUALIFIED" and norm_state in ("QUALIFIED", "APPROVED", "ACTIVE") and not shadow_only
    return {
        "eligible_for_authoritative_hybrid": qualified,
        "mode": "HYBRID_ADVISORY" if qualified else "SHADOW_ONLY",
        "reason": "qualified_model_eligible" if qualified else f"model_not_promoted:{norm_qual}/{norm_state}",
        "double_counting_prevented": True,
    }


def fuse_rule_and_ml_detection(
    rule_event: Dict[str, Any],
    ml_score_row: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    W28/W36: Non-double-counting fusion of a rule detection with an optional ML score
    or endpoint-local ML provenance (`evidence.ml_corroboration` / `evidence.ml_detection`).
    Never promotes unqualified, experimental, or shadow-only ML scores to authoritative alerts.
    """
    rule_det_id = str(rule_event.get("detection_event_id") or "")
    rule_type = str(rule_event.get("detection_type") or "")
    os_name = str(rule_event.get("os") or "")
    ev_dict = rule_event.get("evidence") if isinstance(rule_event.get("evidence"), dict) else {}

    if not ml_score_row:
        if ev_dict.get("ml_detection") is True:
            is_exp = bool(ev_dict.get("experimental_ml_only") is True or ev_dict.get("authoritative") is False)
            return {
                "detection_event_id": rule_det_id,
                "detection_type": rule_type,
                "combined_mode": "EXPERIMENTAL_DEMO_ONLY" if is_exp else "HYBRID_ML_ONLY",
                "primary_source": "experimental_ml_demo" if is_exp else "endpoint_local_ml",
                "ml_corroboration": {
                    "model_id": ev_dict.get("model_id"),
                    "model_version": ev_dict.get("model_version"),
                    "model_score": ev_dict.get("score"),
                    "threshold_value": ev_dict.get("threshold_value"),
                    "predicted_anomaly": True,
                    "qualification_state": ev_dict.get("validation_status"),
                    "lifecycle_state": ev_dict.get("lifecycle_state"),
                    "feature_schema": ev_dict.get("feature_schema"),
                    "artifact_hash": ev_dict.get("artifact_hash"),
                    "advisory_only": is_exp,
                    "experimental_ml_only": is_exp,
                },
                "double_counting_prevented": True,
            }
        ep_corr = ev_dict.get("ml_corroboration")
        if isinstance(ep_corr, dict):
            is_auth = bool(ep_corr.get("authoritative"))
            return {
                "detection_event_id": rule_det_id,
                "detection_type": rule_type,
                "combined_mode": "HYBRID_ADVISORY" if is_auth else str(ep_corr.get("combined_mode") or "SHADOW_ANNOTATED"),
                "primary_source": "rule_engine",
                "ml_corroboration": {
                    **ep_corr,
                    "advisory_only": not is_auth,
                },
                "double_counting_prevented": True,
            }
        return {
            "detection_event_id": rule_det_id,
            "detection_type": rule_type,
            "combined_mode": "RULE_ONLY",
            "primary_source": "rule_engine",
            "ml_corroboration": None,
            "double_counting_prevented": True,
        }

    elig = evaluate_hybrid_rule_ml_eligibility(
        os_name=os_name,
        model_family=str(ml_score_row.get("feature_schema_version") or ""),
        qualification_status=str(ml_score_row.get("qualification_state") or ""),
        lifecycle_state=str(ml_score_row.get("lifecycle_state") or ""),
        shadow_only=str(ml_score_row.get("lifecycle_state") or "").upper() != "ACTIVE",
    )
    return {
        "detection_event_id": rule_det_id,
        "detection_type": rule_type,
        "combined_mode": elig["mode"] if elig["eligible_for_authoritative_hybrid"] else "SHADOW_ANNOTATED",
        "primary_source": "rule_engine",
        "ml_corroboration": {
            "model_id": ml_score_row.get("model_id"),
            "model_version": ml_score_row.get("model_version"),
            "model_score": ml_score_row.get("model_score"),
            "predicted_anomaly": bool(ml_score_row.get("predicted_anomaly", False)),
            "qualification_state": ml_score_row.get("qualification_state"),
            "lifecycle_state": ml_score_row.get("lifecycle_state"),
            "advisory_only": not elig["eligible_for_authoritative_hybrid"],
        },
        "eligibility": elig,
        "double_counting_prevented": True,
    }
