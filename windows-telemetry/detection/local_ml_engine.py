"""
Endpoint-Local Native ML Inference Engine for Windows Desktop (`windows_native_features_v1`).

Aligned with the canonical TGAM-SOC native ML manifest & bundle contract:
  - `ml/native_ml/models_iforest.py`
  - `ml/native_ml/models_xgb.py`
  - `ml/native_ml/registry.py`
  - `SOC/backend/app/ml_shadow.py`

Enforces:
- Canonical `artifact_hash` (rejects conflicting `artifact_sha256` if both present).
- Canonical `model_file` resolution relative to manifest directory when artifact path omitted.
- Canonical `feature_schema`, `feature_columns`, `feature_extractor_revision`.
- Canonical `threshold_policy` (`threshold_value`, `threshold_comparison`, `threshold_id`).
- Canonical serialized bundle dict `{"pipeline": ..., "score_orientation": ...}` (as well as raw estimator).
- Exact float threshold comparison and score orientation semantics.
- Missing/invalid/unqualified artifacts fail closed to rule-only or strict `shadow` mode.
- Zero routine central ML feature vector transport required.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple

EXPECTED_WINDOWS_SCHEMA = "windows_native_features_v1"
_SHADOW_ONLY_STATUSES = frozenset(
    {
        "EXPERIMENTAL",
        "EXPERIMENTAL_UNQUALIFIED",
        "NOT_QUALIFIED",
        "QUALIFIED_BENIGN_BASELINE_ONLY",
        "SHADOW",
        "SHADOW_ONLY",
    }
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_artifact_hash(manifest: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    h_canon = manifest.get("artifact_hash")
    h_legacy = manifest.get("artifact_sha256")
    s_canon = str(h_canon).strip().lower() if h_canon is not None and str(h_canon).strip() else None
    s_legacy = str(h_legacy).strip().lower() if h_legacy is not None and str(h_legacy).strip() else None
    if s_canon and s_legacy and s_canon != s_legacy:
        return None, "CONFLICTING_ARTIFACT_HASH"
    chosen = s_canon or s_legacy
    if not chosen:
        return None, "MISSING_ARTIFACT_HASH"
    return chosen, None


def _resolve_extractor_revision(manifest: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    r_canon = manifest.get("feature_extractor_revision")
    r_legacy = manifest.get("extractor_revision")
    s_canon = str(r_canon).strip() if r_canon is not None and str(r_canon).strip() else None
    s_legacy = str(r_legacy).strip() if r_legacy is not None and str(r_legacy).strip() else None
    if s_canon and s_legacy and s_canon != s_legacy:
        return None, "CONFLICTING_EXTRACTOR_REVISION"
    return (s_canon or s_legacy), None


def _resolve_threshold_policy(manifest: Dict[str, Any]) -> Tuple[Optional[float], str, Optional[str], Optional[str]]:
    tp = manifest.get("threshold_policy")
    if isinstance(tp, dict):
        thr = tp.get("threshold_value")
        if not isinstance(thr, (int, float)) or isinstance(thr, bool):
            return None, ">=", None, "INVALID_THRESHOLD_VALUE"
        cmp_op = str(tp.get("threshold_comparison") or ">=").strip()
        if cmp_op not in (">=", ">"):
            return None, ">=", None, f"UNSUPPORTED_THRESHOLD_COMPARISON:{cmp_op}"
        tid = str(tp.get("threshold_id")) if tp.get("threshold_id") else None
        return float(thr), cmp_op, tid, None

    cal = manifest.get("calibration")
    if isinstance(cal, dict):
        thr = cal.get("threshold")
        if not isinstance(thr, (int, float)) or isinstance(thr, bool):
            return None, ">=", None, "INVALID_THRESHOLD_VALUE"
        cmp_op = str(cal.get("comparison") or ">=").strip()
        if cmp_op not in (">=", ">"):
            return None, ">=", None, f"UNSUPPORTED_THRESHOLD_COMPARISON:{cmp_op}"
        return float(thr), cmp_op, None, None

    return None, ">=", None, "MISSING_THRESHOLD_POLICY"


def _apply_platt_calibration(raw_prob: float, calibration: Optional[Dict[str, Any]]) -> float:
    """Exact bit-for-bit parity with `ml.auth_anomaly.models.apply_calibration()`."""
    if not isinstance(calibration, dict) or calibration.get("method") != "sigmoid":
        return float(raw_prob)
    coef = float(calibration["coef"])
    intercept = float(calibration["intercept"])
    clipped = max(1e-6, min(1.0 - 1e-6, float(raw_prob)))
    logit = math.log(clipped / (1.0 - clipped))
    z = max(-60.0, min(60.0, coef * logit + intercept))
    return float(1.0 / (1.0 + math.exp(-z)))


class LocalModelSlot:
    """Validated local model slot for one algorithm (IsolationForest or XGBoost)."""

    def __init__(
        self,
        *,
        slot_name: str,
        model_type: str,
        manifest: Dict[str, Any],
        estimator: Any,
        artifact_path: Path,
        artifact_hash: str,
        artifact_format: str,
        feature_columns: List[str],
        threshold: float,
        comparison: str,
        threshold_id: Optional[str],
        extractor_revision: Optional[str],
        score_orientation: str,
        calibration: Optional[Dict[str, Any]],
        shadow_only: bool,
    ):
        self.slot_name = slot_name
        self.model_type = model_type
        self.manifest = manifest
        self.estimator = estimator
        self.artifact_path = artifact_path
        self.artifact_hash = artifact_hash
        self.artifact_format = artifact_format
        self.feature_columns = feature_columns
        self.threshold = float(threshold)
        self.comparison = comparison
        self.threshold_id = threshold_id
        self.extractor_revision = extractor_revision
        self.score_orientation = score_orientation
        self.calibration = calibration
        self.shadow_only = bool(shadow_only)

    def score_features(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        if self.model_type == "isolation_forest":
            vector = [
                float(feature_dict.get(col)) if feature_dict.get(col) is not None else 0.0
                for col in self.feature_columns
            ]
            raw_score = float(-self.estimator.decision_function([vector])[0])
            final_score = raw_score
        elif self.artifact_format == "ubj":
            import numpy as np
            import xgboost as xgb

            vector = [
                float(feature_dict.get(col)) if feature_dict.get(col) is not None else float("nan")
                for col in self.feature_columns
            ]
            dmat = xgb.DMatrix(np.asarray([vector], dtype=np.float64), missing=np.nan)
            raw_score = float(self.estimator.predict(dmat)[0])
            final_score = _apply_platt_calibration(raw_score, self.calibration)
        else:
            vector = [
                float(feature_dict.get(col)) if feature_dict.get(col) is not None else 0.0
                for col in self.feature_columns
            ]
            proba = self.estimator.predict_proba([vector])[0]
            raw_score = float(proba[1] if len(proba) > 1 else proba[0])
            final_score = _apply_platt_calibration(raw_score, self.calibration)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        anomalous = (final_score >= self.threshold) if self.comparison == ">=" else (final_score > self.threshold)
        return {
            "slot": self.slot_name,
            "model_id": self.manifest.get("model_id"),
            "model_version": self.manifest.get("model_version"),
            "model_type": self.model_type,
            "artifact_format": self.artifact_format,
            "artifact_hash": self.artifact_hash,
            "feature_schema": self.manifest.get("feature_schema") or EXPECTED_WINDOWS_SCHEMA,
            "feature_extractor_revision": self.extractor_revision,
            "score_orientation": self.score_orientation,
            "raw_score": raw_score,
            "score": final_score,
            "calibration_method": (self.calibration or {}).get("method", "none") if isinstance(self.calibration, dict) else "none",
            "threshold_id": self.threshold_id,
            "threshold_value": self.threshold,
            "threshold_comparison": self.comparison,
            "predicted_anomaly": bool(anomalous),
            "validation_status": self.manifest.get("validation_status") or self.manifest.get("qualification_status") or "UNKNOWN",
            "lifecycle_state": self.manifest.get("lifecycle_state") or "EXPERIMENTAL",
            "shadow_only": self.shadow_only,
            "authoritative": not self.shadow_only,
            "latency_ms": latency_ms,
        }


def load_verified_local_model(
    *,
    slot_name: str,
    manifest_path: Optional[str],
    artifact_path: Optional[str],
    expected_schema: str,
    expected_extractor_revision: Optional[str] = None,
    logger: Optional[logging.Logger] = None,
) -> Tuple[Optional[LocalModelSlot], str]:
    log = logger or logging.getLogger("LocalMLEngine")
    if not manifest_path:
        return None, "MODEL_UNCONFIGURED"
    m_path = Path(manifest_path)
    if not m_path.is_file():
        return None, "MANIFEST_MISSING"

    try:
        manifest = json.loads(m_path.read_text(encoding="utf-8"))
    except Exception as exc:
        log.warning(f"Local ML manifest load failed ({slot_name}): {exc}")
        return None, "MANIFEST_INVALID"

    if not isinstance(manifest, dict):
        return None, "MANIFEST_INVALID"

    # Resolve artifact path from explicit override or canonical manifest `model_file`
    if artifact_path and str(artifact_path).strip():
        a_path = Path(artifact_path)
    elif manifest.get("model_file"):
        a_path = m_path.parent / str(manifest["model_file"])
    else:
        return None, "MISSING_MODEL_FILE"
    if not a_path.is_file():
        return None, "ARTIFACT_MISSING"

    schema = str(manifest.get("feature_schema") or manifest.get("feature_schema_version") or "")
    if schema != expected_schema:
        return None, f"SCHEMA_MISMATCH:{schema}!={expected_schema}"

    cols = list(manifest.get("feature_columns") or [])
    if not cols:
        return None, "MISSING_FEATURE_COLUMNS"

    ext_rev, rev_err = _resolve_extractor_revision(manifest)
    if rev_err:
        return None, rev_err
    if expected_extractor_revision and ext_rev and ext_rev != str(expected_extractor_revision):
        return None, "EXTRACTOR_REVISION_MISMATCH"

    expected_sha, sha_err = _resolve_artifact_hash(manifest)
    if sha_err:
        return None, sha_err
    actual_sha = _sha256_file(a_path).lower()
    if actual_sha != expected_sha:
        return None, "ARTIFACT_HASH_MISMATCH"

    threshold, cmp_op, threshold_id, tp_err = _resolve_threshold_policy(manifest)
    if tp_err or threshold is None:
        return None, tp_err or "MISSING_THRESHOLD_POLICY"

    model_type = str(manifest.get("model_type") or "").strip().lower()
    if model_type not in ("isolation_forest", "xgboost"):
        return None, f"UNSUPPORTED_MODEL_TYPE:{model_type}"

    qual = str(manifest.get("validation_status") or manifest.get("qualification_status") or "").strip().upper()
    lifecycle = str(manifest.get("lifecycle_state") or "").strip().upper()
    perm_mode = str(manifest.get("permitted_execution_mode") or "shadow").strip().lower()
    shadow_only = (
        qual in _SHADOW_ONLY_STATUSES
        or lifecycle != "ACTIVE"
        or perm_mode != "hybrid"
    )

    calibration = manifest.get("calibration") if isinstance(manifest.get("calibration"), dict) else None
    artifact_format = "ubj" if a_path.suffix.lower() == ".ubj" else "joblib"
    score_orientation = str(
        manifest.get("score_orientation")
        or (
            "higher_is_more_anomalous (-decision_function)"
            if model_type == "isolation_forest"
            else "higher_is_more_malicious (probability)"
        )
    )

    try:
        if artifact_format == "ubj":
            if model_type != "xgboost":
                return None, f"UNSUPPORTED_UBJ_MODEL_TYPE:{model_type}"
            import xgboost as xgb

            booster = xgb.Booster()
            booster.load_model(str(a_path))
            estimator = booster
        else:
            import joblib

            loaded = joblib.load(a_path)
            if isinstance(loaded, dict) and "pipeline" in loaded:
                b_schema = loaded.get("feature_schema")
                if b_schema and str(b_schema) != expected_schema:
                    return None, f"BUNDLE_SCHEMA_MISMATCH:{b_schema}!={expected_schema}"
                b_cols = loaded.get("feature_columns")
                if isinstance(b_cols, list) and b_cols and list(b_cols) != cols:
                    return None, "BUNDLE_FEATURE_COLUMNS_MISMATCH"
                if loaded.get("score_orientation"):
                    score_orientation = str(loaded["score_orientation"])
                estimator = loaded["pipeline"]
            else:
                estimator = loaded
    except Exception as exc:
        log.warning(f"Local ML model deserialization failed ({slot_name}): {exc}")
        return None, "MODEL_DESERIALIZATION_FAILED"

    return (
        LocalModelSlot(
            slot_name=slot_name,
            model_type=model_type,
            manifest=manifest,
            estimator=estimator,
            artifact_path=a_path,
            artifact_hash=actual_sha,
            artifact_format=artifact_format,
            feature_columns=cols,
            threshold=threshold,
            comparison=cmp_op,
            threshold_id=threshold_id,
            extractor_revision=ext_rev,
            score_orientation=score_orientation,
            calibration=calibration,
            shadow_only=shadow_only,
        ),
        "LOADED_SHADOW_ONLY" if shadow_only else "LOADED_HYBRID",
    )


class WindowsLocalMLEngine:
    """
    Runs local native Isolation Forest & XGBoost inference inside `windows-telemetry`
    without requiring central feature vector transport.
    """

    def __init__(
        self,
        *,
        iforest_manifest: Optional[str] = None,
        iforest_artifact: Optional[str] = None,
        xgb_manifest: Optional[str] = None,
        xgb_artifact: Optional[str] = None,
        shadow_log_path: Optional[Path] = None,
        logger: Optional[logging.Logger] = None,
    ):
        self.logger = logger or logging.getLogger("WindowsLocalMLEngine")
        self.shadow_log_path = Path(shadow_log_path) if shadow_log_path else None
        self.iforest_slot, self.iforest_status = load_verified_local_model(
            slot_name="isolation_forest",
            manifest_path=iforest_manifest or os.getenv("WINDOWS_LOCAL_IFOREST_MANIFEST"),
            artifact_path=_opt_str(iforest_artifact or os.getenv("WINDOWS_LOCAL_IFOREST_ARTIFACT")),
            expected_schema=EXPECTED_WINDOWS_SCHEMA,
            logger=self.logger,
        )
        self.xgb_slot, self.xgb_status = load_verified_local_model(
            slot_name="xgboost",
            manifest_path=xgb_manifest or os.getenv("WINDOWS_LOCAL_XGB_MANIFEST"),
            artifact_path=_opt_str(xgb_artifact or os.getenv("WINDOWS_LOCAL_XGB_ARTIFACT")),
            expected_schema=EXPECTED_WINDOWS_SCHEMA,
            logger=self.logger,
        )

    @property
    def has_models(self) -> bool:
        return self.iforest_slot is not None or self.xgb_slot is not None

    def status_summary(self) -> Dict[str, Any]:
        return {
            "schema": EXPECTED_WINDOWS_SCHEMA,
            "iforest_status": self.iforest_status,
            "xgb_status": self.xgb_status,
            "shadow_log_path": str(self.shadow_log_path) if self.shadow_log_path else None,
        }

    def evaluate_observation(
        self,
        *,
        source_event_id: str,
        feature_dict: Dict[str, Any],
        rule_triggered: bool,
        rule_detection_types: List[str],
        can_predict: bool = True,
        data_quality_status: str = "CLEAN",
        experimental_demo_enabled: bool = False,
    ) -> Dict[str, Any]:
        if not can_predict:
            return {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "source_event_id": source_event_id,
                "rule_triggered": bool(rule_triggered),
                "rule_detection_types": list(rule_detection_types),
                "combined_mode": "RULE_ONLY",
                "ml_skipped_reason": f"UNPREDICTABLE:{data_quality_status}",
                "emit_ml_detection_event": False,
                "emit_experimental_ml_demo_event": False,
                "shadow_anomaly_observed": False,
                "double_counting_prevented": True,
                "ml_corroboration": None,
                "models": [],
            }

        model_results: List[Dict[str, Any]] = []
        for slot in (self.iforest_slot, self.xgb_slot):
            if slot is None:
                continue
            try:
                model_results.append(slot.score_features(feature_dict))
            except Exception as exc:
                self.logger.warning(f"Local ML scoring error ({slot.slot_name}): {exc}")

        authoritative_ml_hits = [r for r in model_results if r["predicted_anomaly"] and not r["shadow_only"]]
        shadow_ml_hits = [r for r in model_results if r["predicted_anomaly"] and r["shadow_only"]]
        has_authoritative_model = any(not r["shadow_only"] for r in model_results)
        combined_mode = (
            "HYBRID_AUTHORITATIVE"
            if authoritative_ml_hits
            else (
                "HYBRID_NO_ANOMALY"
                if (has_authoritative_model and rule_triggered)
                else ("SHADOW_ANNOTATED" if model_results else "RULE_ONLY")
            )
        )
        ml_corroboration = (
            {
                "combined_mode": combined_mode,
                "authoritative": bool(authoritative_ml_hits),
                "predicted_anomaly": bool(authoritative_ml_hits or shadow_ml_hits),
                "double_counting_prevented": True,
                "models": [
                    {
                        "model_id": r.get("model_id"),
                        "model_version": r.get("model_version"),
                        "model_type": r.get("model_type"),
                        "artifact_hash": r.get("artifact_hash"),
                        "feature_schema": r.get("feature_schema"),
                        "score": r.get("score"),
                        "threshold_value": r.get("threshold_value"),
                        "predicted_anomaly": r.get("predicted_anomaly"),
                        "validation_status": r.get("validation_status"),
                        "lifecycle_state": r.get("lifecycle_state"),
                        "shadow_only": r.get("shadow_only"),
                    }
                    for r in model_results
                ],
            }
            if model_results
            else None
        )

        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "source_event_id": source_event_id,
            "rule_triggered": bool(rule_triggered),
            "rule_detection_types": list(rule_detection_types),
            "combined_mode": combined_mode,
            "emit_ml_detection_event": bool(authoritative_ml_hits and not rule_triggered),
            "emit_experimental_ml_demo_event": bool(
                experimental_demo_enabled and shadow_ml_hits and not authoritative_ml_hits and not rule_triggered
            ),
            "shadow_anomaly_observed": bool(shadow_ml_hits),
            "double_counting_prevented": True,
            "ml_corroboration": ml_corroboration,
            "models": model_results,
        }
        if self.shadow_log_path is not None and model_results:
            try:
                self.shadow_log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.shadow_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, separators=(",", ":")) + "\n")
            except OSError as exc:
                self.logger.warning(f"Failed to append local shadow log: {exc}")
        return record


def build_windows_ml_detection_result(ml_eval: Dict[str, Any], source_event_id: str):
    """Build a DetectionResult from qualified ML-only or isolated experimental-demo ML hits."""
    from detection.models import DetectionResult

    models = list(ml_eval.get("models") or [])
    if ml_eval.get("emit_ml_detection_event"):
        hits = [m for m in models if m.get("predicted_anomaly") and not m.get("shadow_only")]
        if not hits:
            return None
        primary = hits[0]
        raw_score = float(primary.get("score") or 0.0)
        thr = float(primary.get("threshold_value") or 0.0)
        if primary.get("model_type") == "xgboost":
            conf = max(0.65, min(0.95, raw_score))
        else:
            conf = max(0.65, min(0.90, 0.70 + max(0.0, raw_score - thr)))
        return DetectionResult(
            detected=True,
            detection_type="windows_ml_anomaly",
            confidence=round(conf, 4),
            severity="MEDIUM",
            detector_name="windows_local_ml",
            source_event_id=source_event_id,
            detector_version=str(primary.get("model_version") or "1.0.0"),
            model_artifact_digest=str(primary.get("artifact_hash") or ""),
            thresholds={
                "threshold_id": primary.get("threshold_id"),
                "threshold_value": thr,
                "threshold_comparison": primary.get("threshold_comparison"),
            },
            evidence={
                "ml_detection": True,
                "authoritative": True,
                "experimental_ml_only": False,
                "combined_mode": "HYBRID_ML_ONLY",
                "model_id": primary.get("model_id"),
                "model_version": primary.get("model_version"),
                "model_type": primary.get("model_type"),
                "artifact_hash": primary.get("artifact_hash"),
                "feature_schema": primary.get("feature_schema"),
                "feature_extractor_revision": primary.get("feature_extractor_revision"),
                "score": raw_score,
                "threshold_value": thr,
                "validation_status": primary.get("validation_status"),
                "lifecycle_state": primary.get("lifecycle_state"),
                "shadow_only": False,
                "models": hits,
            },
        )

    if ml_eval.get("emit_experimental_ml_demo_event"):
        hits = [m for m in models if m.get("predicted_anomaly") and m.get("shadow_only")]
        if not hits:
            return None
        primary = hits[0]
        return DetectionResult(
            detected=True,
            detection_type="windows_experimental_ml_anomaly",
            confidence=0.35,
            severity="LOW",
            detector_name="windows_local_ml_experimental_demo",
            source_event_id=source_event_id,
            detector_version=str(primary.get("model_version") or "1.0.0"),
            model_artifact_digest=str(primary.get("artifact_hash") or ""),
            thresholds={
                "threshold_id": primary.get("threshold_id"),
                "threshold_value": primary.get("threshold_value"),
                "threshold_comparison": primary.get("threshold_comparison"),
            },
            evidence={
                "ml_detection": True,
                "authoritative": False,
                "experimental_ml_only": True,
                "non_authoritative_reason": "experimental_shadow_model_demo",
                "combined_mode": "EXPERIMENTAL_DEMO_ONLY",
                "model_id": primary.get("model_id"),
                "model_version": primary.get("model_version"),
                "model_type": primary.get("model_type"),
                "artifact_hash": primary.get("artifact_hash"),
                "feature_schema": primary.get("feature_schema"),
                "feature_extractor_revision": primary.get("feature_extractor_revision"),
                "score": primary.get("score"),
                "threshold_value": primary.get("threshold_value"),
                "validation_status": primary.get("validation_status"),
                "lifecycle_state": primary.get("lifecycle_state"),
                "shadow_only": True,
                "models": hits,
            },
        )
    return None


def _opt_str(val: Optional[str]) -> Optional[str]:
    s = (val or "").strip()
    return s if s else None
