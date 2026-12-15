"""
Manifest-Verified Windows Authentication XGBoost Detector (Phase 3D).

Loads an exported XGBoost Booster artifact ONLY after verifying:
1. Windows ML mode is active ('shadow' or 'hybrid', not 'disabled').
2. Model manifest exists, conforms to schema_version 'auth_anomaly_features_v1',
   and matches the exact 17 ordered MODEL_INPUT_COLUMNS.
3. Model artifact path resolves inside the manifest directory and matches the
   manifest's SHA-256 model_artifact_digest byte-for-byte.
4. Runtime BusinessHoursConfig matches the manifest's BusinessHoursConfig.
5. Optional xgboost runtime dependency is importable.

Any verification failure, missing artifact, or missing dependency fails closed to
explicit 'model_unavailable' status and raises ModelNotAvailableError on
evaluate(), allowing DetectionEngine to fall back safely to rule-only mode.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
import json

from .features import (
    AuthenticationFeatureExtractor,
    BusinessHoursConfig,
    Clock,
    CanonicalAuthEvent,
    ExtractedFeatures,
    canonical_auth_from_contract_v1,
)
from .manifest import build_detector_revision_manifest, compute_detector_revision_hash
from .models import DetectionResult

EXPECTED_SCHEMA_VERSION = "auth_anomaly_features_v1"
HYBRID_ELIGIBILITY_VALUES = frozenset({"hybrid_approved", "production_approved"})
SHADOW_ONLY_ELIGIBILITY_VALUES = frozenset(
    {
        "shadow_only_synthetic_or_simulated_fixture",
        "shadow_candidate_genuine_or_lab",
    }
)
ALLOWED_DEPLOYMENT_ELIGIBILITIES = HYBRID_ELIGIBILITY_VALUES | SHADOW_ONLY_ELIGIBILITY_VALUES
_SYNTHETIC_ORIGIN_TOKENS = frozenset({"simulated_test_fixture", "synthetic", "mock"})
EXPECTED_MODEL_INPUT_COLUMNS: Tuple[str, ...] = (
    "f1_failed_logins_1m",
    "f2_failed_logins_5m",
    "f3_failed_logins_15m",
    "f4_unique_users_per_ip_15m",
    "f5_logon_type_entropy_15m",
    "f6_hour_of_day",
    "f7_is_off_hours",
    "f1_available",
    "f2_available",
    "f3_available",
    "f4_available",
    "f5_available",
    "f6_available",
    "f7_available",
    "windows_event_id",
    "is_auth_failure",
    "logon_type",
)


class ModelNotAvailableError(Exception):
    """Raised when the requested XGBoost model cannot be verified or loaded."""

    pass


def _validate_legacy_schema_and_columns(manifest_data: Mapping[str, Any]) -> None:
    """Enforce exact legacy 17-column auth schema and reject native 53-column manifests."""
    raw_feature_schema = manifest_data.get("feature_schema")
    if raw_feature_schema is not None:
        if not isinstance(raw_feature_schema, str) or raw_feature_schema.strip() != EXPECTED_SCHEMA_VERSION:
            raise ModelNotAvailableError(
                f"Incompatible feature_schema '{raw_feature_schema}'; "
                f"XGBoostDetector accepts only '{EXPECTED_SCHEMA_VERSION}'"
            )

    raw_model_type = manifest_data.get("model_type")
    if raw_model_type is not None:
        if not isinstance(raw_model_type, str) or raw_model_type.strip().lower() != "xgboost":
            raise ModelNotAvailableError(
                f"Unsupported model_type '{raw_model_type}'; XGBoostDetector supports only 'xgboost'"
            )

    raw_schema_ver = manifest_data.get("schema_version")
    if not isinstance(raw_schema_ver, str) or raw_schema_ver.strip() != EXPECTED_SCHEMA_VERSION:
        raise ModelNotAvailableError(
            f"Incompatible schema_version '{raw_schema_ver}', expected '{EXPECTED_SCHEMA_VERSION}'"
        )

    raw_cols = manifest_data.get("feature_columns")
    if not isinstance(raw_cols, list) or not all(isinstance(col, str) for col in raw_cols):
        raise ModelNotAvailableError("Manifest feature_columns must be a list of column name strings")
    if len(raw_cols) != len(EXPECTED_MODEL_INPUT_COLUMNS) or tuple(raw_cols) != EXPECTED_MODEL_INPUT_COLUMNS:
        raise ModelNotAvailableError(
            "Manifest feature_columns mismatch or wrong column ordering"
        )


def _validate_legacy_eligibility(manifest_data: Mapping[str, Any], ml_mode: str) -> None:
    """
    Validate deployment eligibility, synthetic-origin flags, and lifecycle consistency.
    Preserves legacy shadow compatibility while failing closed in operational hybrid mode.
    """
    permitted_present = "permitted_execution_mode" in manifest_data
    permitted_mode: Optional[str] = None
    if permitted_present:
        raw_perm = manifest_data.get("permitted_execution_mode")
        if not isinstance(raw_perm, str) or not raw_perm.strip():
            raise ModelNotAvailableError("Invalid permitted_execution_mode in manifest")
        permitted_mode = raw_perm.strip().lower()
        if permitted_mode == "disabled":
            raise ModelNotAvailableError("Manifest permitted_execution_mode is 'disabled'")
        if ml_mode == "hybrid" and permitted_mode not in ("hybrid", "production"):
            raise ModelNotAvailableError(
                f"Manifest permitted_execution_mode '{permitted_mode}' is not authorized for hybrid mode"
            )

    if "validation_status" in manifest_data:
        raw_val = manifest_data.get("validation_status")
        if not isinstance(raw_val, str) or not raw_val.strip():
            raise ModelNotAvailableError("Invalid validation_status in manifest")
        if raw_val.strip() != "QUALIFIED":
            raise ModelNotAvailableError(
                f"Model validation_status '{raw_val}' is not QUALIFIED for execution"
            )

    if "lifecycle_state" in manifest_data:
        raw_state = manifest_data.get("lifecycle_state")
        if not isinstance(raw_state, str) or not raw_state.strip():
            raise ModelNotAvailableError("Invalid lifecycle_state in manifest")
        norm_state = raw_state.strip().upper()
        if norm_state in ("EXPERIMENTAL", "REVIEW_REQUIRED"):
            raise ModelNotAvailableError(
                f"Model lifecycle_state '{norm_state}' blocks runtime execution"
            )
        if ml_mode == "hybrid" and norm_state != "APPROVED":
            raise ModelNotAvailableError(
                f"Operational hybrid mode requires lifecycle_state='APPROVED', got '{norm_state}'"
            )

    synth_present = "contains_synthetic_or_simulated" in manifest_data
    synth_flag: Optional[bool] = None
    if synth_present:
        raw_synth = manifest_data.get("contains_synthetic_or_simulated")
        if not isinstance(raw_synth, bool):
            raise ModelNotAvailableError(
                "Manifest contains_synthetic_or_simulated must be a boolean"
            )
        synth_flag = raw_synth

    origins_has_synthetic = False
    if "telemetry_origins" in manifest_data:
        raw_origins = manifest_data.get("telemetry_origins")
        if not isinstance(raw_origins, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_origins
        ):
            raise ModelNotAvailableError("Manifest telemetry_origins must be a list of non-empty strings")
        origins_has_synthetic = any(
            item.strip().lower() in _SYNTHETIC_ORIGIN_TOKENS for item in raw_origins
        )

    elig_present = "deployment_eligibility" in manifest_data
    elig_value: Optional[str] = None
    if elig_present:
        raw_elig = manifest_data.get("deployment_eligibility")
        if not isinstance(raw_elig, str) or not raw_elig.strip():
            raise ModelNotAvailableError("Manifest deployment_eligibility must be a non-empty string")
        elig_value = raw_elig.strip()
        if elig_value not in ALLOWED_DEPLOYMENT_ELIGIBILITIES:
            raise ModelNotAvailableError(
                f"Invalid deployment_eligibility '{elig_value}' in manifest"
            )

    # Reject contradictory provenance/eligibility assertions in all active modes
    if synth_flag is False and origins_has_synthetic:
        raise ModelNotAvailableError(
            "Contradictory manifest: contains_synthetic_or_simulated=False conflicts with telemetry_origins"
        )
    if synth_flag is True and elig_value is not None and elig_value != "shadow_only_synthetic_or_simulated_fixture":
        raise ModelNotAvailableError(
            f"Contradictory manifest: synthetic/simulated model cannot declare deployment_eligibility='{elig_value}'"
        )
    if elig_value == "shadow_only_synthetic_or_simulated_fixture" and synth_flag is False:
        raise ModelNotAvailableError(
            "Contradictory manifest: shadow_only_synthetic_or_simulated_fixture conflicts with contains_synthetic_or_simulated=False"
        )
    if origins_has_synthetic and elig_value in HYBRID_ELIGIBILITY_VALUES:
        raise ModelNotAvailableError(
            "Contradictory manifest: synthetic/simulated telemetry_origins cannot declare operational eligibility"
        )

    if ml_mode == "hybrid":
        if not elig_present or elig_value is None:
            raise ModelNotAvailableError(
                "Operational hybrid mode requires explicit deployment_eligibility metadata"
            )
        if not synth_present or synth_flag is None:
            raise ModelNotAvailableError(
                "Operational hybrid mode requires explicit contains_synthetic_or_simulated metadata"
            )
        if synth_flag or origins_has_synthetic:
            raise ModelNotAvailableError(
                "Synthetic or simulated models are prohibited in operational hybrid mode"
            )
        if elig_value in SHADOW_ONLY_ELIGIBILITY_VALUES or elig_value not in HYBRID_ELIGIBILITY_VALUES:
            raise ModelNotAvailableError(
                f"Shadow-only deployment_eligibility '{elig_value}' is prohibited in operational hybrid mode"
            )


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_business_hours_from_runtime(
    explicit: Optional[BusinessHoursConfig] = None,
) -> BusinessHoursConfig:
    if explicit is not None:
        return explicit

    try:
        from config.settings import config as runtime_config
    except Exception:
        runtime_config = None

    tz = os.getenv("WINDOWS_BUSINESS_HOURS_TZ") or (
        getattr(runtime_config, "windows_business_hours_tz", "Asia/Kolkata")
        if runtime_config is not None
        else "Asia/Kolkata"
    )
    raw_wd = os.getenv("WINDOWS_BUSINESS_HOURS_WORKDAYS")
    if raw_wd is not None and raw_wd.strip():
        workdays = tuple(int(p.strip()) for p in raw_wd.split(",") if p.strip())
    elif runtime_config is not None:
        workdays = tuple(getattr(runtime_config, "windows_business_hours_workdays", (0, 1, 2, 3, 4)))
    else:
        workdays = (0, 1, 2, 3, 4)

    raw_start = os.getenv("WINDOWS_BUSINESS_HOURS_START")
    start_hr = (
        int(raw_start)
        if raw_start is not None and raw_start.strip()
        else int(getattr(runtime_config, "windows_business_hours_start", 8) if runtime_config is not None else 8)
    )
    raw_end = os.getenv("WINDOWS_BUSINESS_HOURS_END")
    end_hr = (
        int(raw_end)
        if raw_end is not None and raw_end.strip()
        else int(getattr(runtime_config, "windows_business_hours_end", 18) if runtime_config is not None else 18)
    )
    return BusinessHoursConfig(
        iana_timezone=str(tz).strip(),
        workdays=workdays,
        work_start_hour=start_hr,
        work_end_hour=end_hr,
    )


def _resolve_ml_runtime_paths(
    ml_mode: Optional[str],
    model_path: Optional[str],
    manifest_path: Optional[str],
) -> Tuple[str, Optional[str], Optional[str]]:
    try:
        from config.settings import config as runtime_config
    except Exception:
        runtime_config = None

    eff_mode = (
        ml_mode
        if ml_mode is not None
        else os.getenv("WINDOWS_ML_MODE")
        or (getattr(runtime_config, "windows_ml_mode", "shadow") if runtime_config is not None else "shadow")
    )
    eff_mode = str(eff_mode).strip().lower()
    if eff_mode not in ("disabled", "shadow", "hybrid"):
        raise ValueError(f"WINDOWS_ML_MODE must be 'disabled', 'shadow', or 'hybrid', got '{eff_mode}'")

    eff_model = (
        model_path
        if model_path is not None
        else (os.getenv("WINDOWS_XGBOOST_MODEL_PATH", "").strip() or None)
        or (getattr(runtime_config, "windows_xgboost_model_path", None) if runtime_config is not None else None)
    )
    eff_manifest = (
        manifest_path
        if manifest_path is not None
        else (os.getenv("WINDOWS_XGBOOST_MANIFEST_PATH", "").strip() or None)
        or (getattr(runtime_config, "windows_xgboost_manifest_path", None) if runtime_config is not None else None)
    )
    return eff_mode, eff_model, eff_manifest


def _apply_calibration_scalar(raw_prob: float, calibration: Mapping[str, Any]) -> float:
    p = max(1e-6, min(1.0 - 1e-6, float(raw_prob)))
    if calibration.get("method") != "sigmoid":
        return float(raw_prob)
    coef = float(calibration["coef"])
    intercept = float(calibration["intercept"])
    logit = math.log(p / (1.0 - p))
    z = max(-60.0, min(60.0, coef * logit + intercept))
    return 1.0 / (1.0 + math.exp(-z))


def build_runtime_feature_vector(
    canon: CanonicalAuthEvent,
    features: ExtractedFeatures,
) -> Tuple[List[float], Dict[str, Any]]:
    """
    Build exact 17-element feature vector aligned to EXPECTED_MODEL_INPUT_COLUMNS
    from CanonicalAuthEvent + ExtractedFeatures, preserving NaN missingness.
    """
    win_event_id = 4624.0 if canon.event_type == "AUTHENTICATION_SUCCESS" else 4625.0
    is_auth_failure = 1.0 if canon.event_type == "AUTHENTICATION_FAILURE" else 0.0
    logon_type_val = float(canon.logon_type) if canon.logon_type is not None else float("nan")

    measurements = (
        features.f1_failed_logins_1m,
        features.f2_failed_logins_5m,
        features.f3_failed_logins_15m,
        features.f4_unique_users_per_ip_15m,
        features.f5_logon_type_entropy_15m,
        features.f6_hour_of_day,
        features.f7_is_off_hours,
    )
    values = [float(m.value) if m.is_available and m.value is not None else float("nan") for m in measurements]
    avail_flags = [1.0 if m.is_available else 0.0 for m in measurements]

    vector = values + avail_flags + [win_event_id, is_auth_failure, logon_type_val]
    availability = {
        f"f{idx + 1}_available": bool(m.is_available)
        for idx, m in enumerate(measurements)
    }
    return vector, availability


class XGBoostDetector:
    """
    Manifest-verified XGBoost anomaly detector for Windows Security 4624/4625 events.
    Fails closed when model/manifest/runtime dependencies are unavailable or invalid.
    """

    def __init__(
        self,
        logger: logging.Logger,
        model_path: Optional[str] = None,
        manifest_path: Optional[str] = None,
        ml_mode: Optional[str] = None,
        detector_version: Optional[str] = None,
        business_hours_config: Optional[BusinessHoursConfig] = None,
        clock: Optional[Clock] = None,
    ):
        self.logger = logger
        self.name = "xgboost_auth_anomaly"
        self.detector_name = "xgboost_auth_anomaly"
        self.detector_version = str(detector_version or "1.1.0")
        self.ml_mode, self._configured_model_path, self._configured_manifest_path = _resolve_ml_runtime_paths(
            ml_mode, model_path, manifest_path
        )
        self.business_hours_config = _resolve_business_hours_from_runtime(business_hours_config)
        self.feature_extractor = AuthenticationFeatureExtractor(
            clock=clock,
            business_hours_config=self.business_hours_config,
        )

        self.status: str = "model_unavailable"
        self.unavailable_reason: Optional[str] = None
        self.manifest: Optional[Dict[str, Any]] = None
        self.resolved_model_path: Optional[Path] = None
        self.resolved_manifest_path: Optional[Path] = None
        self.model_artifact_digest: Optional[str] = None
        self.rules_digest: Optional[str] = None
        self.thresholds: Optional[Dict[str, Any]] = None
        self.detector_config: Optional[Dict[str, Any]] = None
        self.calibration: Dict[str, Any] = {"method": "none", "coef": None, "intercept": None}
        self.detector_manifest: Optional[Dict[str, Any]] = None
        self.detector_revision: Optional[str] = None
        self._xgb_module: Any = None
        self.model = self._load_model()

    def _load_model(self):
        """
        Safely verify and load the XGBoost model and manifest.
        Returns an xgboost.Booster when verified, else None with explicit failure status.
        """
        if self.ml_mode == "disabled":
            self.status = "disabled"
            self.unavailable_reason = "ML detector explicitly disabled (WINDOWS_ML_MODE=disabled)"
            return None

        if not self._configured_manifest_path and not self._configured_model_path:
            self.status = "model_unavailable"
            self.unavailable_reason = "XGBoost model and manifest paths are not configured"
            return None

        try:
            manifest_file = (
                Path(self._configured_manifest_path)
                if self._configured_manifest_path
                else Path(self._configured_model_path).with_name("model_manifest.json")
            )
            if not manifest_file.is_file():
                raise ModelNotAvailableError(
                    f"Verified XGBoost model_manifest.json not found: {manifest_file}"
                )

            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            if not isinstance(manifest_data, dict):
                raise ModelNotAvailableError("model_manifest.json must be a JSON object")

            _validate_legacy_schema_and_columns(manifest_data)
            _validate_legacy_eligibility(manifest_data, self.ml_mode)

            # Verify BusinessHoursConfig parity between training manifest and endpoint runtime
            bh_meta = manifest_data.get("business_hours_config")
            if not isinstance(bh_meta, dict):
                raise ModelNotAvailableError("Manifest missing business_hours_config")
            manifest_bh = BusinessHoursConfig(
                iana_timezone=str(bh_meta["iana_timezone"]),
                workdays=tuple(int(d) for d in bh_meta["workdays"]),
                work_start_hour=int(bh_meta["work_start_hour"]),
                work_end_hour=int(bh_meta["work_end_hour"]),
            )
            if manifest_bh != self.business_hours_config:
                raise ModelNotAvailableError(
                    f"BusinessHoursConfig mismatch: manifest={manifest_bh} vs runtime={self.business_hours_config}"
                )

            expected_digest = str(manifest_data.get("model_artifact_digest") or "").strip().lower()
            if len(expected_digest) != 64:
                raise ModelNotAvailableError("Manifest missing valid 64-hex model_artifact_digest")

            model_rel = manifest_data.get("model_file")
            if self._configured_model_path:
                resolved_model = Path(self._configured_model_path)
            elif model_rel:
                resolved_model = (manifest_file.parent / str(model_rel)).resolve()
                if manifest_file.parent.resolve() not in resolved_model.parents:
                    raise ModelNotAvailableError("Manifest model_file escapes manifest directory")
            else:
                raise ModelNotAvailableError("Manifest missing model_file")

            if not resolved_model.is_file():
                raise ModelNotAvailableError(f"XGBoost model artifact missing: {resolved_model}")

            actual_digest = _compute_file_sha256(resolved_model)
            if actual_digest != expected_digest:
                raise ModelNotAvailableError(
                    f"Model artifact SHA-256 mismatch: expected {expected_digest}, got {actual_digest}"
                )

            thresholds = manifest_data.get("thresholds")
            if not isinstance(thresholds, dict) or "anomaly_threshold" not in thresholds:
                raise ModelNotAvailableError("Manifest missing thresholds.anomaly_threshold")
            raw_anom = thresholds["anomaly_threshold"]
            if isinstance(raw_anom, bool) or not isinstance(raw_anom, (int, float)):
                raise ModelNotAvailableError(f"Invalid anomaly_threshold in manifest: {raw_anom!r}")
            anom_thr = float(raw_anom)
            if not math.isfinite(anom_thr) or not (0.0 < anom_thr < 1.0):
                raise ModelNotAvailableError(f"Invalid anomaly_threshold in manifest: {anom_thr}")
            if "high_severity_threshold" in thresholds and thresholds["high_severity_threshold"] is not None:
                raw_high = thresholds["high_severity_threshold"]
                if isinstance(raw_high, bool) or not isinstance(raw_high, (int, float)):
                    raise ModelNotAvailableError(f"Invalid high_severity_threshold in manifest: {raw_high!r}")
                high_thr_chk = float(raw_high)
                if not math.isfinite(high_thr_chk) or not (anom_thr <= high_thr_chk <= 1.0):
                    raise ModelNotAvailableError(f"Invalid high_severity_threshold in manifest: {high_thr_chk}")

            try:
                import xgboost as xgb
            except ImportError as ie:
                raise ModelNotAvailableError(
                    f"xgboost runtime dependency is not installed: {ie}"
                ) from ie

            booster = xgb.Booster()
            booster.load_model(str(resolved_model))
            booster.set_param({"nthread": 1})

            self._xgb_module = xgb
            self.manifest = manifest_data
            self.resolved_manifest_path = manifest_file.resolve()
            self.resolved_model_path = resolved_model.resolve()
            self.model_artifact_digest = actual_digest
            self.detector_name = str(manifest_data.get("detector_name") or "xgboost_auth_anomaly")
            self.name = self.detector_name
            self.detector_version = str(manifest_data.get("detector_version") or self.detector_version)
            self.thresholds = dict(thresholds)
            self.detector_config = dict(manifest_data.get("detector_config") or {})
            self.calibration = dict(manifest_data.get("calibration") or {"method": "none", "coef": None, "intercept": None})
            self.rules_digest = str(manifest_data.get("rules_digest") or "")

            self.detector_manifest = build_detector_revision_manifest(
                detector_name=self.detector_name,
                detector_version=self.detector_version,
                rules_digest=self.rules_digest,
                thresholds=self.thresholds,
                detector_config=self.detector_config,
                model_artifact_digest=self.model_artifact_digest,
            )
            self.detector_revision = compute_detector_revision_hash(self.detector_manifest)
            if (
                manifest_data.get("detector_revision")
                and str(manifest_data["detector_revision"]) != self.detector_revision
            ):
                raise ModelNotAvailableError("Manifest detector_revision does not match verified metadata")

            self.status = "ready"
            self.unavailable_reason = None
            return booster
        except ModelNotAvailableError as e:
            self.status = "model_unavailable"
            self.unavailable_reason = str(e)
            self.logger.warning(f"XGBoost model unavailable (fail-closed to rule-only): {e}")
            return None
        except Exception as e:
            self.status = "model_unavailable"
            self.unavailable_reason = f"Failed to verify/load XGBoost model: {e}"
            self.logger.warning(f"XGBoost model unavailable (fail-closed to rule-only): {e}")
            return None

    def health_status(self) -> Dict[str, Any]:
        return {
            "detector_name": self.detector_name,
            "ml_mode": self.ml_mode,
            "status": self.status,
            "unavailable_reason": self.unavailable_reason,
            "model_artifact_digest": self.model_artifact_digest,
            "detector_revision": self.detector_revision,
        }

    def get_model_artifact_digest(self) -> Optional[str]:
        return self.model_artifact_digest

    def get_thresholds(self) -> Optional[Dict[str, Any]]:
        return dict(self.thresholds) if self.thresholds is not None else None

    def get_detector_config(self) -> Optional[Dict[str, Any]]:
        return dict(self.detector_config) if self.detector_config is not None else None

    def get_rules_digest(self) -> Optional[str]:
        return self.rules_digest

    def get_detector_manifest(self) -> Optional[Dict[str, Any]]:
        return dict(self.detector_manifest) if self.detector_manifest is not None else None

    def get_detector_revision(self) -> Optional[str]:
        return self.detector_revision

    def score_event(self, normalized_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Compute causal feature vector and calibrated probability for a Contract-v1
        authentication event. Raises ModelNotAvailableError if model is not loaded.
        Returns None for non-auth events.
        """
        if self.model is None:
            raise ModelNotAvailableError(
                self.unavailable_reason or "No verified XGBoost model is loaded."
            )

        canon = canonical_auth_from_contract_v1(normalized_event)
        if canon is None:
            return None

        features, can_predict = self.feature_extractor.process_event(canon)
        vector, availability = build_runtime_feature_vector(canon, features)
        if not can_predict:
            return {
                "event_id": canon.event_id,
                "timestamp": normalized_event.get("timestamp"),
                "windows_event_id": 4624 if canon.event_type == "AUTHENTICATION_SUCCESS" else 4625,
                "can_predict": False,
                "predicted_anomaly": False,
                "probability": None,
                "raw_probability": None,
                "anomaly_threshold": float(self.thresholds["anomaly_threshold"]),
                "high_severity_threshold": float(self.thresholds.get("high_severity_threshold", 0.85)),
                "feature_availability": availability,
                "model_artifact_digest": self.model_artifact_digest,
                "detector_revision": self.detector_revision,
                "ml_mode": self.ml_mode,
            }

        dmat = self._xgb_module.DMatrix([vector], missing=float("nan"))
        preds = self.model.predict(dmat)
        raw_prob = float(preds[0])
        prob = max(0.0, min(1.0, _apply_calibration_scalar(raw_prob, self.calibration)))
        anom_thr = float(self.thresholds["anomaly_threshold"])
        high_thr = float(self.thresholds.get("high_severity_threshold", max(0.85, anom_thr)))

        return {
            "event_id": canon.event_id,
            "timestamp": normalized_event.get("timestamp"),
            "windows_event_id": 4624 if canon.event_type == "AUTHENTICATION_SUCCESS" else 4625,
            "can_predict": True,
            "predicted_anomaly": prob >= anom_thr,
            "predicted_high_severity": prob >= high_thr,
            "probability": round(prob, 6),
            "raw_probability": round(raw_prob, 6),
            "anomaly_threshold": anom_thr,
            "high_severity_threshold": high_thr,
            "feature_vector": [None if math.isnan(v) else float(v) for v in vector],
            "feature_availability": availability,
            "model_artifact_digest": self.model_artifact_digest,
            "detector_revision": self.detector_revision,
            "ml_mode": self.ml_mode,
        }

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        """
        Evaluate a normalized event in active detection mode.
        Raises ModelNotAvailableError if no verified model is loaded.
        """
        scored = self.score_event(normalized_event)
        if not scored or not scored.get("can_predict") or not scored.get("predicted_anomaly"):
            return None

        prob = float(scored["probability"])
        high_thr = float(scored["high_severity_threshold"])
        severity = "high" if bool(scored.get("predicted_high_severity", prob >= high_thr)) else "medium"
        norm_evidence = normalized_event.get("evidence") or {}
        schema_version = norm_evidence.get("schema_version") or "1.0"

        return DetectionResult(
            detected=True,
            detection_type="windows_auth_anomaly",
            confidence=round(prob, 6),
            severity=severity,
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version=self.detector_version,
            rules_digest=self.rules_digest,
            thresholds=dict(self.thresholds) if self.thresholds else None,
            detector_config=dict(self.detector_config) if self.detector_config else None,
            model_artifact_digest=self.model_artifact_digest,
            detector_manifest=dict(self.detector_manifest) if self.detector_manifest else None,
            evidence={
                "probability": prob,
                "raw_probability": scored["raw_probability"],
                "anomaly_threshold": scored["anomaly_threshold"],
                "ml_mode": self.ml_mode,
                "schema_version": schema_version,
                "detector_version": self.detector_version,
                "detector_revision": self.detector_revision,
                "model_artifact_digest": self.model_artifact_digest,
                "model_artifact_source": "verified_local_manifest",
                "feature_availability": scored["feature_availability"],
                "can_predict": True,
            },
        )
