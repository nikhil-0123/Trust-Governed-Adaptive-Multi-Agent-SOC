"""
Phase 3D-5 & 3D-7: Native ML Model Registry, Cryptographic Integrity Verification,
Governed Promotion Workflow, and Drift Monitoring.

Lifecycle transitions:
    EXPERIMENTAL -> SHADOW -> REVIEW_REQUIRED -> QUALIFIED -> APPROVED
    (Any active state may also transition into REVIEW_REQUIRED on drift alert.)

Fail-closed guarantees:
- Refuses missing/corrupted artifacts (SHA-256 mismatch), path traversal,
  schema mismatches, ordered feature list mismatches, incompatible versions,
  and unapproved execution modes.
- Never silently auto-retrains or self-promotes on drift or LLM feedback.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import joblib
import numpy as np
import xgboost as xgb

from ml.auth_anomaly.models import apply_calibration

from .features import get_schema_spec
from .qualification import QualificationStatus


class ArtifactIntegrityError(ValueError):
    """Raised whenever a registered artifact fails verification or promotion gating."""


class LifecycleState(str, Enum):
    EXPERIMENTAL = "EXPERIMENTAL"
    SHADOW = "SHADOW"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    QUALIFIED = "QUALIFIED"
    APPROVED = "APPROVED"


ALLOWED_PROMOTION_TRANSITIONS: Dict[LifecycleState, Tuple[LifecycleState, ...]] = {
    LifecycleState.EXPERIMENTAL: (LifecycleState.SHADOW, LifecycleState.REVIEW_REQUIRED),
    LifecycleState.SHADOW: (LifecycleState.REVIEW_REQUIRED, LifecycleState.EXPERIMENTAL),
    LifecycleState.REVIEW_REQUIRED: (LifecycleState.QUALIFIED, LifecycleState.SHADOW, LifecycleState.EXPERIMENTAL),
    LifecycleState.QUALIFIED: (LifecycleState.APPROVED, LifecycleState.REVIEW_REQUIRED),
    LifecycleState.APPROVED: (LifecycleState.REVIEW_REQUIRED,),
}

REQUIRED_MANIFEST_KEYS = (
    "os",
    "detection_domain",
    "model_id",
    "model_type",
    "model_version",
    "feature_schema",
    "feature_columns",
    "dependency_versions",
    "random_seed",
    "evaluation_report",
    "threshold_policy",
    "validation_status",
    "artifact_hash",
    "model_file",
    "permitted_execution_mode",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _compute_manifest_hmac(manifest: Mapping[str, Any], secret_key: str) -> str:
    unsigned = {k: v for k, v in manifest.items() if k != "manifest_hmac"}
    payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def sign_manifest_hmac(manifest_path: Path, secret_key: str) -> str:
    """Attach a deterministic HMAC-SHA256 signature over the manifest JSON (excluding manifest_hmac)."""
    if not secret_key or not secret_key.strip():
        raise ArtifactIntegrityError("Cannot sign manifest with an empty HMAC secret")
    man_path = Path(manifest_path).resolve()
    manifest = json.loads(man_path.read_text(encoding="utf-8"))
    manifest["authenticity_boundary"] = "hmac_sha256_manifest_verified_locally"
    sig = _compute_manifest_hmac(manifest, secret_key.strip())
    manifest["manifest_hmac"] = sig
    _atomic_write_json(man_path, manifest)
    return sig


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


@dataclass
class VerifiedLoadedModel:
    """In-memory handle returned only after full manifest, SHA-256, and schema checks pass."""

    model_id: str
    model_version: str
    os_name: str
    model_type: str
    feature_schema: str
    feature_columns: Tuple[str, ...]
    lifecycle_state: LifecycleState
    validation_status: str
    threshold_id: str
    threshold_value: float
    calibration: Dict[str, Any]
    artifact_hash: str
    backend_obj: Any
    manifest: Dict[str, Any]

    def score_feature_dict(
        self,
        feature_dict: Mapping[str, Optional[float]],
        require_all_context: bool = True,
    ) -> Tuple[float, bool, List[str], Dict[str, float]]:
        """
        Score one ordered feature dict matching self.feature_columns.
        Returns (score, predicted_anomaly, missing_features, feature_contributions).
        """
        vals: List[float] = []
        missing: List[str] = []
        for col in self.feature_columns:
            if col not in feature_dict:
                raise ArtifactIntegrityError(f"Feature '{col}' missing from runtime vector")
            raw = feature_dict[col]
            if raw is None or (isinstance(raw, float) and math.isnan(raw)):
                vals.append(float("nan"))
                missing.append(col)
            else:
                fval = float(raw)
                if math.isinf(fval):
                    raise ArtifactIntegrityError(f"Non-finite infinite feature '{col}'")
                vals.append(fval)

        if require_all_context and not self.feature_columns:
            raise ArtifactIntegrityError("Empty model feature_columns")

        X = np.asarray([vals], dtype=np.float32)
        contributions: Dict[str, float] = {}

        if self.model_type == "xgboost":
            dmat = xgb.DMatrix(X, missing=float("nan"))
            raw_prob = float(self.backend_obj.predict(dmat)[0])
            score = float(apply_calibration(np.asarray([raw_prob]), self.calibration)[0])
            # Extract per-feature pred_contribs when supported by XGBoost tree booster
            try:
                contribs = self.backend_obj.predict(dmat, pred_contribs=True)[0]
                ranked = sorted(
                    zip(self.feature_columns, contribs[:-1]),
                    key=lambda item: abs(float(item[1])),
                    reverse=True,
                )[:5]
                contributions = {k: round(float(v), 6) for k, v in ranked}
            except Exception:
                contributions = {}
        elif self.model_type == "isolation_forest":
            pipe = self.backend_obj["pipeline"]
            X_scaled = pipe[:-1].transform(X)
            score = float(-pipe[-1].decision_function(X_scaled)[0])
            # Approximate z-magnitude top contributors from standardized inputs
            z_vals = X_scaled[0]
            ranked = sorted(
                zip(self.feature_columns, z_vals),
                key=lambda item: abs(float(item[1])),
                reverse=True,
            )[:5]
            contributions = {k: round(float(v), 6) for k, v in ranked}
        else:
            raise ArtifactIntegrityError(f"Unsupported model_type '{self.model_type}'")

        predicted = score >= self.threshold_value
        return round(score, 6), bool(predicted), missing, contributions


class NativeModelRegistry:
    """Trusted file-backed native ML model registry enforcing cryptographic integrity & promotion gates."""

    def __init__(self, registry_dir: Path):
        self.registry_dir = Path(registry_dir)
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.registry_dir / "registry.json"
        self.audit_path = self.registry_dir / "promotion_audit.jsonl"

    def _load_index(self) -> Dict[str, Any]:
        if not self.index_path.is_file():
            return {"registry_version": "1.0", "models": {}}
        return json.loads(self.index_path.read_text(encoding="utf-8"))

    def _save_index(self, idx: Dict[str, Any]) -> None:
        _atomic_write_json(self.index_path, idx)

    def _append_audit(self, entry: Mapping[str, Any]) -> None:
        with open(self.audit_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

    @staticmethod
    def validate_manifest_dict(
        manifest: Mapping[str, Any],
        manifest_dir: Path,
        expected_os: Optional[str] = None,
        min_execution_mode: str = "shadow",
    ) -> Tuple[Path, LifecycleState]:
        for key in REQUIRED_MANIFEST_KEYS:
            if key not in manifest or manifest[key] in (None, ""):
                raise ArtifactIntegrityError(f"Manifest missing required metadata field '{key}'")

        os_name = str(manifest["os"]).strip().lower()
        if expected_os and os_name != expected_os.strip().lower():
            raise ArtifactIntegrityError(f"OS mismatch: expected '{expected_os}', got '{os_name}'")

        expected_schema, expected_cols = get_schema_spec(os_name)
        if str(manifest["feature_schema"]) != expected_schema:
            raise ArtifactIntegrityError(
                f"Feature schema mismatch: expected '{expected_schema}', got '{manifest['feature_schema']}'"
            )
        if tuple(manifest["feature_columns"]) != expected_cols:
            raise ArtifactIntegrityError("Manifest feature_columns mismatch or wrong ordering")

        version = str(manifest["model_version"]).strip()
        if not version or "." not in version:
            raise ArtifactIntegrityError(f"Incompatible or malformed model_version '{version}'")

        state = LifecycleState(str(manifest.get("lifecycle_state") or "EXPERIMENTAL"))
        permitted = str(manifest["permitted_execution_mode"]).strip().lower()
        if permitted == "disabled":
            raise ArtifactIntegrityError(
                f"Model execution is disabled (validation_status={manifest.get('validation_status')})"
            )
        if min_execution_mode == "production" and state != LifecycleState.APPROVED:
            raise ArtifactIntegrityError(
                f"Production execution requires lifecycle_state=APPROVED, found '{state.value}'"
            )
        if min_execution_mode == "production" and manifest.get("validation_status") != QualificationStatus.QUALIFIED.value:
            raise ArtifactIntegrityError("Production execution requires validation_status=QUALIFIED")

        model_path = (manifest_dir / str(manifest["model_file"])).resolve()
        if manifest_dir.resolve() not in model_path.parents:
            raise ArtifactIntegrityError("Artifact path escapes manifest directory")
        if not model_path.is_file():
            raise ArtifactIntegrityError(f"Registered model artifact missing: {model_path}")

        actual_sha = _sha256_file(model_path)
        expected_sha = str(manifest["artifact_hash"]).strip().lower()
        if actual_sha != expected_sha:
            raise ArtifactIntegrityError(
                f"Artifact SHA-256 mismatch for {model_path.name}: expected {expected_sha}, got {actual_sha}"
            )

        hmac_key = os.environ.get("SOC_ML_REGISTRY_HMAC_KEY", "").strip()
        if hmac_key:
            provided_sig = str(manifest.get("manifest_hmac") or "").strip().lower()
            expected_sig = _compute_manifest_hmac(manifest, hmac_key).lower()
            if not provided_sig or not hmac.compare_digest(provided_sig, expected_sig):
                raise ArtifactIntegrityError("Manifest HMAC-SHA256 verification failed")
        return model_path, state

    def register_model(self, manifest_path: Path, initial_state: Optional[LifecycleState] = None) -> Dict[str, Any]:
        """Verify and register an exported model bundle inside the registry index."""
        man_path = Path(manifest_path).resolve()
        manifest = json.loads(man_path.read_text(encoding="utf-8"))
        # Allow registering EXPERIMENTAL/SHADOW bundles, still strictly checking file SHA-256 & schema
        for key in REQUIRED_MANIFEST_KEYS:
            if key not in manifest or manifest[key] in (None, ""):
                raise ArtifactIntegrityError(f"Manifest missing required metadata field '{key}'")

        os_name = str(manifest["os"]).strip().lower()
        exp_schema, exp_cols = get_schema_spec(os_name)
        if str(manifest["feature_schema"]) != exp_schema or tuple(manifest["feature_columns"]) != exp_cols:
            raise ArtifactIntegrityError("Schema or ordered feature columns mismatch during registration")

        art_path = (man_path.parent / str(manifest["model_file"])).resolve()
        if man_path.parent.resolve() not in art_path.parents or not art_path.is_file():
            raise ArtifactIntegrityError("Artifact file missing or invalid path during registration")
        if _sha256_file(art_path) != str(manifest["artifact_hash"]).strip().lower():
            raise ArtifactIntegrityError("Artifact SHA-256 mismatch during registration")

        state = initial_state or LifecycleState(str(manifest.get("lifecycle_state") or "EXPERIMENTAL"))
        key = f"{manifest['model_id']}@{manifest['model_version']}"
        entry = {
            "key": key,
            "model_id": manifest["model_id"],
            "model_version": manifest["model_version"],
            "os": os_name,
            "model_type": manifest["model_type"],
            "feature_schema": manifest["feature_schema"],
            "validation_status": manifest["validation_status"],
            "lifecycle_state": state.value,
            "permitted_execution_mode": manifest["permitted_execution_mode"],
            "artifact_hash": manifest["artifact_hash"],
            "manifest_path": str(man_path),
            "registered_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        idx = self._load_index()
        idx["models"][key] = entry
        self._save_index(idx)
        self._append_audit(
            {
                "action": "REGISTER",
                "key": key,
                "to_state": state.value,
                "validation_status": manifest["validation_status"],
                "artifact_hash": manifest["artifact_hash"],
                "timestamp_utc": entry["registered_at_utc"],
            }
        )
        return entry

    def promote_model(
        self,
        model_id: str,
        model_version: str,
        target_state: LifecycleState,
        approved_by: str,
        reason: str,
        evidence_ref: str,
    ) -> Dict[str, Any]:
        """Enforce governed lifecycle promotion with qualification and owner-approval gates."""
        if not approved_by or not approved_by.strip():
            raise ArtifactIntegrityError("Promotion requires explicit approved_by owner/reviewer")
        if not reason or not reason.strip():
            raise ArtifactIntegrityError("Promotion requires explicit audit reason")

        idx = self._load_index()
        key = f"{model_id}@{model_version}"
        if key not in idx["models"]:
            raise ArtifactIntegrityError(f"Unregistered model '{key}'")

        rec = idx["models"][key]
        current = LifecycleState(rec["lifecycle_state"])
        if target_state not in ALLOWED_PROMOTION_TRANSITIONS.get(current, ()):
            raise ArtifactIntegrityError(
                f"Disallowed lifecycle transition {current.value} -> {target_state.value}"
            )

        man_path = Path(rec["manifest_path"])
        manifest = json.loads(man_path.read_text(encoding="utf-8"))

        if target_state in (LifecycleState.QUALIFIED, LifecycleState.APPROVED):
            if rec.get("validation_status") != QualificationStatus.QUALIFIED.value:
                raise ArtifactIntegrityError(
                    f"Cannot promote NOT_QUALIFIED model '{key}' to {target_state.value}"
                )
            if bool(manifest.get("contains_synthetic_or_simulated")):
                raise ArtifactIntegrityError(
                    f"Refusing to promote synthetic or fixture-trained model '{key}' to {target_state.value}"
                )
        if target_state == LifecycleState.APPROVED and not evidence_ref.strip():
            raise ArtifactIntegrityError("APPROVED promotion requires non-empty evidence_ref")

        manifest["lifecycle_state"] = target_state.value
        if target_state == LifecycleState.SHADOW:
            manifest["permitted_execution_mode"] = "shadow"
        elif target_state == LifecycleState.APPROVED:
            manifest["permitted_execution_mode"] = "production"
        elif target_state == LifecycleState.REVIEW_REQUIRED:
            manifest["permitted_execution_mode"] = "shadow"
        _atomic_write_json(man_path, manifest)

        rec["lifecycle_state"] = target_state.value
        rec["permitted_execution_mode"] = manifest["permitted_execution_mode"]
        self._save_index(idx)
        self._append_audit(
            {
                "action": "TRANSITION",
                "key": key,
                "from_state": current.value,
                "to_state": target_state.value,
                "approved_by": approved_by.strip(),
                "reason": reason.strip(),
                "evidence_ref": evidence_ref.strip(),
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
        )
        return dict(rec)

    def load_verified_model(
        self,
        manifest_path: Path,
        expected_os: Optional[str] = None,
        min_execution_mode: str = "shadow",
    ) -> VerifiedLoadedModel:
        """
        Verify manifest + SHA-256 + schema + lifecycle state, and ONLY then load the model.
        """
        man_path = Path(manifest_path).resolve()
        if not man_path.is_file():
            raise ArtifactIntegrityError(f"Manifest not found: {man_path}")
        manifest = json.loads(man_path.read_text(encoding="utf-8"))
        model_path, state = self.validate_manifest_dict(
            manifest,
            man_path.parent,
            expected_os=expected_os,
            min_execution_mode=min_execution_mode,
        )

        model_type = str(manifest["model_type"]).strip().lower()
        if model_type == "xgboost":
            booster = xgb.Booster()
            booster.load_model(str(model_path))
            booster.set_param({"nthread": 1})
            backend_obj = booster
        elif model_type == "isolation_forest":
            # Loaded strictly AFTER SHA-256 verification and path-containment check inside trusted dir
            payload = joblib.load(str(model_path))
            if (
                not isinstance(payload, dict)
                or payload.get("feature_schema") != manifest["feature_schema"]
                or tuple(payload.get("feature_columns") or ()) != tuple(manifest["feature_columns"])
            ):
                raise ArtifactIntegrityError("IsolationForest inner bundle metadata mismatch")
            backend_obj = payload
        else:
            raise ArtifactIntegrityError(f"Unsupported model_type '{model_type}'")

        thr_pol = manifest["threshold_policy"]
        return VerifiedLoadedModel(
            model_id=str(manifest["model_id"]),
            model_version=str(manifest["model_version"]),
            os_name=str(manifest["os"]).strip().lower(),
            model_type=model_type,
            feature_schema=str(manifest["feature_schema"]),
            feature_columns=tuple(manifest["feature_columns"]),
            lifecycle_state=state,
            validation_status=str(manifest["validation_status"]),
            threshold_id=str(thr_pol["threshold_id"]),
            threshold_value=float(thr_pol["threshold_value"]),
            calibration=dict(manifest.get("calibration") or {"method": "none"}),
            artifact_hash=str(manifest["artifact_hash"]),
            backend_obj=backend_obj,
            manifest=manifest,
        )


def evaluate_drift_and_review_gate(
    shadow_scores: Sequence[Mapping[str, Any]],
    baseline_mean_score: float = 0.25,
    baseline_missing_rate: float = 0.2,
    max_score_shift: float = 0.25,
    max_missing_shift: float = 0.25,
    max_disagreement_rate: float = 0.35,
) -> Dict[str, Any]:
    """
    WP 3D-7: Compute monitoring & drift summary against deterministic rules without
    modifying incident risk or triggering automatic unapproved retraining.
    """
    if not shadow_scores:
        return {
            "count": 0,
            "alert_count": 0,
            "alert_rate": 0.0,
            "disagreement_rate": 0.0,
            "mean_score": None,
            "missing_rate": None,
            "drift_status": "NO_DATA",
            "review_triggered": False,
        }

    scores = [float(r["model_score"]) for r in shadow_scores if r.get("model_score") is not None]
    preds = [bool(r.get("predicted_anomaly")) for r in shadow_scores]
    rules = [bool(r.get("rule_triggered")) for r in shadow_scores]
    disagree = sum(1 for p, ru in zip(preds, rules) if p != ru)
    disagree_rate = disagree / len(shadow_scores)
    alert_count = sum(1 for p in preds if p)
    mean_score = float(np.mean(scores)) if scores else 0.0

    miss_rates = [
        float(r.get("missing_feature_ratio", 0.0))
        for r in shadow_scores
        if r.get("missing_feature_ratio") is not None
    ]
    avg_miss = float(np.mean(miss_rates)) if miss_rates else 0.0
    score_shift = abs(mean_score - baseline_mean_score)
    miss_shift = abs(avg_miss - baseline_missing_rate)

    triggers: List[str] = []
    if score_shift > max_score_shift:
        triggers.append(f"mean_score_shift_{round(score_shift, 4)}")
    if miss_shift > max_missing_shift:
        triggers.append(f"missingness_shift_{round(miss_shift, 4)}")
    if disagree_rate > max_disagreement_rate:
        triggers.append(f"rule_disagreement_rate_{round(disagree_rate, 4)}")

    review_triggered = bool(triggers)
    return {
        "count": len(shadow_scores),
        "alert_count": alert_count,
        "alert_rate": round(alert_count / len(shadow_scores), 6),
        "disagreement_rate": round(disagree_rate, 6),
        "mean_score": round(mean_score, 6),
        "p95_score": round(float(np.percentile(scores, 95)), 6) if scores else None,
        "missing_rate": round(avg_miss, 6),
        "mean_score_shift": round(score_shift, 6),
        "missing_shift": round(miss_shift, 6),
        "drift_status": "REVIEW_REQUIRED" if review_triggered else "OK",
        "review_triggered": review_triggered,
        "trigger_reasons": triggers,
        "auto_retraining_allowed": False,
    }
