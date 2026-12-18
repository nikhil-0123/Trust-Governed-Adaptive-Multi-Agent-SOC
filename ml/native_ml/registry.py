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

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import threading
import uuid
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import joblib
import numpy as np
import xgboost as xgb

from ml.auth_anomaly.models import apply_calibration

from .features import get_extractor_revision, get_schema_spec
from .qualification import QualificationStatus


class ArtifactIntegrityError(ValueError):
    """Raised whenever a registered artifact fails verification or promotion gating."""


class LifecycleState(str, Enum):
    EXPERIMENTAL = "EXPERIMENTAL"
    SHADOW = "SHADOW"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    QUALIFIED = "QUALIFIED"
    APPROVED = "APPROVED"
    RETIRED = "RETIRED"


ALLOWED_PROMOTION_TRANSITIONS: Dict[LifecycleState, Tuple[LifecycleState, ...]] = {
    LifecycleState.EXPERIMENTAL: (LifecycleState.SHADOW, LifecycleState.REVIEW_REQUIRED, LifecycleState.RETIRED),
    LifecycleState.SHADOW: (LifecycleState.REVIEW_REQUIRED, LifecycleState.EXPERIMENTAL, LifecycleState.RETIRED),
    LifecycleState.REVIEW_REQUIRED: (
        LifecycleState.QUALIFIED,
        LifecycleState.SHADOW,
        LifecycleState.EXPERIMENTAL,
        LifecycleState.RETIRED,
    ),
    LifecycleState.QUALIFIED: (LifecycleState.APPROVED, LifecycleState.REVIEW_REQUIRED, LifecycleState.RETIRED),
    LifecycleState.APPROVED: (LifecycleState.REVIEW_REQUIRED, LifecycleState.RETIRED),
    LifecycleState.RETIRED: (),
}

_REGISTRY_LOCKS_GUARD = threading.Lock()
_REGISTRY_LOCKS: Dict[str, threading.RLock] = {}


def _get_registry_lock(registry_dir: Path) -> threading.RLock:
    key = str(Path(registry_dir).resolve())
    with _REGISTRY_LOCKS_GUARD:
        lock = _REGISTRY_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _REGISTRY_LOCKS[key] = lock
        return lock


@contextmanager
def _cross_process_file_lock(lock_path: Path):
    """OS-level exclusive file lock for cross-process registry writer safety."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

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


ALLOWED_THRESHOLD_COMPARISONS = (">=", ">")
ALLOWED_CALIBRATION_STATUSES = ("CALIBRATED", "CALIBRATED_STRICT_GT", "TIE_SATURATED_REVIEW_REQUIRED")
EXECUTABLE_CALIBRATION_STATUSES = ("CALIBRATED", "CALIBRATED_STRICT_GT")
DEFAULT_MAX_LEGACY_VAL_ALERT_RATE = 0.03


def _validate_threshold_and_calibration(
    manifest: Mapping[str, Any],
) -> Tuple[float, str, Optional[str]]:
    """
    Validate finite threshold_value, comparison operator, and calibration status consistency.
    Preserves legacy pre-W1-A manifests lacking threshold_comparison/threshold_calibration_status
    by defaulting comparison to '>=' while rejecting invalid, null, or non-finite metadata.
    """
    thr_pol = manifest.get("threshold_policy")
    if not isinstance(thr_pol, Mapping):
        raise ArtifactIntegrityError("Manifest threshold_policy must be a JSON object")
    if not thr_pol.get("threshold_id"):
        raise ArtifactIntegrityError("Manifest threshold_policy missing threshold_id")

    if "threshold_value" not in thr_pol:
        raise ArtifactIntegrityError("Manifest threshold_policy missing threshold_value")
    raw_thr = thr_pol["threshold_value"]
    if raw_thr is None or isinstance(raw_thr, (bool, str)) or not isinstance(raw_thr, (int, float)):
        raise ArtifactIntegrityError(f"Invalid non-numeric threshold_value: {raw_thr!r}")
    thr_val = float(raw_thr)
    if not math.isfinite(thr_val):
        raise ArtifactIntegrityError(f"Non-finite threshold_value: {raw_thr!r}")

    eval_rep = manifest.get("evaluation_report")
    eval_comp_present = isinstance(eval_rep, Mapping) and ("threshold_comparison" in eval_rep)
    pol_comp_present = "threshold_comparison" in thr_pol

    if pol_comp_present:
        comp = thr_pol.get("threshold_comparison")
        if not isinstance(comp, str) or comp not in ALLOWED_THRESHOLD_COMPARISONS:
            raise ArtifactIntegrityError(f"Unsupported threshold_comparison in threshold_policy: {comp!r}")
    elif eval_comp_present:
        comp = eval_rep.get("threshold_comparison")
        if not isinstance(comp, str) or comp not in ALLOWED_THRESHOLD_COMPARISONS:
            raise ArtifactIntegrityError(f"Unsupported threshold_comparison in evaluation_report: {comp!r}")
    else:
        comp = ">="

    if pol_comp_present and eval_comp_present:
        eval_comp = eval_rep.get("threshold_comparison")
        if eval_comp != comp:
            raise ArtifactIntegrityError(
                f"Mismatched threshold_comparison: policy={comp!r} vs evaluation_report={eval_comp!r}"
            )

    cal_status: Optional[str] = None
    if "threshold_calibration_status" in thr_pol:
        cal_status = thr_pol.get("threshold_calibration_status")  # type: ignore[assignment]
        if not isinstance(cal_status, str) or cal_status not in ALLOWED_CALIBRATION_STATUSES:
            raise ArtifactIntegrityError(
                f"Unsupported threshold_calibration_status in threshold_policy: {cal_status!r}"
            )
    elif "threshold_calibration_status" in manifest:
        cal_status = manifest.get("threshold_calibration_status")  # type: ignore[assignment]
        if not isinstance(cal_status, str) or cal_status not in ALLOWED_CALIBRATION_STATUSES:
            raise ArtifactIntegrityError(
                f"Unsupported threshold_calibration_status in manifest: {cal_status!r}"
            )

    eval_cal_status = eval_rep.get("threshold_calibration_status") if isinstance(eval_rep, Mapping) else None
    cal_diag = eval_rep.get("calibration_diagnostics") if isinstance(eval_rep, Mapping) else None
    if isinstance(eval_rep, Mapping) and "threshold_calibration_status" in eval_rep:
        if not isinstance(eval_cal_status, str) or eval_cal_status not in ALLOWED_CALIBRATION_STATUSES:
            raise ArtifactIntegrityError(
                f"Unsupported threshold_calibration_status in evaluation_report: {eval_cal_status!r}"
            )
        if cal_status is None:
            cal_status = eval_cal_status
        elif eval_cal_status != cal_status:
            raise ArtifactIntegrityError(
                f"Mismatched threshold_calibration_status: {cal_status!r} vs evaluation_report={eval_cal_status!r}"
            )

    if isinstance(cal_diag, Mapping):
        diag_status = cal_diag.get("threshold_calibration_status")
        if diag_status is not None:
            if not isinstance(diag_status, str) or diag_status not in ALLOWED_CALIBRATION_STATUSES:
                raise ArtifactIntegrityError(
                    f"Unsupported threshold_calibration_status in calibration_diagnostics: {diag_status!r}"
                )
            if cal_status is None:
                cal_status = diag_status
            elif diag_status != cal_status:
                raise ArtifactIntegrityError(
                    f"Mismatched threshold_calibration_status in calibration_diagnostics: {diag_status!r} vs {cal_status!r}"
                )
        if cal_diag.get("calibration_qualified") is False and (cal_status is None or cal_status in EXECUTABLE_CALIBRATION_STATUSES):
            raise ArtifactIntegrityError(
                "Manifest calibration_diagnostics indicates failed calibration (calibration_qualified=false)"
            )

    if cal_status and "threshold_calibration_status" in manifest and "threshold_calibration_status" in thr_pol:
        if manifest["threshold_calibration_status"] != thr_pol["threshold_calibration_status"]:
            raise ArtifactIntegrityError(
                "Mismatched threshold_calibration_status between manifest and threshold_policy"
            )

    return thr_val, comp, cal_status


def _check_iforest_validation_evidence_for_execution(
    manifest: Mapping[str, Any],
    cal_status: Optional[str],
) -> Optional[str]:
    """
    Fail-closed validation check for IsolationForest manifests before entering any executable
    mode (SHADOW/QUALIFIED/APPROVED). Preserves legitimate low-FPR legacy manifests when
    finite val_distribution evidence proves <= 3% validation alert rate.
    """
    if str(manifest.get("model_type") or "").strip().lower() != "isolation_forest":
        return None
    if cal_status is not None and cal_status not in EXECUTABLE_CALIBRATION_STATUSES:
        return f"calibration status is '{cal_status}'"

    eval_rep = manifest.get("evaluation_report")
    if not isinstance(eval_rep, Mapping):
        return "missing evaluation_report validation evidence"
    val_dist = eval_rep.get("val_distribution")
    if not isinstance(val_dist, Mapping):
        return "missing evaluation_report.val_distribution validation evidence"

    raw_count = val_dist.get("count")
    if raw_count is None or isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count <= 0:
        return f"missing or invalid validation sample count: {raw_count!r}"

    raw_rate = val_dist.get("alert_rate")
    if raw_rate is None or isinstance(raw_rate, bool) or not isinstance(raw_rate, (int, float)):
        return f"missing or invalid validation alert_rate: {raw_rate!r}"
    val_rate = float(raw_rate)
    if not math.isfinite(val_rate) or not (0.0 <= val_rate <= 1.0):
        return f"non-finite or out-of-range validation alert_rate: {raw_rate!r}"

    raw_alerts = val_dist.get("alert_count")
    if raw_alerts is not None:
        if isinstance(raw_alerts, bool) or not isinstance(raw_alerts, int) or raw_alerts < 0 or raw_alerts > raw_count:
            return f"invalid validation alert_count: {raw_alerts!r}"
        computed_rate = float(raw_alerts) / float(raw_count)
        if abs(computed_rate - val_rate) > 1e-4:
            return f"inconsistent validation alert_count/count ({computed_rate:.6f}) vs alert_rate ({val_rate:.6f})"
        effective_rate = max(val_rate, computed_rate)
    else:
        effective_rate = val_rate

    if cal_status in EXECUTABLE_CALIBRATION_STATUSES:
        thr_pol = manifest.get("threshold_policy") or {}
        budget = thr_pol.get("max_acceptable_val_alert_rate")
        if budget is None or isinstance(budget, bool) or not isinstance(budget, (int, float)) or not math.isfinite(float(budget)):
            max_allowed = DEFAULT_MAX_LEGACY_VAL_ALERT_RATE
        else:
            max_allowed = float(budget)
    else:
        # Legacy manifest without explicit W1-A calibration status: never trust unverified custom budget overrides
        max_allowed = DEFAULT_MAX_LEGACY_VAL_ALERT_RATE

    if effective_rate > max_allowed + 1e-12:
        return f"validation alert rate {effective_rate:.4f} exceeds calibration budget {max_allowed:.4f}"
    return None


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
    threshold_comparison: str = ">="
    feature_extractor_revision: Optional[str] = None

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

        if not math.isfinite(score):
            raise ArtifactIntegrityError(f"Model emitted non-finite score '{score}'")
        if self.threshold_comparison not in ALLOWED_THRESHOLD_COMPARISONS:
            raise ArtifactIntegrityError(f"Unsupported threshold_comparison '{self.threshold_comparison}'")
        if not math.isfinite(float(self.threshold_value)):
            raise ArtifactIntegrityError(f"Non-finite threshold_value '{self.threshold_value}'")
        if self.threshold_comparison == ">":
            predicted = score > self.threshold_value
        else:
            predicted = score >= self.threshold_value
        return float(score), bool(predicted), missing, contributions


class NativeModelRegistry:
    """Trusted file-backed native ML model registry enforcing cryptographic integrity & promotion gates."""

    def __init__(self, registry_dir: Path):
        self.registry_dir = Path(registry_dir)
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.registry_dir / "registry.json"
        self.audit_path = self.registry_dir / "promotion_audit.jsonl"
        self.pending_tx_path = self.registry_dir / "registry_pending_tx.json"
        self.lock_file_path = self.registry_dir / "registry.lock"
        self._lock = _get_registry_lock(self.registry_dir)
        self._tx_depth = 0

    @contextmanager
    def _tx_guard(self):
        with self._lock:
            if self._tx_depth > 0:
                self._tx_depth += 1
                try:
                    yield
                finally:
                    self._tx_depth -= 1
            else:
                with _cross_process_file_lock(self.lock_file_path):
                    self._tx_depth += 1
                    try:
                        yield
                    finally:
                        self._tx_depth -= 1

    def _recover_pending_tx_locked(self) -> None:
        if not self.pending_tx_path.is_file():
            return
        tx = json.loads(self.pending_tx_path.read_text(encoding="utf-8"))
        op_id = str(tx.get("operation_id") or "")
        idx = (
            json.loads(self.index_path.read_text(encoding="utf-8"))
            if self.index_path.is_file()
            else {"registry_version": "1.1", "models": {}, "active_models": {}, "used_operation_ids": [], "issued_comparisons": {}}
        )
        used_ops = set(idx.get("used_operation_ids") or [])
        if op_id and op_id in used_ops:
            # Index already committed; ensure audit entry is present then clear pending tx
            audit_entry = tx.get("audit_entry")
            if isinstance(audit_entry, Mapping):
                existing_ops = set()
                if self.audit_path.is_file():
                    for ln in self.audit_path.read_text(encoding="utf-8").splitlines():
                        if ln.strip():
                            try:
                                existing_ops.add(json.loads(ln).get("operation_id"))
                            except Exception:
                                pass
                if op_id not in existing_ops:
                    self._append_audit(audit_entry)
        else:
            # Index was NOT committed; restore previous manifest state and record recovery
            man_path_str = tx.get("manifest_path")
            prev_manifest = tx.get("prev_manifest")
            if man_path_str and isinstance(prev_manifest, Mapping):
                _atomic_write_json(Path(man_path_str), prev_manifest)
            self._append_audit(
                {
                    "operation_id": f"recover-{op_id or uuid.uuid4()}",
                    "recovered_tx_id": op_id,
                    "action": "INTERRUPTED_TX_ROLLED_BACK",
                    "key": tx.get("key"),
                    "outcome": "RECOVERED_FAIL_CLOSED",
                    "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                }
            )
        try:
            self.pending_tx_path.unlink()
        except FileNotFoundError:
            pass

    def _load_index(self) -> Dict[str, Any]:
        self._recover_pending_tx_locked()
        if not self.index_path.is_file():
            return {
                "registry_version": "1.1",
                "models": {},
                "active_models": {},
                "used_operation_ids": [],
                "issued_comparisons": {},
            }
        data = json.loads(self.index_path.read_text(encoding="utf-8"))
        data.setdefault("models", {})
        data.setdefault("active_models", {})
        data.setdefault("used_operation_ids", [])
        data.setdefault("issued_comparisons", {})
        return data

    def list_models(self) -> Dict[str, Any]:
        with self._tx_guard():
            return self._load_index()

    def get_audit_history(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._tx_guard():
            if not self.audit_path.is_file():
                return []
            lines = [ln for ln in self.audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            out: List[Dict[str, Any]] = []
            for ln in lines[-max(1, min(int(limit), 1000)):]:
                try:
                    out.append(json.loads(ln))
                except Exception:
                    continue
            return out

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
        if "feature_extractor_revision" in manifest and manifest["feature_extractor_revision"] is not None:
            ext_rev = manifest["feature_extractor_revision"]
            if not isinstance(ext_rev, str) or len(ext_rev.strip()) != 64 or not all(
                ch in "0123456789abcdefABCDEF" for ch in ext_rev.strip()
            ):
                raise ArtifactIntegrityError(
                    f"Malformed feature_extractor_revision in manifest: {ext_rev!r}"
                )

        version = str(manifest["model_version"]).strip()
        if not version or "." not in version:
            raise ArtifactIntegrityError(f"Incompatible or malformed model_version '{version}'")

        state = LifecycleState(str(manifest.get("lifecycle_state") or "EXPERIMENTAL"))
        permitted = str(manifest["permitted_execution_mode"]).strip().lower()
        _, _, cal_status = _validate_threshold_and_calibration(manifest)
        if cal_status is not None and cal_status not in EXECUTABLE_CALIBRATION_STATUSES:
            raise ArtifactIntegrityError(
                f"Model execution blocked: calibration status is '{cal_status}'"
            )
        if permitted == "disabled":
            raise ArtifactIntegrityError(
                f"Model execution is disabled (validation_status={manifest.get('validation_status')})"
            )
        val_err = _check_iforest_validation_evidence_for_execution(manifest, cal_status)
        if val_err is not None:
            raise ArtifactIntegrityError(
                f"IsolationForest blocked from runtime execution: {val_err}"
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

        _, _, cal_status = _validate_threshold_and_calibration(manifest)
        state = initial_state or LifecycleState(str(manifest.get("lifecycle_state") or "EXPERIMENTAL"))
        permitted = str(manifest.get("permitted_execution_mode") or "disabled").strip().lower()
        if cal_status is not None and cal_status not in EXECUTABLE_CALIBRATION_STATUSES:
            if state != LifecycleState.EXPERIMENTAL or permitted != "disabled":
                raise ArtifactIntegrityError(
                    f"Cannot register model with calibration status '{cal_status}' in state '{state.value}' / mode '{permitted}'"
                )
        val_err = _check_iforest_validation_evidence_for_execution(manifest, cal_status)
        if val_err is not None and (state != LifecycleState.EXPERIMENTAL or permitted != "disabled"):
            raise ArtifactIntegrityError(
                f"Cannot register uncalibrated IsolationForest in state '{state.value}' / mode '{permitted}': {val_err}"
            )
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
        with self._tx_guard():
            idx = self._load_index()
            idx["models"][key] = entry
            self._save_index(idx)
            self._append_audit(
                {
                    "operation_id": f"op-{uuid.uuid4()}",
                    "action": "REGISTER",
                    "key": key,
                    "from_state": None,
                    "to_state": state.value,
                    "validation_status": manifest["validation_status"],
                    "artifact_hash": manifest["artifact_hash"],
                    "outcome": "SUCCESS",
                    "timestamp_utc": entry["registered_at_utc"],
                }
            )
        return entry

    def compare_candidate_with_incumbent(
        self,
        candidate_key: str,
        incumbent_key: Optional[str] = None,
        *,
        drift_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Build a structured candidate-vs-incumbent comparison report without
        comparing unrelated score scales or auto-promoting.
        """
        with self._tx_guard():
            idx = self._load_index()
            if candidate_key not in idx["models"]:
                raise ArtifactIntegrityError(f"Unregistered candidate '{candidate_key}'")
            cand_rec = idx["models"][candidate_key]
            cand_man = json.loads(Path(cand_rec["manifest_path"]).read_text(encoding="utf-8"))
            os_name = str(cand_man["os"]).strip().lower()

            target_inc = incumbent_key or idx.get("active_models", {}).get(os_name)
            cand_eval = dict(cand_man.get("evaluation_report") or {})
            cand_cal = dict(cand_man.get("calibration") or {})
            cand_qual = dict(cand_man.get("qualification_report") or {})
            cand_summary = {
                "key": candidate_key,
                "model_id": cand_man.get("model_id"),
                "model_version": cand_man.get("model_version"),
                "model_type": cand_man.get("model_type"),
                "artifact_hash": cand_man.get("artifact_hash"),
                "feature_schema": cand_man.get("feature_schema"),
                "extractor_revision": cand_man.get("feature_extractor_revision"),
                "preprocessing_config": cand_man.get("preprocessing_config"),
                "dataset_sha256": cand_man.get("dataset_sha256"),
                "dataset_manifest_sha256": cand_man.get("dataset_manifest_sha256"),
                "split_counts": cand_qual.get("split_counts"),
                "threshold_policy": cand_man.get("threshold_policy"),
                "validation_status": cand_man.get("validation_status"),
                "val_fpr": cand_eval.get("val_fpr"),
                "test_fpr": cand_eval.get("test_fpr"),
                "threshold_exceedance_rate": cand_eval.get("threshold_exceedance_rate"),
                "positive_recall": cand_eval.get("recall") or cand_eval.get("test_recall"),
                "tie_rate": cand_cal.get("tie_rate"),
                "calibration_status": cand_cal.get("calibration_status") or cand_man.get("threshold_calibration_status"),
                "mean_latency_ms": cand_eval.get("mean_latency_ms"),
                "missing_rate": cand_eval.get("missing_rate"),
                "sample_counts": cand_eval.get("sample_counts"),
            }

            if not target_inc or target_inc == candidate_key:
                rep = {
                    "comparison_status": "NO_ELIGIBLE_INCUMBENT",
                    "os": os_name,
                    "candidate": cand_summary,
                    "incumbent": None,
                    "compatible_for_comparison": False,
                    "drift_review_status": drift_status or "UNSPECIFIED",
                    "auto_promotion_allowed": False,
                    "limitations": [
                        "Zero eligible production incumbents registered; candidate must still pass all qualification and approval gates."
                    ],
                }
            elif target_inc not in idx["models"]:
                raise ArtifactIntegrityError(f"Unregistered incumbent '{target_inc}'")
            else:
                inc_rec = idx["models"][target_inc]
                inc_man = json.loads(Path(inc_rec["manifest_path"]).read_text(encoding="utf-8"))
                same_scale = str(cand_man.get("model_type")).lower() == str(inc_man.get("model_type")).lower()
                same_schema = (
                    cand_man.get("feature_schema") == inc_man.get("feature_schema")
                    and cand_man.get("feature_extractor_revision") == inc_man.get("feature_extractor_revision")
                )
                inc_eval = dict(inc_man.get("evaluation_report") or {})
                inc_cal = dict(inc_man.get("calibration") or {})
                inc_qual = dict(inc_man.get("qualification_report") or {})
                inc_summary = {
                    "key": target_inc,
                    "model_id": inc_man.get("model_id"),
                    "model_version": inc_man.get("model_version"),
                    "model_type": inc_man.get("model_type"),
                    "artifact_hash": inc_man.get("artifact_hash"),
                    "feature_schema": inc_man.get("feature_schema"),
                    "extractor_revision": inc_man.get("feature_extractor_revision"),
                    "preprocessing_config": inc_man.get("preprocessing_config"),
                    "dataset_sha256": inc_man.get("dataset_sha256"),
                    "dataset_manifest_sha256": inc_man.get("dataset_manifest_sha256"),
                    "split_counts": inc_qual.get("split_counts"),
                    "threshold_policy": inc_man.get("threshold_policy"),
                    "validation_status": inc_man.get("validation_status"),
                    "val_fpr": inc_eval.get("val_fpr"),
                    "test_fpr": inc_eval.get("test_fpr"),
                    "tie_rate": inc_cal.get("tie_rate"),
                    "calibration_status": inc_cal.get("calibration_status") or inc_man.get("threshold_calibration_status"),
                    "mean_latency_ms": inc_eval.get("mean_latency_ms"),
                }
                if not same_scale:
                    comp_status = "INCOMPATIBLE_SCORE_SCALE"
                elif not same_schema:
                    comp_status = "INCOMPATIBLE_EXTRACTOR_OR_SCHEMA"
                else:
                    comp_status = "COMPARABLE"
                rep = {
                    "comparison_status": comp_status,
                    "os": os_name,
                    "candidate": cand_summary,
                    "incumbent": inc_summary,
                    "compatible_for_comparison": same_scale and same_schema,
                    "drift_review_status": drift_status or "UNSPECIFIED",
                    "auto_promotion_allowed": False,
                    "limitations": ["Comparison uses recorded evaluation artifacts; does not authorize automatic promotion."],
                }
            rep_hash = hashlib.sha256(
                json.dumps(rep, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            ).hexdigest()
            rep["comparison_hash"] = rep_hash
            idx.setdefault("issued_comparisons", {})[rep_hash] = {
                "candidate_key": candidate_key,
                "candidate_artifact_hash": cand_man.get("artifact_hash"),
                "incumbent_key": target_inc if (target_inc and target_inc != candidate_key) else None,
                "issued_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            self._save_index(idx)
            return rep

    def promote_model(
        self,
        model_id: str,
        model_version: str,
        target_state: LifecycleState,
        approved_by: str,
        reason: str,
        evidence_ref: str,
        *,
        expected_current_state: Optional[LifecycleState] = None,
        expected_artifact_hash: Optional[str] = None,
        expected_extractor_revision: Optional[str] = None,
        comparison_hash: Optional[str] = None,
        operation_id: Optional[str] = None,
        activate_operational: bool = False,
    ) -> Dict[str, Any]:
        """Enforce governed lifecycle promotion with qualification, stale-approval, and owner-approval gates."""
        if not approved_by or not approved_by.strip():
            raise ArtifactIntegrityError("Promotion requires explicit approved_by owner/reviewer")
        if not reason or not reason.strip():
            raise ArtifactIntegrityError("Promotion requires explicit audit reason")

        sensitive_promotion = target_state in (LifecycleState.QUALIFIED, LifecycleState.APPROVED) or bool(activate_operational)
        if sensitive_promotion:
            if expected_current_state is None:
                raise ArtifactIntegrityError(
                    f"Sensitive promotion to {target_state.value} requires expected_current_state"
                )
            if not expected_artifact_hash or not expected_artifact_hash.strip():
                raise ArtifactIntegrityError(
                    f"Sensitive promotion to {target_state.value} requires expected_artifact_hash"
                )
            if not comparison_hash or not comparison_hash.strip():
                raise ArtifactIntegrityError(
                    f"Sensitive promotion to {target_state.value} requires comparison_hash"
                )
            if not operation_id or not operation_id.strip():
                raise ArtifactIntegrityError(
                    f"Sensitive promotion to {target_state.value} requires explicit operation_id"
                )

        op_id = operation_id.strip() if operation_id and operation_id.strip() else f"op-{uuid.uuid4()}"
        approver_assurance = (
            "SHARED_ADMIN_PRINCIPAL" if approved_by.strip() in ("SOC_ADMIN", "SOC_OPERATOR") else "INDIVIDUAL_APPROVER"
        )

        with self._tx_guard():
            idx = self._load_index()
            if operation_id and op_id in idx.get("used_operation_ids", []):
                raise ArtifactIntegrityError(f"Duplicate or replayed lifecycle operation_id '{op_id}'")

            key = f"{model_id}@{model_version}"
            if key not in idx["models"]:
                raise ArtifactIntegrityError(f"Unregistered model '{key}'")

            rec = idx["models"][key]
            if sensitive_promotion and get_extractor_revision(str(rec.get("os") or "").strip().lower()) is not None:
                if not expected_extractor_revision or not expected_extractor_revision.strip():
                    raise ArtifactIntegrityError(
                        f"Sensitive promotion to {target_state.value} requires expected_extractor_revision"
                    )
            current = LifecycleState(rec["lifecycle_state"])
            if expected_current_state is not None and current != expected_current_state:
                raise ArtifactIntegrityError(
                    f"Stale approval: expected current state '{expected_current_state.value}', found '{current.value}'"
                )
            if target_state not in ALLOWED_PROMOTION_TRANSITIONS.get(current, ()):
                raise ArtifactIntegrityError(
                    f"Disallowed lifecycle transition {current.value} -> {target_state.value}"
                )

            man_path = Path(rec["manifest_path"])
            manifest = json.loads(man_path.read_text(encoding="utf-8"))
            if expected_artifact_hash and str(manifest.get("artifact_hash", "")).lower() != expected_artifact_hash.strip().lower():
                raise ArtifactIntegrityError("Stale or mismatched artifact_hash in promotion approval")

            os_norm = str(manifest["os"]).strip().lower()
            if expected_extractor_revision:
                man_ext = str(manifest.get("feature_extractor_revision") or "").strip().lower()
                if man_ext != expected_extractor_revision.strip().lower():
                    raise ArtifactIntegrityError("Incompatible or stale feature_extractor_revision in promotion approval")

            # Verify artifact SHA-256 and schema on every non-retirement transition
            if target_state != LifecycleState.RETIRED:
                art_path = (man_path.parent / str(manifest["model_file"])).resolve()
                if man_path.parent.resolve() not in art_path.parents or not art_path.is_file():
                    raise ArtifactIntegrityError(f"Artifact missing for '{key}'")
                if _sha256_file(art_path) != str(manifest["artifact_hash"]).strip().lower():
                    raise ArtifactIntegrityError(f"Artifact SHA-256 tampering detected for '{key}'")

            _, _, cal_status = _validate_threshold_and_calibration(manifest)
            val_err = _check_iforest_validation_evidence_for_execution(manifest, cal_status)
            if target_state in (LifecycleState.SHADOW, LifecycleState.QUALIFIED, LifecycleState.APPROVED):
                if cal_status is not None and cal_status not in EXECUTABLE_CALIBRATION_STATUSES:
                    raise ArtifactIntegrityError(
                        f"Cannot promote model '{key}' with failed calibration status '{cal_status}' to {target_state.value}"
                    )
                if val_err is not None:
                    raise ArtifactIntegrityError(
                        f"Cannot promote IsolationForest '{key}' to {target_state.value}: {val_err}"
                    )
                if (
                    rec.get("validation_status") != QualificationStatus.QUALIFIED.value
                    or manifest.get("validation_status") != QualificationStatus.QUALIFIED.value
                ):
                    raise ArtifactIntegrityError(
                        f"Cannot promote NOT_QUALIFIED model '{key}' to {target_state.value}"
                    )
                if bool(manifest.get("contains_synthetic_or_simulated")):
                    raise ArtifactIntegrityError(
                        f"Refusing to promote synthetic or fixture-trained model '{key}' to {target_state.value}"
                    )
            if target_state in (LifecycleState.QUALIFIED, LifecycleState.APPROVED):
                expected_ext = get_extractor_revision(os_norm)
                man_ext = str(manifest.get("feature_extractor_revision") or "").strip().lower() or None
                if expected_ext is not None and man_ext != expected_ext:
                    raise ArtifactIntegrityError(
                        f"Incompatible feature_extractor_revision for '{key}': manifest={man_ext!r} vs runtime={expected_ext!r}"
                    )
            if target_state == LifecycleState.APPROVED and not evidence_ref.strip():
                raise ArtifactIntegrityError("APPROVED promotion requires non-empty evidence_ref")

            is_cal_executable = (cal_status is None or cal_status in EXECUTABLE_CALIBRATION_STATUSES) and (val_err is None)
            is_qualified_exec = (
                manifest.get("validation_status") == QualificationStatus.QUALIFIED.value
                and is_cal_executable
            )
            prev_active = idx.get("active_models", {}).get(os_norm)
            if comparison_hash and comparison_hash.strip():
                issued = (idx.get("issued_comparisons") or {}).get(comparison_hash.strip())
                if issued is None:
                    raise ArtifactIntegrityError(
                        f"Stale or unverified comparison_hash '{comparison_hash.strip()}'"
                    )
                if issued.get("candidate_key") != key or str(issued.get("candidate_artifact_hash") or "").lower() != str(manifest.get("artifact_hash") or "").lower():
                    raise ArtifactIntegrityError("Mismatched comparison_hash for candidate identity/artifact")
                if issued.get("incumbent_key") != (prev_active if prev_active != key else None):
                    raise ArtifactIntegrityError("Stale comparison_hash: active incumbent has changed")

            prev_manifest = json.loads(json.dumps(manifest))
            manifest["lifecycle_state"] = target_state.value
            if target_state == LifecycleState.EXPERIMENTAL:
                manifest["permitted_execution_mode"] = "disabled"
            elif target_state == LifecycleState.SHADOW:
                manifest["permitted_execution_mode"] = "shadow"
            elif target_state == LifecycleState.APPROVED:
                manifest["permitted_execution_mode"] = "production"
            elif target_state == LifecycleState.REVIEW_REQUIRED:
                manifest["permitted_execution_mode"] = "shadow" if is_qualified_exec else "disabled"
            elif target_state == LifecycleState.RETIRED:
                manifest["permitted_execution_mode"] = "disabled"

            new_active = prev_active
            if target_state == LifecycleState.APPROVED and activate_operational:
                new_active = key
                idx.setdefault("active_models", {})[os_norm] = key
            elif target_state == LifecycleState.RETIRED and prev_active == key:
                new_active = None
                idx.setdefault("active_models", {})[os_norm] = None

            rec["lifecycle_state"] = target_state.value
            rec["permitted_execution_mode"] = manifest["permitted_execution_mode"]
            if operation_id:
                idx.setdefault("used_operation_ids", []).append(op_id)

            audit_entry = {
                "operation_id": op_id,
                "action": "TRANSITION",
                "key": key,
                "from_state": current.value,
                "to_state": target_state.value,
                "previous_active_model": prev_active,
                "new_active_model": new_active,
                "artifact_hash": manifest["artifact_hash"],
                "approved_by": approved_by.strip(),
                "approver_assurance": approver_assurance,
                "comparison_hash": comparison_hash,
                "reason": reason.strip(),
                "evidence_ref": evidence_ref.strip(),
                "outcome": "SUCCESS",
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            _atomic_write_json(
                self.pending_tx_path,
                {
                    "operation_id": op_id,
                    "action": "TRANSITION",
                    "key": key,
                    "manifest_path": str(man_path),
                    "prev_manifest": prev_manifest,
                    "audit_entry": audit_entry,
                },
            )
            _atomic_write_json(man_path, manifest)
            self._save_index(idx)
            self._append_audit(audit_entry)
            try:
                self.pending_tx_path.unlink()
            except FileNotFoundError:
                pass
            return dict(rec)

    def rollback_model(
        self,
        os_name: str,
        current_model_key: str,
        rollback_target_key: Optional[str],
        *,
        approved_by: str,
        reason: str,
        evidence_ref: str,
        operation_id: Optional[str] = None,
        fallback_to_rules_on_ineligible: bool = False,
    ) -> Dict[str, Any]:
        """
        Governed rollback from current_model_key to a prior verified APPROVED target
        or to rules-only fallback (active_model = None).
        """
        if not approved_by or not approved_by.strip():
            raise ArtifactIntegrityError("Rollback requires explicit approved_by owner/reviewer")
        if not reason or not reason.strip():
            raise ArtifactIntegrityError("Rollback requires explicit audit reason")
        if not evidence_ref or not evidence_ref.strip():
            raise ArtifactIntegrityError("Rollback requires non-empty evidence_ref")

        os_norm = os_name.strip().lower()
        op_id = operation_id.strip() if operation_id and operation_id.strip() else f"op-{uuid.uuid4()}"

        with self._tx_guard():
            idx = self._load_index()
            if operation_id and op_id in idx.get("used_operation_ids", []):
                raise ArtifactIntegrityError(f"Duplicate or replayed rollback operation_id '{op_id}'")

            active_map = idx.setdefault("active_models", {})
            active_key = active_map.get(os_norm)
            if active_key != current_model_key:
                raise ArtifactIntegrityError(
                    f"Stale rollback: active model for '{os_norm}' is {active_key!r}, expected {current_model_key!r}"
                )
            if current_model_key not in idx["models"]:
                raise ArtifactIntegrityError(f"Unregistered current model '{current_model_key}'")

            resolved_target: Optional[str] = rollback_target_key
            fallback_reason: Optional[str] = None
            if rollback_target_key is not None:
                if rollback_target_key == current_model_key:
                    raise ArtifactIntegrityError("Rollback target cannot equal current active model")
                if rollback_target_key not in idx["models"]:
                    raise ArtifactIntegrityError(f"Unregistered rollback target '{rollback_target_key}'")
                tgt_rec = idx["models"][rollback_target_key]
                tgt_state = LifecycleState(tgt_rec["lifecycle_state"])
                if tgt_state == LifecycleState.RETIRED:
                    if not fallback_to_rules_on_ineligible:
                        raise ArtifactIntegrityError(f"Rollback target '{rollback_target_key}' is RETIRED")
                    resolved_target = None
                    fallback_reason = "rollback_target_retired_rules_only_fallback"
                else:
                    audit_entries = self.get_audit_history(limit=1000)
                    had_prior_approval = any(
                        e.get("key") == rollback_target_key and e.get("to_state") == LifecycleState.APPROVED.value
                        for e in audit_entries
                    )
                    if not had_prior_approval:
                        if not fallback_to_rules_on_ineligible:
                            raise ArtifactIntegrityError(
                                f"Rollback target '{rollback_target_key}' lacks prior APPROVED audit history"
                            )
                        resolved_target = None
                        fallback_reason = "rollback_target_no_prior_approval_rules_only_fallback"
                    else:
                        tgt_man_path = Path(tgt_rec["manifest_path"])
                        tgt_man = json.loads(tgt_man_path.read_text(encoding="utf-8"))
                        try:
                            if bool(tgt_man.get("contains_synthetic_or_simulated")):
                                raise ArtifactIntegrityError("Rollback target contains synthetic or simulated data")
                            if str(tgt_man.get("artifact_hash") or "").lower() != str(tgt_rec.get("artifact_hash") or "").lower():
                                raise ArtifactIntegrityError("Rollback target artifact_hash mismatch with registry index")
                            if str(tgt_man.get("permitted_execution_mode") or "").strip().lower() != "production":
                                raise ArtifactIntegrityError("Rollback target permitted_execution_mode is not production")
                            self.validate_manifest_dict(
                                tgt_man, tgt_man_path.parent, expected_os=os_norm, min_execution_mode="production"
                            )
                            exp_ext = get_extractor_revision(os_norm)
                            man_ext = str(tgt_man.get("feature_extractor_revision") or "").strip().lower() or None
                            if exp_ext is not None and man_ext != exp_ext:
                                raise ArtifactIntegrityError("Rollback target extractor revision incompatible")
                        except ArtifactIntegrityError as exc:
                            if not fallback_to_rules_on_ineligible:
                                raise
                            resolved_target = None
                            fallback_reason = f"rollback_target_ineligible_rules_only_fallback: {exc}"

            # Retire current model and switch active_models[os_norm]
            cur_rec = idx["models"][current_model_key]
            cur_prev_state = cur_rec["lifecycle_state"]
            cur_man_path = Path(cur_rec["manifest_path"])
            cur_man = json.loads(cur_man_path.read_text(encoding="utf-8"))
            prev_cur_man = json.loads(json.dumps(cur_man))
            cur_man["lifecycle_state"] = LifecycleState.RETIRED.value
            cur_man["permitted_execution_mode"] = "disabled"

            cur_rec["lifecycle_state"] = LifecycleState.RETIRED.value
            cur_rec["permitted_execution_mode"] = "disabled"
            active_map[os_norm] = resolved_target
            if operation_id:
                idx.setdefault("used_operation_ids", []).append(op_id)
            audit_entry = {
                "operation_id": op_id,
                "action": "ROLLBACK",
                "os": os_norm,
                "key": current_model_key,
                "from_state": cur_prev_state,
                "to_state": LifecycleState.RETIRED.value,
                "previous_active_model": current_model_key,
                "new_active_model": resolved_target,
                "rules_only_fallback": resolved_target is None,
                "fallback_reason": fallback_reason,
                "approved_by": approved_by.strip(),
                "reason": reason.strip(),
                "evidence_ref": evidence_ref.strip(),
                "outcome": "SUCCESS",
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            _atomic_write_json(
                self.pending_tx_path,
                {
                    "operation_id": op_id,
                    "action": "ROLLBACK",
                    "key": current_model_key,
                    "manifest_path": str(cur_man_path),
                    "prev_manifest": prev_cur_man,
                    "audit_entry": audit_entry,
                },
            )
            _atomic_write_json(cur_man_path, cur_man)
            self._save_index(idx)
            self._append_audit(audit_entry)
            try:
                self.pending_tx_path.unlink()
            except FileNotFoundError:
                pass
            return {
                "os": os_norm,
                "retired_model": current_model_key,
                "active_model": resolved_target,
                "rules_only_fallback": resolved_target is None,
                "fallback_reason": fallback_reason,
                "operation_id": op_id,
            }

    def load_verified_model(
        self,
        manifest_path: Path,
        expected_os: Optional[str] = None,
        min_execution_mode: str = "shadow",
        require_compatible_extractor: bool = False,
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
        os_norm = str(manifest["os"]).strip().lower()
        manifest_ext_rev = (
            str(manifest["feature_extractor_revision"]).strip().lower()
            if manifest.get("feature_extractor_revision")
            else None
        )
        if require_compatible_extractor:
            expected_ext_rev = get_extractor_revision(os_norm)
            if expected_ext_rev is not None and manifest_ext_rev != expected_ext_rev:
                raise ArtifactIntegrityError(
                    f"Incompatible feature_extractor_revision: manifest={manifest_ext_rev!r} "
                    f"vs runtime={expected_ext_rev!r}"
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

        thr_val, thr_comp, _ = _validate_threshold_and_calibration(manifest)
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
            threshold_value=thr_val,
            threshold_comparison=thr_comp,
            calibration=dict(manifest.get("calibration") or {"method": "none"}),
            artifact_hash=str(manifest["artifact_hash"]),
            backend_obj=backend_obj,
            manifest=manifest,
            feature_extractor_revision=(
                str(manifest["feature_extractor_revision"]).strip().lower()
                if manifest.get("feature_extractor_revision")
                else None
            ),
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


DRIFT_BASELINE_SCHEMA_VERSION = "drift_reference_baseline_v1"
REQUIRED_DRIFT_BASELINE_KEYS = (
    "baseline_schema_version",
    "baseline_id",
    "baseline_kind",
    "os",
    "feature_schema",
    "extractor_revision",
    "dataset_hash",
    "reference_count",
    "reference_start_utc",
    "reference_end_utc",
    "feature_families",
    "telemetry_provenance",
    "created_at_utc",
    "feature_stats",
)


def validate_drift_baseline_manifest(
    baseline: Mapping[str, Any],
    *,
    expected_os: Optional[str] = None,
    expected_schema: Optional[str] = None,
    expected_extractor_revision: Optional[str] = None,
    min_reference_count: int = 30,
) -> Tuple[bool, Optional[str]]:
    """
    Validate a versioned drift reference baseline manifest and check compatibility
    with the current OS, feature schema, and extractor revision.
    """
    if not isinstance(baseline, Mapping):
        return False, "BASELINE_INCOMPATIBLE: non-object baseline manifest"
    for k in REQUIRED_DRIFT_BASELINE_KEYS:
        if k not in baseline or baseline[k] in (None, ""):
            return False, f"BASELINE_INCOMPATIBLE: missing required key '{k}'"
    if baseline["baseline_schema_version"] != DRIFT_BASELINE_SCHEMA_VERSION:
        return False, f"BASELINE_INCOMPATIBLE: unsupported schema '{baseline['baseline_schema_version']}'"
    if baseline["baseline_kind"] not in ("feature_reference", "model_validation"):
        return False, f"BASELINE_INCOMPATIBLE: invalid baseline_kind '{baseline['baseline_kind']}'"
    if baseline["telemetry_provenance"] not in ("OPERATIONAL_VERIFIED", "CONTROLLED_LAB_VERIFIED"):
        return False, f"BASELINE_INCOMPATIBLE: ineligible telemetry_provenance '{baseline['telemetry_provenance']}'"
    if baseline["baseline_kind"] == "model_validation":
        for mk in ("model_id", "model_version", "artifact_hash"):
            if not baseline.get(mk):
                return False, f"BASELINE_INCOMPATIBLE: model_validation baseline missing '{mk}'"

    ref_cnt = baseline.get("reference_count")
    if isinstance(ref_cnt, bool) or not isinstance(ref_cnt, int) or ref_cnt < min_reference_count:
        return False, f"INSUFFICIENT_DATA: reference_count {ref_cnt!r} < {min_reference_count}"

    b_os = str(baseline["os"]).strip().lower()
    if expected_os and b_os != expected_os.strip().lower():
        return False, f"BASELINE_INCOMPATIBLE: os '{b_os}' != '{expected_os}'"
    if expected_schema and str(baseline["feature_schema"]).strip() != expected_schema.strip():
        return False, f"BASELINE_INCOMPATIBLE: feature_schema '{baseline['feature_schema']}' != '{expected_schema}'"
    if expected_extractor_revision and str(baseline["extractor_revision"]).strip().lower() != expected_extractor_revision.strip().lower():
        return False, (
            f"BASELINE_INCOMPATIBLE: extractor_revision '{baseline['extractor_revision']}' "
            f"!= '{expected_extractor_revision}'"
        )
    return True, None


def build_drift_reference_baseline(
    *,
    baseline_id: str,
    os_name: str,
    feature_schema: str,
    extractor_revision: str,
    dataset_hash: str,
    reference_vectors: Sequence[Mapping[str, Any]],
    reference_start_utc: str,
    reference_end_utc: str,
    feature_families: Sequence[str],
    telemetry_provenance: str = "OPERATIONAL_VERIFIED",
    baseline_kind: str = "feature_reference",
    detector_revisions: Optional[Mapping[str, str]] = None,
    model_id: Optional[str] = None,
    model_version: Optional[str] = None,
    artifact_hash: Optional[str] = None,
    score_baseline: Optional[Mapping[str, Any]] = None,
    alert_rate_baseline: Optional[Mapping[str, Any]] = None,
    num_bins: int = 10,
) -> Dict[str, Any]:
    """
    Build a manifest-bound drift reference baseline from reference feature vectors.
    Bin boundaries are derived strictly from the reference distribution.
    """
    per_col_vals: Dict[str, List[float]] = {}
    miss_counts: Dict[str, int] = {}
    avail_counts: Dict[str, int] = {}

    for row in reference_vectors:
        feats = row.get("features") if isinstance(row.get("features"), Mapping) else row
        avail = row.get("availability_flags") if isinstance(row.get("availability_flags"), Mapping) else {}
        if not isinstance(feats, Mapping):
            continue
        for col, raw_v in feats.items():
            if col.endswith("_available"):
                continue
            avail_flag = avail.get(f"{col}_available", True)
            if not avail_flag or raw_v is None:
                miss_counts[col] = miss_counts.get(col, 0) + 1
                continue
            if isinstance(raw_v, bool):
                val = 1.0 if raw_v else 0.0
            elif isinstance(raw_v, (int, float)) and math.isfinite(float(raw_v)):
                val = float(raw_v)
            else:
                miss_counts[col] = miss_counts.get(col, 0) + 1
                continue
            avail_counts[col] = avail_counts.get(col, 0) + 1
            per_col_vals.setdefault(col, []).append(val)

    feature_stats: Dict[str, Any] = {}
    missingness_baseline: Dict[str, float] = {}
    all_cols = sorted(set(per_col_vals.keys()) | set(miss_counts.keys()))
    for col in all_cols:
        vals = per_col_vals.get(col, [])
        n_avail = len(vals)
        n_miss = miss_counts.get(col, 0)
        tot = n_avail + n_miss
        missingness_baseline[col] = round(n_miss / tot, 6) if tot > 0 else 1.0
        if n_avail == 0:
            feature_stats[col] = {"count": 0, "constant": True, "mean": None, "std": None, "bin_edges": [], "bin_counts": []}
            continue
        arr = np.asarray(vals, dtype=np.float64)
        mean_v = float(np.mean(arr))
        std_v = float(np.std(arr))
        if std_v == 0.0 or float(np.min(arr)) == float(np.max(arr)):
            feature_stats[col] = {
                "count": n_avail,
                "constant": True,
                "constant_value": mean_v,
                "mean": mean_v,
                "std": 0.0,
                "p50": mean_v,
                "bin_edges": [],
                "bin_counts": [n_avail],
            }
            continue
        qs = np.linspace(0.0, 1.0, num_bins + 1)
        raw_edges = np.quantile(arr, qs)
        unique_edges = sorted({float(e) for e in raw_edges})
        if len(unique_edges) < 2:
            feature_stats[col] = {
                "count": n_avail,
                "constant": True,
                "constant_value": mean_v,
                "mean": mean_v,
                "std": std_v,
                "p50": float(np.median(arr)),
                "bin_edges": [],
                "bin_counts": [n_avail],
            }
            continue
        # Bounded inner edges; underflow (-inf, edge[0]) and overflow [edge[-1], +inf) handled at eval
        inner_edges = unique_edges[1:-1] if len(unique_edges) > 2 else unique_edges
        full_edges = [-math.inf] + inner_edges + [math.inf]
        counts = [0] * (len(full_edges) - 1)
        for v in vals:
            for bi in range(len(full_edges) - 1):
                if full_edges[bi] <= v < full_edges[bi + 1]:
                    counts[bi] += 1
                    break
        feature_stats[col] = {
            "count": n_avail,
            "constant": False,
            "mean": mean_v,
            "std": std_v,
            "p10": float(np.quantile(arr, 0.10)),
            "p50": float(np.quantile(arr, 0.50)),
            "p90": float(np.quantile(arr, 0.90)),
            "inner_edges": inner_edges,
            "bin_counts": counts,
        }

    return {
        "baseline_schema_version": DRIFT_BASELINE_SCHEMA_VERSION,
        "baseline_id": baseline_id,
        "baseline_kind": baseline_kind,
        "os": os_name.strip().lower(),
        "feature_schema": feature_schema,
        "extractor_revision": extractor_revision,
        "detector_revisions": dict(detector_revisions or {}),
        "dataset_hash": dataset_hash,
        "model_id": model_id,
        "model_version": model_version,
        "artifact_hash": artifact_hash,
        "reference_count": len(reference_vectors),
        "reference_start_utc": reference_start_utc,
        "reference_end_utc": reference_end_utc,
        "feature_families": list(feature_families),
        "telemetry_provenance": telemetry_provenance,
        "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "feature_stats": feature_stats,
        "missingness_baseline": missingness_baseline,
        "score_baseline": dict(score_baseline) if score_baseline else None,
        "alert_rate_baseline": dict(alert_rate_baseline) if alert_rate_baseline else None,
    }


def compute_feature_distribution_drift(
    reference_feature_stats: Mapping[str, Mapping[str, Any]],
    current_feature_values: Mapping[str, Sequence[Any]],
    *,
    warn_psi: float = 0.10,
    max_psi: float = 0.25,
    max_mean_z: float = 3.0,
) -> Dict[str, Any]:
    """
    Compute lightweight PSI and standardized mean-shift drift over eligible finite values
    using reference-derived bin boundaries (underflow/overflow + eps smoothing).
    Missing values are never treated as numeric zero; non-finite values are rejected.
    """
    eps = 1e-6
    per_feature: Dict[str, Any] = {}
    drifted_features: List[str] = []
    warning_features: List[str] = []
    non_finite_rejected = 0
    max_observed_psi = 0.0

    for col, ref_stat in sorted(reference_feature_stats.items()):
        raw_vals = current_feature_values.get(col) or []
        clean_vals: List[float] = []
        for rv in raw_vals:
            if rv is None:
                continue
            if isinstance(rv, bool):
                clean_vals.append(1.0 if rv else 0.0)
            elif isinstance(rv, (int, float)):
                fv = float(rv)
                if math.isfinite(fv):
                    clean_vals.append(fv)
                else:
                    non_finite_rejected += 1
            else:
                non_finite_rejected += 1

        ref_n = int(ref_stat.get("count") or 0)
        cur_n = len(clean_vals)
        if ref_n == 0 or cur_n == 0:
            per_feature[col] = {
                "reference_count": ref_n,
                "current_count": cur_n,
                "psi": None,
                "mean_z_shift": None,
                "status": "INSUFFICIENT_DATA",
            }
            continue

        cur_arr = np.asarray(clean_vals, dtype=np.float64)
        cur_mean = float(np.mean(cur_arr))
        ref_mean = float(ref_stat["mean"])
        ref_std = float(ref_stat.get("std") or 0.0)

        if ref_stat.get("constant"):
            const_v = float(ref_stat.get("constant_value", ref_mean))
            non_const_frac = sum(1 for v in clean_vals if v != const_v) / cur_n
            f_status = "REVIEW_REQUIRED" if non_const_frac > 0.25 else ("DRIFT_WARNING" if non_const_frac > 0.10 else "NO_DRIFT_DETECTED")
            if f_status == "REVIEW_REQUIRED":
                drifted_features.append(col)
            elif f_status == "DRIFT_WARNING":
                warning_features.append(col)
            per_feature[col] = {
                "reference_count": ref_n,
                "current_count": cur_n,
                "constant_reference": True,
                "non_constant_fraction": round(non_const_frac, 6),
                "psi": None,
                "mean_z_shift": None,
                "status": f_status,
            }
            continue

        inner_edges = [float(e) for e in (ref_stat.get("inner_edges") or [])]
        ref_counts = [int(c) for c in (ref_stat.get("bin_counts") or [])]
        full_edges = [-math.inf] + inner_edges + [math.inf]
        if len(ref_counts) != len(full_edges) - 1:
            per_feature[col] = {"reference_count": ref_n, "current_count": cur_n, "status": "BASELINE_INCOMPATIBLE"}
            continue

        cur_counts = [0] * len(ref_counts)
        for v in clean_vals:
            for bi in range(len(full_edges) - 1):
                if full_edges[bi] <= v < full_edges[bi + 1]:
                    cur_counts[bi] += 1
                    break

        ref_tot = sum(ref_counts)
        k_bins = len(ref_counts)
        psi_val = 0.0
        for rc, cc in zip(ref_counts, cur_counts):
            p = (rc + eps) / (ref_tot + eps * k_bins)
            q = (cc + eps) / (cur_n + eps * k_bins)
            psi_val += (q - p) * math.log(q / p)

        mean_z = abs(cur_mean - ref_mean) / max(ref_std, eps)
        max_observed_psi = max(max_observed_psi, psi_val)
        if psi_val >= max_psi or mean_z >= max_mean_z:
            f_status = "REVIEW_REQUIRED"
            drifted_features.append(col)
        elif psi_val >= warn_psi:
            f_status = "DRIFT_WARNING"
            warning_features.append(col)
        else:
            f_status = "NO_DRIFT_DETECTED"

        per_feature[col] = {
            "reference_count": ref_n,
            "current_count": cur_n,
            "reference_mean": round(ref_mean, 6),
            "current_mean": round(cur_mean, 6),
            "psi": round(psi_val, 6),
            "mean_z_shift": round(mean_z, 6),
            "status": f_status,
        }

    if drifted_features:
        agg_status = "REVIEW_REQUIRED"
    elif warning_features:
        agg_status = "DRIFT_WARNING"
    elif any(v.get("status") == "NO_DRIFT_DETECTED" for v in per_feature.values()):
        agg_status = "NO_DRIFT_DETECTED"
    else:
        agg_status = "INSUFFICIENT_DATA"

    return {
        "status": agg_status,
        "max_psi": round(max_observed_psi, 6),
        "drifted_features": drifted_features,
        "warning_features": warning_features,
        "non_finite_rejected": non_finite_rejected,
        "thresholds": {
            "warn_psi": warn_psi,
            "max_psi": max_psi,
            "max_mean_z": max_mean_z,
            "calibration_status": "experimental_uncalibrated",
        },
        "per_feature": per_feature,
    }
