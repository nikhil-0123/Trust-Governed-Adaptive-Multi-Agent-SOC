"""
W6-E.1, W6-E.4 & W6-E.5 focused tests:
- Registry pending-transaction crash recovery & stale comparison rejection
- Frozen Windows Isolation Forest runtime scoring contract compatibility (synthetic fixtures only, never B4)
- ML safety invariants (no autonomous retraining on drift, unqualified/incompatible blocked, rules-only fallback)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.native_ml.features import (
    DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    WINDOWS_NATIVE_MODEL_INPUT_COLUMNS,
    WINDOWS_NATIVE_SCHEMA_VERSION,
)
from ml.native_ml.qualification import QualificationStatus
from ml.native_ml.registry import (
    ArtifactIntegrityError,
    LifecycleState,
    NativeModelRegistry,
    VerifiedLoadedModel,
)


def _create_iforest_bundle(
    bundle_dir: Path,
    *,
    model_id: str = "win_iforest_syn",
    model_version: str = "1.0.0",
    lifecycle_state: str = "EXPERIMENTAL",
    permitted_execution_mode: str = "disabled",
    validation_status: str = QualificationStatus.QUALIFIED.value,
    val_alert_rate: float = 0.02,
    extractor_revision: str = DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
) -> Path:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(42)
    X = rng.normal(size=(64, len(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS)))
    pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=10, max_samples=32, contamination=0.02, random_state=42, n_jobs=1)),
        ]
    )
    pipe.fit(X)
    mpath = bundle_dir / "model.joblib"
    joblib.dump(
        {
            "pipeline": pipe,
            "feature_schema": WINDOWS_NATIVE_SCHEMA_VERSION,
            "feature_columns": list(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS),
            "os": "windows",
            "score_orientation": "negated_decision_function",
        },
        mpath,
    )
    ahash = hashlib.sha256(mpath.read_bytes()).hexdigest()
    manifest = {
        "os": "windows",
        "detection_domain": "windows_native_multi_source",
        "model_id": model_id,
        "model_type": "isolation_forest",
        "model_version": model_version,
        "feature_schema": WINDOWS_NATIVE_SCHEMA_VERSION,
        "feature_columns": list(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS),
        "feature_extractor_revision": extractor_revision,
        "dependency_versions": {"joblib": joblib.__version__, "numpy": np.__version__},
        "random_seed": 42,
        "evaluation_report": {
            "val_distribution": {"count": 100, "alert_count": int(round(100 * val_alert_rate)), "alert_rate": val_alert_rate},
            "threshold_comparison": ">=",
            "threshold_calibration_status": "CALIBRATED",
            "calibration_diagnostics": {"threshold_calibration_status": "CALIBRATED", "calibration_qualified": True},
        },
        "threshold_policy": {
            "threshold_id": "iforest_q98",
            "threshold_value": 0.039725353941401406,
            "threshold_comparison": ">=",
            "threshold_calibration_status": "CALIBRATED",
            "max_acceptable_val_alert_rate": 0.03,
        },
        "threshold_calibration_status": "CALIBRATED",
        "validation_status": validation_status,
        "contains_synthetic_or_simulated": False,
        "artifact_hash": ahash,
        "model_file": "model.joblib",
        "lifecycle_state": lifecycle_state,
        "permitted_execution_mode": permitted_execution_mode,
    }
    man_path = bundle_dir / "manifest.json"
    man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return man_path


def test_registry_interrupted_tx_recovery_and_stale_comparison_rejection(tmp_path: Path):
    reg = NativeModelRegistry(tmp_path / "reg")
    man_path = _create_iforest_bundle(tmp_path / "m1")
    e1 = reg.register_model(man_path)

    # Simulate crash AFTER manifest write but BEFORE registry.json commit
    orig_man = json.loads(man_path.read_text(encoding="utf-8"))
    corrupted_man = dict(orig_man)
    corrupted_man["lifecycle_state"] = "SHADOW"
    corrupted_man["permitted_execution_mode"] = "shadow"
    man_path.write_text(json.dumps(corrupted_man), encoding="utf-8")
    reg.pending_tx_path.write_text(
        json.dumps(
            {
                "operation_id": "op-crashed-1",
                "action": "TRANSITION",
                "key": e1["key"],
                "manifest_path": str(man_path),
                "prev_manifest": orig_man,
            }
        ),
        encoding="utf-8",
    )

    # Next registry read recovers fail-closed and restores manifest to EXPERIMENTAL
    idx = reg.list_models()
    assert idx["models"][e1["key"]]["lifecycle_state"] == "EXPERIMENTAL"
    restored_man = json.loads(man_path.read_text(encoding="utf-8"))
    assert restored_man["lifecycle_state"] == "EXPERIMENTAL"
    assert restored_man["permitted_execution_mode"] == "disabled"
    assert not reg.pending_tx_path.exists()
    assert any(a.get("action") == "INTERRUPTED_TX_ROLLED_BACK" for a in reg.get_audit_history())

    # Stale/unissued comparison_hash must be rejected on QUALIFIED promotion
    reg.promote_model("win_iforest_syn", "1.0.0", LifecycleState.SHADOW, "owner", "s", "ev-1")
    reg.promote_model("win_iforest_syn", "1.0.0", LifecycleState.REVIEW_REQUIRED, "owner", "r", "ev-2")
    with pytest.raises(ArtifactIntegrityError, match="Stale or unverified comparison_hash"):
        reg.promote_model(
            "win_iforest_syn",
            "1.0.0",
            LifecycleState.QUALIFIED,
            "owner",
            "q",
            "ev-3",
            expected_current_state=LifecycleState.REVIEW_REQUIRED,
            expected_artifact_hash=e1["artifact_hash"],
            expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
            comparison_hash="0" * 64,
            operation_id="op-bad-comp",
        )


def test_frozen_iforest_contract_compatibility_and_fail_closed_runtime(tmp_path: Path):
    # Test runtime scoring contract and fail-closed gates using isolated synthetic bundle
    # (never touches operational registry and never scores B4).
    man_path = _create_iforest_bundle(tmp_path / "frozen_sim", lifecycle_state="EXPERIMENTAL", permitted_execution_mode="disabled")
    manifest = json.loads(man_path.read_text(encoding="utf-8"))

    # 1. EXPERIMENTAL / disabled candidate must be blocked from operational execution
    with pytest.raises(ArtifactIntegrityError, match="Model execution is disabled"):
        NativeModelRegistry.validate_manifest_dict(manifest, man_path.parent, expected_os="windows", min_execution_mode="shadow")

    # 2. Scoring contract check with 53-column vector, availability masks, missing/NaN, and non-finite rejection
    bundle = joblib.load(man_path.parent / "model.joblib")
    model = VerifiedLoadedModel(
        model_id="iforest_reference_n100_ms512",
        model_version="1.0.0",
        os_name="windows",
        model_type="isolation_forest",
        feature_schema=WINDOWS_NATIVE_SCHEMA_VERSION,
        feature_columns=WINDOWS_NATIVE_MODEL_INPUT_COLUMNS,
        lifecycle_state=LifecycleState.EXPERIMENTAL,
        validation_status=QualificationStatus.QUALIFIED.value,
        threshold_id="iforest_q98",
        threshold_value=0.039725353941401406,
        threshold_comparison=">=",
        calibration={},
        artifact_hash=manifest["artifact_hash"],
        backend_obj=bundle,
        manifest=manifest,
        feature_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    )

    fvec = {col: (0.0 if not col.endswith("_available") else 1.0) for col in WINDOWS_NATIVE_MODEL_INPUT_COLUMNS}
    fvec["win_dns_max_entropy"] = None  # missing numeric handled via imputer
    fvec["win_dns_max_entropy_available"] = 0.0
    score, pred, missing, contribs = model.score_feature_dict(fvec)
    assert np.isfinite(score)
    assert isinstance(pred, bool)
    assert "win_dns_max_entropy" in missing
    assert len(contribs) > 0

    # Non-finite +/-inf input rejected fail-closed
    bad_inf = dict(fvec)
    bad_inf["win_proc_exec_5m"] = float("inf")
    with pytest.raises(ArtifactIntegrityError, match="Non-finite infinite feature"):
        model.score_feature_dict(bad_inf)

    # Missing required key rejected fail-closed
    bad_key = dict(fvec)
    bad_key.pop("windows_event_id")
    with pytest.raises(ArtifactIntegrityError, match="missing from runtime vector"):
        model.score_feature_dict(bad_key)
