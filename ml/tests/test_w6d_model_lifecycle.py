from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path

import pytest
import xgboost as xgb
import numpy as np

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
    compute_feature_distribution_drift,
)


def _create_isolated_xgb_bundle(
    bundle_dir: Path,
    *,
    model_id: str = "win_xgb_cand",
    model_version: str = "1.0.0",
    validation_status: str = QualificationStatus.QUALIFIED.value,
    extractor_revision: str = DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    synthetic: bool = False,
    val_fpr: float = 0.01,
) -> Path:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(42)
    X = rng.normal(size=(20, len(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS)))
    y = np.array([0] * 10 + [1] * 10)
    dtrain = xgb.DMatrix(X, label=y)
    booster = xgb.train({"max_depth": 2, "objective": "binary:logistic", "seed": 42}, dtrain, num_boost_round=2)
    model_path = bundle_dir / "model.ubj"
    booster.save_model(str(model_path))
    art_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()

    manifest = {
        "os": "windows",
        "detection_domain": "windows_native",
        "model_id": model_id,
        "model_type": "xgboost",
        "model_version": model_version,
        "feature_schema": WINDOWS_NATIVE_SCHEMA_VERSION,
        "feature_columns": list(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS),
        "feature_extractor_revision": extractor_revision,
        "dependency_versions": {"xgboost": xgb.__version__},
        "random_seed": 42,
        "evaluation_report": {
            "val_fpr": val_fpr,
            "test_fpr": val_fpr,
            "threshold_exceedance_rate": val_fpr,
            "mean_latency_ms": 0.25,
            "missing_rate": 0.0,
            "sample_counts": {"val": 1000, "test": 1000},
        },
        "threshold_policy": {"threshold_id": "thr_v1", "threshold_value": 0.5, "comparison": ">="},
        "calibration": {"method": "none", "calibration_status": "CALIBRATED"},
        "validation_status": validation_status,
        "contains_synthetic_or_simulated": synthetic,
        "artifact_hash": art_hash,
        "model_file": "model.ubj",
        "lifecycle_state": "EXPERIMENTAL",
        "permitted_execution_mode": "disabled",
    }
    man_path = bundle_dir / "manifest.json"
    man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return man_path


def test_valid_invalid_transitions_tampering_and_synthetic_gates(tmp_path: Path):
    reg = NativeModelRegistry(tmp_path / "reg")

    # 1. Valid path: EXPERIMENTAL -> SHADOW -> REVIEW_REQUIRED -> QUALIFIED -> APPROVED -> RETIRED
    m1 = _create_isolated_xgb_bundle(tmp_path / "m1", model_version="1.0.0")
    e1 = reg.register_model(m1)
    # Direct EXPERIMENTAL -> APPROVED must fail
    with pytest.raises(ArtifactIntegrityError, match="requires expected_current_state"):
        reg.promote_model("win_xgb_cand", "1.0.0", LifecycleState.APPROVED, "owner", "bypass", "ev-1")

    comp_m1 = reg.compare_candidate_with_incumbent("win_xgb_cand@1.0.0")
    reg.promote_model("win_xgb_cand", "1.0.0", LifecycleState.SHADOW, "owner", "shadow", "ev-1")
    reg.promote_model("win_xgb_cand", "1.0.0", LifecycleState.REVIEW_REQUIRED, "owner", "review", "ev-2")
    reg.promote_model(
        "win_xgb_cand",
        "1.0.0",
        LifecycleState.QUALIFIED,
        "owner",
        "qual",
        "ev-3",
        expected_current_state=LifecycleState.REVIEW_REQUIRED,
        expected_artifact_hash=e1["artifact_hash"],
        expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        comparison_hash=comp_m1["comparison_hash"],
        operation_id="op-m1-qual",
    )
    reg.promote_model(
        "win_xgb_cand",
        "1.0.0",
        LifecycleState.APPROVED,
        "owner",
        "approve",
        "ev-4",
        expected_current_state=LifecycleState.QUALIFIED,
        expected_artifact_hash=e1["artifact_hash"],
        expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        comparison_hash=comp_m1["comparison_hash"],
        operation_id="op-m1-appr",
        activate_operational=True,
    )
    assert reg.list_models()["active_models"]["windows"] == "win_xgb_cand@1.0.0"

    # Retire and confirm RETIRED is terminal
    reg.promote_model("win_xgb_cand", "1.0.0", LifecycleState.RETIRED, "owner", "retire", "ev-5")
    assert reg.list_models()["active_models"]["windows"] is None
    with pytest.raises(ArtifactIntegrityError, match="Disallowed lifecycle transition"):
        reg.promote_model(
            "win_xgb_cand",
            "1.0.0",
            LifecycleState.APPROVED,
            "owner",
            "revive",
            "ev-6",
            expected_current_state=LifecycleState.RETIRED,
            expected_artifact_hash=e1["artifact_hash"],
            expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
            comparison_hash=comp_m1["comparison_hash"],
            operation_id="op-m1-revive",
        )

    # 2. Synthetic model blocked from SHADOW/QUALIFIED/APPROVED
    m_syn = _create_isolated_xgb_bundle(tmp_path / "m_syn", model_id="win_syn", synthetic=True)
    reg.register_model(m_syn)
    with pytest.raises(ArtifactIntegrityError, match="synthetic"):
        reg.promote_model("win_syn", "1.0.0", LifecycleState.SHADOW, "owner", "syn", "ev-s")

    # 3. Incompatible extractor revision blocked at QUALIFIED
    m_old = _create_isolated_xgb_bundle(tmp_path / "m_old", model_id="win_old", extractor_revision="0" * 64)
    e_old = reg.register_model(m_old)
    comp_old = reg.compare_candidate_with_incumbent("win_old@1.0.0")
    reg.promote_model("win_old", "1.0.0", LifecycleState.SHADOW, "owner", "s", "ev")
    reg.promote_model("win_old", "1.0.0", LifecycleState.REVIEW_REQUIRED, "owner", "r", "ev")
    with pytest.raises(ArtifactIntegrityError, match="Incompatible feature_extractor_revision"):
        reg.promote_model(
            "win_old",
            "1.0.0",
            LifecycleState.QUALIFIED,
            "owner",
            "q",
            "ev",
            expected_current_state=LifecycleState.REVIEW_REQUIRED,
            expected_artifact_hash=e_old["artifact_hash"],
            expected_extractor_revision="0" * 64,
            comparison_hash=comp_old["comparison_hash"],
            operation_id="op-old-qual",
        )

    # 4. Artifact tampering detected on promotion
    m_tamp = _create_isolated_xgb_bundle(tmp_path / "m_tamp", model_id="win_tamp")
    reg.register_model(m_tamp)
    (tmp_path / "m_tamp" / "model.ubj").write_bytes(b"tampered")
    with pytest.raises(ArtifactIntegrityError, match="tampering"):
        reg.promote_model("win_tamp", "1.0.0", LifecycleState.SHADOW, "owner", "t", "ev")


def test_comparison_stale_approval_concurrency_and_governed_rollback(tmp_path: Path):
    reg = NativeModelRegistry(tmp_path / "reg2")
    m1 = _create_isolated_xgb_bundle(tmp_path / "m1", model_id="win_m", model_version="1.0.0", val_fpr=0.015)
    reg.register_model(m1)

    # No incumbent -> NO_ELIGIBLE_INCUMBENT
    comp0 = reg.compare_candidate_with_incumbent("win_m@1.0.0")
    assert comp0["comparison_status"] == "NO_ELIGIBLE_INCUMBENT"
    assert comp0["auto_promotion_allowed"] is False

    # Promote v1.0.0 to APPROVED & active
    e_m1 = reg.list_models()["models"]["win_m@1.0.0"]
    reg.promote_model("win_m", "1.0.0", LifecycleState.SHADOW, "owner", "s", "e1")
    reg.promote_model("win_m", "1.0.0", LifecycleState.REVIEW_REQUIRED, "owner", "r", "e2")
    reg.promote_model(
        "win_m",
        "1.0.0",
        LifecycleState.QUALIFIED,
        "owner",
        "q",
        "e3",
        expected_current_state=LifecycleState.REVIEW_REQUIRED,
        expected_artifact_hash=e_m1["artifact_hash"],
        expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        comparison_hash=comp0["comparison_hash"],
        operation_id="op-v1-qual",
    )
    reg.promote_model(
        "win_m",
        "1.0.0",
        LifecycleState.APPROVED,
        "owner",
        "a",
        "e4",
        expected_current_state=LifecycleState.QUALIFIED,
        expected_artifact_hash=e_m1["artifact_hash"],
        expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        comparison_hash=comp0["comparison_hash"],
        operation_id="op-v1-appr",
        activate_operational=True,
    )

    # Register v2.0.0 and compare against v1.0.0
    m2 = _create_isolated_xgb_bundle(tmp_path / "m2", model_id="win_m", model_version="2.0.0", val_fpr=0.008)
    reg.register_model(m2)
    comp1 = reg.compare_candidate_with_incumbent("win_m@2.0.0")
    assert comp1["comparison_status"] == "COMPARABLE"
    assert comp1["incumbent"]["key"] == "win_m@1.0.0"

    # Concurrent promotion requests with expected_current_state=EXPERIMENTAL -> exactly 1 succeeds, 1 fails stale
    def _try_shadow(i: int):
        return reg.promote_model(
            "win_m",
            "2.0.0",
            LifecycleState.SHADOW,
            "owner",
            f"concurrent-{i}",
            "e5",
            expected_current_state=LifecycleState.EXPERIMENTAL,
            operation_id=f"op-conc-{i}",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_try_shadow, 0), pool.submit(_try_shadow, 1)]
        outcomes = []
        errors = []
        for f in futs:
            try:
                outcomes.append(f.result())
            except ArtifactIntegrityError as exc:
                errors.append(str(exc))
    assert len(outcomes) == 1
    assert len(errors) == 1
    assert "Stale approval" in errors[0]

    # Advance v2.0.0 to APPROVED & active
    e_m2 = reg.list_models()["models"]["win_m@2.0.0"]
    reg.promote_model("win_m", "2.0.0", LifecycleState.REVIEW_REQUIRED, "owner", "r", "e6")
    reg.promote_model(
        "win_m",
        "2.0.0",
        LifecycleState.QUALIFIED,
        "owner",
        "q",
        "e7",
        expected_current_state=LifecycleState.REVIEW_REQUIRED,
        expected_artifact_hash=e_m2["artifact_hash"],
        expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        comparison_hash=comp1["comparison_hash"],
        operation_id="op-v2-qual",
    )
    reg.promote_model(
        "win_m",
        "2.0.0",
        LifecycleState.APPROVED,
        "owner",
        "a",
        "e8",
        expected_current_state=LifecycleState.QUALIFIED,
        expected_artifact_hash=e_m2["artifact_hash"],
        expected_extractor_revision=DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        comparison_hash=comp1["comparison_hash"],
        operation_id="op-v2-appr",
        activate_operational=True,
    )
    assert reg.list_models()["active_models"]["windows"] == "win_m@2.0.0"

    # Valid rollback to v1.0.0
    rb = reg.rollback_model(
        "windows",
        "win_m@2.0.0",
        "win_m@1.0.0",
        approved_by="owner",
        reason="latency regression",
        evidence_ref="inc-rb-1",
        operation_id="op-rb-1",
    )
    assert rb["active_model"] == "win_m@1.0.0"
    assert rb["rules_only_fallback"] is False

    # Stale/replayed rollback rejected
    with pytest.raises(ArtifactIntegrityError, match="Duplicate or replayed"):
        reg.rollback_model(
            "windows",
            "win_m@1.0.0",
            "win_m@2.0.0",
            approved_by="owner",
            reason="replay",
            evidence_ref="inc-rb-1",
            operation_id="op-rb-1",
        )

    # Incompatible target (v2.0.0 is now RETIRED) -> rules-only fallback when enabled
    rb_fb = reg.rollback_model(
        "windows",
        "win_m@1.0.0",
        "win_m@2.0.0",
        approved_by="owner",
        reason="emergency fallback",
        evidence_ref="inc-rb-2",
        fallback_to_rules_on_ineligible=True,
    )
    assert rb_fb["active_model"] is None
    assert rb_fb["rules_only_fallback"] is True
    assert len(reg.get_audit_history()) >= 10


def test_w6c_psi_smoothing_preserves_normalized_probabilities():
    res = compute_feature_distribution_drift(
        {
            "f1": {
                "count": 100,
                "constant": False,
                "mean": 5.0,
                "std": 2.0,
                "inner_edges": [2.0, 5.0, 8.0],
                "bin_counts": [0, 50, 50, 0],  # zero-count bins!
            }
        },
        {"f1": [3.0, 4.0, 6.0, 7.0] * 10},
    )
    assert res["per_feature"]["f1"]["psi"] >= 0.0
    assert np.isfinite(res["per_feature"]["f1"]["psi"])
