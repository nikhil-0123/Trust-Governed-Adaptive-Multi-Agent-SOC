"""
Focused W6-D.4 tests for one-time locked Isolation Forest evaluation:
- Artifact and manifest tampering detection before deserialization
- Dataset and session fingerprint mismatch rejection
- Prohibited refitting (fit / fit_transform never invoked)
- Frozen threshold precision preservation
- Test split membership and count validation
- Evaluation ledger duplicate-run and interrupted-run protection
- Failed qualification handling (NOT_QUALIFIED)
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from ml.native_ml.features import get_extractor_revision, get_schema_spec
from ml.native_ml.models_iforest import (
    IsolationForestConfig,
    _sha256_file,
    evaluate_frozen_native_isolation_forest,
    train_native_isolation_forest,
)
from ml.native_ml.qualification import LabelCategory, NativeDatasetRecord


def _make_record(idx: int, scenario_id: str, ts_epoch: float) -> NativeDatasetRecord:
    schema_ver, feature_cols = get_schema_spec("windows")
    feats = {c: 0.0 for c in feature_cols}
    feats["event_family_code"] = float((idx % 3) + 1)
    feats["windows_event_id"] = float(4688 if idx % 2 == 0 else 1)
    feats["win_proc_exec_5m"] = float((idx % 7) + 1)
    feats["win_proc_exec_5m_available"] = 1.0
    feats["win_prior_detections_15m"] = float(idx % 4)
    feats["win_prior_detections_15m_available"] = 1.0
    return NativeDatasetRecord(
        os_name="windows",
        agent_id="agent-test-1",
        hostname="WIN-TEST-HOST",
        channel="Security",
        channel_epoch=1,
        source_event_id=f"src-{scenario_id}-{idx}",
        detection_event_id=None,
        observed_at_utc=f"2026-12-17T12:{(idx // 60) % 60:02d}:{idx % 60:02d}Z",
        observed_epoch=ts_epoch,
        feature_schema_version=schema_ver,
        event_family="sysmon_proc",
        can_predict=True,
        data_quality_status="CLEAN",
        label_category=LabelCategory.VERIFIED_BENIGN.value,
        label=0,
        label_source="operator_session_manifest",
        telemetry_origin="genuine_windows",
        scenario_id=scenario_id,
        rule_detected=False,
        ordered_features=feats,
    )


def _build_frozen_fixture(tmp_path: Path):
    base_ts = 1765970000.0
    train_recs = [_make_record(i, "B3_train", base_ts + i) for i in range(180)]
    val_recs = [_make_record(i, "B3_val", base_ts + 2000.0 + i) for i in range(60)]
    test_recs = [_make_record(i, "B4_test", base_ts + 4000.0 + i) for i in range(60)]
    all_recs = train_recs + val_recs + test_recs

    dev_dir = tmp_path / "development"
    ds_sha = "a" * 64
    sess_sha = "b" * 64
    cfg = IsolationForestConfig(
        os_name="windows",
        model_id="test_iforest_frozen",
        model_version="1.0.0",
        n_estimators=20,
        max_samples=64,
        random_state=42,
        contamination=0.02,
        threshold_quantile=0.98,
        development_only=True,
    )
    res = train_native_isolation_forest(
        all_recs,
        output_dir=dev_dir,
        config=cfg,
        dataset_sha256=ds_sha,
        dataset_manifest_sha256=sess_sha,
    )
    assert res.model_path is not None and res.manifest_path is not None
    art_sha = _sha256_file(res.model_path)
    man_sha = _sha256_file(res.manifest_path)
    return {
        "model_path": res.model_path,
        "manifest_path": res.manifest_path,
        "artifact_sha": art_sha,
        "manifest_sha": man_sha,
        "dataset_sha": ds_sha,
        "sessions_sha": sess_sha,
        "test_recs": test_recs,
        "manifest": res.manifest,
        "ext_rev": get_extractor_revision("windows"),
    }


def test_locked_eval_rejects_artifact_and_manifest_tampering(tmp_path: Path):
    fx = _build_frozen_fixture(tmp_path)
    out_dir = tmp_path / "locked_eval"

    # Tamper with artifact bytes before deserialization
    bad_model = tmp_path / "tampered.joblib"
    bad_model.write_bytes(fx["model_path"].read_bytes() + b"tamper")
    with pytest.raises(ValueError, match="artifact SHA-256 mismatch before deserialization"):
        evaluate_frozen_native_isolation_forest(
            model_path=bad_model,
            manifest_path=fx["manifest_path"],
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256=fx["dataset_sha"],
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=len(fx["test_recs"]),
        )

    # Tamper with manifest
    bad_man = tmp_path / "tampered_manifest.json"
    bad_man.write_text(fx["manifest_path"].read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="manifest SHA-256 mismatch"):
        evaluate_frozen_native_isolation_forest(
            model_path=fx["model_path"],
            manifest_path=bad_man,
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256=fx["dataset_sha"],
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=len(fx["test_recs"]),
        )


def test_locked_eval_rejects_dataset_mismatch_and_bad_membership(tmp_path: Path):
    fx = _build_frozen_fixture(tmp_path)
    out_dir = tmp_path / "locked_eval"

    with pytest.raises(ValueError, match="Composite dataset SHA-256 mismatch"):
        evaluate_frozen_native_isolation_forest(
            model_path=fx["model_path"],
            manifest_path=fx["manifest_path"],
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256="f" * 64,
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=len(fx["test_recs"]),
        )

    with pytest.raises(ValueError, match="Expected 999 eligible test observations"):
        evaluate_frozen_native_isolation_forest(
            model_path=fx["model_path"],
            manifest_path=fx["manifest_path"],
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256=fx["dataset_sha"],
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=999,
        )

    with pytest.raises(ValueError, match="unexpected scenario_ids"):
        evaluate_frozen_native_isolation_forest(
            model_path=fx["model_path"],
            manifest_path=fx["manifest_path"],
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256=fx["dataset_sha"],
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=len(fx["test_recs"]),
            expected_test_scenario_ids=["OTHER_SCENARIO"],
        )


def test_locked_eval_never_refits_preserves_threshold_and_enforces_ledger(tmp_path: Path, monkeypatch):
    fx = _build_frozen_fixture(tmp_path)
    out_dir = tmp_path / "locked_eval"

    # Guard against any fit / fit_transform calls during evaluation
    from sklearn.ensemble import IsolationForest
    from sklearn.impute import SimpleImputer
    from sklearn.preprocessing import StandardScaler

    def _forbid(*args, **kwargs):
        raise AssertionError("Refitting or recalibrating is strictly prohibited during locked evaluation")

    monkeypatch.setattr(IsolationForest, "fit", _forbid)
    monkeypatch.setattr(SimpleImputer, "fit", _forbid)
    monkeypatch.setattr(SimpleImputer, "fit_transform", _forbid)
    monkeypatch.setattr(StandardScaler, "fit", _forbid)
    monkeypatch.setattr(StandardScaler, "fit_transform", _forbid)

    res = evaluate_frozen_native_isolation_forest(
        model_path=fx["model_path"],
        manifest_path=fx["manifest_path"],
        expected_artifact_sha256=fx["artifact_sha"],
        expected_manifest_sha256=fx["manifest_sha"],
        test_records=fx["test_recs"],
        output_dir=out_dir,
        composite_dataset_sha256=fx["dataset_sha"],
        composite_sessions_sha256=fx["sessions_sha"],
        expected_extractor_revision=fx["ext_rev"],
        expected_test_count=len(fx["test_recs"]),
        expected_test_scenario_ids=["B4_test"],
    )

    frozen_thr = float(fx["manifest"]["threshold_policy"]["threshold_value"])
    assert res["protocol"]["frozen_threshold_value"] == frozen_thr
    assert res["evaluation"]["frozen_threshold_value"] == frozen_thr
    assert (out_dir / "artifact_hashes.json").is_file()

    # Second run must be blocked by evaluation_ledger.json
    with pytest.raises(RuntimeError, match="LOCKED_EVALUATION_ALREADY_COMPLETED"):
        evaluate_frozen_native_isolation_forest(
            model_path=fx["model_path"],
            manifest_path=fx["manifest_path"],
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256=fx["dataset_sha"],
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=len(fx["test_recs"]),
            expected_test_scenario_ids=["B4_test"],
        )

    # Interrupted IN_PROGRESS entry must also fail closed
    ledger_path = out_dir / "evaluation_ledger.json"
    ledger_obj = json.loads(ledger_path.read_text(encoding="utf-8"))
    ledger_obj["entries"][0]["status"] = "IN_PROGRESS"
    ledger_path.write_text(json.dumps(ledger_obj), encoding="utf-8")
    with pytest.raises(RuntimeError, match="INTERRUPTED_EVALUATION_DETECTED"):
        evaluate_frozen_native_isolation_forest(
            model_path=fx["model_path"],
            manifest_path=fx["manifest_path"],
            expected_artifact_sha256=fx["artifact_sha"],
            expected_manifest_sha256=fx["manifest_sha"],
            test_records=fx["test_recs"],
            output_dir=out_dir,
            composite_dataset_sha256=fx["dataset_sha"],
            composite_sessions_sha256=fx["sessions_sha"],
            expected_extractor_revision=fx["ext_rev"],
            expected_test_count=len(fx["test_recs"]),
            expected_test_scenario_ids=["B4_test"],
        )


def test_locked_eval_reports_not_qualified_on_failed_criterion(tmp_path: Path):
    fx = _build_frozen_fixture(tmp_path)
    out_dir = tmp_path / "locked_eval_fail"

    # Force a strict max_test_benign_exceedance_rate=0.0 when test records include anomalous-scoring patterns
    # or if exceedance > 0.0; make a high-feature outlier in test_recs if needed, or check >= 0.0
    outlier = _make_record(999, "B4_test", 1765975000.0)
    outlier = NativeDatasetRecord(
        **{
            **outlier.__dict__,
            "ordered_features": {**outlier.ordered_features, "win_proc_exec_5m": 99999.0, "win_prior_detections_15m": 99999.0},
        }
    )
    recs = list(fx["test_recs"][:-1]) + [outlier]
    res = evaluate_frozen_native_isolation_forest(
        model_path=fx["model_path"],
        manifest_path=fx["manifest_path"],
        expected_artifact_sha256=fx["artifact_sha"],
        expected_manifest_sha256=fx["manifest_sha"],
        test_records=recs,
        output_dir=out_dir,
        composite_dataset_sha256=fx["dataset_sha"],
        composite_sessions_sha256=fx["sessions_sha"],
        expected_extractor_revision=fx["ext_rev"],
        expected_test_count=len(recs),
        expected_test_scenario_ids=["B4_test"],
        max_test_benign_exceedance_rate=0.0,
    )
    assert res["locked_eval_passed"] is False
    assert res["verdict"] == "NOT_QUALIFIED"
    assert res["qualification"]["dimensions"]["3_locked_benign_test_evaluation"]["status"] == "FAIL"
    assert res["qualification"]["dimensions"]["5_model_qualification_eligibility"]["verdict"] == "NOT_QUALIFIED"
