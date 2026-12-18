import json
from pathlib import Path
import numpy as np
import pytest

from ml.native_ml.features import DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION, WINDOWS_NATIVE_MODEL_INPUT_COLUMNS
from ml.native_ml.models_iforest import (
    IsolationForestConfig,
    train_native_isolation_forest,
    train_native_isolation_forest_from_multi_capture,
)
from ml.native_ml.qualification import LabelCategory, NativeDatasetRecord


def _make_synthetic_qualified_records() -> list[NativeDatasetRecord]:
    recs: list[NativeDatasetRecord] = []
    cols = WINDOWS_NATIVE_MODEL_INPUT_COLUMNS
    rng = np.random.default_rng(123)
    blocks = [
        ("sc_train", 220, 1700000000.0),
        ("sc_val", 220, 1700003600.0),
        ("sc_test", 220, 1700007200.0),
    ]
    for sc_id, count, t_start in blocks:
        for i in range(count):
            feats = {}
            for c in cols:
                if c.endswith("_available"):
                    feats[c] = 1.0
                elif c == "win_fail_5m":
                    feats[c] = float(rng.integers(0, 5))
                elif c == "win_const_col":
                    feats[c] = 1.0
                else:
                    feats[c] = float(rng.normal(0.0, 1.0)) if not c.startswith("has_") else 1.0
            recs.append(
                NativeDatasetRecord(
                    os_name="windows",
                    agent_id="ag-dev-test",
                    hostname="HOST-DEV",
                    channel="Security",
                    channel_epoch=1,
                    source_event_id=f"{sc_id}-{i}",
                    detection_event_id=None,
                    observed_at_utc="2026-12-17T10:00:00Z",
                    observed_epoch=t_start + i * 10.0,
                    feature_schema_version="windows_native_features_v1",
                    event_family=("auth", "sysmon_proc", "sysmon_net")[i % 3],
                    can_predict=True,
                    data_quality_status="CLEAN",
                    label_category=LabelCategory.VERIFIED_BENIGN.value,
                    label=0,
                    label_source="operator_log_test",
                    scenario_id=sc_id,
                    telemetry_origin="genuine_windows",
                    rule_detected=False,
                    ordered_features=feats,
                )
            )
    return recs


def test_development_only_prohibits_test_scoring_and_preserves_53_col_variance_filter(tmp_path: Path):
    recs = _make_synthetic_qualified_records()
    cfg = IsolationForestConfig(
        os_name="windows",
        model_id="win_dev_test",
        model_version="1.0.0",
        n_estimators=50,
        max_samples=64,
        contamination=0.02,
        threshold_quantile=0.98,
        development_only=True,
        drop_zero_variance_train_cols=True,
    )
    res = train_native_isolation_forest(
        recs,
        output_dir=tmp_path / "dev_out",
        config=cfg,
        dataset_sha256="a" * 64,
        dataset_manifest_sha256="b" * 64,
    )
    man = res.manifest
    er = man["evaluation_report"]
    assert er["development_only"] is True
    assert er["test_distribution"]["status"] == "LOCKED_TEST_EXCLUDED_DEVELOPMENT_ONLY"
    assert er["test_distribution"]["count"] == 0
    assert man["lifecycle_state"] == "EXPERIMENTAL"
    assert man["permitted_execution_mode"] == "disabled"
    assert man["preprocessing_config"]["variance_filter"] == "VarianceThreshold(0.0)"
    assert man["feature_extractor_revision"] == DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION

    # Verify saved pipeline accepts 53-column input matrix cleanly
    import joblib

    bundle = joblib.load(res.model_path)
    X_53 = np.zeros((5, len(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS)), dtype=np.float64)
    scores = -bundle["pipeline"][-1].decision_function(bundle["pipeline"][:-1].transform(X_53))
    assert scores.shape == (5,)


def test_frozen_prep_manifest_mismatch_fails_closed(tmp_path: Path):
    # Minimal check that mismatched frozen manifest raises ValueError without overwriting
    frozen = tmp_path / "frozen.json"
    frozen.write_text(json.dumps({"composite_dataset_sha256": "deadbeef"}), encoding="utf-8")

    # Create two tiny capture files
    for name, aid, t_str in (("b3", "ag1", "2026-12-17T10:00:00Z"), ("b4", "ag2", "2026-12-17T11:00:00Z")):
        p = tmp_path / name / "normalized_events.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps(
                {
                    "event_id": f"{name}-1",
                    "timestamp": t_str,
                    "agent_id": aid,
                    "hostname": "NIKHIL",
                    "os": "windows",
                    "event_type": "windows_process_event",
                    "evidence": {"channel": "Microsoft-Windows-Sysmon/Operational", "sysmon_event_id": 1, "record_id": 1, "process_name": "cmd.exe"},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        sp = tmp_path / f"{name}_sess.json"
        sp.write_text(
            json.dumps(
                [
                    {
                        "session_id": f"{name}_s",
                        "os_name": "windows",
                        "host_identity": "NIKHIL",
                        "agent_id": aid,
                        "activity_class": "verified_benign",
                        "start_timestamp_utc": t_str,
                        "end_timestamp_utc": t_str,
                        "expected_channels": ["Microsoft-Windows-Sysmon/Operational"],
                        "ground_truth_provenance": f"op_{name}",
                        "independent_evidence_ref": "op.txt",
                    }
                ]
            ),
            encoding="utf-8",
        )

    with pytest.raises(ValueError, match="Frozen preparation manifest mismatch"):
        train_native_isolation_forest_from_multi_capture(
            [
                {"capture_id": "B3", "events_jsonl_path": tmp_path / "b3" / "normalized_events.jsonl", "sessions_json_path": tmp_path / "b3_sess.json"},
                {"capture_id": "B4", "events_jsonl_path": tmp_path / "b4" / "normalized_events.jsonl", "sessions_json_path": tmp_path / "b4_sess.json"},
            ],
            output_dir=tmp_path / "out",
            config=IsolationForestConfig(os_name="windows", development_only=True),
            expected_prep_manifest_path=frozen,
        )
    # Frozen file must remain untouched
    assert json.loads(frozen.read_text(encoding="utf-8")) == {"composite_dataset_sha256": "deadbeef"}
