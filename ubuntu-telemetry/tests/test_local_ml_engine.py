import hashlib
import json
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from detection.local_ml_engine import EXPECTED_UBUNTU_SCHEMA, UbuntuLocalMLEngine


def test_ubuntu_local_ml_canonical_manifest_and_conflict_rejection(tmp_path):
    empty_eng = UbuntuLocalMLEngine()
    assert empty_eng.has_models is False
    assert empty_eng.iforest_status == "MODEL_UNCONFIGURED"

    cols = ["f1", "f2"]
    clf = IsolationForest(n_estimators=5, random_state=7)
    clf.fit(np.array([[0.0, 0.0], [0.2, 0.1], [0.9, 0.8], [0.1, 0.3]]))
    model_file = "ubu_test_if_v1.0.0.joblib"
    apath = tmp_path / model_file
    joblib.dump(
        {
            "pipeline": clf,
            "feature_schema": EXPECTED_UBUNTU_SCHEMA,
            "feature_columns": cols,
            "os": "ubuntu",
            "score_orientation": "negated_decision_function",
        },
        apath,
    )
    sha = hashlib.sha256(apath.read_bytes()).hexdigest()

    # Conflicting hash rejected
    bad_mpath = tmp_path / "bad_manifest.json"
    bad_mpath.write_text(
        json.dumps(
            {
                "model_id": "ubu_test_if",
                "model_version": "1.0.0",
                "model_type": "isolation_forest",
                "feature_schema": EXPECTED_UBUNTU_SCHEMA,
                "feature_columns": cols,
                "model_file": model_file,
                "artifact_hash": sha,
                "artifact_sha256": "f" * 64,
                "threshold_policy": {"threshold_id": "iforest_q98", "threshold_value": -10.0, "threshold_comparison": ">="},
            }
        ),
        encoding="utf-8",
    )
    bad_eng = UbuntuLocalMLEngine(iforest_manifest=str(bad_mpath))
    assert bad_eng.has_models is False
    assert bad_eng.iforest_status == "CONFLICTING_ARTIFACT_HASH"

    # Canonical manifest loads cleanly in shadow mode
    mpath = tmp_path / "model_manifest.json"
    mpath.write_text(
        json.dumps(
            {
                "model_id": "ubu_test_if",
                "model_version": "1.0.0",
                "model_type": "isolation_forest",
                "feature_schema": EXPECTED_UBUNTU_SCHEMA,
                "feature_columns": cols,
                "feature_extractor_revision": "ubu-ext-1",
                "model_file": model_file,
                "artifact_hash": sha,
                "validation_status": "EXPERIMENTAL_UNQUALIFIED",
                "lifecycle_state": "EXPERIMENTAL",
                "permitted_execution_mode": "shadow",
                "threshold_policy": {
                    "threshold_id": "iforest_q98",
                    "threshold_value": -10.0,
                    "threshold_comparison": ">=",
                },
            }
        ),
        encoding="utf-8",
    )
    shadow_log = tmp_path / "ml_local_shadow.jsonl"
    eng = UbuntuLocalMLEngine(iforest_manifest=str(mpath), shadow_log_path=shadow_log)
    assert eng.has_models is True
    assert eng.iforest_status == "LOADED_SHADOW_ONLY"
    rec = eng.evaluate_observation(
        source_event_id="ubu-ev-1",
        feature_dict={"f1": 2.0, "f2": 2.0},
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert rec["combined_mode"] == "SHADOW_ANNOTATED"
    assert rec["emit_ml_detection_event"] is False
    assert rec["models"][0]["artifact_hash"] == sha
    assert rec["models"][0]["threshold_id"] == "iforest_q98"
    assert shadow_log.is_file()


def test_ubuntu_local_ml_ubj_and_joblib_xgboost(tmp_path):
    import xgboost as xgb

    cols = ["f1", "f2"]
    X = np.array([[0.0, np.nan], [0.2, 0.1], [4.0, 4.0], [4.5, 4.2]], dtype=np.float64)
    y = np.array([0, 0, 1, 1], dtype=np.int32)
    clf = xgb.XGBClassifier(n_estimators=4, max_depth=2, missing=np.nan, random_state=7, eval_metric="logloss")
    clf.fit(X, y)

    # 1. Raw .ubj format (canonical models_xgb.py)
    ubj_file = "ubuntu_xgb_test_v1.0.0.ubj"
    ubj_path = tmp_path / ubj_file
    ubj_path.write_bytes(bytes(clf.get_booster().save_raw(raw_format="ubj")))
    ubj_sha = hashlib.sha256(ubj_path.read_bytes()).hexdigest()
    m_ubj = tmp_path / "xgb_ubj_manifest.json"
    m_ubj.write_text(
        json.dumps(
            {
                "model_id": "ubuntu_xgb_test",
                "model_version": "1.0.0",
                "model_type": "xgboost",
                "feature_schema": EXPECTED_UBUNTU_SCHEMA,
                "feature_columns": cols,
                "model_file": ubj_file,
                "artifact_hash": ubj_sha,
                "validation_status": "NOT_QUALIFIED",
                "lifecycle_state": "EXPERIMENTAL",
                "permitted_execution_mode": "shadow",
                "calibration": {"method": "none"},
                "threshold_policy": {"threshold_id": "val_f1", "threshold_value": 0.5, "threshold_comparison": ">="},
            }
        ),
        encoding="utf-8",
    )
    eng_ubj = UbuntuLocalMLEngine(xgb_manifest=str(m_ubj))
    assert eng_ubj.xgb_status == "LOADED_SHADOW_ONLY"
    rec = eng_ubj.evaluate_observation(
        source_event_id="ubu-xgb-1",
        feature_dict={"f1": 4.2, "f2": None},
        rule_triggered=False,
        rule_detection_types=[],
    )
    ref = float(clf.predict_proba(np.array([[4.2, np.nan]], dtype=np.float64))[0, 1])
    assert rec["models"][0]["artifact_format"] == "ubj"
    assert abs(rec["models"][0]["score"] - ref) < 1e-6

    # 2. Joblib format (ubuntu_pipeline.py train_ubuntu_xgboost)
    jl_file = "ubuntu_xgb_jl.joblib"
    jl_path = tmp_path / jl_file
    joblib.dump(clf, jl_path)
    jl_sha = hashlib.sha256(jl_path.read_bytes()).hexdigest()
    m_jl = tmp_path / "xgb_jl_manifest.json"
    m_jl.write_text(
        json.dumps(
            {
                "model_id": "ubuntu_xgb_jl",
                "model_version": "1.0.0",
                "model_type": "xgboost",
                "feature_schema": EXPECTED_UBUNTU_SCHEMA,
                "feature_columns": cols,
                "model_file": jl_file,
                "artifact_hash": jl_sha,
                "qualification_status": "EXPERIMENTAL_UNQUALIFIED",
                "lifecycle_state": "EXPERIMENTAL",
                "permitted_execution_mode": "shadow",
                "calibration": {"threshold": 0.5, "comparison": ">="},
            }
        ),
        encoding="utf-8",
    )
    eng_jl = UbuntuLocalMLEngine(xgb_manifest=str(m_jl))
    assert eng_jl.xgb_status == "LOADED_SHADOW_ONLY"
    rec_jl = eng_jl.evaluate_observation(
        source_event_id="ubu-xgb-2",
        feature_dict={"f1": 4.2, "f2": 4.0},
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert rec_jl["models"][0]["artifact_format"] == "joblib"
    assert rec_jl["emit_ml_detection_event"] is False


def test_ubuntu_pipeline_shadow_logging_uses_data_dir_and_logs_dual_models(tmp_path, monkeypatch, caplog):
    import logging
    from pathlib import Path
    import xgboost as xgb
    from config.settings import config
    from detection.native_features import UBUNTU_NATIVE_MODEL_INPUT_COLUMNS
    from pipeline import UbuntuDetectionPipeline

    cols = list(UBUNTU_NATIVE_MODEL_INPUT_COLUMNS)
    X_if = np.zeros((10, len(cols)), dtype=np.float64)
    X_if[5:, 0] = 1.0
    if_clf = IsolationForest(n_estimators=5, random_state=42)
    if_clf.fit(X_if)
    if_path = tmp_path / "ubu_if.joblib"
    joblib.dump(if_clf, if_path)
    if_sha = hashlib.sha256(if_path.read_bytes()).hexdigest()
    if_m = tmp_path / "if_manifest.json"
    if_m.write_text(
        json.dumps(
            {
                "model_id": "ubu_if_pipe",
                "model_version": "2.0.0",
                "model_type": "isolation_forest",
                "feature_schema": EXPECTED_UBUNTU_SCHEMA,
                "feature_columns": cols,
                "model_file": "ubu_if.joblib",
                "artifact_hash": if_sha,
                "lifecycle_state": "EXPERIMENTAL",
                "permitted_execution_mode": "shadow",
                "threshold_policy": {"threshold_id": "iforest_q98_tie_aware", "threshold_value": -10.0, "threshold_comparison": ">="},
            }
        ),
        encoding="utf-8",
    )

    X_xgb = np.zeros((12, len(cols)), dtype=np.float64)
    X_xgb[6:, 0] = 2.0
    y_xgb = np.array([0] * 6 + [1] * 6, dtype=np.int32)
    xgb_clf = xgb.XGBClassifier(n_estimators=4, max_depth=2, missing=np.nan, eval_metric="logloss", random_state=42, n_jobs=1)
    xgb_clf.fit(X_xgb, y_xgb)
    xgb_path = tmp_path / "ubu_xgb.ubj"
    xgb_path.write_bytes(bytes(xgb_clf.get_booster().save_raw(raw_format="ubj")))
    xgb_sha = hashlib.sha256(xgb_path.read_bytes()).hexdigest()
    xgb_m = tmp_path / "xgb_manifest.json"
    xgb_m.write_text(
        json.dumps(
            {
                "model_id": "ubu_xgb_pipe",
                "model_version": "1.0.0",
                "model_type": "xgboost",
                "feature_schema": EXPECTED_UBUNTU_SCHEMA,
                "feature_columns": cols,
                "model_file": "ubu_xgb.ubj",
                "artifact_hash": xgb_sha,
                "lifecycle_state": "EXPERIMENTAL",
                "permitted_execution_mode": "shadow",
                "threshold_policy": {"threshold_id": "val_f1_opt_fpr_constrained", "threshold_value": 0.5, "threshold_comparison": ">="},
            }
        ),
        encoding="utf-8",
    )

    target_data_dir = tmp_path / "nested_ubuntu_mode_dir"
    monkeypatch.setattr(config, "data_dir", str(target_data_dir))
    monkeypatch.setattr(config, "detection_output_dir", str(target_data_dir / "detections"))
    monkeypatch.setattr(config, "checkpoint_dir", str(target_data_dir / "state"))
    monkeypatch.setattr(config, "outbox_db_path", str(target_data_dir / "outbox.db"))
    monkeypatch.setenv("UBUNTU_LOCAL_IFOREST_MANIFEST", str(if_m))
    monkeypatch.setenv("UBUNTU_LOCAL_XGB_MANIFEST", str(xgb_m))

    test_logger = logging.getLogger("test_ubuntu_pipeline_shadow")
    caplog.set_level(logging.INFO, logger="test_ubuntu_pipeline_shadow")
    pipe = UbuntuDetectionPipeline(logger=test_logger)
    try:
        expected_shadow = target_data_dir / "ml_local_shadow.jsonl"
        assert pipe.local_ml_engine.shadow_log_path == expected_shadow
        assert pipe.local_ml_engine.iforest_status == "LOADED_SHADOW_ONLY"
        assert pipe.local_ml_engine.xgb_status == "LOADED_SHADOW_ONLY"
        assert any("Endpoint local ML status:" in r.message and "ml_local_shadow.jsonl" in r.message for r in caplog.records)

        class _DummyCollector:
            channel = "auth.log"
            current_epoch = 1
            def update_checkpoint(self, record_id, byte_offset):
                pass

        raw_ev = {
            "record_id": 1,
            "byte_offset": 100,
            "channel": "auth.log",
            "epoch": 1,
            "timestamp": "2026-12-22T10:00:00Z",
            "hostname": "ubu-vm-1",
            "raw_message": "Dec 22 10:00:00 ubu-vm-1 sshd[123]: Accepted publickey for vboxuser from 10.0.2.2 port 55555 ssh2",
        }
        pipe._process_channel_records([raw_ev], _DummyCollector(), pipe.normalizer.normalize)

        assert expected_shadow.is_file()
        lines = [json.loads(l) for l in expected_shadow.read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(lines) == 1
        assert lines[0]["combined_mode"] == "SHADOW_ANNOTATED"
        assert lines[0]["emit_ml_detection_event"] is False
        assert lines[0]["double_counting_prevented"] is True
        assert {m["slot"] for m in lines[0]["models"]} == {"isolation_forest", "xgboost"}
    finally:
        pipe.shutdown()

