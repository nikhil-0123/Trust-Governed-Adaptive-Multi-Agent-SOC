import hashlib
import json
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from detection.local_ml_engine import EXPECTED_WINDOWS_SCHEMA, WindowsLocalMLEngine


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_windows_local_ml_unconfigured_fails_closed():
    eng = WindowsLocalMLEngine()
    assert eng.has_models is False
    assert eng.iforest_status == "MODEL_UNCONFIGURED"
    res = eng.evaluate_observation(
        source_event_id="ev-1",
        feature_dict={"f1": 1.0},
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert res["combined_mode"] == "RULE_ONLY"
    assert res["emit_ml_detection_event"] is False


def test_windows_local_ml_canonical_manifest_and_bundle(tmp_path):
    cols = ["f1", "f2", "f3"]
    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", IsolationForest(n_estimators=5, random_state=42)),
    ])
    pipe.fit(np.array([[0.0, 0.0, 0.0], [0.1, 0.2, 0.3], [1.0, 1.0, 1.0], [0.2, 0.1, 0.0]]))
    model_file = "iforest_reference_n100_ms512_v1.0.0.joblib"
    apath = tmp_path / model_file
    joblib.dump(
        {
            "pipeline": pipe,
            "feature_schema": EXPECTED_WINDOWS_SCHEMA,
            "feature_columns": cols,
            "os": "windows",
            "score_orientation": "negated_decision_function",
        },
        apath,
    )
    good_sha = _sha256(apath)

    # Conflicting artifact_hash vs artifact_sha256 must be rejected
    conflict_mpath = tmp_path / "conflict_manifest.json"
    conflict_mpath.write_text(
        json.dumps(
            {
                "model_id": "iforest_reference_n100_ms512",
                "model_version": "1.0.0",
                "model_type": "isolation_forest",
                "feature_schema": EXPECTED_WINDOWS_SCHEMA,
                "feature_columns": cols,
                "model_file": model_file,
                "artifact_hash": good_sha,
                "artifact_sha256": "0" * 64,
                "threshold_policy": {"threshold_id": "iforest_q98", "threshold_value": -10.0, "threshold_comparison": ">="},
            }
        ),
        encoding="utf-8",
    )
    conflict_eng = WindowsLocalMLEngine(iforest_manifest=str(conflict_mpath))
    assert conflict_eng.has_models is False
    assert conflict_eng.iforest_status == "CONFLICTING_ARTIFACT_HASH"

    # Canonical manifest resolves `model_file` automatically & unwraps dict bundle `pipeline`
    canon_mpath = tmp_path / "model_manifest.json"
    canon_mpath.write_text(
        json.dumps(
            {
                "model_id": "iforest_reference_n100_ms512",
                "model_version": "1.0.0",
                "model_type": "isolation_forest",
                "feature_schema": EXPECTED_WINDOWS_SCHEMA,
                "feature_columns": cols,
                "feature_extractor_revision": "ext-rev-123",
                "score_orientation": "higher_is_more_anomalous (-decision_function)",
                "model_file": model_file,
                "artifact_hash": good_sha,
                "validation_status": "QUALIFIED_BENIGN_BASELINE_ONLY",
                "lifecycle_state": "SHADOW",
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
    eng = WindowsLocalMLEngine(iforest_manifest=str(canon_mpath), shadow_log_path=shadow_log)
    assert eng.has_models is True
    assert eng.iforest_status == "LOADED_SHADOW_ONLY"

    rec = eng.evaluate_observation(
        source_event_id="ev-canon-1",
        feature_dict={"f1": 5.0, "f2": 5.0, "f3": 5.0},
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert rec["combined_mode"] == "SHADOW_ANNOTATED"
    assert rec["shadow_anomaly_observed"] is True
    assert rec["emit_ml_detection_event"] is False
    m_res = rec["models"][0]
    assert m_res["artifact_hash"] == good_sha
    assert m_res["feature_extractor_revision"] == "ext-rev-123"
    assert m_res["threshold_id"] == "iforest_q98"
    assert m_res["score_orientation"] == "negated_decision_function"
    assert shadow_log.is_file()


def test_windows_local_ml_ubj_xgboost_platt_parity(tmp_path):
    import math
    import xgboost as xgb

    cols = ["f1", "f2", "f3"]
    X = np.array([
        [0.0, 0.0, np.nan],
        [0.1, 0.2, 0.1],
        [0.2, 0.1, 0.0],
        [5.0, 5.0, 5.0],
        [4.8, 5.1, np.nan],
        [5.2, 4.9, 4.8],
    ], dtype=np.float64)
    y = np.array([0, 0, 0, 1, 1, 1], dtype=np.int32)
    clf = xgb.XGBClassifier(n_estimators=4, max_depth=2, missing=np.nan, random_state=42, eval_metric="logloss")
    clf.fit(X, y)

    ubj_file = "windows_xgb_test_v1.0.0.ubj"
    ubj_path = tmp_path / ubj_file
    ubj_path.write_bytes(bytes(clf.get_booster().save_raw(raw_format="ubj")))
    ubj_sha = _sha256(ubj_path)

    cal = {"method": "sigmoid", "coef": 1.2, "intercept": -0.3}
    mpath = tmp_path / "xgb_manifest.json"
    mpath.write_text(
        json.dumps(
            {
                "model_id": "windows_xgb_test",
                "model_version": "1.0.0",
                "model_type": "xgboost",
                "feature_schema": EXPECTED_WINDOWS_SCHEMA,
                "feature_columns": cols,
                "feature_extractor_revision": "ext-xgb-1",
                "model_file": ubj_file,
                "artifact_hash": ubj_sha,
                "validation_status": "NOT_QUALIFIED",
                "lifecycle_state": "EXPERIMENTAL",
                "permitted_execution_mode": "shadow",
                "calibration": cal,
                "threshold_policy": {
                    "threshold_id": "val_f1_opt_fpr_constrained",
                    "threshold_value": 0.5,
                    "threshold_comparison": ">=",
                },
            }
        ),
        encoding="utf-8",
    )

    eng = WindowsLocalMLEngine(xgb_manifest=str(mpath))
    assert eng.has_models is True
    assert eng.xgb_status == "LOADED_SHADOW_ONLY"

    rec = eng.evaluate_observation(
        source_event_id="ev-xgb-1",
        feature_dict={"f1": 5.0, "f2": 5.0, "f3": None},
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert rec["emit_ml_detection_event"] is False
    m_res = rec["models"][0]
    assert m_res["artifact_format"] == "ubj"
    assert m_res["artifact_hash"] == ubj_sha
    assert m_res["calibration_method"] == "sigmoid"

    # Compare against canonical XGBClassifier.predict_proba + Platt calibration
    raw_ref = float(clf.predict_proba(np.array([[5.0, 5.0, np.nan]], dtype=np.float64))[0, 1])
    clipped = max(1e-6, min(1.0 - 1e-6, raw_ref))
    z = max(-60.0, min(60.0, cal["coef"] * math.log(clipped / (1.0 - clipped)) + cal["intercept"]))
    cal_ref = 1.0 / (1.0 + math.exp(-z))
    assert abs(m_res["raw_score"] - raw_ref) < 1e-6
    assert abs(m_res["score"] - cal_ref) < 1e-6

