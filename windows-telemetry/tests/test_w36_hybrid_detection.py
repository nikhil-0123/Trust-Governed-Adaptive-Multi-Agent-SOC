import hashlib
import json
from pathlib import Path
import sys

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

_WIN_ROOT = Path(__file__).resolve().parents[1]
if str(_WIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_WIN_ROOT))

from detection.local_ml_engine import (
    EXPECTED_WINDOWS_SCHEMA,
    WindowsLocalMLEngine,
    build_windows_ml_detection_result,
)
from detection.native_features import WINDOWS_NATIVE_FEATURE_COLUMNS


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_iforest_bundle(
    tmp_path: Path,
    *,
    validation_status: str = "QUALIFIED",
    lifecycle_state: str = "ACTIVE",
    permitted_mode: str = "hybrid",
    threshold_value: float = -10.0,
    schema: str = EXPECTED_WINDOWS_SCHEMA,
    override_hash: str | None = None,
) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    rng = np.random.RandomState(42)
    X = rng.normal(0.0, 0.05, size=(32, len(WINDOWS_NATIVE_FEATURE_COLUMNS)))
    clf = IsolationForest(n_estimators=10, random_state=42).fit(X)
    art = tmp_path / "win_iforest.joblib"
    joblib.dump({"pipeline": clf, "feature_schema": schema, "feature_columns": list(WINDOWS_NATIVE_FEATURE_COLUMNS)}, art)
    manifest = {
        "os": "windows",
        "model_id": "win_iforest_test",
        "model_type": "isolation_forest",
        "model_version": "1.0.0",
        "feature_schema": schema,
        "feature_columns": list(WINDOWS_NATIVE_FEATURE_COLUMNS),
        "feature_extractor_revision": "test_rev",
        "model_file": art.name,
        "artifact_hash": override_hash or _sha256(art),
        "validation_status": validation_status,
        "lifecycle_state": lifecycle_state,
        "permitted_execution_mode": permitted_mode,
        "threshold_policy": {
            "threshold_id": "test_thr",
            "threshold_value": threshold_value,
            "threshold_comparison": ">=",
        },
    }
    mpath = tmp_path / "model_manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    return mpath


def _sample_features() -> dict:
    return {col: 0.0 for col in WINDOWS_NATIVE_FEATURE_COLUMNS}


def test_w36_rule_only_and_missing_model_fallback(tmp_path):
    engine = WindowsLocalMLEngine(iforest_manifest=str(tmp_path / "missing.json"), shadow_log_path=tmp_path / "shadow.jsonl")
    assert engine.iforest_status == "MANIFEST_MISSING"
    assert not engine.has_models
    ev = engine.evaluate_observation(
        source_event_id="src-1",
        feature_dict=_sample_features(),
        rule_triggered=True,
        rule_detection_types=["windows_bruteforce"],
    )
    assert ev["combined_mode"] == "RULE_ONLY"
    assert ev["emit_ml_detection_event"] is False
    assert ev["emit_experimental_ml_demo_event"] is False


def test_w36_invalid_hash_and_schema_mismatch_rejected(tmp_path):
    bad_hash_manifest = _make_iforest_bundle(tmp_path / "h1", override_hash="0" * 64)
    (tmp_path / "h1").mkdir(exist_ok=True)
    # _make_iforest_bundle wrote directly into tmp_path/h1; ensure parent exists first
    eng_bad = WindowsLocalMLEngine(iforest_manifest=str(bad_hash_manifest))
    assert eng_bad.iforest_status == "ARTIFACT_HASH_MISMATCH"
    assert eng_bad.iforest_slot is None

    bad_schema_dir = tmp_path / "s1"
    bad_schema_dir.mkdir(parents=True, exist_ok=True)
    bad_schema = _make_iforest_bundle(bad_schema_dir, schema="ubuntu_native_features_v1")
    eng_schema = WindowsLocalMLEngine(iforest_manifest=str(bad_schema))
    assert eng_schema.iforest_status.startswith("SCHEMA_MISMATCH:")
    assert eng_schema.iforest_slot is None


def test_w36_qualified_ml_only_and_hybrid_no_double_counting(tmp_path):
    mdir = tmp_path / "qual"
    mdir.mkdir()
    mpath = _make_iforest_bundle(mdir, validation_status="QUALIFIED", lifecycle_state="ACTIVE", permitted_mode="hybrid")
    engine = WindowsLocalMLEngine(iforest_manifest=str(mpath), shadow_log_path=mdir / "shadow.jsonl")
    assert engine.iforest_status == "LOADED_HYBRID"

    # Case A: ML-only (no rule triggered)
    ml_only = engine.evaluate_observation(
        source_event_id="src-ml-1",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert ml_only["combined_mode"] == "HYBRID_AUTHORITATIVE"
    assert ml_only["emit_ml_detection_event"] is True
    det = build_windows_ml_detection_result(ml_only, "src-ml-1")
    assert det is not None
    assert det.detection_type == "windows_ml_anomaly"
    assert det.evidence["authoritative"] is True
    assert det.evidence["experimental_ml_only"] is False

    # Case B: Rule + ML on same observation -> corroboration attached, no second ML event emitted
    hybrid = engine.evaluate_observation(
        source_event_id="src-hyb-1",
        feature_dict=_sample_features(),
        rule_triggered=True,
        rule_detection_types=["windows_bruteforce"],
    )
    assert hybrid["combined_mode"] == "HYBRID_AUTHORITATIVE"
    assert hybrid["emit_ml_detection_event"] is False
    assert hybrid["double_counting_prevented"] is True
    assert hybrid["ml_corroboration"]["authoritative"] is True


def test_w36_experimental_isolation_and_late_telemetry_gate(tmp_path):
    mdir = tmp_path / "exp"
    mdir.mkdir()
    mpath = _make_iforest_bundle(mdir, validation_status="NOT_QUALIFIED", lifecycle_state="EXPERIMENTAL", permitted_mode="shadow")
    engine = WindowsLocalMLEngine(iforest_manifest=str(mpath), shadow_log_path=mdir / "shadow.jsonl")
    assert engine.iforest_status == "LOADED_SHADOW_ONLY"

    # Default experimental demo disabled -> no emission
    ev_off = engine.evaluate_observation(
        source_event_id="src-exp-1",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
        experimental_demo_enabled=False,
    )
    assert ev_off["emit_ml_detection_event"] is False
    assert ev_off["emit_experimental_ml_demo_event"] is False

    # Explicitly enabled in demonstration -> isolated non-authoritative demo event
    ev_on = engine.evaluate_observation(
        source_event_id="src-exp-2",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
        experimental_demo_enabled=True,
    )
    assert ev_on["emit_ml_detection_event"] is False
    assert ev_on["emit_experimental_ml_demo_event"] is True
    det = build_windows_ml_detection_result(ev_on, "src-exp-2")
    assert det is not None
    assert det.detection_type == "windows_experimental_ml_anomaly"
    assert det.severity == "LOW"
    assert det.evidence["experimental_ml_only"] is True
    assert det.evidence["authoritative"] is False

    # Late / unpredictable telemetry skipped by ML
    ev_late = engine.evaluate_observation(
        source_event_id="src-late-1",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
        can_predict=False,
        data_quality_status="LATE_OUT_OF_ORDER",
        experimental_demo_enabled=True,
    )
    assert ev_late["combined_mode"] == "RULE_ONLY"
    assert ev_late["ml_skipped_reason"] == "UNPREDICTABLE:LATE_OUT_OF_ORDER"
    assert ev_late["emit_experimental_ml_demo_event"] is False
