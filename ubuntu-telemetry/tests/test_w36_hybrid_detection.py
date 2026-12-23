import hashlib
import json
from pathlib import Path
import sys

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

_UBU_ROOT = Path(__file__).resolve().parents[1]
if str(_UBU_ROOT) not in sys.path:
    sys.path.insert(0, str(_UBU_ROOT))

from detection.local_ml_engine import (
    EXPECTED_UBUNTU_SCHEMA,
    UbuntuLocalMLEngine,
    build_ubuntu_ml_detection_result,
)
from detection.native_features import UBUNTU_NATIVE_FEATURE_COLUMNS


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_ubuntu_iforest_bundle(
    target_dir: Path,
    *,
    validation_status: str = "QUALIFIED",
    lifecycle_state: str = "ACTIVE",
    permitted_mode: str = "hybrid",
    threshold_value: float = -10.0,
    schema: str = EXPECTED_UBUNTU_SCHEMA,
    override_hash: str | None = None,
) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.RandomState(42)
    X = rng.normal(0.0, 0.05, size=(32, len(UBUNTU_NATIVE_FEATURE_COLUMNS)))
    clf = IsolationForest(n_estimators=10, random_state=42).fit(X)
    art = target_dir / "ubuntu_iforest.joblib"
    joblib.dump({"pipeline": clf, "feature_schema": schema, "feature_columns": list(UBUNTU_NATIVE_FEATURE_COLUMNS)}, art)
    manifest = {
        "os": "ubuntu",
        "model_id": "ubuntu_iforest_test",
        "model_type": "isolation_forest",
        "model_version": "2.0.0",
        "feature_schema": schema,
        "feature_columns": list(UBUNTU_NATIVE_FEATURE_COLUMNS),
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
    mpath = target_dir / "model_manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    return mpath


def _sample_features() -> dict:
    return {col: 0.0 for col in UBUNTU_NATIVE_FEATURE_COLUMNS}


def test_w36_ubuntu_qualified_hybrid_and_no_double_counting(tmp_path):
    mpath = _make_ubuntu_iforest_bundle(tmp_path / "qual")
    engine = UbuntuLocalMLEngine(iforest_manifest=str(mpath), shadow_log_path=tmp_path / "shadow.jsonl")
    assert engine.iforest_status == "LOADED_HYBRID"

    ml_only = engine.evaluate_observation(
        source_event_id="ubu-ml-1",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert ml_only["combined_mode"] == "HYBRID_AUTHORITATIVE"
    assert ml_only["emit_ml_detection_event"] is True
    det = build_ubuntu_ml_detection_result(ml_only, "ubu-ml-1")
    assert det is not None
    assert det.detection_type == "ubuntu_ml_anomaly"
    assert det.evidence["authoritative"] is True

    hybrid = engine.evaluate_observation(
        source_event_id="ubu-hyb-1",
        feature_dict=_sample_features(),
        rule_triggered=True,
        rule_detection_types=["ssh_brute_force"],
    )
    assert hybrid["emit_ml_detection_event"] is False
    assert hybrid["double_counting_prevented"] is True
    assert hybrid["ml_corroboration"]["authoritative"] is True


def test_w36_ubuntu_experimental_isolation_and_hash_schema_rejection(tmp_path):
    bad_hash = _make_ubuntu_iforest_bundle(tmp_path / "bad_hash", override_hash="f" * 64)
    assert UbuntuLocalMLEngine(iforest_manifest=str(bad_hash)).iforest_status == "ARTIFACT_HASH_MISMATCH"

    bad_schema = _make_ubuntu_iforest_bundle(tmp_path / "bad_schema", schema="windows_native_features_v1")
    assert UbuntuLocalMLEngine(iforest_manifest=str(bad_schema)).iforest_status.startswith("SCHEMA_MISMATCH:")

    exp_m = _make_ubuntu_iforest_bundle(
        tmp_path / "exp",
        validation_status="NOT_QUALIFIED",
        lifecycle_state="EXPERIMENTAL",
        permitted_mode="shadow",
    )
    eng = UbuntuLocalMLEngine(iforest_manifest=str(exp_m), shadow_log_path=tmp_path / "shadow.jsonl")
    assert eng.iforest_status == "LOADED_SHADOW_ONLY"

    ev_off = eng.evaluate_observation(
        source_event_id="ubu-exp-1",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
        experimental_demo_enabled=False,
    )
    assert ev_off["emit_experimental_ml_demo_event"] is False

    ev_on = eng.evaluate_observation(
        source_event_id="ubu-exp-2",
        feature_dict=_sample_features(),
        rule_triggered=False,
        rule_detection_types=[],
        experimental_demo_enabled=True,
    )
    assert ev_on["emit_experimental_ml_demo_event"] is True
    det = build_ubuntu_ml_detection_result(ev_on, "ubu-exp-2")
    assert det is not None
    assert det.detection_type == "ubuntu_experimental_ml_anomaly"
    assert det.evidence["experimental_ml_only"] is True
    assert det.evidence["authoritative"] is False
