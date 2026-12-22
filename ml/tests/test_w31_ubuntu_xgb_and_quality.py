import pytest

from ml.native_ml.features import UBUNTU_NATIVE_MODEL_INPUT_COLUMNS
from ml.native_ml.ubuntu_pipeline import (
    UbuntuDatasetUnavailableError,
    audit_ubuntu_dataset_quality,
    train_ubuntu_xgboost,
)


def _make_row(i: int, host: str = "ubu-1", label: int = 0):
    feats = {col: (0.0 if col.endswith("_available") else float(i % 5)) for col in UBUNTU_NATIVE_MODEL_INPUT_COLUMNS}
    return {
        "agent_id": f"agent-{host}",
        "hostname": host,
        "source_event_id": f"ev-{i:04d}",
        "observed_epoch": 1700000000.0 + i * 10.0,
        "can_predict": True,
        "label": label,
        "features": feats,
    }


def test_w31_audit_ubuntu_dataset_quality_and_host_gate():
    rows = [_make_row(i, "ubu-1", i % 2) for i in range(10)]
    q1 = audit_ubuntu_dataset_quality(rows)
    assert q1["total_rows"] == 10
    assert q1["distinct_host_count"] == 1
    assert q1["multi_host_qualified"] is False
    assert q1["supervised_ready"] is False
    assert q1["chronologically_sorted"] is True

    rows2 = rows + [_make_row(10 + i, "ubu-2", i % 2) for i in range(10)]
    q2 = audit_ubuntu_dataset_quality(rows2)
    assert q2["distinct_host_count"] == 2
    assert q2["multi_host_qualified"] is True
    assert q2["supervised_ready"] is True


def test_w31_train_ubuntu_xgboost_fail_closed_and_shadow_manifest(tmp_path):
    # Insufficient rows fails closed
    with pytest.raises(UbuntuDatasetUnavailableError):
        train_ubuntu_xgboost([_make_row(i, "ubu-1", i % 2) for i in range(10)], tmp_path / "fail")

    # Single class fails closed
    with pytest.raises(UbuntuDatasetUnavailableError):
        train_ubuntu_xgboost([_make_row(i, "ubu-1", 0) for i in range(40)], tmp_path / "fail2")

    # Valid synthetic fixture (test-only) produces EXPERIMENTAL / shadow manifest
    rows = [_make_row(i, "ubu-1", i % 2) for i in range(40)]
    res = train_ubuntu_xgboost(rows, tmp_path / "xgb_out", n_estimators=5, max_depth=2)
    m = res["manifest"]
    assert m["os"] == "ubuntu"
    assert m["model_type"] == "xgboost"
    assert m["lifecycle_state"] == "EXPERIMENTAL"
    assert m["permitted_execution_mode"] == "shadow"
    assert m["qualification_status"] == "EXPERIMENTAL_UNQUALIFIED"
    assert len(m["artifact_sha256"]) == 64
