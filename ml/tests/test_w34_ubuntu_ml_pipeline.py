import importlib.util
import json
from pathlib import Path

from ml.public_datasets.native_adapters import (
    iter_ait_auth_log_as_ubuntu_normalized,
    iter_extract_public_ubuntu_feature_rows,
)
from scripts.run_w33b2_public_datasets import (
    train_public_ubuntu_iforest,
    train_public_ubuntu_xgboost,
)


def test_w34_ubuntu_ait_iforest_and_xgb_dual_local_engine(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "ubuntu_local_ml_engine",
        Path("ubuntu-telemetry/detection/local_ml_engine.py"),
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    UbuntuLocalMLEngine = mod.UbuntuLocalMLEngine

    all_rows = []
    # Build 3 distinct public-dataset hosts with benign (0) and attack-window (1) auth.log lines
    for h_idx, host in enumerate(("ubu-pub-1", "ubu-pub-2", "ubu-pub-3")):
        log_path = tmp_path / f"{host}_auth.log"
        lines = []
        for i in range(40):
            sec = i % 60
            minute = 10 + (i // 60)
            if i < 28:
                lines.append(
                    f"Jan 10 04:{minute:02d}:{sec:02d} {host} sshd[10{i}]: Accepted publickey for alice from 10.0.{h_idx}.5 port 500{i} ssh2"
                )
            else:
                lines.append(
                    f"Jan 10 04:{minute:02d}:{sec:02d} {host} sshd[20{i}]: Failed password for invalid user admin from 198.51.100.{10 + h_idx} port 400{i} ssh2"
                )
        log_path.write_text("\n".join(lines), encoding="utf-8")

        stats = {}
        events = iter_ait_auth_log_as_ubuntu_normalized(
            log_path,
            hostname=host,
            year=2022,
            attack_windows=[{"start_utc": "2022-01-10T04:10:28Z", "end_utc": "2022-01-10T04:10:59Z"}],
            default_label=0,
            stats=stats,
        )
        rows = list(iter_extract_public_ubuntu_feature_rows(events, stats=stats))
        assert stats["accepted_rows"] == 40
        assert stats["negative_rows"] == 28
        assert stats["positive_rows"] == 12
        assert stats["can_predict_true"] == 40
        all_rows.extend(rows)

    jsonl_path = tmp_path / "ait_ubuntu_features.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(r) for r in all_rows), encoding="utf-8")

    if_res = train_public_ubuntu_iforest(jsonl_path, tmp_path / "if_out", n_estimators=20, max_samples=32)
    xgb_res = train_public_ubuntu_xgboost(jsonl_path, tmp_path / "xgb_out", n_estimators=10, max_depth=2)

    assert if_res["manifest"]["feature_schema"] == "ubuntu_native_features_v1"
    assert if_res["manifest"]["permitted_execution_mode"] == "shadow"
    assert if_res["manifest"]["distinct_physical_native_hosts"] == 0

    xm = xgb_res["manifest"]
    assert xm["feature_schema"] == "ubuntu_native_features_v1"
    assert xm["split_protocol"] == "cross_host_experimental_host_disjoint"
    assert xm["validation_status"] == "NOT_QUALIFIED"
    assert xm["lifecycle_state"] == "EXPERIMENTAL"
    assert xm["permitted_execution_mode"] == "shadow"
    assert xm["distinct_physical_native_hosts"] == 0
    assert "inference_latency_ms" in xm["evaluation_report"]

    shadow_log = tmp_path / "ml_local_shadow.jsonl"
    eng = UbuntuLocalMLEngine(
        iforest_manifest=if_res["manifest_path"],
        xgb_manifest=xgb_res["manifest_path"],
        shadow_log_path=shadow_log,
    )
    assert eng.iforest_status == "LOADED_SHADOW_ONLY"
    assert eng.xgb_status == "LOADED_SHADOW_ONLY"

    rec = eng.evaluate_observation(
        source_event_id="ubu-ev-1",
        feature_dict=all_rows[-1]["features"],
        rule_triggered=False,
        rule_detection_types=[],
    )
    assert rec["combined_mode"] == "SHADOW_ANNOTATED"
    assert rec["emit_ml_detection_event"] is False
    assert rec["double_counting_prevented"] is True
    assert len(rec["models"]) == 2
    assert {m["slot"] for m in rec["models"]} == {"isolation_forest", "xgboost"}
    assert shadow_log.is_file()


def test_w34g_tie_aware_iforest_threshold_obeys_fpr_budget():
    import numpy as np
    from scripts.run_w33b2_public_datasets import _select_tie_aware_iforest_threshold

    scores = np.array([-0.06202907] * 403 + [0.30977075] * 3, dtype=np.float64)
    thr, exc, ok = _select_tie_aware_iforest_threshold(scores, target_val_fpr=0.02)
    assert ok is True
    assert exc <= 0.02
    assert float(np.mean(scores >= thr)) <= 0.02

    # Exact 6-decimal tie at -0.062029 must step above the tie cluster
    scores_exact = np.array([-0.062029] * 403 + [0.309771] * 3, dtype=np.float64)
    thr2, exc2, ok2 = _select_tie_aware_iforest_threshold(scores_exact, target_val_fpr=0.02)
    assert ok2 is True
    assert exc2 <= 0.02
    assert thr2 > -0.062029
