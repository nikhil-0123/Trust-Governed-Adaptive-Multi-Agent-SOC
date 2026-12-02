"""
Tests for Phase 3B+ Offline Native Windows XGBoost Training, Manifest Export,
and Offline <-> Runtime Feature & Inference Differential Parity.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List

import numpy as np
import pytest
import xgboost as xgb

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WIN_TELEMETRY_ROOT = str(_REPO_ROOT / "windows-telemetry")
if _WIN_TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _WIN_TELEMETRY_ROOT)

from detection.features import (  # noqa: E402
    AuthenticationFeatureExtractor,
    BusinessHoursConfig,
    DeterministicSimClock,
    canonical_auth_from_contract_v1,
)
from detection.xgboost_detector import XGBoostDetector  # noqa: E402

from ml.auth_anomaly import (  # noqa: E402
    MODEL_INPUT_COLUMNS,
    DatasetBuildConfig,
    LabelAssignment,
    ModelTrainingConfig,
    OfflineAuthFeatureExtractor,
    TelemetryOrigin,
    apply_calibration,
    build_auth_feature_dataset,
    feature_dict_to_matrix,
    train_and_export_xgboost_model,
)
from ml.auth_anomaly.cli import main as auth_cli_main  # noqa: E402
from ml.auth_anomaly.extractor import adapt_raw_security_event_to_contract_v1  # noqa: E402
from ml.auth_anomaly.scenarios import (  # noqa: E402
    CoverageStatus,
    LabelUncertainty,
    ScenarioFamily,
    create_pseudonymized_scenario,
    save_scenario_manifest,
)


def _iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _make_raw_security_event(
    event_id: str,
    record_id: int,
    epoch: float,
    win_event_id: int,
    source_ip: str,
    username: str,
    target_domain: str = "CORP",
    logon_type: int = 3,
    hostname: str = "LAB-WIN-01",
    agent_id: str = "agt-lab-01",
) -> Dict[str, Any]:
    return {
        "event_id": event_id,
        "agent_id": agent_id,
        "hostname": hostname,
        "timestamp": _iso_utc(epoch),
        "windows_event_id": win_event_id,
        "record_id": record_id,
        "log_name": "Security",
        "source_ip": source_ip,
        "username": username,
        "target_user": username,
        "target_domain": target_domain,
        "logon_type": logon_type,
        "channel_epoch": 1,
    }


def _build_multi_scenario_dataset(tmp_path: Path):
    """
    Create 6 chronologically separated scenarios (>= 1200s gap between blocks)
    across benign normal 4624/occasional 4625 vs burst 4625 brute-force patterns,
    plus an explicit warmup block (>= 900s before evaluation).
    """
    t0 = 1_700_000_000.0
    events: List[Dict[str, Any]] = []
    rec = 100

    # Train scenario A: warmup + benign 4624/occasional 4625 (15 rows)
    events.append(_make_raw_security_event("w0", rec, t0, 4624, "198.51.100.10", "alice"))
    rec += 1
    events.append(_make_raw_security_event("w1", rec, t0 + 950.0, 4624, "198.51.100.10", "alice"))
    rec += 1
    for i in range(12):
        events.append(_make_raw_security_event(f"tb_{i}", rec, t0 + 980.0 + i * 10.0, 4624, "198.51.100.10", "alice"))
        rec += 1
    events.append(_make_raw_security_event("tb_single_fail", rec, t0 + 1110.0, 4625, "198.51.100.10", "alice"))
    rec += 1

    # Train scenario B: controlled brute force burst (12 rows -> total train ~27 rows >= 60%)
    for i in range(12):
        events.append(
            _make_raw_security_event(
                f"ta_{i}",
                rec,
                t0 + 1150.0 + i * 3.0,
                4625,
                "203.0.113.50",
                f"target_{i % 4}",
            )
        )
        rec += 1

    # Gap >= 1200s -> Val scenarios (~9 rows, 20%)
    # Val scenario C: benign
    for i in range(4):
        events.append(_make_raw_security_event(f"vb_{i}", rec, t0 + 2500.0 + i * 15.0, 4624, "198.51.100.12", "charlie"))
        rec += 1

    # Val scenario D: controlled brute force burst
    for i in range(5):
        events.append(
            _make_raw_security_event(
                f"va_{i}",
                rec,
                t0 + 2600.0 + i * 4.0,
                4625,
                "203.0.113.60",
                f"vtarget_{i % 3}",
            )
        )
        rec += 1

    # Gap >= 1200s -> Test scenarios (~9 rows, 20%)
    # Test scenario E: benign
    for i in range(4):
        events.append(_make_raw_security_event(f"eb_{i}", rec, t0 + 4000.0 + i * 15.0, 4624, "198.51.100.13", "dave"))
        rec += 1

    # Test scenario F: controlled brute force burst
    for i in range(5):
        events.append(
            _make_raw_security_event(
                f"ea_{i}",
                rec,
                t0 + 4100.0 + i * 3.0,
                4625,
                "203.0.113.70",
                f"ttarget_{i % 4}",
            )
        )
        rec += 1

    raw_path = tmp_path / "raw_events.jsonl"
    raw_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    labels = [
        LabelAssignment("sc_train_warmup_benign", 0, "controlled_benign", TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST.value, t0, t0 + 1110.0),
        LabelAssignment("sc_train_attack", 1, "controlled_attack", TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST.value, t0 + 1140.0, t0 + 1200.0),
        LabelAssignment("sc_val_benign", 0, "controlled_benign", TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST.value, t0 + 2490.0, t0 + 2580.0),
        LabelAssignment("sc_val_attack", 1, "controlled_attack", TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST.value, t0 + 2595.0, t0 + 2700.0),
        LabelAssignment("sc_test_benign", 0, "controlled_benign", TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST.value, t0 + 3990.0, t0 + 4080.0),
        LabelAssignment("sc_test_attack", 1, "controlled_attack", TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST.value, t0 + 4095.0, t0 + 4200.0),
    ]

    bh = BusinessHoursConfig(iana_timezone="Asia/Kolkata", workdays=(0, 1, 2, 3, 4), work_start_hour=8, work_end_hour=18)
    ds_cfg = DatasetBuildConfig(
        dataset_name="xgb_parity_ds",
        dataset_version="1.0.0",
        business_hours=bh,
        pseudonymization_salt="xgb-unit-test-salt-123",
        output_format="jsonl",
    )
    ds_dir = tmp_path / "dataset"
    rows, ds_manifest = build_auth_feature_dataset(
        [raw_path],
        labels,
        ds_dir,
        ds_cfg,
        created_at_utc_override="2026-12-01T00:00:00Z",
    )
    return (
        events,
        rows,
        ds_dir / ds_manifest.output_file,
        ds_dir / f"{ds_cfg.dataset_name}_v{ds_cfg.dataset_version}.manifest.json",
        bh,
    )


class TestOfflineRuntimeFeatureParity:
    def test_offline_and_runtime_extractors_match_bit_for_bit(self, tmp_path):
        events, _, _, _, bh = _build_multi_scenario_dataset(tmp_path)
        max_epoch = max(
            datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
            for e in events
        )
        rt_extractor = AuthenticationFeatureExtractor(
            clock=DeterministicSimClock(max_epoch),
            business_hours_config=bh,
        )
        off_extractor = OfflineAuthFeatureExtractor(
            clock=DeterministicSimClock(max_epoch),
            business_hours_config=bh,
        )

        available_f1_seen = False
        for raw_ev in events:
            contract = adapt_raw_security_event_to_contract_v1(raw_ev)
            canon_rt = canonical_auth_from_contract_v1(contract)
            canon_off = canonical_auth_from_contract_v1(contract)
            assert canon_rt is not None and canon_off is not None

            rt_feat, rt_pred = rt_extractor.process_event(canon_rt)
            off_feat, off_pred = off_extractor.process_event(canon_off)
            assert rt_pred == off_pred

            for field_name in (
                "f1_failed_logins_1m",
                "f2_failed_logins_5m",
                "f3_failed_logins_15m",
                "f4_unique_users_per_ip_15m",
                "f5_logon_type_entropy_15m",
                "f6_hour_of_day",
                "f7_is_off_hours",
            ):
                m_rt = getattr(rt_feat, field_name)
                m_off = getattr(off_feat, field_name)
                assert m_rt.is_available == m_off.is_available
                assert m_rt.reason == m_off.reason
                if m_rt.value is None:
                    assert m_off.value is None
                else:
                    assert m_rt.value == pytest.approx(m_off.value, rel=0.0, abs=0.0)

            if rt_feat.f1_failed_logins_1m.is_available:
                available_f1_seen = True

        assert available_f1_seen is True


class TestOfflineXGBoostTrainingAndExport:
    def test_train_evaluate_export_and_runtime_probability_parity(self, tmp_path):
        events, rows, ds_path, ds_manifest_path, bh = _build_multi_scenario_dataset(tmp_path)
        out_dir = tmp_path / "exported_model"
        cfg = ModelTrainingConfig(
            model_name="xgboost_auth_anomaly",
            model_version="1.0.0",
            detector_version="1.1.0",
            model_format="ubj",
            n_estimators=40,
            max_depth=3,
            learning_rate=0.1,
            early_stopping_rounds=10,
            calibration_method="sigmoid",
            embargo_seconds=900.0,
        )
        result = train_and_export_xgboost_model(
            output_dir=out_dir,
            config=cfg,
            business_hours=bh,
            dataset_path=ds_path,
            dataset_manifest_path=ds_manifest_path,
            created_at_utc_override="2026-12-01T00:00:00Z",
        )

        assert result.model_path.is_file()
        assert result.manifest_path.is_file()
        manifest = result.manifest
        assert manifest["schema_version"] == "auth_anomaly_features_v1"
        assert tuple(manifest["feature_columns"]) == MODEL_INPUT_COLUMNS
        assert len(manifest["model_artifact_digest"]) == 64
        assert "bruteforce_rule_test" in manifest["metrics"]["baselines"]
        assert "logreg_test" in manifest["metrics"]["baselines"]
        assert manifest["metrics"]["xgboost"]["test"]["support"] > 0
        assert manifest["contains_synthetic_or_simulated"] is False

        # Load into runtime XGBoostDetector and verify probability parity to < 1e-5
        max_epoch = max(
            datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
            for e in events
        )
        rt_detector = XGBoostDetector(
            logger=logging.getLogger("test_xgb_parity"),
            model_path=str(result.model_path),
            manifest_path=str(result.manifest_path),
            ml_mode="shadow",
            business_hours_config=bh,
            clock=DeterministicSimClock(max_epoch),
        )
        assert rt_detector.status == "ready"
        assert rt_detector.model_artifact_digest == manifest["model_artifact_digest"]

        booster = xgb.Booster()
        booster.load_model(str(result.model_path))
        row_by_id = {r.event_id: r for r in rows}

        scored_count = 0
        for raw_ev in events:
            contract = adapt_raw_security_event_to_contract_v1(raw_ev)
            scored = rt_detector.score_event(contract)
            assert scored is not None
            row = row_by_id[contract["event_id"]]
            assert scored["can_predict"] == row.can_predict
            if scored["can_predict"]:
                X_row = feature_dict_to_matrix(row.to_model_feature_dict())
                raw_off = float(booster.predict(xgb.DMatrix(X_row, missing=np.nan))[0])
                cal_off = float(apply_calibration(np.asarray([raw_off]), manifest["calibration"])[0])
                assert scored["raw_probability"] == pytest.approx(raw_off, abs=1e-5)
                assert scored["probability"] == pytest.approx(cal_off, abs=1e-5)
                scored_count += 1

        assert scored_count == len([r for r in rows if r.can_predict])

    def test_refuses_simulated_fixtures_without_explicit_opt_in(self, tmp_path):
        t0 = 1_700_100_000.0
        salt = "salt-for-sim-refusal-01"
        raw_events = [
            _make_raw_security_event("s0", 1, t0, 4624, "192.168.56.10", "u1"),
            _make_raw_security_event("s1", 2, t0 + 950.0, 4624, "192.168.56.10", "u1"),
            _make_raw_security_event("s2", 3, t0 + 2100.0, 4624, "192.168.56.10", "u1"),
            _make_raw_security_event("s3", 4, t0 + 3300.0, 4625, "192.168.56.20", "u2"),
            _make_raw_security_event("s4", 5, t0 + 3305.0, 4625, "192.168.56.20", "u2"),
        ]
        raw_path = tmp_path / "sim_raw.jsonl"
        raw_path.write_text("\n".join(json.dumps(e) for e in raw_events) + "\n", encoding="utf-8")

        scenarios = [
            create_pseudonymized_scenario(
                scenario_id="sim_sc_0",
                scenario_family=ScenarioFamily.BENIGN_NORMAL_LOGON,
                authorized_endpoint_id="agt-lab-01",
                raw_source_ip="192.168.56.10",
                pseudonymization_salt=salt,
                start_timestamp_utc=_iso_utc(t0),
                end_timestamp_utc=_iso_utc(t0 + 1000.0),
                ground_truth_label=0,
                label_justification="Simulated fixture normal baseline",
                telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
                collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
                expected_event_category="4624",
                authorized_test_purpose="Sim test",
                raw_hostname="LAB-WIN-01",
                expected_observations="4624",
                actual_observed_outcome="2 events",
                independent_evidence_ref="fixture://0",
                label_uncertainty=LabelUncertainty.CONFIRMED,
            ),
            create_pseudonymized_scenario(
                scenario_id="sim_sc_1",
                scenario_family=ScenarioFamily.BENIGN_NORMAL_LOGON,
                authorized_endpoint_id="agt-lab-01",
                raw_source_ip="192.168.56.10",
                pseudonymization_salt=salt,
                start_timestamp_utc=_iso_utc(t0 + 2050.0),
                end_timestamp_utc=_iso_utc(t0 + 2150.0),
                ground_truth_label=0,
                label_justification="Simulated fixture normal mid",
                telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
                collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
                expected_event_category="4624",
                authorized_test_purpose="Sim test",
                raw_hostname="LAB-WIN-01",
                expected_observations="4624",
                actual_observed_outcome="1 event",
                independent_evidence_ref="fixture://1",
                label_uncertainty=LabelUncertainty.CONFIRMED,
            ),
            create_pseudonymized_scenario(
                scenario_id="sim_sc_2",
                scenario_family=ScenarioFamily.CONTROLLED_BRUTE_FORCE,
                authorized_endpoint_id="agt-lab-01",
                raw_source_ip="192.168.56.20",
                pseudonymization_salt=salt,
                start_timestamp_utc=_iso_utc(t0 + 3290.0),
                end_timestamp_utc=_iso_utc(t0 + 3350.0),
                ground_truth_label=1,
                label_justification="Simulated fixture attack",
                telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
                collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
                expected_event_category="4625",
                authorized_test_purpose="Sim test",
                raw_hostname="LAB-WIN-01",
                expected_observations="4625",
                actual_observed_outcome="2 events",
                independent_evidence_ref="fixture://2",
                label_uncertainty=LabelUncertainty.CONFIRMED,
            ),
        ]
        manifest_path = tmp_path / "sim_scenarios.json"
        save_scenario_manifest(scenarios, manifest_path)

        ds_dir = tmp_path / "sim_ds"
        assert auth_cli_main([
            "build-dataset",
            "--raw-jsonl", str(raw_path),
            "--scenario-manifest", str(manifest_path),
            "--output-dir", str(ds_dir),
            "--dataset-name", "sim_ds",
            "--dataset-version", "1.0.0",
            "--salt", salt,
        ]) == 0

        ds_file = ds_dir / "sim_ds_v1.0.0.jsonl"
        assert auth_cli_main(["train-xgb", "--dataset", str(ds_file), "--output-dir", str(tmp_path / "m_out"), "--dry-run"]) == 0

        with pytest.raises(ValueError, match="simulated_test_fixture"):
            auth_cli_main(["train-xgb", "--dataset", str(ds_file), "--output-dir", str(tmp_path / "m_out")])
