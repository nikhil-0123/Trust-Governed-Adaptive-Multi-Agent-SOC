"""
Tests for Windows Runtime Manifest-Verified XGBoostDetector, Fail-Closed
Validation, Shadow Mode Outbox Isolation, and Hybrid DetectionEmission.
"""

from __future__ import annotations

import builtins
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from pathlib import Path

import numpy as np
import pytest
import xgboost as xgb

from detection.detector import DetectionEngine
from detection.features import BusinessHoursConfig, DeterministicSimClock
from detection.manifest import build_detector_revision_manifest, compute_detector_revision_hash
from detection.xgboost_detector import (
    EXPECTED_MODEL_INPUT_COLUMNS,
    EXPECTED_SCHEMA_VERSION,
    ModelNotAvailableError,
    XGBoostDetector,
)
from output.builder import DetectionEventBuilder
from pipeline import WindowsDetectionPipeline


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_verified_test_bundle(
    target_dir: Path,
    *,
    anomaly_threshold: float = 0.5,
    high_severity_threshold: float = 0.85,
    feature_columns=None,
    schema_version: str = EXPECTED_SCHEMA_VERSION,
    business_hours: BusinessHoursConfig = BusinessHoursConfig("Asia/Kolkata", (0, 1, 2, 3, 4), 8, 18),
):
    """Build a valid tiny deterministic XGBoost Booster + signed manifest for runtime tests."""
    target_dir.mkdir(parents=True, exist_ok=True)
    # Linearly separable synthetic training vectors along f1/f3/is_auth_failure (17 cols)
    X = np.array(
        [
            [0.0, 0.0, 0.0, 0.0, 0.0, 12.0, 0.0, 1, 1, 1, 1, 1, 1, 1, 4624.0, 0.0, 3.0],
            [0.0, 0.0, 0.0, 1.0, 0.0, 14.0, 0.0, 1, 1, 1, 1, 1, 1, 1, 4624.0, 0.0, 3.0],
            [1.0, 1.0, 1.0, 1.0, 0.2, 10.0, 0.0, 1, 1, 1, 1, 1, 1, 1, 4625.0, 1.0, 3.0],
            [6.0, 8.0, 8.0, 3.0, 0.5, 2.0, 1.0, 1, 1, 1, 1, 1, 1, 1, 4625.0, 1.0, 3.0],
            [8.0, 10.0, 12.0, 4.0, 0.6, 3.0, 1.0, 1, 1, 1, 1, 1, 1, 1, 4625.0, 1.0, 3.0],
            [10.0, 12.0, 15.0, 5.0, 0.8, 1.0, 1.0, 1, 1, 1, 1, 1, 1, 1, 4625.0, 1.0, 3.0],
        ],
        dtype=np.float32,
    )
    y = np.array([0, 0, 0, 1, 1, 1], dtype=np.int64)
    clf = xgb.XGBClassifier(n_estimators=10, max_depth=2, learning_rate=0.3, random_state=7, tree_method="hist", n_jobs=1)
    clf.fit(X, y)

    model_file = "xgboost_auth_anomaly_v1.0.0.ubj"
    model_path = target_dir / model_file
    clf.get_booster().save_model(str(model_path))
    digest = _sha256_file(model_path)

    thresholds = {
        "anomaly_threshold": float(anomaly_threshold),
        "high_severity_threshold": float(high_severity_threshold),
        "threshold_selection_source": "test_fixture",
    }
    detector_cfg = {"tree_method": "hist", "n_estimators": 10}
    rules_digest = hashlib.sha256(b"test-rules-digest").hexdigest()
    rev_manifest = build_detector_revision_manifest(
        detector_name="xgboost_auth_anomaly",
        detector_version="1.1.0",
        rules_digest=rules_digest,
        thresholds=thresholds,
        detector_config=detector_cfg,
        model_artifact_digest=digest,
    )
    detector_revision = compute_detector_revision_hash(rev_manifest)

    manifest = {
        "manifest_version": "1.0",
        "model_name": "xgboost_auth_anomaly",
        "model_version": "1.0.0",
        "detector_name": "xgboost_auth_anomaly",
        "detector_version": "1.1.0",
        "detector_revision": detector_revision,
        "rules_digest": rules_digest,
        "schema_version": schema_version,
        "feature_columns": list(feature_columns if feature_columns is not None else EXPECTED_MODEL_INPUT_COLUMNS),
        "model_format": "ubj",
        "model_file": model_file,
        "model_artifact_digest": digest,
        "business_hours_config": {
            "iana_timezone": business_hours.iana_timezone,
            "workdays": list(business_hours.workdays),
            "work_start_hour": business_hours.work_start_hour,
            "work_end_hour": business_hours.work_end_hour,
        },
        "thresholds": thresholds,
        "calibration": {"method": "none", "coef": None, "intercept": None},
        "detector_config": detector_cfg,
    }
    manifest_path = target_dir / "model_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return model_path, manifest_path, manifest


def _auth_contract_event(
    event_id: str,
    record_id: int,
    ts_utc: datetime,
    win_event_id: int,
    user: str = "admin",
    ip: str = "203.0.113.50",
    domain: str = "CORP",
):
    return {
        "event_id": event_id,
        "timestamp": ts_utc.isoformat().replace("+00:00", "Z"),
        "agent_id": "agt-win-test-01",
        "hostname": "WIN-TEST-01",
        "os": "Windows",
        "event_type": "windows_security_event",
        "source_ip": ip,
        "username": user,
        "severity": "medium",
        "detection_type": None,
        "confidence": None,
        "evidence": {
            "windows_event_id": win_event_id,
            "record_id": record_id,
            "log_name": "Security",
            "logon_type": 3,
            "target_user": user,
            "target_domain": domain,
            "schema_version": "2.0",
            "channel_epoch": 1,
        },
    }


class TestXGBoostDetectorVerificationAndFallback:
    def test_fail_closed_on_missing_or_tampered_artifacts(self, tmp_path):
        logger = logging.getLogger("test_xgb_fail_closed")

        # 1. Missing paths -> model_unavailable + raises ModelNotAvailableError
        det_missing = XGBoostDetector(logger, ml_mode="shadow")
        assert det_missing.status == "model_unavailable"
        with pytest.raises(ModelNotAvailableError):
            det_missing.evaluate(_auth_contract_event("e1", 1, datetime(2026, 11, 1, tzinfo=timezone.utc), 4625))

        # 2. Tampered binary -> SHA-256 mismatch fail-closed
        model_path, manifest_path, _ = _create_verified_test_bundle(tmp_path / "tamper")
        model_path.write_bytes(model_path.read_bytes() + b"\x00corrupted")
        det_tampered = XGBoostDetector(logger, model_path=str(model_path), manifest_path=str(manifest_path), ml_mode="hybrid")
        assert det_tampered.status == "model_unavailable"
        assert "SHA-256 mismatch" in (det_tampered.unavailable_reason or "")

        # 3. Column ordering swapped -> fail closed
        swapped_cols = list(EXPECTED_MODEL_INPUT_COLUMNS)
        swapped_cols[0], swapped_cols[1] = swapped_cols[1], swapped_cols[0]
        m2, man2, _ = _create_verified_test_bundle(tmp_path / "cols", feature_columns=swapped_cols)
        det_cols = XGBoostDetector(logger, model_path=str(m2), manifest_path=str(man2), ml_mode="hybrid")
        assert det_cols.status == "model_unavailable"
        assert "feature_columns" in (det_cols.unavailable_reason or "")

        # 4. Schema mismatch -> fail closed
        m3, man3, _ = _create_verified_test_bundle(tmp_path / "schema", schema_version="wrong_v0")
        det_schema = XGBoostDetector(logger, model_path=str(m3), manifest_path=str(man3), ml_mode="hybrid")
        assert det_schema.status == "model_unavailable"
        assert "schema_version" in (det_schema.unavailable_reason or "")

        # 5. BusinessHoursConfig mismatch -> fail closed
        m4, man4, _ = _create_verified_test_bundle(tmp_path / "bh")
        det_bh = XGBoostDetector(
            logger,
            model_path=str(m4),
            manifest_path=str(man4),
            ml_mode="hybrid",
            business_hours_config=BusinessHoursConfig("UTC", (0, 1, 2, 3, 4), 8, 18),
        )
        assert det_bh.status == "model_unavailable"
        assert "BusinessHoursConfig" in (det_bh.unavailable_reason or "")

    def test_missing_xgboost_dependency_preserves_rule_only_operation(self, tmp_path, monkeypatch):
        logger = logging.getLogger("test_xgb_missing_dep")
        m_path, man_path, _ = _create_verified_test_bundle(tmp_path / "dep")

        real_import = builtins.__import__

        def blocked_xgb_import(name, *args, **kwargs):
            if name == "xgboost":
                raise ImportError("Simulated absence of offline ML package xgboost")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", blocked_xgb_import)

        engine = DetectionEngine(
            logger,
            detector_version="1.1.0",
            ml_mode="hybrid",
            ml_model_path=str(m_path),
            ml_manifest_path=str(man_path),
        )
        assert engine.ml_health_status()["status"] == "model_unavailable"

        base = datetime(2026, 11, 1, 20, 0, 0, tzinfo=timezone.utc)
        final_results = []
        for i in range(5):
            ev = _auth_contract_event(f"bf_{i}", i + 1, base + timedelta(seconds=i), 4625)
            final_results = engine.process_event(ev)

        assert len(final_results) == 1
        assert final_results[0].detection_type == "windows_bruteforce_rule"


class TestShadowAndHybridModes:
    def test_shadow_mode_logs_locally_without_emitting_alerts_or_outbox(self, tmp_path, monkeypatch):
        m_path, man_path, manifest = _create_verified_test_bundle(tmp_path / "shadow_model", anomaly_threshold=0.2)
        monkeypatch.setenv("WINDOWS_ML_MODE", "shadow")
        monkeypatch.setenv("WINDOWS_XGBOOST_MODEL_PATH", str(m_path))
        monkeypatch.setenv("WINDOWS_XGBOOST_MANIFEST_PATH", str(man_path))

        logger = logging.getLogger("test_shadow_pipeline")
        pipeline = WindowsDetectionPipeline(logger, execution_mode="TEST", detector_version="1.1.0")
        assert pipeline.engine.ml_mode == "shadow"
        assert pipeline.engine.ml_health_status()["status"] == "ready"

        t0 = datetime(2026, 11, 1, 18, 0, 0, tzinfo=timezone.utc)
        # Warm-up (900s before evaluation window)
        pipeline.engine.ml_detector.feature_extractor.clock = DeterministicSimClock(t0.timestamp() + 2000.0)
        e_warm = _auth_contract_event("warm_0", 1, t0, 4624, user="alice")
        res0 = pipeline.engine.process_event(e_warm)
        for rec in pipeline.engine.drain_shadow_records():
            pipeline.shadow_writer.write_record(rec)
        assert res0 == []

        # Single benign event >= 900s later + burst events (< rule threshold so BruteForceRule doesn't fire on index 1..3)
        for i in range(4):
            ev = _auth_contract_event(f"ev_{i}", 10 + i, t0 + timedelta(seconds=950 + i), 4625, user=f"u{i}")
            results = pipeline.engine.process_event(ev)
            assert all(r.detection_type != "windows_auth_anomaly" for r in results)
            for rec in pipeline.engine.drain_shadow_records():
                pipeline.shadow_writer.write_record(rec)

        shadow_file = Path(pipeline.shadow_writer.output_file)
        assert shadow_file.name == "detections_shadow.jsonl"
        assert shadow_file.is_file()
        shadow_lines = [json.loads(line) for line in shadow_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(shadow_lines) == 5
        assert shadow_lines[-1]["can_predict"] is True
        assert shadow_lines[-1]["model_artifact_digest"] == manifest["model_artifact_digest"]
        assert shadow_lines[-1]["ml_mode"] == "shadow"

        # Confirm zero entries written to active detections.jsonl or Outbox
        assert not Path(pipeline.writer.output_file).exists()
        assert pipeline.outbox.get_pending_count() == 0

    def test_hybrid_mode_emits_verified_detection_with_manifest_digest(self, tmp_path):
        m_path, man_path, manifest = _create_verified_test_bundle(tmp_path / "hybrid_model", anomaly_threshold=0.25)
        logger = logging.getLogger("test_hybrid_engine")
        engine = DetectionEngine(
            logger,
            detector_version="1.1.0",
            ml_mode="hybrid",
            ml_model_path=str(m_path),
            ml_manifest_path=str(man_path),
        )
        assert engine.ml_mode == "hybrid"
        assert engine.ml_health_status()["status"] == "ready"

        t0 = datetime(2026, 11, 1, 20, 0, 0, tzinfo=timezone.utc)
        engine.ml_detector.feature_extractor.clock = DeterministicSimClock(t0.timestamp() + 2000.0)

        # Warm-up
        engine.process_event(_auth_contract_event("h_w0", 1, t0, 4624, user="alice"))
        # Generate attack burst at off-hours (>= 900s later so f1-f7 available)
        ml_detections = []
        for i in range(8):
            ev = _auth_contract_event(f"h_atk_{i}", 10 + i, t0 + timedelta(seconds=950 + i * 2), 4625, user=f"user_{i % 4}")
            res = engine.process_event(ev)
            for item in res:
                if item.detection_type == "windows_auth_anomaly":
                    ml_detections.append((ev, item))

        assert len(ml_detections) > 0
        sample_ev, sample_res = ml_detections[-1]
        assert sample_res.model_artifact_digest == manifest["model_artifact_digest"]
        assert sample_res.detector_name == "xgboost_auth_anomaly"
        built_event = DetectionEventBuilder.build(sample_ev, sample_res)
        assert built_event is not None
        assert built_event.detection_type == "windows_auth_anomaly"
        assert built_event.evidence["detector_revision"] == manifest["detector_revision"]
        assert built_event.evidence["model_artifact_source"] == "verified_local_manifest"
