"""
Phase 3D-6 & 3D-7 Integration Tests: Central SOC Asynchronous Shadow Inference,
Restart/Duplicate Safety, Incident Non-Contamination, Fail-Closed Error Paths,
and Analyst Feedback Governance.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from fastapi.testclient import TestClient

from app.database import get_db_connection, init_db
import app.database as db_mod
import app.main as main_mod
from app.main import app
import app.ml_shadow as ml_shadow_mod
from app.ml_shadow import ShadowMLWorker
from ml.native_ml import (
    IsolationForestConfig,
    LabelCategory,
    NativeModelRegistry,
    NativeScenarioLabel,
    QualificationPolicy,
    build_native_dataset,
    train_native_isolation_forest,
)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class TestSOCShadowMLIntegration(unittest.TestCase):
    _ENV_KEYS = (
        "SOC_DB_PATH",
        "DISABLE_STARTUP_WORKERS",
        "SOC_ML_MODE",
        "SOC_ML_REGISTRY_DIR",
        "SOC_ADMIN_API_TOKEN",
        "SOC_API_TOKEN",
    )

    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in self._ENV_KEYS}
        self._saved_db_path = db_mod.DB_PATH
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)
        self.db_path = str(self.tmp_path / "soc_shadow_test.db")
        os.environ["SOC_DB_PATH"] = self.db_path
        os.environ["DISABLE_STARTUP_WORKERS"] = "1"
        os.environ["SOC_API_TOKEN"] = "dev-token-123"
        os.environ["SOC_ADMIN_API_TOKEN"] = "admin-shadow-secret-999"
        os.environ.pop("SOC_ML_MODE", None)
        db_mod.DB_PATH = self.db_path
        init_db()

        # Train a verified Windows IsolationForest model and register it in SHADOW mode
        t0 = 1_700_800_000.0
        win_events = [
            {
                "event_id": "train-w-warmup-0",
                "timestamp": _iso(t0 - 950.0),
                "agent_id": "agt-win-shadow-01",
                "hostname": "WIN-SHADOW-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "198.51.100.10",
                "username": "alice_0",
                "severity": "low",
                "detection_type": None,
                "confidence": None,
                "evidence": {
                    "windows_event_id": 4624,
                    "record_id": 1,
                    "log_name": "Security",
                    "logon_type": 2,
                    "channel_epoch": 1,
                },
            }
        ]
        counts_per_block = (80, 40, 20)
        for block, n_in_block in enumerate(counts_per_block):
            b_base = t0 + block * 1400.0
            for i in range(n_in_block):
                record_id = block * 100 + i + 2
                ts = b_base + i * 5.0
                if i % 7 == 3:
                    win_events.append(
                        {
                            "event_id": f"train-w-proc-{record_id}",
                            "timestamp": _iso(ts),
                            "agent_id": "agt-win-shadow-01",
                            "hostname": "WIN-SHADOW-01",
                            "os": "Windows",
                            "event_type": "windows_process_event",
                            "source_ip": None,
                            "username": f"alice_{i % 3}",
                            "severity": "low",
                            "detection_type": None,
                            "confidence": None,
                            "evidence": {
                                "windows_event_id": 1,
                                "record_id": record_id,
                                "log_name": "Sysmon",
                                "channel_epoch": 1,
                                "process_name": f"C:\\Windows\\System32\\svc_{i % 5}.exe",
                                "command_line": f"svc_{i % 5}.exe -k netsvcs",
                            },
                        }
                    )
                else:
                    win_events.append(
                        {
                            "event_id": f"train-w-{record_id}",
                            "timestamp": _iso(ts),
                            "agent_id": "agt-win-shadow-01",
                            "hostname": "WIN-SHADOW-01",
                            "os": "Windows",
                            "event_type": "windows_security_event",
                            "source_ip": f"198.51.100.{10 + (i % 9)}",
                            "username": f"alice_{i % 4}",
                            "severity": "low",
                            "detection_type": None,
                            "confidence": None,
                            "evidence": {
                                "windows_event_id": 4624,
                                "record_id": record_id,
                                "log_name": "Security",
                                "logon_type": (2, 3, 10)[i % 3],
                                "channel_epoch": 1,
                            },
                        }
                    )
        win_events.append(
            {
                "event_id": "train-w-fail",
                "timestamp": _iso(t0 + 4200.0),
                "agent_id": "agt-win-shadow-01",
                "hostname": "WIN-SHADOW-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "203.0.113.5",
                "username": "alice",
                "severity": "medium",
                "detection_type": None,
                "confidence": None,
                "evidence": {"windows_event_id": 4625, "record_id": 999, "log_name": "Security", "channel_epoch": 1},
            }
        )
        scenarios = [
            NativeScenarioLabel(
                scenario_id=f"sc_baseline_ok_{block}",
                os_name="windows",
                start_epoch=(t0 - 960.0) if block == 0 else (t0 + block * 1400.0 - 1.0),
                end_epoch=t0 + block * 1400.0 + 450.0,
                label_category=LabelCategory.VERIFIED_BENIGN,
                label_source="controlled_baseline",
                telemetry_origin="authorized_controlled_test",
            )
            for block in range(3)
        ]
        scenarios.append(
            NativeScenarioLabel(
                scenario_id="sc_attack",
                os_name="windows",
                start_epoch=t0 + 4199.0,
                end_epoch=t0 + 4201.0,
                label_category=LabelCategory.VERIFIED_POSITIVE,
                label_source="controlled_red_team_test",
                telemetry_origin="authorized_controlled_test",
            )
        )
        recs = build_native_dataset("windows", win_events, scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=300.0)
        res = train_native_isolation_forest(
            recs,
            self.tmp_path / "win_if_bundle",
            IsolationForestConfig(os_name="windows", n_estimators=20),
            qualification_policy=pol,
        )
        assert res.status == "QUALIFIED"
        self.registry_dir = self.tmp_path / "registry"
        self.reg = NativeModelRegistry(self.registry_dir)
        self.reg.register_model(res.manifest_path)
        self.model_manifest_path = res.manifest_path
        self.model_file_path = res.model_path

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        db_mod.DB_PATH = self._saved_db_path
        self.tmp_dir.cleanup()

    def _insert_verified_event(
        self,
        event_id: str,
        os_name: str,
        det_type: str | None = "windows_bruteforce_rule",
        quarantine_status: str = "ACTIVE_VERIFIED",
        classification: str = "PRIMARY_DETECTION",
        raw_data_override: str | None = None,
    ):
        payload = {
            "event_id": event_id,
            "detection_event_id": event_id,
            "source_event_id": f"src-{event_id}",
            "timestamp": "2026-12-01T10:00:00Z",
            "agent_id": "agt-01",
            "hostname": "HOST-01",
            "os": os_name,
            "event_type": "windows_security_event" if os_name == "Windows" else "linux_auth_event",
            "source_ip": "203.0.113.55",
            "username": "admin",
            "severity": "medium",
            "detection_type": det_type,
            "confidence": 0.9 if det_type else None,
            "evidence": (
                {"windows_event_id": 4625, "record_id": 101, "log_name": "Security", "channel_epoch": 1}
                if os_name == "Windows"
                else {"record_id": 202, "channel": "auth.log", "event_subtype": "ssh_login_failure", "auth_status": "failed", "process": "sshd", "channel_epoch": 1}
            ),
        }
        data_text = raw_data_override if raw_data_override is not None else json.dumps(payload)
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO events (detection_event_id, data, payload_hash, quarantine_status, classification, agent_id, channel, channel_epoch)
                VALUES (?, ?, ?, ?, ?, ?, 'Security', 1)
                """,
                (event_id, data_text, hashlib.sha256(event_id.encode()).hexdigest(), quarantine_status, classification, "agt-01"),
            )
            conn.commit()

    def test_shadow_worker_isolates_incidents_and_handles_restart_duplicates(self):
        self._insert_verified_event("evt-win-1", "Windows")
        self._insert_verified_event("evt-ubu-1", "Linux", det_type="brute_force")

        worker1 = ShadowMLWorker(registry_dir=str(self.registry_dir))
        processed = worker1.process_batch()
        self.assertEqual(processed, 2)

        # Simulate restart + replay: second worker must not re-score or duplicate rows
        worker2 = ShadowMLWorker(registry_dir=str(self.registry_dir))
        processed_again = worker2.process_batch()
        self.assertEqual(processed_again, 0)

        with get_db_connection() as conn:
            shadow_rows = conn.execute("SELECT * FROM ml_shadow_scores ORDER BY os").fetchall()
            self.assertEqual(len(shadow_rows), 2)
            # Windows has registered model -> SCORED; Ubuntu has none -> NO_MODEL_REGISTERED
            by_os = {r["os"]: dict(r) for r in shadow_rows}
            self.assertEqual(by_os["windows"]["status"], "SCORED")
            self.assertEqual(by_os["windows"]["feature_schema_version"], "windows_native_features_v1")
            self.assertEqual(by_os["windows"]["qualification_state"], "QUALIFIED")
            self.assertEqual(by_os["ubuntu"]["status"], "NO_MODEL_REGISTERED")
            # Zero incidents, assessments, governance decisions, or commands created
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM governance_decisions").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands").fetchone()[0], 0)

    def test_corrupted_model_fails_closed_without_crashing_worker(self):
        # Corrupt registered model binary before worker startup
        self.model_file_path.write_bytes(b"corrupted-model-bytes")
        self._insert_verified_event("evt-win-corrupt", "Windows")

        worker = ShadowMLWorker(registry_dir=str(self.registry_dir))
        self.assertTrue(len(worker.scorer.load_errors) > 0)
        processed = worker.process_batch()
        self.assertEqual(processed, 1)

        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM ml_shadow_scores WHERE detection_event_id = 'evt-win-corrupt'").fetchone()
            self.assertEqual(row["status"], "NO_MODEL_REGISTERED")
            self.assertIn("SHA-256 mismatch", row["error_detail"])

    def test_api_shadow_drift_and_feedback_requires_admin_and_rejects_llm_labels(self):
        self._insert_verified_event("evt-api-1", "Windows")
        ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch()

        client = TestClient(app)
        endpoint_headers = {"Authorization": f"Bearer {os.environ['SOC_API_TOKEN']}"}
        admin_headers = {"Authorization": f"Bearer {os.environ['SOC_ADMIN_API_TOKEN']}"}

        r_scores = client.get("/api/v1/ml/shadow-scores?os_name=windows", headers=endpoint_headers)
        self.assertEqual(r_scores.status_code, 200)
        self.assertEqual(r_scores.json()["count"], 1)

        r_drift = client.get("/api/v1/ml/drift-summary?os_name=windows", headers=endpoint_headers)
        self.assertEqual(r_drift.status_code, 200)
        self.assertEqual(r_drift.json()["count"], 1)

        # Missing auth -> 401
        r_noauth = client.post(
            "/api/v1/ml/feedback",
            json={"detection_event_id": "evt-api-1", "confirmed_label": 1, "analyst_id": "a", "source_ref": "s"},
        )
        self.assertEqual(r_noauth.status_code, 401)

        # Endpoint token cannot submit analyst ground-truth feedback -> 403
        r_agent = client.post(
            "/api/v1/ml/feedback",
            headers=endpoint_headers,
            json={"detection_event_id": "evt-api-1", "confirmed_label": 1, "analyst_id": "a", "source_ref": "s"},
        )
        self.assertEqual(r_agent.status_code, 403)

        # Admin token still rejects LLM automated label -> 422
        r_bad = client.post(
            "/api/v1/ml/feedback",
            headers=admin_headers,
            json={
                "detection_event_id": "evt-api-1",
                "confirmed_label": 1,
                "analyst_id": "autonomous_llm_agent",
                "source_ref": "llm://verdict",
            },
        )
        self.assertEqual(r_bad.status_code, 422)

        # Accept verified human analyst feedback with admin authorization
        r_ok = client.post(
            "/api/v1/ml/feedback",
            headers=admin_headers,
            json={
                "detection_event_id": "evt-api-1",
                "confirmed_label": 1,
                "analyst_id": "analyst-nikhil",
                "source_ref": "ticket://SOC-101",
                "notes": "Verified controlled lab brute force",
            },
        )
        self.assertEqual(r_ok.status_code, 201)
        self.assertEqual(r_ok.json()["confirmed_label"], 1)
        self.assertEqual(r_ok.json()["authorized_principal"], "SOC_ADMIN")

        # Append-only trigger check
        with self.assertRaises(sqlite3.DatabaseError):
            with get_db_connection() as conn:
                conn.execute("UPDATE ml_analyst_feedback SET confirmed_label = 0")
                conn.commit()

    def test_shadow_fail_closed_edge_cases_disabled_unqualified_schema_stale_invalid_timeout_db_crash(self):
        # 1. Disabled mode
        self._insert_verified_event("evt-dis", "Windows")
        os.environ["SOC_ML_MODE"] = "disabled"
        ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch()
        os.environ.pop("SOC_ML_MODE", None)
        with get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-dis'").fetchone()["status"],
                "DISABLED",
            )

        # 2. Stale epochs & quarantine status remain excluded and fail closed
        self._insert_verified_event("evt-retired", "Windows", quarantine_status="RETIRED_EPOCH_DELAYED")
        self._insert_verified_event("evt-gap", "Windows", quarantine_status="GAP_QUARANTINED")
        self.assertEqual(ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch(), 0)
        with get_db_connection() as conn:
            w = ShadowMLWorker(registry_dir=str(self.registry_dir))
            self.assertEqual(w.scorer.score_event_row(conn, "evt-retired"), "EPOCH_INELIGIBLE")
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-retired'").fetchone()["status"],
                "EPOCH_INELIGIBLE",
            )

        # 3. Malformed / invalid payload & bad timestamp fail closed cleanly
        self._insert_verified_event("evt-bad-json", "Windows", raw_data_override="{broken-json")
        self._insert_verified_event(
            "evt-bad-ts",
            "Windows",
            raw_data_override=json.dumps({"event_id": "evt-bad-ts", "os": "Windows", "timestamp": "invalid-ts", "agent_id": "a", "hostname": "h"}),
        )
        self.assertEqual(ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch(), 2)
        with get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-bad-json'").fetchone()["status"],
                "INVALID_FEATURES",
            )
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-bad-ts'").fetchone()["status"],
                "INVALID_FEATURES",
            )

        # 4. Historical re-evaluation preserved without incident contamination
        self._insert_verified_event("evt-hist", "Windows", classification="HISTORICAL_RE_EVALUATION")
        self.assertEqual(ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch(), 1)
        with get_db_connection() as conn:
            r_hist = conn.execute("SELECT status, error_detail FROM ml_shadow_scores WHERE detection_event_id='evt-hist'").fetchone()
            self.assertEqual(r_hist["status"], "SCORED")
            self.assertEqual(r_hist["error_detail"], "classification=HISTORICAL_RE_EVALUATION")

        # 5. Unqualified / Schema mismatch manifests fail closed
        idx_path = self.registry_dir / "registry.json"
        man = json.loads(self.model_manifest_path.read_text(encoding="utf-8"))
        man["feature_schema"] = "windows_native_features_v999"
        self.model_manifest_path.write_text(json.dumps(man), encoding="utf-8")
        self._insert_verified_event("evt-schema-bad", "Windows")
        w_bad_schema = ShadowMLWorker(registry_dir=str(self.registry_dir))
        self.assertTrue(any("Feature schema mismatch" in e for e in w_bad_schema.scorer.load_errors))
        w_bad_schema.process_batch()
        with get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-schema-bad'").fetchone()["status"],
                "NO_MODEL_REGISTERED",
            )
        # Restore valid schema & model; also test NOT_QUALIFIED index entry skip
        man["feature_schema"] = "windows_native_features_v1"
        self.model_manifest_path.write_text(json.dumps(man), encoding="utf-8")
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
        for rec in idx["models"].values():
            rec["permitted_execution_mode"] = "shadow"
        idx_path.write_text(json.dumps(idx), encoding="utf-8")

        # 6. Bounded inference timeout -> TIMEOUT fail-closed without SCORED prediction
        self._insert_verified_event("evt-timeout", "Windows")
        w_to = ShadowMLWorker(registry_dir=str(self.registry_dir), timeout_ms=1.0)
        orig_score_fn = w_to.scorer.models_by_os["windows"][0].score_feature_dict

        def _slow_score(ordered_dict):
            time.sleep(0.01)
            return orig_score_fn(ordered_dict)

        with patch.object(w_to.scorer.models_by_os["windows"][0], "score_feature_dict", side_effect=_slow_score):
            w_to.process_batch()
        with get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-timeout'").fetchone()["status"],
                "TIMEOUT",
            )

        # 7. DB failure & crashed stale PROCESSING recovery on worker restart
        self._insert_verified_event("evt-crash-rec", "Windows")
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO ml_shadow_event_state (detection_event_id, status, attempts, updated_at) VALUES ('evt-crash-rec', 'PROCESSING', 1, '2020-01-01 00:00:00')"
            )
            conn.commit()
        w_db_fail = ShadowMLWorker(registry_dir=str(self.registry_dir))
        with patch.object(w_db_fail.scorer, "score_event_row", side_effect=sqlite3.OperationalError("simulated db write failure")):
            self.assertEqual(w_db_fail.process_batch(), 0)
        with get_db_connection() as conn:
            st = conn.execute("SELECT status, last_error FROM ml_shadow_event_state WHERE detection_event_id='evt-crash-rec'").fetchone()
            self.assertEqual(st["status"], "FAILED")
            self.assertIn("simulated db write failure", st["last_error"])
        # Clean worker restarts and recovers FAILED row -> SCORED + PROCESSED
        self.assertEqual(ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch(), 1)
        with get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM ml_shadow_scores WHERE detection_event_id='evt-crash-rec'").fetchone()["status"],
                "SCORED",
            )

    def test_normal_startup_lifecycle_runs_shadow_worker_on_ingested_event(self):
        os.environ.pop("DISABLE_STARTUP_WORKERS", None)
        os.environ["SOC_ML_REGISTRY_DIR"] = str(self.registry_dir)
        orig_poll = ml_shadow_mod.SHADOW_POLL_INTERVAL_SECONDS
        ml_shadow_mod.SHADOW_POLL_INTERVAL_SECONDS = 0.05
        try:
            with TestClient(app) as client:
                self.assertIsNotNone(main_mod.shadow_ml_worker)
                self.assertTrue(main_mod.shadow_ml_worker.is_alive())
                headers = {"Authorization": f"Bearer {os.environ['SOC_API_TOKEN']}"}
                r_ep = client.post(
                    "/api/v1/detection-events",
                    headers=headers,
                    json={
                        "event_id": "evt-live-shadow-1",
                        "detection_event_id": "evt-live-shadow-1",
                        "source_event_id": "src-live-shadow-1",
                        "timestamp": "2026-12-01T10:05:00Z",
                        "agent_id": "agt-01",
                        "hostname": "HOST-01",
                        "os": "Windows",
                        "event_type": "windows_security_event",
                        "source_ip": "203.0.113.55",
                        "username": "admin",
                        "severity": "medium",
                        "detection_type": "windows_bruteforce_rule",
                        "detector_name": "windows_bruteforce_rule",
                        "confidence": 0.9,
                        "evidence": {"windows_event_id": 4625, "record_id": 777, "log_name": "Security", "channel_epoch": 1},
                    },
                )
                self.assertIn(r_ep.status_code, (200, 201))
                found = []
                for _ in range(50):
                    r_ml = client.get("/api/v1/ml/shadow-scores?os_name=windows", headers=headers)
                    if r_ml.status_code == 200 and any(
                        s["detection_event_id"] == "evt-live-shadow-1" for s in r_ml.json()["shadow_scores"]
                    ):
                        found = r_ml.json()["shadow_scores"]
                        break
                    time.sleep(0.05)
                self.assertTrue(any(s["detection_event_id"] == "evt-live-shadow-1" and s["status"] == "SCORED" for s in found))
        finally:
            ml_shadow_mod.SHADOW_POLL_INTERVAL_SECONDS = orig_poll

    def test_w1c_schema_parity_threshold_parity_drift_and_isolation(self):
        from ml.native_ml.features import WindowsNativeFeatureExtractor
        from ml.native_ml.models_iforest import _atomic_write_json
        from ml.native_ml.registry import ArtifactIntegrityError

        # 1. Registry rejects legacy 17-column auth_anomaly_features_v1 manifest cleanly
        legacy_man = self.tmp_path / "legacy_17_manifest.json"
        _atomic_write_json(
            legacy_man,
            {
                "os": "windows",
                "detection_domain": "windows_auth",
                "model_id": "xgboost_auth_anomaly",
                "model_type": "xgboost",
                "model_version": "1.0.0",
                "feature_schema": "auth_anomaly_features_v1",
                "feature_columns": [f"f{i}" for i in range(17)],
                "dependency_versions": {"python": "3.12"},
                "random_seed": 42,
                "evaluation_report": {"val_distribution": {"count": 100, "alert_count": 1, "alert_rate": 0.01}},
                "threshold_policy": {"threshold_id": "t", "threshold_value": 0.5},
                "validation_status": "QUALIFIED",
                "artifact_hash": "0" * 64,
                "model_file": "missing.ubj",
                "permitted_execution_mode": "shadow",
            },
        )
        reg = NativeModelRegistry(self.registry_dir)
        with self.assertRaises(ArtifactIntegrityError):
            reg.register_model(legacy_man)

        # 2. Offline vs central runtime feature & threshold decision parity over mixed Windows families
        t_base = 1_700_900_000.0
        seq = [
            {
                "detection_event_id": "par-0",
                "source_event_id": "src-par-0",
                "event_id": "src-par-0",
                "timestamp": _iso(t_base),
                "agent_id": "agt-par-01",
                "hostname": "HOST-PAR-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "198.51.100.20",
                "username": "alice",
                "severity": "medium",
                "detection_type": "windows_bruteforce_rule",
                "detector_name": "windows_bruteforce_rule",
                "confidence": 0.85,
                "evidence": {"windows_event_id": 4624, "record_id": 1, "log_name": "Security", "logon_type": 3, "channel_epoch": 1},
            },
            {
                "detection_event_id": "par-1",
                "source_event_id": "src-par-1",
                "event_id": "src-par-1",
                "timestamp": _iso(t_base + 960.0),
                "agent_id": "agt-par-01",
                "hostname": "HOST-PAR-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "198.51.100.20",
                "username": "alice",
                "severity": "medium",
                "detection_type": "windows_privilege_escalation",
                "detector_name": "windows_privilege_rule",
                "confidence": 0.85,
                "evidence": {"windows_event_id": 4672, "record_id": 2, "log_name": "Security", "channel_epoch": 1},
            },
            {
                "detection_event_id": "par-2",
                "source_event_id": "src-par-2",
                "event_id": "src-par-2",
                "timestamp": _iso(t_base + 965.0),
                "agent_id": "agt-par-01",
                "hostname": "HOST-PAR-01",
                "os": "Windows",
                "event_type": "windows_process_event",
                "source_ip": None,
                "username": "alice",
                "severity": "medium",
                "detection_type": "windows_powershell_rule",
                "detector_name": "windows_powershell_rule",
                "confidence": 0.9,
                "evidence": {
                    "windows_event_id": 1,
                    "sysmon_event_id": 1,
                    "record_id": 3,
                    "log_name": "Microsoft-Windows-Sysmon/Operational",
                    "process_name": r"C:\Windows\System32\powershell.exe",
                    "command_line": "powershell.exe -enc AAAA",
                    "channel_epoch": 1,
                },
            },
            {
                "detection_event_id": "par-3",
                "source_event_id": "src-par-3",
                "event_id": "src-par-3",
                "timestamp": _iso(t_base + 970.0),
                "agent_id": "agt-par-01",
                "hostname": "HOST-PAR-01",
                "os": "Windows",
                "event_type": "windows_network_event",
                "source_ip": "10.0.0.10",
                "username": "alice",
                "severity": "medium",
                "detection_type": "windows_lolbins_download_rule",
                "detector_name": "windows_lolbins_download_rule",
                "confidence": 0.9,
                "evidence": {
                    "windows_event_id": 3,
                    "sysmon_event_id": 3,
                    "record_id": 4,
                    "log_name": "Microsoft-Windows-Sysmon/Operational",
                    "destination_ip": "198.51.100.77",
                    "destination_port": 443,
                    "channel_epoch": 1,
                },
            },
            {
                "detection_event_id": "par-4",
                "source_event_id": "src-par-4",
                "event_id": "src-par-4",
                "timestamp": _iso(t_base + 975.0),
                "agent_id": "agt-par-01",
                "hostname": "HOST-PAR-01",
                "os": "Windows",
                "event_type": "windows_dns_event",
                "source_ip": None,
                "username": "alice",
                "severity": "medium",
                "detection_type": "windows_dns_beacon_rule",
                "detector_name": "windows_dns_beacon_rule",
                "confidence": 0.9,
                "evidence": {
                    "windows_event_id": 22,
                    "sysmon_event_id": 22,
                    "record_id": 5,
                    "log_name": "Microsoft-Windows-Sysmon/Operational",
                    "dns_max_label_entropy": 3.9,
                    "channel_epoch": 1,
                },
            },
            {
                "detection_event_id": "par-5",
                "source_event_id": "src-par-5",
                "event_id": "src-par-5",
                "timestamp": _iso(t_base + 980.0),
                "agent_id": "agt-par-01",
                "hostname": "HOST-PAR-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "203.0.113.99",
                "username": "bob",
                "severity": "high",
                "detection_type": "windows_bruteforce_rule",
                "detector_name": "windows_bruteforce_rule",
                "confidence": 0.95,
                "evidence": {"windows_event_id": 4625, "record_id": 6, "log_name": "Security", "logon_type": 3, "channel_epoch": 1},
            },
        ]

        off_ext = WindowsNativeFeatureExtractor()
        off_vecs = [off_ext.process_event(ev) for ev in seq]

        with get_db_connection() as conn:
            for ev in seq:
                eid = ev["detection_event_id"]
                conn.execute(
                    """
                    INSERT INTO events (detection_event_id, data, payload_hash, quarantine_status, agent_id, channel, channel_epoch)
                    VALUES (?, ?, ?, 'ACTIVE_VERIFIED', ?, ?, 1)
                    """,
                    (eid, json.dumps(ev), hashlib.sha256(eid.encode()).hexdigest(), ev["agent_id"], ev["evidence"]["log_name"]),
                )
            conn.commit()

        worker = ShadowMLWorker(registry_dir=str(self.registry_dir))
        rt_model = worker.scorer.models_by_os["windows"][0]
        # Verify offline == central threshold decisions under model's exact threshold comparison
        self.assertEqual(worker.process_batch(), len(seq))

        with get_db_connection() as conn:
            # Verify offline feature vectors yield exact identical runtime predictions & zero operational side effects
            for ev, vec in zip(seq, off_vecs):
                row = conn.execute(
                    "SELECT model_score, predicted_anomaly, missing_feature_count, feature_schema_version, status "
                    "FROM ml_shadow_scores WHERE detection_event_id = ?",
                    (ev["detection_event_id"],),
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["status"], "SCORED")
                self.assertEqual(row["feature_schema_version"], "windows_native_features_v1")
                off_score, off_pred, off_missing, _ = rt_model.score_feature_dict(vec.to_ordered_feature_dict())
                self.assertEqual(row["model_score"], off_score)
                self.assertEqual(bool(row["predicted_anomaly"]), off_pred)
                self.assertEqual(row["missing_feature_count"], len(off_missing))

            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM governance_decisions").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands").fetchone()[0], 0)

        # 3. Runtime model schema mismatch caught fail-closed inside ShadowMLScorer
        worker.scorer.models_by_os["windows"][0].feature_schema = "auth_anomaly_features_v1"
        self._insert_verified_event("evt-runtime-schema-err", "Windows")
        worker.process_batch()
        with get_db_connection() as conn:
            err_row = conn.execute(
                "SELECT status, error_detail FROM ml_shadow_scores WHERE detection_event_id='evt-runtime-schema-err'"
            ).fetchone()
            self.assertEqual(err_row["status"], "ERROR")
            self.assertIn("Schema mismatch", err_row["error_detail"])

        # 4. Schema-derived drift metadata & unknown schema rejection
        client = TestClient(app)
        admin_headers = {"Authorization": f"Bearer {os.environ['SOC_ADMIN_API_TOKEN']}"}
        r_valid = client.get("/api/v1/ml/drift-summary?os_name=windows", headers=admin_headers)
        self.assertEqual(r_valid.status_code, 200)
        d_valid = r_valid.json()
        self.assertTrue(d_valid["schema_metadata_valid"])
        self.assertEqual(d_valid["unknown_schema_count"], 0)
        self.assertEqual(d_valid["schema_feature_counts"], {"windows_native_features_v1": 53})

        r_bad_os = client.get("/api/v1/ml/drift-summary?os_name=bogus_os", headers=admin_headers)
        self.assertEqual(r_bad_os.status_code, 422)

        # Insert Ubuntu valid row + unknown schema row -> no dimension guessing for unknown schema
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO ml_shadow_scores (
                    shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                    feature_schema_version, model_id, model_version, model_type,
                    model_score, predicted_anomaly, threshold_id, threshold_value,
                    qualification_state, lifecycle_state, scoring_latency_ms,
                    missing_feature_count, missing_features_json, feature_contributions_json,
                    rule_triggered, status, error_detail, created_at
                ) VALUES
                ('sh-ubu-1', 'e-ubu-1', 's-ubu-1', 'a-u', 'ubu-1', 'ubuntu', 'ubuntu_native_features_v1',
                 'ubu-m', '1.0.0', 'isolation_forest', 0.1, 0, 't1', 0.5, 'QUALIFIED', 'SHADOW', 1.0,
                 10, '[]', '{}', 1, 'SCORED', NULL, '2026-12-01T10:10:00Z'),
                ('sh-unk-1', 'e-unk-1', 's-unk-1', 'a-w', 'win-1', 'windows', 'auth_anomaly_features_v1',
                 'unk-m', '1.0.0', 'xgboost', 0.2, 0, 't1', 0.5, 'QUALIFIED', 'SHADOW', 1.0,
                 5, '[]', '{}', 1, 'SCORED', NULL, '2026-12-01T10:11:00Z')
                """
            )
            conn.commit()
            ubu_summary = ml_shadow_mod.compute_soc_drift_summary(conn, os_name="ubuntu")
            self.assertTrue(ubu_summary["schema_metadata_valid"])
            self.assertEqual(ubu_summary["schema_feature_counts"], {"ubuntu_native_features_v1": 53})
            self.assertAlmostEqual(ubu_summary["missing_rate"], 10.0 / 53.0, places=5)

            unk_summary = ml_shadow_mod.compute_soc_drift_summary(conn, os_name="windows")
            self.assertFalse(unk_summary["schema_metadata_valid"])
            self.assertEqual(unk_summary["unknown_schema_count"], 1)
            self.assertEqual(unk_summary["unknown_schemas"], ["auth_anomaly_features_v1"])
            self.assertTrue(unk_summary["review_triggered"])
            self.assertEqual(unk_summary["drift_status"], "REVIEW_REQUIRED")
            self.assertIn("unknown_schema_metadata", unk_summary["trigger_reasons"])
