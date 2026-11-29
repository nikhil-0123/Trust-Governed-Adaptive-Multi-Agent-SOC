import unittest
import os
import tempfile
import json
from datetime import datetime, timezone
from fastapi.testclient import TestClient

# Create isolated DB before importing app components
temp_db_fd, temp_db_path = tempfile.mkstemp(suffix=".db")
os.environ["SOC_DB_PATH"] = temp_db_path
os.close(temp_db_fd)

import app.database as database
from app.main import app, API_TOKEN
from app.worker import FusionWorker
from app.mitre_worker import MitreWorker
from app.assessment_worker import AssessmentWorker
from app.reasoning_worker import ReasoningWorker
from app.governance_worker import GovernanceWorker

class TestUbuntuE2EIntegration(unittest.TestCase):
    def setUp(self):
        self._env_backup = dict(os.environ)
        self.db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        os.close(self.db_fd)

        self.original_db_path = database.DB_PATH
        database.DB_PATH = self.temp_db_path

        database.init_db()
        self.client = TestClient(app)
        auth_token = os.getenv("SOC_API_TOKEN", API_TOKEN)
        self.headers = {"Authorization": f"Bearer {auth_token}"}

    def tearDown(self):
        database.DB_PATH = self.original_db_path
        if os.path.exists(self.temp_db_path):
            try:
                os.remove(self.temp_db_path)
            except OSError:
                pass
        os.environ.clear()
        os.environ.update(self._env_backup)

    def test_ubuntu_full_soc_pipeline_flow(self):
        # 1. Create a Linux SSH Brute Force Detection Event matching Ubuntu endpoint output
        ubuntu_event = {
            "detection_event_id": "ubuntu-e2e-bf-001",
            "timestamp": "2026-10-11T21:00:00+00:00",
            "agent_id": "ubuntu-agent-emp01",
            "channel": "auth.log",
            "channel_epoch": 1,
            "hostname": "UBUNTU-EMP-WS01",
            "os": "Linux",
            "source_event_id": "evt-auth-100",
            "detection_type": "brute_force",
            "confidence": 1.0,
            "severity": "HIGH",
            "detector_name": "linux_ssh_bruteforce_rule",
            "evidence": {
                "channel": "auth.log",
                "channel_epoch": 1,
                "source_ip": "192.168.10.88",
                "username": "root",
                "failure_count": 5,
                "process": "sshd",
                "threshold": 5,
                "window_seconds": 60
            }
        }

        # 2. Ingest via API
        resp = self.client.post("/api/v1/detection-events", json=ubuntu_event, headers=self.headers)
        self.assertEqual(resp.status_code, 201)
        self.assertTrue(resp.json()["accepted"])
        self.assertFalse(resp.json()["duplicate"])

        # 3. Evidence Fusion
        FusionWorker().process_batch()
        with database.get_db_connection() as conn:
            inc = conn.execute("SELECT incident_id, max_severity, status FROM incidents").fetchone()
            self.assertIsNotNone(inc)
            incident_id = inc["incident_id"]
            self.assertEqual(inc["max_severity"], "HIGH")

            # Check entities extracted
            entities = conn.execute("SELECT entity_type, entity_value FROM incident_entities WHERE incident_id = ?", (incident_id,)).fetchall()
            ent_map = {row["entity_type"]: row["entity_value"] for row in entities}
            self.assertEqual(ent_map["hostname"], "UBUNTU-EMP-WS01")
            self.assertEqual(ent_map["source_ip"], "192.168.10.88")
            self.assertEqual(ent_map["endpoint_account"], "ubuntu-agent-emp01|root")

        # 4. MITRE Context Mapping (technique T1110)
        MitreWorker().process_batch()
        with database.get_db_connection() as conn:
            mitre_rows = conn.execute("SELECT technique_id, technique_name, tactic FROM threat_context WHERE incident_id = ?", (incident_id,)).fetchall()
            self.assertEqual(len(mitre_rows), 1)
            self.assertEqual(mitre_rows[0]["technique_id"], "T1110")
            self.assertEqual(mitre_rows[0]["technique_name"], "Brute Force")
            self.assertEqual(mitre_rows[0]["tactic"], "Credential Access")

        # 5. Trust and Risk Assessment
        AssessmentWorker().process_batch()
        with database.get_db_connection() as conn:
            ast = conn.execute("SELECT status, trust_score, risk_score FROM assessments WHERE incident_id = ?", (incident_id,)).fetchone()
            self.assertIsNotNone(ast)
            self.assertEqual(ast["status"], "COMPLETED")
            self.assertIsNotNone(ast["trust_score"])
            self.assertIsNotNone(ast["risk_score"])

        # 6. Multi-Agent Reasoning
        ReasoningWorker().run_once()
        with database.get_db_connection() as conn:
            an = conn.execute("SELECT status, model_provenance FROM analyses WHERE incident_id = ?", (incident_id,)).fetchone()
            self.assertIsNotNone(an)
            self.assertEqual(an["status"], "COMPLETED")

        # 7. Trust-Governed Decision
        GovernanceWorker().run_once()
        with database.get_db_connection() as conn:
            gd = conn.execute("SELECT decision, policy_version FROM governance_decisions WHERE incident_id = ?", (incident_id,)).fetchone()
            self.assertIsNotNone(gd)

        # 8. Provenance History API
        hist_resp = self.client.get(f"/api/v1/incidents/{incident_id}/history", headers=self.headers)
        self.assertEqual(hist_resp.status_code, 200)
        hist_data = hist_resp.json()
        self.assertIsNotNone(hist_data["incident"])
        self.assertIsNotNone(hist_data["assessment"])
        self.assertIsNotNone(hist_data["analysis"])
        self.assertIsNotNone(hist_data["decision"])

        # Evidence retrieval confirms Linux OS provenance
        ev_resp = self.client.get(f"/api/v1/incidents/{incident_id}/evidence", headers=self.headers)
        self.assertEqual(ev_resp.status_code, 200)
        ev_data = ev_resp.json()
        self.assertEqual(len(ev_data), 1)
        self.assertEqual(ev_data[0]["os"], "Linux")
        self.assertEqual(ev_data[0]["detection_type"], "brute_force")

    def test_real_ubuntu_producer_to_active_verified_incident_duplicate_restart_and_rotation(self):
        """
        Phase B E2E proof: drives real Ubuntu AuthLogCollector -> UbuntuEventNormalizer ->
        DetectionEngine -> DetectionEventBuilder -> Outbox/TransitionOutbox -> Central SOC
        HTTP ingestion -> ACTIVE_VERIFIED -> FusionWorker -> incident creation -> duplicate & restart.
        """
        import dataclasses
        import hashlib
        import importlib
        import logging
        import shutil
        import sys

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        ubuntu_root = os.path.join(repo_root, "ubuntu-telemetry")
        work_dir = tempfile.mkdtemp()
        os.environ["DATA_DIR"] = work_dir
        os.environ["EXECUTION_MODE"] = "TEST"
        sys.path.insert(0, ubuntu_root)
        importlib.invalidate_caches()
        saved_ubuntu_modules = {
            k: v for k, v in sys.modules.items()
            if k in ("config", "core", "collectors", "normalizer", "detection", "output", "transport", "canonical", "pipeline", "response")
            or k.startswith(("config.", "core.", "collectors.", "normalizer.", "detection.", "output.", "transport."))
        }
        for mod_name in list(saved_ubuntu_modules):
            del sys.modules[mod_name]

        try:
            from config.settings import config as ub_config
            from core.agent_identity import AgentIdentity as UbAgentIdentity
            from collectors.auth_log_collector import AuthLogCollector
            from normalizer.ubuntu_event_normalizer import UbuntuEventNormalizer
            from detection.detector import DetectionEngine as UbDetectionEngine
            from output.builder import DetectionEventBuilder as UbBuilder
            from transport.outbox import Outbox as UbOutbox, TransitionOutbox as UbTransitionOutbox

            log_path = os.path.join(work_dir, "auth.log")
            state_dir = os.path.join(work_dir, "state")
            outbox_db = os.path.join(work_dir, "outbox.db")
            os.makedirs(state_dir, exist_ok=True)
            ub_config.data_dir = work_dir
            ub_config.checkpoint_dir = state_dir
            ub_config.outbox_db_path = outbox_db
            ub_logger = logging.getLogger("UbuntuPhaseBE2E")

            # 1. Faithful source auth.log fixture (5 SSH password failures -> brute_force rule)
            lines = [
                f"Oct 11 21:00:0{i} ubuntu-pc3 sshd[{1100+i}]: Failed password for admin from 203.0.113.45 port 55555 ssh2\n"
                for i in range(5)
            ]
            with open(log_path, "w", encoding="utf-8") as f:
                f.writelines(lines)

            identity = UbAgentIdentity(work_dir)
            collector = AuthLogCollector(log_path=log_path, logger=ub_logger, agent_id=identity.agent_id, channel="auth.log")
            collector.initialize()
            normalizer = UbuntuEventNormalizer(identity, ub_logger)
            engine = UbDetectionEngine(ub_logger)
            outbox = UbOutbox(outbox_db, ub_logger, fail_on_full=True)
            trans_outbox = UbTransitionOutbox(outbox_db, ub_logger)

            # Register per-agent credential in SOC_AGENT_API_TOKENS for authenticated transition tests
            agent_token = "pc3-agent-secret-token"
            os.environ["SOC_AGENT_API_TOKENS"] = json.dumps({identity.agent_id: agent_token})
            agent_headers = {"Authorization": f"Bearer {agent_token}"}

            raw_events = collector.collect_once()
            self.assertEqual(len(raw_events), 5)
            built_events = []
            for ev in raw_events:
                norm = normalizer.normalize(ev, source_name=ev["channel"], epoch=ev["epoch"])
                for res in engine.process_event(norm):
                    det = UbBuilder.build(norm, res)
                    if det:
                        built_events.append((ev, det))
            self.assertEqual(len(built_events), 1)
            src_raw, det_obj = built_events[0]
            payload = dataclasses.asdict(det_obj)

            # Verify authentic channel & epoch provenance without fabrication
            self.assertEqual(payload["channel"], "auth.log")
            self.assertEqual(payload["channel_epoch"], 1)
            self.assertEqual(payload["evidence"]["schema_version"], "2.0")
            expected_det_id = hashlib.sha256(
                f"{identity.agent_id}|{det_obj.source_event_id}|brute_force|{det_obj.detector_revision}".encode("utf-8")
            ).hexdigest()
            self.assertEqual(payload["detection_event_id"], expected_det_id)
            outbox.add_event(payload)
            collector.update_checkpoint(src_raw["record_id"], src_raw["byte_offset"])

            # Verify identical record_id under epoch=2 produces distinct source_event_id & detection_event_id
            norm_epoch2 = normalizer.normalize(src_raw, source_name=src_raw["channel"], epoch=2)
            self.assertNotEqual(norm_epoch2["event_id"], det_obj.source_event_id)
            res_epoch2 = engine.process_event(norm_epoch2)
            if res_epoch2:
                det_epoch2 = UbBuilder.build(norm_epoch2, res_epoch2[0])
                self.assertNotEqual(det_epoch2.detection_event_id, expected_det_id)

            # 2. Authenticated central ingestion -> ACTIVE_VERIFIED
            ingest_resp = self.client.post("/api/v1/detection-events", json=payload, headers=agent_headers)
            self.assertEqual(ingest_resp.status_code, 201, ingest_resp.text)
            ingest_body = ingest_resp.json()
            self.assertEqual(ingest_body["detection_event_id"], expected_det_id)
            self.assertEqual(ingest_body["quarantine_status"], "ACTIVE_VERIFIED")
            self.assertFalse(ingest_body["duplicate"])

            with database.get_db_connection() as conn:
                ev_row = conn.execute(
                    "SELECT quarantine_status, agent_id, channel, channel_epoch FROM events WHERE detection_event_id = ?",
                    (expected_det_id,),
                ).fetchone()
                self.assertEqual(ev_row["quarantine_status"], "ACTIVE_VERIFIED")
                self.assertEqual(ev_row["channel"], "auth.log")
                self.assertEqual(ev_row["channel_epoch"], 1)

            # 3. FusionWorker -> genuine incident persisted in DB
            FusionWorker().process_batch()
            with database.get_db_connection() as conn:
                inc_rows = conn.execute("SELECT incident_id, max_severity, status FROM incidents").fetchall()
                self.assertEqual(len(inc_rows), 1)
                incident_id = inc_rows[0]["incident_id"]
                self.assertEqual(inc_rows[0]["max_severity"], "HIGH")
                fes = conn.execute(
                    "SELECT status FROM fusion_event_state WHERE detection_event_id = ?",
                    (expected_det_id,),
                ).fetchone()
                self.assertEqual(fes["status"], "PROCESSED")

            # 4. Duplicate submission -> same ID, duplicate=True, zero duplicate incidents
            dup_resp = self.client.post("/api/v1/detection-events", json=payload, headers=agent_headers)
            self.assertEqual(dup_resp.status_code, 201)
            self.assertTrue(dup_resp.json()["duplicate"])
            self.assertEqual(dup_resp.json()["detection_event_id"], expected_det_id)
            FusionWorker().process_batch()
            with database.get_db_connection() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)

            # 5. Restart without rotation -> epoch stays 1, zero re-collected lines, zero duplicate incidents
            collector_restarted = AuthLogCollector(log_path=log_path, logger=ub_logger, agent_id=identity.agent_id, channel="auth.log")
            collector_restarted.initialize()
            self.assertEqual(collector_restarted.current_epoch, 1)
            self.assertEqual(collector_restarted.collect_once(), [])

            # 6. Log rotation (truncate -> detect size < saved_offset -> write new lines) -> EPOCH_ADVANCE -> ACTIVE_VERIFIED
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("")
            self.assertEqual(collector_restarted.collect_once(), [])
            self.assertEqual(collector_restarted.current_epoch, 2)
            with open(log_path, "w", encoding="utf-8") as f:
                for i in range(5):
                    f.write(
                        f"Oct 11 21:05:0{i} ubuntu-pc3 sshd[{2100+i}]: Failed password for alice from 203.0.113.46 port 55556 ssh2\n"
                    )
            rotated_raw = collector_restarted.collect_once()
            self.assertEqual(collector_restarted.current_epoch, 2)
            self.assertEqual(len(rotated_raw), 5)
            transitions = collector_restarted.drain_pending_transitions()
            self.assertEqual(len(transitions), 1)
            trans_outbox.add_transition(transitions[0])
            tr_resp = self.client.post("/api/v1/events/transition", json=transitions[0], headers=agent_headers)
            self.assertEqual(tr_resp.status_code, 200, tr_resp.text)
            self.assertEqual(tr_resp.json()["active_epoch"], 2)

            epoch2_dets = []
            for ev in rotated_raw:
                norm = normalizer.normalize(ev, source_name=ev["channel"], epoch=ev["epoch"])
                for res in engine.process_event(norm):
                    det = UbBuilder.build(norm, res)
                    if det:
                        epoch2_dets.append(dataclasses.asdict(det))
            self.assertEqual(len(epoch2_dets), 1)
            self.assertEqual(epoch2_dets[0]["channel_epoch"], 2)
            ev2_resp = self.client.post("/api/v1/detection-events", json=epoch2_dets[0], headers=agent_headers)
            self.assertEqual(ev2_resp.status_code, 201)
            self.assertEqual(ev2_resp.json()["quarantine_status"], "ACTIVE_VERIFIED")
            with database.get_db_connection() as conn:
                tr_row = conn.execute(
                    "SELECT target_epoch, transition_type FROM channel_transitions WHERE transition_id = ?",
                    (transitions[0]["transition_id"],),
                ).fetchone()
                self.assertEqual(tr_row["target_epoch"], 2)
                self.assertEqual(tr_row["transition_type"], "EPOCH_ADVANCE")
        finally:
            if ubuntu_root in sys.path:
                sys.path.remove(ubuntu_root)
            for mod_name in list(sys.modules):
                if mod_name in ("config", "core", "collectors", "normalizer", "detection", "output", "transport", "canonical", "pipeline", "response") or mod_name.startswith(("config.", "core.", "collectors.", "normalizer.", "detection.", "output.", "transport.")):
                    del sys.modules[mod_name]
            sys.modules.update(saved_ubuntu_modules)
            shutil.rmtree(work_dir, ignore_errors=True)

if __name__ == "__main__":
    unittest.main()
