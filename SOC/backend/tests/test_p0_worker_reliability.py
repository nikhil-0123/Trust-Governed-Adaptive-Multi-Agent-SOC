import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import app.database as database
from app.assessment_worker import AssessmentWorker
from app.governance_worker import GovernanceWorker
from app.mitre_worker import MitreWorker
from app.ml_shadow import ShadowMLWorker
from app.reasoning_provider import LLMProviderTimeoutError
from app.reasoning_worker import ReasoningConfigError, ReasoningWorker
from app.worker import FusionWorker


class TestP0WorkerReliability(unittest.TestCase):
    def setUp(self):
        self._orig_env = dict(os.environ)
        self.db_fd, self.temp_db = tempfile.mkstemp(suffix=".db")
        os.close(self.db_fd)
        self._orig_db_path = database.DB_PATH
        database.DB_PATH = self.temp_db
        database.init_db()

    def tearDown(self):
        database.DB_PATH = self._orig_db_path
        if os.path.exists(self.temp_db):
            try:
                os.remove(self.temp_db)
            except OSError:
                pass
        os.environ.clear()
        os.environ.update(self._orig_env)

    def test_governance_worker_preserves_decided_state_and_records_dispatch_error(self):
        worker = GovernanceWorker()
        worker.config = {
            "environment": "TEST",
            "policy_version": "v1",
            "config_version": "v1",
            "autonomous_action_allowlist": ["BLOCK_SOURCE"],
            "auto_approve": {
                "trust_threshold": 0.8,
                "risk_threshold": 0.3,
                "max_severity": "MEDIUM",
            },
        }
        worker.is_valid = True
        worker.engine.config = worker.config
        worker.engine.allowed_actions = {"BLOCK_SOURCE"}

        now_iso = datetime.now(timezone.utc).isoformat()
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('a1', 'Security', 1, 'ACTIVE', ?)",
                (now_iso,),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('ev1', '{}', 'ACTIVE_VERIFIED', 'a1', 'Security', 1)"
            )
            conn.execute(
                "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status, latest_assessment_id, latest_analysis_id) VALUES ('inc1', ?, ?, ?, ?, 'LOW', 'OPEN', 'ass1', 'ana1')",
                (now_iso, now_iso, now_iso, now_iso),
            )
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES ('inc1', 'ev1')")
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES ('inc1', 'agent_id', 'a1')")
            conn.execute(
                "INSERT INTO assessments (assessment_id, incident_id, trust_score, risk_score, status, formula_version, config_version, input_snapshot, created_at) VALUES ('ass1', 'inc1', 0.9, 0.1, 'COMPLETED', '1', '1', ?, ?)",
                (json.dumps({"confidence_coverage": 1.0, "confidence_coverage_complete": True}), now_iso),
            )
            ana_out = json.dumps(
                {
                    "status": "COMPLETED",
                    "recommendations": [{"type": "BLOCK_SOURCE", "supporting_claims": ["c1"]}],
                    "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
                    "uncertainty": {"overall_confidence": 0.95},
                    "_server_confidence_calibration": {"is_calibrated": True, "calibrator_version": "test-v1"},
                }
            )
            conn.execute(
                "INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at) VALUES ('ana1', 'inc1', 'ass1', '{}', 'COMPLETED', 'mock', '{}', ?, ?)",
                (ana_out, now_iso),
            )
            conn.commit()

        # BLOCK_SOURCE has no source_ip on event/entities -> dispatch_governed_response raises ValueError
        worker.run_once()

        with database.get_db_connection() as conn:
            gs = conn.execute("SELECT status, decision_id, last_error FROM governance_state WHERE incident_id = 'inc1'").fetchone()
            self.assertIsNotNone(gs)
            self.assertEqual(gs["status"], "DECIDED")
            self.assertIsNotNone(gs["decision_id"])
            self.assertIn("DISPATCH_ERROR:", gs["last_error"] or "")

            dec = conn.execute("SELECT decision FROM governance_decisions WHERE decision_id = ?", (gs["decision_id"],)).fetchone()
            self.assertEqual(dec["decision"], "AUTO_APPROVE")

    def test_stale_processing_iso_t_same_day_recovery_in_fusion_mitre_assessment(self):
        stale_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        now_iso = datetime.now(timezone.utc).isoformat()
        ev_payload = json.dumps(
            {
                "detection_event_id": "det-stale-1",
                "timestamp": now_iso,
                "agent_id": "a1",
                "hostname": "HOST-1",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 0.9,
                "severity": "HIGH",
                "detector_name": "det",
                "evidence": {"source_ip": "198.51.100.1"},
            }
        )
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('det-stale-1', ?, 'ACTIVE_VERIFIED', 'a1', 'Security', 1)",
                (ev_payload,),
            )
            conn.execute(
                "INSERT INTO fusion_event_state (detection_event_id, status, attempts, updated_at) VALUES ('det-stale-1', 'PROCESSING', 1, ?)",
                (stale_iso,),
            )
            conn.commit()

        FusionWorker().process_batch()
        with database.get_db_connection() as conn:
            f_row = conn.execute("SELECT status, attempts FROM fusion_event_state WHERE detection_event_id = 'det-stale-1'").fetchone()
            self.assertEqual(f_row["status"], "PROCESSED")
            self.assertEqual(f_row["attempts"], 2)

            # Force Mitre threat_context_state into same-day stale PROCESSING
            conn.execute(
                "UPDATE threat_context_state SET status = 'PROCESSING', attempts = 1, updated_at = ? WHERE detection_event_id = 'det-stale-1'",
                (stale_iso,),
            )
            conn.commit()

        MitreWorker().process_batch()
        with database.get_db_connection() as conn:
            m_row = conn.execute("SELECT status, attempts FROM threat_context_state WHERE detection_event_id = 'det-stale-1'").fetchone()
            self.assertIn(m_row["status"], ("MAPPED", "NO_MATCH", "COMPLETED"))
            self.assertEqual(m_row["attempts"], 2)

            inc = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'det-stale-1'").fetchone()
            inc_id = inc["incident_id"]
            conn.execute(
                "UPDATE assessment_state SET status = 'PROCESSING', attempts = 1, updated_at = ? WHERE incident_id = ?",
                (stale_iso, inc_id),
            )
            conn.commit()

        AssessmentWorker().process_batch()
        with database.get_db_connection() as conn:
            a_row = conn.execute("SELECT status, attempts FROM assessment_state WHERE incident_id = ?", (inc_id,)).fetchone()
            self.assertEqual(a_row["status"], "COMPLETED")
            self.assertEqual(a_row["attempts"], 2)

    def test_reasoning_and_governance_retries_are_bounded(self):
        now_iso = datetime.now(timezone.utc).isoformat()
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status, latest_assessment_id, latest_analysis_id) VALUES ('inc-r', ?, ?, ?, ?, 'HIGH', 'OPEN', 'ass-r', 'ana-r')",
                (now_iso, now_iso, now_iso, now_iso),
            )
            conn.execute(
                "INSERT INTO assessments (assessment_id, incident_id, trust_score, risk_score, status, formula_version, config_version, input_snapshot, created_at) VALUES ('ass-r', 'inc-r', 0.5, 0.5, 'COMPLETED', '1', '1', ?, ?)",
                (json.dumps({"calculation_parameters": {}}), now_iso),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, data, ingested_at) VALUES ('ev-r', ?, ?)",
                (json.dumps({"severity": "HIGH", "timestamp": now_iso}), now_iso),
            )
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES ('inc-r', 'ev-r')")
            conn.execute(
                "INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at) VALUES ('ana-r', 'inc-r', 'ass-r', '{}', 'FAILED', 'mock', '{}', '{}', ?)",
                (now_iso,),
            )
            conn.commit()

        rw = ReasoningWorker()
        rw.provider.simulate_failure = LLMProviderTimeoutError("Persistent outage")
        for _ in range(5):
            rw.run_once()

        gw = GovernanceWorker()
        for _ in range(5):
            gw.run_once()

        with database.get_db_connection() as conn:
            arow = conn.execute("SELECT status, attempts FROM analysis_state WHERE incident_id = 'inc-r'").fetchone()
            self.assertEqual(arow["status"], "FAILED")
            self.assertEqual(arow["attempts"], 3)

            grow = conn.execute("SELECT status, attempts FROM governance_state WHERE incident_id = 'inc-r'").fetchone()
            self.assertEqual(grow["status"], "FAILED")
            self.assertEqual(grow["attempts"], 3)

    def test_relative_config_path_resolution_and_top_level_keys(self):
        # ReasoningWorker reads top-level stale_processing_timeout_seconds & max_evidence_events from default config
        default_rw = ReasoningWorker()
        self.assertEqual(default_rw.stale_timeout, 300)

        with tempfile.TemporaryDirectory() as tmpdir:
            orig_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                cfg_file = "custom_reasoning.json"
                with open(cfg_file, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "provider": "mock",
                            "stale_processing_timeout_seconds": 777,
                            "max_evidence_events": 42,
                            "worker": {"batch_size": 17, "max_retries": 2},
                        },
                        f,
                    )
                custom_rw = ReasoningWorker(config_path=cfg_file)
                self.assertEqual(custom_rw.stale_timeout, 777)
                self.assertEqual(custom_rw.max_evidence_events, 42)
                self.assertEqual(custom_rw.batch_size, 17)
                self.assertEqual(custom_rw.max_retries, 2)

                with self.assertRaises(ReasoningConfigError):
                    ReasoningWorker(config_path="does_not_exist.json")

                gov_file = "custom_gov.json"
                with open(gov_file, "w", encoding="utf-8") as f:
                    json.dump({"invalid": True}, f)
                # Relative invalid config must fail closed rather than silently loading app/governance_config.json
                custom_gw = GovernanceWorker(config_path=gov_file)
                self.assertFalse(custom_gw.is_valid)
            finally:
                os.chdir(orig_cwd)

    def test_shadow_ml_worker_orders_batch_chronologically(self):
        # Insert newer timestamp event first (earlier ID/updated_at), older timestamp event second
        t_later = "2026-10-03T20:05:00+00:00"
        t_earlier = "2026-10-03T20:00:00+00:00"
        ev_late = {
            "detection_event_id": "det-1-late",
            "source_event_id": "src-late",
            "timestamp": t_later,
            "agent_id": "a-order",
            "hostname": "HOST-ORD",
            "os": "Windows",
            "detection_type": "windows_bruteforce_rule",
            "evidence": {"event_id": 4625, "username": "u1"},
        }
        ev_early = {
            "detection_event_id": "det-2-early",
            "source_event_id": "src-early",
            "timestamp": t_earlier,
            "agent_id": "a-order",
            "hostname": "HOST-ORD",
            "os": "Windows",
            "detection_type": "windows_bruteforce_rule",
            "evidence": {"event_id": 4625, "username": "u1"},
        }
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('det-1-late', ?, 'ACTIVE_VERIFIED', 'a-order', 'Security', 1)",
                (json.dumps(ev_late),),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('det-2-early', ?, 'ACTIVE_VERIFIED', 'a-order', 'Security', 1)",
                (json.dumps(ev_early),),
            )
            conn.commit()

        seen_order = []
        worker = ShadowMLWorker(registry_dir=tempfile.gettempdir())
        orig_score = worker.scorer.score_event_row

        def spy_score(conn, eid):
            seen_order.append(eid)
            return orig_score(conn, eid)

        with patch.object(worker.scorer, "score_event_row", side_effect=spy_score):
            worker.process_batch()

        self.assertEqual(seen_order, ["det-2-early", "det-1-late"])
