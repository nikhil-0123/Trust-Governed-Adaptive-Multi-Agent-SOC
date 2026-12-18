import copy
import json
import os
import sqlite3
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

import app.database as database
import app.main as app_main
from app.assessment import AssessmentEngine
from app.governance_binding import compute_incident_evidence_revision
from app.governance_worker import GovernanceWorker


class TestW3BGovernanceLifecycleAndBinding(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = database.DB_PATH
        self._orig_gov_worker = getattr(app_main, "governance_worker", None)
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w3b-operator-token-test"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w3b-admin-token-test"
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.headers = {"Authorization": "Bearer w3b-operator-token-test"}
        self.client = TestClient(app_main.app)

        self.t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
        self.clock_now = self.t0
        # API requests must use the worker's test clock, including across threads.
        api_clock = patch("app.main._utc_now", side_effect=lambda: self.clock_now)
        api_clock.start()
        self.addCleanup(api_clock.stop)

    def tearDown(self):
        app_main.governance_worker = self._orig_gov_worker
        database.DB_PATH = self._orig_db_path
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        os.close(self.fd)
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def _seed_incident_for_worker(
        self,
        *,
        incident_id: str = "inc-w3b-1",
        agent_id: str = "agent-w3b-1",
        channel_epoch: int = 1,
        severity: str = "HIGH",
        trust_score: float = 0.85,
        risk_score: float = 0.65,
        recommendations=None,
        confidence_coverage_complete: bool = True,
        confidence_coverage: float = 1.0,
        provenance=None,
    ):
        ass_id = str(uuid.uuid4())
        ana_id = str(uuid.uuid4())
        ev_id = f"det-{incident_id}-1"
        now_iso = self.t0.isoformat()

        if recommendations is None:
            recommendations = [
                {
                    "recommendation_id": "rec-1",
                    "type": "BLOCK_SOURCE",
                    "reason": "Block offending source IP",
                    "supporting_claims": ["c1"],
                }
            ]

        ev_data = {
            "detection_event_id": ev_id,
            "agent_id": agent_id,
            "hostname": "WIN-W3B",
            "source_ip": "198.51.100.44",
            "confidence": 0.9,
            "severity": severity,
            "evidence": {"source_ip": "198.51.100.44"},
        }
        snap = {
            "confidence_coverage": confidence_coverage,
            "confidence_coverage_complete": confidence_coverage_complete,
            "invalid_confidence_count": 0,
            "missing_confidence_count": 0 if confidence_coverage_complete else 1,
        }
        analysis_output = {
            "status": "COMPLETED",
            "recommendations": recommendations,
            "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
            "authoritative_mitre_context": [],
            "uncertainty": {"overall_confidence": 0.95},
        }
        if provenance is not None:
            analysis_output["reasoning_provenance"] = provenance

        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', ?, 'ACTIVE', ?)
                ON CONFLICT(agent_id, channel) DO UPDATE SET current_epoch=excluded.current_epoch, status='ACTIVE'
                """,
                (agent_id, channel_epoch, now_iso),
            )
            conn.execute(
                """
                INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat)
                VALUES (?, 'WIN-W3B', 'windows', 'ONLINE', ?)
                ON CONFLICT(agent_id) DO NOTHING
                """,
                (agent_id, now_iso),
            )
            conn.execute(
                """
                INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status, latest_assessment_id, latest_analysis_id)
                VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (incident_id, now_iso, now_iso, now_iso, now_iso, severity, ass_id, ana_id),
            )
            conn.execute(
                """
                INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch)
                VALUES (?, ?, 'ACTIVE_VERIFIED', ?, 'Security', ?)
                """,
                (ev_id, json.dumps(ev_data), agent_id, channel_epoch),
            )
            conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                (incident_id, ev_id),
            )
            conn.execute(
                """
                INSERT INTO assessments (assessment_id, incident_id, trust_score, risk_score, status, formula_version, config_version, input_snapshot, created_at)
                VALUES (?, ?, ?, ?, 'COMPLETED', 'severity_anchored_v2', 'v2.0-experimental', ?, ?)
                """,
                (ass_id, incident_id, trust_score, risk_score, json.dumps(snap), now_iso),
            )
            conn.execute(
                """
                INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at)
                VALUES (?, ?, ?, '{}', 'COMPLETED', 'ollama', '{}', ?, ?)
                """,
                (ana_id, incident_id, ass_id, json.dumps(analysis_output), now_iso),
            )
            conn.commit()
        return ass_id, ana_id

    def _run_worker_once(self):
        worker = GovernanceWorker(clock_fn=lambda: self.clock_now)
        worker.run_once()
        return worker

    def test_valid_exact_bound_approval_and_structured_command_association(self):
        ass_id, ana_id = self._seed_incident_for_worker(incident_id="inc-valid-bind")
        worker = self._run_worker_once()

        with database.get_db_connection() as conn:
            gs = conn.execute("SELECT * FROM governance_state WHERE incident_id = 'inc-valid-bind'").fetchone()
            self.assertEqual(gs["approval_status"], "PENDING")
            ev_rev = compute_incident_evidence_revision(conn, "inc-valid-bind")
            self.assertEqual(gs["evidence_revision"], ev_rev)

        payload = {
            "analyst_name": "lead_analyst",
            "decision_id": gs["decision_id"],
            "assessment_id": ass_id,
            "analysis_id": ana_id,
            "evidence_revision": gs["evidence_revision"],
            "policy_version": worker.engine.policy_version,
            "config_version": worker.engine.config_version,
            "recommendation_id": "rec-1",
            "target_agent_id": "agent-w3b-1",
            "expected_channel_epoch": 1,
            "expected_target_key": "ip:198.51.100.44",
            "action": "BLOCK_SOURCE",
        }
        with patch("app.main._utc_now", return_value=self.t0 + timedelta(seconds=10)):
            res = self.client.post("/api/v1/incidents/inc-valid-bind/governance/approve", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["dispatched_count"], 1)

        with database.get_db_connection() as conn:
            cmd = conn.execute(
                "SELECT incident_id, decision_id, action_fingerprint, status FROM endpoint_commands WHERE incident_id = 'inc-valid-bind'"
            ).fetchone()
            self.assertIsNotNone(cmd)
            self.assertEqual(cmd["decision_id"], gs["decision_id"])
            self.assertEqual(cmd["status"], "PENDING")
            self.assertTrue(cmd["action_fingerprint"])

    def test_expiry_immediately_before_and_at_deadline_and_worker_retry_preserves_deadline(self):
        self._seed_incident_for_worker(incident_id="inc-exp-before")
        worker = self._run_worker_once()
        timeout_sec = worker.approval_timeout_seconds

        # 1. Immediately before deadline (expires_at - 1s) -> succeeds
        with database.get_db_connection() as conn:
            dec_before = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-exp-before'").fetchone()["decision_id"]
        with patch("app.main._utc_now", return_value=self.t0 + timedelta(seconds=timeout_sec - 1)):
            res = self.client.post("/api/v1/incidents/inc-exp-before/governance/approve", json={"decision_id": dec_before}, headers=self.headers)
        self.assertEqual(res.status_code, 200, res.text)

        # 2. At exact deadline (expires_at) -> 409 EXPIRED
        self._seed_incident_for_worker(incident_id="inc-exp-at", agent_id="agent-w3b-2")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            row_exp = conn.execute("SELECT decision_id, expires_at FROM governance_state WHERE incident_id = 'inc-exp-at'").fetchone()
            dec_exp_at = row_exp["decision_id"]
            orig_exp = row_exp["expires_at"]
            # Simulate worker retry before expiry: deadline must NOT reset
            conn.execute("UPDATE governance_state SET status = 'FAILED', attempts = 1 WHERE incident_id = 'inc-exp-at'")
            conn.commit()
        self.clock_now = self.t0 + timedelta(seconds=30)
        self._run_worker_once()
        with database.get_db_connection() as conn:
            after_retry_exp = conn.execute("SELECT expires_at FROM governance_state WHERE incident_id = 'inc-exp-at'").fetchone()["expires_at"]
            self.assertEqual(orig_exp, after_retry_exp)

        with patch("app.main._utc_now", return_value=self.t0 + timedelta(seconds=timeout_sec)):
            res_exp = self.client.post("/api/v1/incidents/inc-exp-at/governance/approve", json={"decision_id": dec_exp_at}, headers=self.headers)
        self.assertEqual(res_exp.status_code, 409)
        with database.get_db_connection() as conn:
            gs = conn.execute("SELECT approval_status FROM governance_state WHERE incident_id = 'inc-exp-at'").fetchone()
            self.assertEqual(gs["approval_status"], "EXPIRED")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-exp-at'").fetchone()[0], 0)

        # 3. Worker background expiry
        self._seed_incident_for_worker(incident_id="inc-exp-worker", agent_id="agent-w3b-3")
        self.clock_now = self.t0
        self._run_worker_once()
        self.clock_now = self.t0 + timedelta(seconds=timeout_sec + 5)
        self._run_worker_once()
        with database.get_db_connection() as conn:
            gs_w = conn.execute("SELECT approval_status FROM governance_state WHERE incident_id = 'inc-exp-worker'").fetchone()
            self.assertEqual(gs_w["approval_status"], "EXPIRED")

    def test_stale_analysis_new_evidence_stale_client_decision_and_substitutions_rejected(self):
        ass_id, ana_id = self._seed_incident_for_worker(incident_id="inc-stale-1")
        worker = self._run_worker_once()
        with database.get_db_connection() as conn:
            dec1 = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-stale-1'").fetchone()["decision_id"]

        # Mismatched client decision_id, target substitution, recommendation_id, policy_version, agent, epoch
        bad_payloads = [
            {"decision_id": "wrong-dec-id"},
            {"decision_id": dec1, "assessment_id": "wrong-ass-id"},
            {"decision_id": dec1, "analysis_id": "wrong-ana-id"},
            {"decision_id": dec1, "evidence_revision": "0" * 64},
            {"decision_id": dec1, "policy_version": "v9.9"},
            {"decision_id": dec1, "config_version": "v9.9"},
            {"decision_id": dec1, "recommendation_id": "rec-other"},
            {"decision_id": dec1, "target_agent_id": "agent-other"},
            {"decision_id": dec1, "expected_channel_epoch": 99},
            {"decision_id": dec1, "action": "BLOCK_SOURCE", "expected_target_key": "ip:203.0.113.99"},
            {"decision_id": dec1, "action": "ISOLATE_HOST"},
        ]
        for bad in bad_payloads:
            res = self.client.post("/api/v1/incidents/inc-stale-1/governance/approve", json=bad, headers=self.headers)
            self.assertEqual(res.status_code, 409, f"Expected 409 for {bad}, got {res.status_code}: {res.text}")

        # Policy version mismatch on worker-governed decision
        with database.get_db_connection() as conn:
            conn.execute("UPDATE governance_state SET policy_version = 'v0.9-old' WHERE incident_id = 'inc-stale-1'")
            conn.commit()
        with patch.object(app_main, "governance_worker", worker):
            res_pol = self.client.post("/api/v1/incidents/inc-stale-1/governance/approve", json={"decision_id": dec1}, headers=self.headers)
        self.assertEqual(res_pol.status_code, 409)
        with database.get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT approval_status FROM governance_state WHERE incident_id = 'inc-stale-1'").fetchone()["approval_status"],
                "SUPERSEDED",
            )

        # New evidence arrives before approval
        self._seed_incident_for_worker(incident_id="inc-new-ev", agent_id="agent-w3b-ev")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_ev = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-new-ev'").fetchone()["decision_id"]
            conn.execute(
                "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('det-extra', '{}', 'ACTIVE_VERIFIED', 'agent-w3b-ev', 'Security', 1)"
            )
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES ('inc-new-ev', 'det-extra', 'PRIMARY_DETECTION')")
            conn.commit()
        res_ev = self.client.post("/api/v1/incidents/inc-new-ev/governance/approve", json={"decision_id": dec_ev}, headers=self.headers)
        self.assertEqual(res_ev.status_code, 409)

        # Stale analysis pointer (latest_analysis_id updated without re-governing)
        self._seed_incident_for_worker(incident_id="inc-stale-ptr", agent_id="agent-w3b-ptr")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            old_dec = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-stale-ptr'").fetchone()["decision_id"]
            conn.execute("UPDATE incidents SET latest_analysis_id = 'ana-newer' WHERE incident_id = 'inc-stale-ptr'")
            conn.commit()
        res_ptr = self.client.post("/api/v1/incidents/inc-stale-ptr/governance/approve", json={"decision_id": old_dec}, headers=self.headers)
        self.assertEqual(res_ptr.status_code, 409)

    def test_concurrent_duplicate_approvals_and_approve_vs_reject(self):
        self._seed_incident_for_worker(incident_id="inc-conc-app", agent_id="agent-conc-1")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_id = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-conc-app'").fetchone()["decision_id"]

        def _approve(_):
            with database.get_db_connection() as conn:
                try:
                    app_main.approve_governance_mitigation(
                        "inc-conc-app",
                        req=app_main.GovernanceApprovalRequest(decision_id=dec_id),
                        token="w3b-operator-token-test",
                        db=conn,
                    )
                    return 200
                except app_main.HTTPException as exc:
                    return exc.status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(_approve, range(4)))
        self.assertIn(200, statuses)
        with database.get_db_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM action_leases WHERE incident_id = 'inc-conc-app'").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-conc-app'").fetchone()[0], 1)

        # Concurrent approve vs reject
        self._seed_incident_for_worker(incident_id="inc-conc-ar", agent_id="agent-conc-2")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_ar = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-conc-ar'").fetchone()["decision_id"]

        def _do_approve():
            with database.get_db_connection() as conn:
                try:
                    app_main.approve_governance_mitigation(
                        "inc-conc-ar",
                        req=app_main.GovernanceApprovalRequest(decision_id=dec_ar),
                        token="w3b-operator-token-test",
                        db=conn,
                    )
                    return 200
                except app_main.HTTPException as exc:
                    return exc.status_code

        def _do_reject():
            with database.get_db_connection() as conn:
                try:
                    app_main.reject_governance_mitigation(
                        "inc-conc-ar",
                        req=app_main.GovernanceRejectionRequest(decision_id=dec_ar, reason="FP"),
                        token="w3b-operator-token-test",
                        db=conn,
                    )
                    return 200
                except app_main.HTTPException as exc:
                    return exc.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(_do_approve)
            f_r = pool.submit(_do_reject)
            s_a, s_r = f_a.result(), f_r.result()

        self.assertEqual(sorted([s_a, s_r]), [200, 409])
        with database.get_db_connection() as conn:
            final_status = conn.execute("SELECT approval_status FROM governance_state WHERE incident_id = 'inc-conc-ar'").fetchone()["approval_status"]
            cmd_cnt = conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-conc-ar'").fetchone()[0]
            if final_status == "APPROVED":
                self.assertEqual(cmd_cnt, 1)
            else:
                self.assertEqual(final_status, "REJECTED")
                self.assertEqual(cmd_cnt, 0)

    def test_multi_action_same_type_different_targets_and_rollback_on_failure(self):
        recs = [
            {"recommendation_id": "rec-p1", "type": "KILL_PROCESS", "supporting_claims": ["c1"], "target_params": {"pid": "1111", "process_name": "evil1.exe"}},
            {"recommendation_id": "rec-p2", "type": "KILL_PROCESS", "supporting_claims": ["c1"], "target_params": {"pid": "2222", "process_name": "evil2.exe"}},
            {"recommendation_id": "rec-p1-dup", "type": "KILL_PROCESS", "supporting_claims": ["c1"], "target_params": {"pid": "1111", "process_name": "evil1.exe"}},
        ]
        self._seed_incident_for_worker(incident_id="inc-multi", agent_id="agent-multi-1", recommendations=recs)
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_multi = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-multi'").fetchone()["decision_id"]

        res = self.client.post("/api/v1/incidents/inc-multi/governance/approve", json={"decision_id": dec_multi}, headers=self.headers)
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["dispatched_count"], 2)

        with database.get_db_connection() as conn:
            leases = conn.execute("SELECT target_key FROM action_leases WHERE incident_id = 'inc-multi' ORDER BY target_key").fetchall()
            self.assertEqual([r["target_key"] for r in leases], ["pid:1111|proc:evil1.exe", "pid:2222|proc:evil2.exe"])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-multi'").fetchone()[0], 2)

        # Rollback on failure during dispatch leaves PENDING state and 0 commands/leases
        self._seed_incident_for_worker(incident_id="inc-rb", agent_id="agent-rb-1")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_rb = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-rb'").fetchone()["decision_id"]
        with patch("app.response_bridge.dispatch_governed_response", side_effect=RuntimeError("simulated bridge crash")):
            with self.assertRaises(RuntimeError):
                self.client.post("/api/v1/incidents/inc-rb/governance/approve", json={"decision_id": dec_rb}, headers=self.headers)
        with database.get_db_connection() as conn:
            self.assertEqual(conn.execute("SELECT approval_status FROM governance_state WHERE incident_id = 'inc-rb'").fetchone()["approval_status"], "PENDING")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-rb'").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM action_leases WHERE incident_id = 'inc-rb'").fetchone()[0], 0)

    def test_legacy_migration_and_unknown_command_association_preserved(self):
        fd_mig, mig_db = tempfile.mkstemp(suffix=".db")
        try:
            conn = sqlite3.connect(mig_db)
            conn.execute("CREATE TABLE endpoints (agent_id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL, status TEXT NOT NULL, last_heartbeat TIMESTAMP NOT NULL)")
            conn.execute("CREATE TABLE endpoint_commands (command_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, command_type TEXT NOT NULL, parameters TEXT, status TEXT NOT NULL, result TEXT, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL)")
            conn.execute("CREATE TABLE action_leases (lease_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, incident_id TEXT NOT NULL, action_type TEXT NOT NULL, command_id TEXT, granted_at TIMESTAMP NOT NULL, UNIQUE(agent_id, incident_id, action_type))")
            conn.execute("INSERT INTO endpoints VALUES ('a-leg', 'HOST-L', 'windows', 'ONLINE', '2026-01-01T00:00:00Z')")
            conn.execute("INSERT INTO endpoint_commands VALUES ('cmd-leg', 'a-leg', 'ISOLATE_HOST', '{\"incident_id\": \"inc-leg\"}', 'PENDING', NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
            conn.execute("INSERT INTO action_leases VALUES ('lease-leg', 'a-leg', 'inc-leg', 'ISOLATE_HOST', 'cmd-leg', '2026-01-01T00:00:00Z')")
            conn.commit()
            conn.close()

            orig_path = database.DB_PATH
            database.DB_PATH = mig_db
            try:
                database.init_db()
            finally:
                database.DB_PATH = orig_path

            check_conn = sqlite3.connect(mig_db)
            try:
                check_conn.row_factory = sqlite3.Row
                leg_cmd = check_conn.execute("SELECT incident_id FROM endpoint_commands WHERE command_id = 'cmd-leg'").fetchone()
                self.assertIsNone(leg_cmd["incident_id"])
                leg_lease = check_conn.execute("SELECT target_key FROM action_leases WHERE lease_id = 'lease-leg'").fetchone()
                self.assertEqual(leg_lease["target_key"], "")
            finally:
                check_conn.close()
        finally:
            os.close(fd_mig)
            if os.path.exists(mig_db):
                os.unlink(mig_db)

    def test_incomplete_confidence_coverage_blocks_auto_approve_and_production_mock_holds(self):
        # LOW severity + high trust + low risk, but confidence_coverage < 1.0 -> HUMAN_APPROVAL (not AUTO_APPROVE)
        self._seed_incident_for_worker(
            incident_id="inc-cov-low",
            agent_id="agent-cov-1",
            severity="LOW",
            trust_score=0.9,
            risk_score=0.1,
            confidence_coverage_complete=False,
            confidence_coverage=0.5,
        )
        self._run_worker_once()
        with database.get_db_connection() as conn:
            gs = conn.execute("SELECT decision_id, approval_status FROM governance_state WHERE incident_id = 'inc-cov-low'").fetchone()
            gd = conn.execute("SELECT decision FROM governance_decisions WHERE decision_id = ?", (gs["decision_id"],)).fetchone()
            self.assertEqual(gd["decision"], "HUMAN_APPROVAL")
            self.assertEqual(gs["approval_status"], "PENDING")

        # PRODUCTION mock -> HOLD
        os.environ["EXECUTION_MODE"] = "PRODUCTION"
        self._seed_incident_for_worker(
            incident_id="inc-prod-mock",
            agent_id="agent-prod-1",
            severity="LOW",
            trust_score=0.95,
            risk_score=0.1,
            provenance={"requested_provider": "mock", "provider_type": "mock", "fallback_used": False, "real_local_inference": False},
        )
        self._run_worker_once()
        with database.get_db_connection() as conn:
            gs_m = conn.execute("SELECT decision_id, approval_status FROM governance_state WHERE incident_id = 'inc-prod-mock'").fetchone()
            gd_m = conn.execute("SELECT decision FROM governance_decisions WHERE decision_id = ?", (gs_m["decision_id"],)).fetchone()
            self.assertEqual(gd_m["decision"], "HOLD")
            self.assertEqual(gs_m["approval_status"], "NOT_REQUIRED")

    def test_w3b1_stale_d1_request_after_d2_pending_and_missing_decision_id(self):
        ass_id, _ = self._seed_incident_for_worker(incident_id="inc-d1-d2", agent_id="agent-d1d2")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            d1 = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-d1-d2'").fetchone()["decision_id"]

        # Missing mandatory decision_id fails closed with 422
        self.assertEqual(self.client.post("/api/v1/incidents/inc-d1-d2/governance/approve", json={}, headers=self.headers).status_code, 422)
        self.assertEqual(self.client.post("/api/v1/incidents/inc-d1-d2/governance/reject", json={"reason": "no id"}, headers=self.headers).status_code, 422)

        # New assessment + analysis supersedes D1 and D2 becomes PENDING
        ass2 = str(uuid.uuid4())
        ana2 = str(uuid.uuid4())
        now_iso = (self.t0 + timedelta(minutes=1)).isoformat()
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO assessments (assessment_id, incident_id, trust_score, risk_score, status, formula_version, config_version, input_snapshot, created_at)
                VALUES (?, 'inc-d1-d2', 0.85, 0.65, 'COMPLETED', 'severity_anchored_v2', 'v2.0-experimental', ?, ?)
                """,
                (ass2, json.dumps({"confidence_coverage": 1.0, "confidence_coverage_complete": True}), now_iso),
            )
            conn.execute(
                """
                INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at)
                VALUES (?, 'inc-d1-d2', ?, '{}', 'COMPLETED', 'ollama', '{}', ?, ?)
                """,
                (ana2, ass2, json.dumps({
                    "status": "COMPLETED",
                    "recommendations": [{"recommendation_id": "rec-2", "type": "BLOCK_SOURCE", "supporting_claims": ["c1"]}],
                    "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
                    "authoritative_mitre_context": [],
                    "uncertainty": {"overall_confidence": 0.95},
                }), now_iso),
            )
            conn.execute("UPDATE incidents SET latest_assessment_id = ?, latest_analysis_id = ? WHERE incident_id = 'inc-d1-d2'", (ass2, ana2))
            conn.commit()

        self._run_worker_once()
        with database.get_db_connection() as conn:
            d2 = conn.execute("SELECT decision_id, approval_status FROM governance_state WHERE incident_id = 'inc-d1-d2'").fetchone()
            self.assertNotEqual(d2["decision_id"], d1)
            self.assertEqual(d2["approval_status"], "PENDING")

        # Stale D1 approval and rejection must NEVER approve or reject D2
        self.assertEqual(
            self.client.post("/api/v1/incidents/inc-d1-d2/governance/approve", json={"decision_id": d1}, headers=self.headers).status_code,
            409,
        )
        self.assertEqual(
            self.client.post("/api/v1/incidents/inc-d1-d2/governance/reject", json={"decision_id": d1, "reason": "stale"}, headers=self.headers).status_code,
            409,
        )
        with database.get_db_connection() as conn:
            gs_after = conn.execute("SELECT decision_id, approval_status FROM governance_state WHERE incident_id = 'inc-d1-d2'").fetchone()
            self.assertEqual(gs_after["decision_id"], d2["decision_id"])
            self.assertEqual(gs_after["approval_status"], "PENDING")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-d1-d2'").fetchone()[0], 0)

    def test_w3b1_parameter_substitution_epoch_drift_and_policy_fingerprint_drift(self):
        self._seed_incident_for_worker(incident_id="inc-fp-drift", agent_id="agent-fp-1")
        worker = self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_id = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-fp-drift'").fetchone()["decision_id"]

        # 1. Exact action parameter substitution rejected
        res_sub = self.client.post(
            "/api/v1/incidents/inc-fp-drift/governance/approve",
            json={"decision_id": dec_id, "action": "BLOCK_SOURCE", "custom_params": {"ip": "203.0.113.250"}},
            headers=self.headers,
        )
        self.assertEqual(res_sub.status_code, 409)

        # 2. Effective policy change with UNCHANGED policy_version/config_version strings rejected
        mutated_cfg = copy.deepcopy(worker.engine.config)
        mutated_cfg["risk_policy"]["auto_approve_max_risk"] = 0.55  # version strings unchanged!
        fake_worker = GovernanceWorker()
        fake_worker.engine.config = mutated_cfg
        with patch.object(app_main, "governance_worker", fake_worker):
            res_pfp = self.client.post(
                "/api/v1/incidents/inc-fp-drift/governance/approve",
                json={"decision_id": dec_id},
                headers=self.headers,
            )
        self.assertEqual(res_pfp.status_code, 409)

        # 3. Channel epoch drift after decision rejected
        self._seed_incident_for_worker(incident_id="inc-ep-drift", agent_id="agent-ep-1", channel_epoch=1)
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_ep = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-ep-drift'").fetchone()["decision_id"]
            conn.execute("UPDATE events SET channel_epoch = 2 WHERE agent_id = 'agent-ep-1'")
            conn.commit()
        res_ep = self.client.post("/api/v1/incidents/inc-ep-drift/governance/approve", json={"decision_id": dec_ep}, headers=self.headers)
        self.assertEqual(res_ep.status_code, 409)

    def test_w3b1_legacy_ambiguous_lease_and_unbound_pending_approval(self):
        self._seed_incident_for_worker(incident_id="inc-leg-lease", agent_id="agent-leg-l")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_ll = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-leg-lease'").fetchone()["decision_id"]
            # Simulate a migrated ambiguous legacy lease (target_key='')
            conn.execute(
                "INSERT INTO action_leases (lease_id, agent_id, incident_id, action_type, target_key, command_id, granted_at) VALUES ('l-old', 'agent-leg-l', 'inc-leg-lease', 'BLOCK_SOURCE', '', 'cmd-old', ?)",
                (self.t0.isoformat(),),
            )
            conn.commit()
        res_ll = self.client.post("/api/v1/incidents/inc-leg-lease/governance/approve", json={"decision_id": dec_ll}, headers=self.headers)
        self.assertEqual(res_ll.status_code, 200)
        self.assertEqual(res_ll.json()["dispatched_count"], 0)
        with database.get_db_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM endpoint_commands WHERE incident_id = 'inc-leg-lease'").fetchone()[0], 0)

        # Legacy unbound PENDING approval fails closed and is marked SUPERSEDED
        self._seed_incident_for_worker(incident_id="inc-leg-pend", agent_id="agent-leg-p")
        self._run_worker_once()
        with database.get_db_connection() as conn:
            dec_lp = conn.execute("SELECT decision_id FROM governance_state WHERE incident_id = 'inc-leg-pend'").fetchone()["decision_id"]
            conn.execute("UPDATE governance_state SET evidence_revision = NULL WHERE incident_id = 'inc-leg-pend'")
            conn.commit()
            # Also clear evidence_revision on decision via direct unbound test row
            dec_unbound = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO governance_decisions (decision_id, incident_id, assessment_id, analysis_id, decision, reason, input_snapshot, policy_version, config_version, created_at) VALUES (?, 'inc-leg-pend', 'a', 'b', 'HUMAN_APPROVAL', 'legacy', '{}', 'v1.0', 'v1.0', ?)",
                (dec_unbound, self.t0.isoformat()),
            )
            conn.execute("UPDATE governance_state SET decision_id = ?, assessment_id = 'a', analysis_id = 'b' WHERE incident_id = 'inc-leg-pend'", (dec_unbound,))
            conn.execute("UPDATE incidents SET latest_assessment_id = 'a', latest_analysis_id = 'b' WHERE incident_id = 'inc-leg-pend'")
            conn.commit()
        res_lp = self.client.post("/api/v1/incidents/inc-leg-pend/governance/approve", json={"decision_id": dec_unbound}, headers=self.headers)
        self.assertEqual(res_lp.status_code, 409)
        with database.get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT approval_status FROM governance_state WHERE incident_id = 'inc-leg-pend'").fetchone()["approval_status"],
                "SUPERSEDED",
            )

    def test_w3b1_missing_confidence_coverage_and_untrusted_llm_confidence_block_auto_approve(self):
        from app.governance import GovernancePolicyEngine
        worker = GovernanceWorker()
        engine = worker.engine
        analysis_uncal = {
            "status": "COMPLETED",
            "recommendations": [{"type": "BLOCK_SOURCE", "supporting_claims": ["c1"]}],
            "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
            "authoritative_mitre_context": [],
            "uncertainty": {"overall_confidence": 0.99},  # uncalibrated LLM score
        }
        # 1. Missing confidence_coverage metadata -> HUMAN_APPROVAL
        dec_no_cov = engine.evaluate(analysis_uncal, {"status": "COMPLETED", "trust_score": 0.95, "risk_score": 0.1}, "LOW")
        self.assertEqual(dec_no_cov.decision, "HUMAN_APPROVAL")

        # 2. Complete confidence_coverage, but uncalibrated LLM overall_confidence -> HUMAN_APPROVAL
        dec_uncal = engine.evaluate(
            analysis_uncal,
            {"status": "COMPLETED", "trust_score": 0.95, "risk_score": 0.1, "input_snapshot": {"confidence_coverage": 1.0, "confidence_coverage_complete": True}},
            "LOW",
        )
        self.assertEqual(dec_uncal.decision, "HUMAN_APPROVAL")


if __name__ == "__main__":
    unittest.main()
