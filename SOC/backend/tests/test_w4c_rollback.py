import contextlib
import json
import os
import sqlite3
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import database
from app.command_lifecycle import ROLLBACK_CONTRACT_VERSION, W4_ENDPOINT_CAPABILITY
from app.governance_binding import (
    build_authorized_action_set,
    compute_incident_evidence_revision,
    compute_policy_fingerprint,
)
from app.main import app
from app.response_bridge import dispatch_governed_response


class TestW4CRollbackAPI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self.tmp.name, "soc_w4c_test.db")
        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.init_db()

        self.agent_id = "win-w4c-agent-01"
        self.op_token = "w4c-op-token-001"
        self.agent_token = "w4c-agent-token-001"
        self.env_patch = patch.dict(
            os.environ,
            {
                "SOC_DB_PATH": self.db_path,
                "EXECUTION_MODE": "TEST",
                "SOC_API_TOKEN": self.op_token,
                "SOC_AGENT_API_TOKENS": json.dumps({self.agent_id: self.agent_token}),
            },
            clear=False,
        )
        self.env_patch.start()
        self.gw_patch = patch("app.main.governance_worker", None)
        self.gw_patch.start()
        self.client = TestClient(app)

    def tearDown(self):
        self.gw_patch.stop()
        self.env_patch.stop()
        database.DB_PATH = self.orig_db_path
        self.tmp.cleanup()

    def _op_headers(self):
        return {"Authorization": f"Bearer {self.op_token}"}

    def _agent_headers(self):
        return {"Authorization": f"Bearer {self.agent_token}"}

    def _heartbeat(self):
        return self.client.post(
            "/api/v1/endpoints/heartbeat",
            json={
                "agent_id": self.agent_id,
                "hostname": f"HOST-{self.agent_id}",
                "os": "windows",
                "capabilities": [W4_ENDPOINT_CAPABILITY, "BLOCK_SOURCE", "KILL_PROCESS"],
            },
            headers=self._agent_headers(),
        )

    def _seed_and_execute_command(self, action_type="BLOCK_SOURCE", pre_digest="pre-dig-001", rb_eligible=True):
        self.assertEqual(self._heartbeat().status_code, 200)
        now_iso = datetime.now(timezone.utc).isoformat()
        ev_id = f"det-{uuid.uuid4().hex[:8]}"
        inc_id = f"inc-{uuid.uuid4().hex[:8]}"
        ass_id = f"ass-{uuid.uuid4().hex[:8]}"
        ana_id = f"ana-{uuid.uuid4().hex[:8]}"
        dec_id = f"dec-{uuid.uuid4().hex[:8]}"
        ev_payload = {
            "detection_event_id": ev_id,
            "source_event_id": f"src-{uuid.uuid4().hex[:8]}",
            "timestamp": now_iso,
            "agent_id": self.agent_id,
            "hostname": f"HOST-{self.agent_id}",
            "os": "windows",
            "event_type": "authentication" if action_type == "BLOCK_SOURCE" else "process",
            "source_ip": "203.0.113.88",
            "username": "labuser",
            "severity": "high",
            "detection_type": "windows_bruteforce_rule",
            "confidence": 0.9,
            "channel": "Security",
            "channel_epoch": 1,
            "evidence": {"source_ip": "203.0.113.88", "process_id": 5555, "process_name": "evil.exe"},
        }
        recs = [{"recommendation_id": "rec-1", "type": action_type, "reason": "Test"}]

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute(
                "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES (?, 'Security', 1, 'ACTIVE', ?) ON CONFLICT(agent_id, channel) DO UPDATE SET current_epoch=1, status='ACTIVE'",
                (self.agent_id, now_iso),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, data, ingested_at, agent_id, channel, channel_epoch, quarantine_status) VALUES (?, ?, ?, ?, 'Security', 1, 'ACTIVE_VERIFIED')",
                (ev_id, json.dumps(ev_payload), now_iso, self.agent_id),
            )
            conn.execute(
                "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status, latest_assessment_id, latest_analysis_id) VALUES (?, ?, ?, ?, ?, 'high', 'OPEN', ?, ?)",
                (inc_id, now_iso, now_iso, now_iso, now_iso, ass_id, ana_id),
            )
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')", (inc_id, ev_id))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, self.agent_id))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'source_ip', '203.0.113.88')", (inc_id,))
            conn.execute("INSERT INTO assessments (assessment_id, incident_id, trust_score, risk_score, status, formula_version, config_version, input_snapshot, created_at) VALUES (?, ?, 0.8, 0.7, 'COMPLETED', 'v2', 'v2.0', '{}', ?)", (ass_id, inc_id, now_iso))
            conn.execute("INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at) VALUES (?, ?, ?, '{}', 'COMPLETED', 'mock', '{}', ?, ?)", (ana_id, inc_id, ass_id, json.dumps({"recommendations": recs}), now_iso))
            ev_rev = compute_incident_evidence_revision(conn, inc_id)
            bound = build_authorized_action_set(conn, inc_id, recs)
            pol_fp = compute_policy_fingerprint({"policy_version": "v2.0", "config_version": "v2.0"})
            snap = {"authorized_actions": bound, "evidence_revision": ev_rev, "policy_fingerprint": pol_fp}
            conn.execute("INSERT INTO governance_decisions (decision_id, incident_id, assessment_id, analysis_id, decision, reason, input_snapshot, policy_version, config_version, evidence_revision, policy_fingerprint, created_at) VALUES (?, ?, ?, ?, 'HUMAN_APPROVAL', 'ok', ?, 'v2.0', 'v2.0', ?, ?, ?)", (dec_id, inc_id, ass_id, ana_id, json.dumps(snap), ev_rev, pol_fp, now_iso))
            conn.execute("INSERT INTO governance_state (incident_id, assessment_id, analysis_id, status, decision_id, approval_status, evidence_revision, policy_version, config_version, policy_fingerprint, approved_by, decided_at, updated_at) VALUES (?, ?, ?, 'DECIDED', ?, 'APPROVED', ?, 'v2.0', 'v2.0', ?, 'analyst_1', ?, ?)", (inc_id, ass_id, ana_id, dec_id, ev_rev, pol_fp, now_iso, now_iso))
            dispatched = dispatch_governed_response(conn, inc_id, recommendations=recs, approved_by="analyst_1", commit=False, decision_id=dec_id)
            conn.commit()

        cmd = self._heartbeat().json()["commands"][0]
        cmd_id = cmd["command_id"]
        self.client.post(f"/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/ack", json={"delivery_lease_id": cmd["delivery_lease_id"], "action_fingerprint": cmd["envelope"]["action_fingerprint"], "envelope_digest": cmd["envelope"]["envelope_digest"]}, headers=self._agent_headers())
        authz = self.client.post(f"/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/authorize-execution", json={"delivery_lease_id": cmd["delivery_lease_id"], "action_fingerprint": cmd["envelope"]["action_fingerprint"], "envelope_digest": cmd["envelope"]["envelope_digest"]}, headers=self._agent_headers()).json()
        res_payload = {
            "simulated": True,
            "action": action_type,
        }
        if pre_digest is not None:
            res_payload["pre_action_state_digest"] = pre_digest
            res_payload["rollback_metadata"] = {
                "rollback_eligible": rb_eligible,
                "affected_resource": "ip:203.0.113.88",
                "synthetic_state": True,
                "rule_name": f"TGAM-SOC-Block-203.0.113.88-{cmd_id[:8]}",
            }
        self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/result",
            json={"status": "SIMULATED", "result": res_payload, "action_fingerprint": cmd["envelope"]["action_fingerprint"], "execution_lease_id": authz["execution_lease_id"]},
            headers=self._agent_headers(),
        )
        return {"incident_id": inc_id, "command_id": cmd_id}

    def test_01_governed_rollback_full_lifecycle_and_superseded_parent_allowed(self):
        ctx = self._seed_and_execute_command("BLOCK_SOURCE")
        # Even if original detection decision is later superseded, authorized rollback still proceeds
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("UPDATE governance_state SET approval_status = 'SUPERSEDED' WHERE incident_id = ?", (ctx["incident_id"],))
            conn.commit()

        # Agent token cannot authorize rollback (403)
        r_unauth = self.client.post(
            f"/api/v1/incidents/{ctx['incident_id']}/governance/rollback",
            json={"parent_command_id": ctx["command_id"], "reason": "Verified false positive"},
            headers=self._agent_headers(),
        )
        self.assertEqual(r_unauth.status_code, 403)

        # Operator authorizes rollback
        r_rb = self.client.post(
            f"/api/v1/incidents/{ctx['incident_id']}/governance/rollback",
            json={"parent_command_id": ctx["command_id"], "reason": "Verified false positive", "expected_affected_resource": "ip:203.0.113.88"},
            headers=self._op_headers(),
        )
        self.assertEqual(r_rb.status_code, 200)
        rb_data = r_rb.json()
        self.assertEqual(rb_data["recovery_action_type"], "UNBLOCK_SOURCE")
        self.assertTrue(rb_data["simulation_only"])
        rb_cmd_id = rb_data["rollback_command_id"]

        # Deliver via heartbeat -> w4_rollback_v1 envelope -> ack -> authorize-execution -> result
        hb = self._heartbeat().json()["commands"]
        self.assertEqual(len(hb), 1)
        rb_cmd = hb[0]
        self.assertEqual(rb_cmd["envelope"]["contract_version"], ROLLBACK_CONTRACT_VERSION)
        self.assertEqual(rb_cmd["envelope"]["parent_command_id"], ctx["command_id"])

        self.client.post(f"/api/v1/endpoints/{self.agent_id}/commands/{rb_cmd_id}/ack", json={"delivery_lease_id": rb_cmd["delivery_lease_id"], "action_fingerprint": rb_cmd["envelope"]["action_fingerprint"], "envelope_digest": rb_cmd["envelope"]["envelope_digest"]}, headers=self._agent_headers())
        authz = self.client.post(f"/api/v1/endpoints/{self.agent_id}/commands/{rb_cmd_id}/authorize-execution", json={"delivery_lease_id": rb_cmd["delivery_lease_id"], "action_fingerprint": rb_cmd["envelope"]["action_fingerprint"], "envelope_digest": rb_cmd["envelope"]["envelope_digest"]}, headers=self._agent_headers()).json()
        res = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{rb_cmd_id}/result",
            json={"status": "SIMULATED", "result": {"simulated": True, "action": "UNBLOCK_SOURCE"}, "action_fingerprint": rb_cmd["envelope"]["action_fingerprint"], "execution_lease_id": authz["execution_lease_id"]},
            headers=self._agent_headers(),
        )
        self.assertEqual(res.status_code, 200)

        # Parent command's original status ('SIMULATED') is preserved while rollback_status is 'ROLLED_BACK'
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute("SELECT status, rollback_status FROM endpoint_commands WHERE command_id = ?", (ctx["command_id"],)).fetchone()
            self.assertEqual(row[0], "SIMULATED")
            self.assertEqual(row[1], "ROLLED_BACK")

        # Duplicate rollback after completion is rejected 409
        r_dup = self.client.post(
            f"/api/v1/incidents/{ctx['incident_id']}/governance/rollback",
            json={"parent_command_id": ctx["command_id"], "reason": "Duplicate"},
            headers=self._op_headers(),
        )
        self.assertEqual(r_dup.status_code, 409)

    def test_02_irreversible_kill_process_legacy_mismatch_and_concurrency(self):
        # KILL_PROCESS -> ROLLBACK_NOT_SUPPORTED
        ctx_kill = self._seed_and_execute_command("KILL_PROCESS", pre_digest=None, rb_eligible=False)
        r_kill = self.client.post(
            f"/api/v1/incidents/{ctx_kill['incident_id']}/governance/rollback",
            json={"parent_command_id": ctx_kill["command_id"], "reason": "Undo kill"},
            headers=self._op_headers(),
        )
        self.assertEqual(r_kill.status_code, 409)
        self.assertIn("ROLLBACK_NOT_SUPPORTED", r_kill.json()["detail"])

        # Legacy / missing pre_action_state -> 409
        ctx_leg = self._seed_and_execute_command("BLOCK_SOURCE", pre_digest=None, rb_eligible=False)
        r_leg = self.client.post(
            f"/api/v1/incidents/{ctx_leg['incident_id']}/governance/rollback",
            json={"parent_command_id": ctx_leg["command_id"], "reason": "Legacy"},
            headers=self._op_headers(),
        )
        self.assertEqual(r_leg.status_code, 409)

        # Resource mismatch & concurrent rollback requests -> only 1 succeeds
        ctx_blk = self._seed_and_execute_command("BLOCK_SOURCE")
        r_bad_res = self.client.post(
            f"/api/v1/incidents/{ctx_blk['incident_id']}/governance/rollback",
            json={"parent_command_id": ctx_blk["command_id"], "reason": "Bad resource", "expected_affected_resource": "ip:198.51.100.1"},
            headers=self._op_headers(),
        )
        self.assertEqual(r_bad_res.status_code, 409)

        def _req_rb():
            c = TestClient(app)
            return c.post(
                f"/api/v1/incidents/{ctx_blk['incident_id']}/governance/rollback",
                json={"parent_command_id": ctx_blk["command_id"], "reason": "Concurrent"},
                headers=self._op_headers(),
            ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            s1, s2 = pool.submit(_req_rb).result(), pool.submit(_req_rb).result()
        self.assertEqual(sorted([s1, s2]), [200, 409])
