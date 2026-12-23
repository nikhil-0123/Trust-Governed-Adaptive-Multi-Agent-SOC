import json
import os
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

import app.database as database
import app.main as app_main
from app.canonical import compute_payload_hash
from app.governance_binding import build_authorized_action_set, compute_incident_evidence_revision


class TestW35CGovernanceBindingApi(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = database.DB_PATH
        self._orig_gov_worker = getattr(app_main, "governance_worker", None)
        app_main.governance_worker = None
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w35c-operator-token-test"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w35c-admin-token-test"
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.headers = {"Authorization": "Bearer w35c-operator-token-test"}
        self.client = TestClient(app_main.app)

        self.t0 = datetime(2026, 12, 23, 10, 0, 0, tzinfo=timezone.utc)
        self.clock_patch = patch("app.main._utc_now", side_effect=lambda: self.t0)
        self.clock_patch.start()
        self.addCleanup(self.clock_patch.stop)

    def tearDown(self):
        app_main.governance_worker = self._orig_gov_worker
        database.DB_PATH = self._orig_db_path
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        try:
            os.close(self.fd)
        except OSError:
            pass
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _seed_incident_with_governance(
        self,
        *,
        include_authorized_actions: bool = True,
        corrupt_digest: bool = False,
        stale_analysis_pointer: bool = False,
        custom_bound_actions=None,
    ):
        inc_id = str(uuid.uuid4())
        ass_id = str(uuid.uuid4())
        an_id = str(uuid.uuid4())
        dec_id = str(uuid.uuid4())
        agent_id = "958c8c3a-5ba0-49f3-bae2-77eb72852ca7"
        ev_id = "ev-" + uuid.uuid4().hex[:10]
        now_iso = self.t0.isoformat()
        exp_iso = (self.t0 + timedelta(hours=24)).isoformat()

        recs = [
            {
                "type": "BLOCK_SOURCE",
                "reason": "Verified evidence shows 15 failed authentication attempts from IP 203.0.113.99.",
                "supporting_claims": ["claim_1"],
            }
        ]
        ev_payload = {
            "event_id": "src-" + ev_id,
            "detection_event_id": ev_id,
            "source_event_id": "src-" + ev_id,
            "timestamp": now_iso,
            "agent_id": agent_id,
            "hostname": "NIKHIL",
            "os": "windows",
            "event_type": "authentication_failure",
            "source_ip": "203.0.113.99",
            "username": "w35c_user",
            "severity": "HIGH",
            "detection_type": "windows_bruteforce_rule",
            "detector_name": "windows_bruteforce_rule",
            "confidence": 0.92,
            "evidence": {"source_ip": "203.0.113.99", "failed_attempts": 15},
        }

        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
                ON CONFLICT(agent_id, channel) DO UPDATE SET current_epoch=excluded.current_epoch, status='ACTIVE'
                """,
                (agent_id, now_iso),
            )
            conn.execute(
                "INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat, agent_version) VALUES (?, ?, ?, ?, ?, ?)",
                (agent_id, "NIKHIL", "windows", "ONLINE", now_iso, "0.1.0"),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, ?, ?, ?, ?)",
                (ev_id, agent_id, "Security", 1, "ACTIVE_VERIFIED", json.dumps(ev_payload)),
            )
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, created_at, updated_at, first_seen, last_seen,
                    max_severity, status, latest_assessment_id, latest_analysis_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    now_iso,
                    now_iso,
                    now_iso,
                    now_iso,
                    "HIGH",
                    "OPEN",
                    ass_id,
                    ("newer-analysis-id" if stale_analysis_pointer else an_id),
                ),
            )
            conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, ?)",
                (inc_id, ev_id, "PRIMARY_DETECTION"),
            )
            conn.execute(
                """
                INSERT INTO assessments (
                    assessment_id, incident_id, trust_score, risk_score, status,
                    formula_version, config_version, input_snapshot, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ass_id,
                    inc_id,
                    0.65,
                    0.78,
                    "COMPLETED",
                    "severity_anchored_v2",
                    "v2.0-experimental",
                    json.dumps({"confidence_coverage": 1.0, "confidence_coverage_complete": True}),
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO analyses (
                    analysis_id, incident_id, assessment_id, assessment_snapshot,
                    status, model_provenance, prompt_versions, analysis_output, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    an_id,
                    inc_id,
                    ass_id,
                    json.dumps({"trust_score": 0.65, "risk_score": 0.78}),
                    "COMPLETED",
                    "test_fixture",
                    json.dumps({"analysis": "v2"}),
                    json.dumps(
                        {
                            "status": "COMPLETED",
                            "recommendations": recs,
                            "verification_results": [{"claim_id": "claim_1", "verification_status": "VERIFIED"}],
                            "authoritative_mitre_context": [],
                            "uncertainty": {"overall_confidence": 0.95},
                        }
                    ),
                    now_iso,
                ),
            )

            ev_rev = compute_incident_evidence_revision(conn, inc_id)
            snap = {"recommendations": recs}
            actions_digest = None
            if custom_bound_actions is not None:
                bound_actions = custom_bound_actions
                snap["authorized_actions"] = bound_actions
                actions_digest = compute_payload_hash({"authorized_actions": bound_actions})
                if corrupt_digest:
                    actions_digest = "0" * 64
                snap["authorized_actions_digest"] = actions_digest
            elif include_authorized_actions:
                bound_actions = build_authorized_action_set(conn, inc_id, recs)
                snap["authorized_actions"] = bound_actions
                actions_digest = compute_payload_hash({"authorized_actions": bound_actions})
                if corrupt_digest:
                    actions_digest = "0" * 64
                snap["authorized_actions_digest"] = actions_digest

            conn.execute(
                """
                INSERT INTO governance_decisions (
                    decision_id, incident_id, assessment_id, analysis_id, decision, reason,
                    policy_version, config_version, evidence_revision, expires_at,
                    authorized_actions_digest, input_snapshot, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dec_id,
                    inc_id,
                    ass_id,
                    an_id,
                    "HUMAN_APPROVAL",
                    "Severity HIGH caps capability at HUMAN_APPROVAL.",
                    "v2.0",
                    "v2.0",
                    ev_rev,
                    exp_iso,
                    actions_digest,
                    json.dumps(snap),
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO governance_state (
                    incident_id, decision_id, assessment_id, analysis_id, status,
                    approval_status, policy_version, config_version, evidence_revision,
                    expires_at, authorized_actions_digest, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    dec_id,
                    ass_id,
                    an_id,
                    "DECIDED",
                    "PENDING",
                    "v2.0",
                    "v2.0",
                    ev_rev,
                    exp_iso,
                    actions_digest,
                    now_iso,
                ),
            )
            conn.commit()
        return inc_id, agent_id

    def test_valid_authoritative_binding_exposed_by_get_governance(self):
        inc_id, agent_id = self._seed_incident_with_governance(include_authorized_actions=True)
        res = self.client.get(f"/api/v1/incidents/{inc_id}/governance", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["decision"], "HUMAN_APPROVAL")
        self.assertEqual(body["approval_status"], "PENDING")
        self.assertIsNotNone(body["authorized_actions_digest"])
        self.assertEqual(len(body["authorized_actions"]), 1)
        act = body["authorized_actions"][0]
        self.assertEqual(act["action_type"], "BLOCK_SOURCE")
        self.assertEqual(act["recommendation_id"], "rec-1")
        self.assertEqual(act["target_agent_id"], agent_id)
        self.assertEqual(act["target_key"], "ip:203.0.113.99")
        self.assertEqual(act["canonical_params"]["ip"], "203.0.113.99")
        self.assertTrue(act["action_fingerprint"])

    def test_missing_authoritative_binding_returns_empty_authorized_actions(self):
        inc_id, _ = self._seed_incident_with_governance(include_authorized_actions=False)
        res = self.client.get(f"/api/v1/incidents/{inc_id}/governance", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["authorized_actions"], [])
        self.assertIsNone(body["authorized_actions_digest"])

    def test_tampered_authorized_actions_digest_rejected_fail_closed(self):
        inc_id, _ = self._seed_incident_with_governance(include_authorized_actions=True, corrupt_digest=True)
        res = self.client.get(f"/api/v1/incidents/{inc_id}/governance", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["authorized_actions"], [])

    def test_stale_pointer_marks_pending_decision_superseded(self):
        inc_id, _ = self._seed_incident_with_governance(include_authorized_actions=True, stale_analysis_pointer=True)
        res = self.client.get(f"/api/v1/incidents/{inc_id}/governance", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["approval_status"], "SUPERSEDED")

    def test_approve_bound_action_with_synthesized_recommendation_id_rec_1(self):
        inc_id, agent_id = self._seed_incident_with_governance(include_authorized_actions=True)
        gov_res = self.client.get(f"/api/v1/incidents/{inc_id}/governance", headers=self.headers)
        self.assertEqual(gov_res.status_code, 200)
        gov_body = gov_res.json()
        act = gov_body["authorized_actions"][0]

        app_res = self.client.post(
            f"/api/v1/incidents/{inc_id}/governance/approve",
            headers=self.headers,
            json={
                "decision_id": gov_body["decision_id"],
                "action": act["action_type"],
                "recommendation_id": act["recommendation_id"],
                "target_agent_id": act["target_agent_id"],
                "expected_target_key": act["target_key"],
                "analyst_name": "soc_analyst",
                "reason": "W35-C authoritative binding approval test",
            },
        )
        self.assertEqual(app_res.status_code, 200, app_res.text)
        app_body = app_res.json()
        self.assertEqual(app_body["approval_status"], "APPROVED")
        self.assertEqual(app_body["dispatched_count"], 1)
        self.assertEqual(app_body["dispatched_commands"][0]["agent_id"], agent_id)

    def test_empty_target_key_in_bound_actions_filtered_fail_closed(self):
        agent_id = "958c8c3a-5ba0-49f3-bae2-77eb72852ca7"
        malformed_actions = [
            {
                "recommendation_id": "rec-1",
                "action_type": "BLOCK_SOURCE",
                "target_agent_id": agent_id,
                "channel_epochs": [1],
                "target_key": "ip:",
                "canonical_params": {},
                "action_fingerprint": "deadbeef" * 8,
            }
        ]
        inc_id, _ = self._seed_incident_with_governance(custom_bound_actions=malformed_actions)

        res = self.client.get(f"/api/v1/incidents/{inc_id}/governance", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["authorized_actions"], [])


if __name__ == "__main__":
    unittest.main()
