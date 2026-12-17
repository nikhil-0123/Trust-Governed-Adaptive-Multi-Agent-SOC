import os
os.environ["DISABLE_STARTUP_WORKERS"] = "1"

import unittest
from unittest.mock import patch
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any

import tempfile
import app.database as app_db
import app.main as app_main
from app.database import init_db, get_db_connection
from app.main import (
    API_TOKEN,
    get_incident_governance_status,
    approve_governance_mitigation,
    reject_governance_mitigation,
    GovernanceApprovalRequest,
    GovernanceRejectionRequest
)
from app.response_bridge import (
    AccountTargetRecord,
    select_account_target_record,
    get_incident_endpoint_targets,
    build_endpoint_command_params,
    dispatch_governed_response
)


class MockResponse:
    def __init__(self, status_code: int, data: Any):
        self.status_code = status_code
        self._data = data

    def json(self):
        return self._data


class DirectApiClient:
    """
    Invokes FastAPI path operations in-process without network sockets,
    avoiding loopback hanging on Windows in sandboxed test runs.
    """
    def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> MockResponse:
        auth = headers.get("Authorization") if headers else None
        if not auth or not auth.startswith("Bearer "):
            return MockResponse(401, {"detail": "Missing or invalid Authorization header"})
        token = auth.split(" ")[1]
        if token != API_TOKEN:
            return MockResponse(401, {"detail": "Unauthorized"})

        parts = url.strip("/").split("/")
        # /api/v1/incidents/{incident_id}/governance
        if len(parts) == 5 and parts[0] == "api" and parts[1] == "v1" and parts[2] == "incidents" and parts[4] == "governance":
            incident_id = parts[3]
            with get_db_connection() as conn:
                res = get_incident_governance_status(incident_id, token=token, db=conn)
                return MockResponse(200, res.model_dump())

        return MockResponse(404, {"detail": "Not found"})

    def post(self, url: str, json: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None) -> MockResponse:
        auth = headers.get("Authorization") if headers else None
        if not auth or not auth.startswith("Bearer "):
            return MockResponse(401, {"detail": "Missing or invalid Authorization header"})
        token = auth.split(" ")[1]
        if token != API_TOKEN:
            return MockResponse(401, {"detail": "Unauthorized"})

        parts = url.strip("/").split("/")
        # /api/v1/incidents/{incident_id}/governance/approve
        if len(parts) == 6 and parts[0] == "api" and parts[1] == "v1" and parts[2] == "incidents" and parts[4] == "governance":
            incident_id = parts[3]
            action = parts[5]
            with get_db_connection() as conn:
                if action == "approve":
                    req = GovernanceApprovalRequest(**(json or {}))
                    res = approve_governance_mitigation(incident_id, req=req, token=token, db=conn)
                    return MockResponse(200, res)
                elif action == "reject":
                    req = GovernanceRejectionRequest(**(json or {}))
                    res = reject_governance_mitigation(incident_id, req=req, token=token, db=conn)
                    return MockResponse(200, res)

        return MockResponse(404, {"detail": "Not found"})


class TestGovernanceResponseBridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pass

    def setUp(self):
        self._orig_db_path = app_db.DB_PATH
        self._orig_gov_worker = getattr(app_main, "governance_worker", None)
        app_main.governance_worker = None
        self._db_fd, self._db_path = tempfile.mkstemp(suffix=".db")
        app_db.DB_PATH = self._db_path
        app_db.init_db()
        self.client = DirectApiClient()
        self.headers = {"Authorization": f"Bearer {API_TOKEN}"}
        self.incident_id = str(uuid.uuid4())
        self.agent_id = str(uuid.uuid4())
        self.event_id = str(uuid.uuid4())
        self.now_iso = datetime.now(timezone.utc).isoformat()

        # Seed test incident, endpoint, event, and entity
        with get_db_connection() as conn:
            conn.execute("""
                INSERT INTO endpoints (agent_id, hostname, os, ip_address, status, last_heartbeat)
                VALUES (?, 'WIN-TEST-01', 'windows', '10.0.0.50', 'ONLINE', ?)
            """, (self.agent_id, self.now_iso))

            event_data = {
                "detection_event_id": self.event_id,
                "agent_id": self.agent_id,
                "hostname": "WIN-TEST-01",
                "source_ip": "192.168.1.100",
                "evidence": {
                    "source_ip": "192.168.1.100",
                    "process_id": "4092",
                    "process_name": "powershell.exe"
                }
            }
            conn.execute("""
                INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
            """, (self.agent_id, self.now_iso))

            conn.execute("""
                INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data)
                VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)
            """, (self.event_id, self.agent_id, json.dumps(event_data)))

            conn.execute("""
                INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at)
                VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)
            """, (self.incident_id, self.now_iso, self.now_iso, self.now_iso, self.now_iso))

            conn.execute("""
                INSERT INTO incident_evidence (incident_id, detection_event_id)
                VALUES (?, ?)
            """, (self.incident_id, self.event_id))

            conn.execute("""
                INSERT INTO incident_entities (incident_id, entity_type, entity_value)
                VALUES (?, 'agent_id', ?)
            """, (self.incident_id, self.agent_id))

            conn.execute("""
                INSERT INTO incident_entities (incident_id, entity_type, entity_value)
                VALUES (?, 'source_ip', '192.168.1.100')
            """, (self.incident_id,))

            conn.commit()

    def tearDown(self):
        app_main.governance_worker = self._orig_gov_worker
        app_db.DB_PATH = self._orig_db_path
        try:
            os.close(self._db_fd)
        except OSError:
            pass
        if os.path.exists(self._db_path):
            try:
                os.unlink(self._db_path)
            except OSError:
                pass

    def test_get_incident_endpoint_targets(self):
        with get_db_connection() as conn:
            targets = get_incident_endpoint_targets(conn, self.incident_id)
            self.assertIn(self.agent_id, targets["agent_ids"])
            self.assertIn("192.168.1.100", targets["source_ips"])
            self.assertIn("4092", targets["process_ids"])
            self.assertIn("powershell.exe", targets["process_names"])

    def test_dispatch_governed_response_creates_pending_commands(self):
        with get_db_connection() as conn:
            recommendations = [
                {"type": "BLOCK_SOURCE", "reason": "Brute-force source IP identified"},
                {"type": "KILL_PROCESS", "reason": "Malicious PowerShell process detected"}
            ]
            dispatched = dispatch_governed_response(
                conn,
                self.incident_id,
                recommendations,
                approved_by="UNIT_TEST_RUNNER"
            )

            self.assertEqual(len(dispatched), 2)
            cmd_types = [c["command_type"] for c in dispatched]
            self.assertIn("BLOCK_SOURCE", cmd_types)
            self.assertIn("KILL_PROCESS", cmd_types)

            cursor = conn.execute("SELECT * FROM endpoint_commands WHERE agent_id = ? AND status = 'PENDING'", (self.agent_id,))
            rows = cursor.fetchall()
            self.assertEqual(len(rows), 2)

            block_row = next(r for r in rows if r["command_type"] == "BLOCK_SOURCE")
            params = json.loads(block_row["parameters"])
            self.assertEqual(params["ip"], "192.168.1.100")
            self.assertEqual(params["incident_id"], self.incident_id)

    def test_phase5_action_lease_suppresses_duplicate_physical_actions(self):
        """
        WP-1E Phase 5: Verify that action lease enforcement suppresses duplicate physical mitigations
        (e.g., BLOCK_SOURCE, ISOLATE_HOST) for the same agent, incident, and action type, while allowing
        different action types or responses for different incidents.
        """
        with get_db_connection() as conn:
            recommendations = [
                {"type": "BLOCK_SOURCE", "reason": "Brute-force source IP identified"}
            ]

            # 1. First dispatch creates the command and records an action lease
            dispatched_1 = dispatch_governed_response(
                conn,
                self.incident_id,
                recommendations,
                approved_by="UNIT_TEST_RUNNER"
            )
            self.assertEqual(len(dispatched_1), 1)
            self.assertEqual(dispatched_1[0]["command_type"], "BLOCK_SOURCE")

            # Verify action lease was recorded
            lease_row = conn.execute(
                "SELECT * FROM action_leases WHERE agent_id = ? AND incident_id = ? AND action_type = 'BLOCK_SOURCE'",
                (self.agent_id, self.incident_id)
            ).fetchone()
            self.assertIsNotNone(lease_row)
            self.assertEqual(lease_row["command_id"], dispatched_1[0]["command_id"])

            # 2. Second dispatch for the SAME incident and SAME action is suppressed by the active lease
            dispatched_2 = dispatch_governed_response(
                conn,
                self.incident_id,
                recommendations,
                approved_by="UNIT_TEST_RUNNER"
            )
            self.assertEqual(len(dispatched_2), 0)

            # 3. Dispatching a DIFFERENT action (KILL_PROCESS) on the same incident succeeds
            rec_different_action = [
                {"type": "KILL_PROCESS", "reason": "Malicious process detected"}
            ]
            dispatched_3 = dispatch_governed_response(
                conn,
                self.incident_id,
                rec_different_action,
                approved_by="UNIT_TEST_RUNNER"
            )
            self.assertEqual(len(dispatched_3), 1)
            self.assertEqual(dispatched_3[0]["command_type"], "KILL_PROCESS")

            # Verify action lease for KILL_PROCESS is also recorded
            lease_row_2 = conn.execute(
                "SELECT * FROM action_leases WHERE agent_id = ? AND incident_id = ? AND action_type = 'KILL_PROCESS'",
                (self.agent_id, self.incident_id)
            ).fetchone()
            self.assertIsNotNone(lease_row_2)

    def test_phase5_concurrent_duplicate_action_dispatch_creates_single_command(self):
        """
        WP-1E Phase 5: Verify that two concurrent dispatch invocations for the same
        (agent_id, incident_id, action_type) produce exactly one command and one lease.
        """
        import threading
        recommendations = [
            {"type": "BLOCK_SOURCE", "reason": "Concurrent brute-force mitigation"}
        ]

        dispatched_results = []
        errors = []

        def dispatch_task():
            try:
                with get_db_connection() as conn:
                    res = dispatch_governed_response(
                        conn,
                        self.incident_id,
                        recommendations,
                        approved_by="UNIT_TEST_RUNNER"
                    )
                    dispatched_results.append(res)
            except Exception as e:
                errors.append(e)

        t1 = threading.Thread(target=dispatch_task)
        t2 = threading.Thread(target=dispatch_task)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(len(errors), 0, f"Concurrent dispatch tasks raised errors: {errors}")

        with get_db_connection() as conn:
            # Verify only 1 command created in endpoint_commands
            cursor = conn.execute("SELECT * FROM endpoint_commands WHERE agent_id = ? AND command_type = 'BLOCK_SOURCE'", (self.agent_id,))
            cmds = cursor.fetchall()
            self.assertEqual(len(cmds), 1, f"Expected 1 command, found {len(cmds)}")

            # Verify only 1 lease recorded in action_leases
            cursor = conn.execute("SELECT * FROM action_leases WHERE agent_id = ? AND incident_id = ? AND action_type = 'BLOCK_SOURCE'", (self.agent_id, self.incident_id))
            leases = cursor.fetchall()
            self.assertEqual(len(leases), 1, f"Expected 1 lease, found {len(leases)}")

    def test_phase5_new_incident_permits_new_action_lease(self):
        """
        WP-1E Phase 5: A different incident ID can receive a new action lease for the same agent/action.
        """
        with get_db_connection() as conn:
            # 1. Dispatch for first incident
            recs = [{"type": "ISOLATE_HOST", "reason": "Incident 1 containment"}]
            d1 = dispatch_governed_response(conn, self.incident_id, recs, approved_by="UNIT_TEST_RUNNER")
            self.assertEqual(len(d1), 1)

            # 2. Setup second eligible incident
            inc2_id = str(uuid.uuid4())
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute("""
                INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status)
                VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')
            """, (inc2_id, now_iso, now_iso, now_iso, now_iso))

            # Link eligible evidence
            ev2_id = "ev_inc2_test"
            ev2_data = {
                "detection_event_id": ev2_id,
                "timestamp": now_iso,
                "agent_id": self.agent_id,
                "hostname": "WORKSTATION-01",
                "os": "Windows",
                "source_event_id": "src-inc2-test",
                "detection_type": "rule",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "det",
                "evidence": {}
            }
            conn.execute("INSERT INTO events (detection_event_id, data, quarantine_status, channel, channel_epoch, agent_id) VALUES (?, ?, 'ACTIVE_VERIFIED', 'Security', 1, ?)", (ev2_id, json.dumps(ev2_data), self.agent_id))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc2_id, ev2_id))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc2_id, self.agent_id))
            conn.commit()

            # 3. Dispatch for second incident succeeds
            d2 = dispatch_governed_response(conn, inc2_id, recs, approved_by="UNIT_TEST_RUNNER")
            self.assertEqual(len(d2), 1)
            self.assertEqual(d2[0]["command_type"], "ISOLATE_HOST")

            # Verify two distinct leases exist in action_leases for these two incidents
            leases = conn.execute("SELECT * FROM action_leases WHERE incident_id IN (?, ?) AND action_type = 'ISOLATE_HOST'", (self.incident_id, inc2_id)).fetchall()
            self.assertEqual(len(leases), 2)

    def test_phase5_transaction_rollback_leaves_no_partial_command_or_lease(self):
        """
        WP-1E Phase 5: An exception during dispatch triggers transaction rollback, leaving neither command nor lease.
        """
        with get_db_connection() as conn:
            recs = [{"type": "KILL_PROCESS", "reason": "Process kill rollback test"}]
            initial_cmds = len(conn.execute("SELECT * FROM endpoint_commands").fetchall())
            initial_leases = len(conn.execute("SELECT * FROM action_leases").fetchall())

            with patch("app.response_bridge.build_endpoint_command_params", side_effect=RuntimeError("Simulated error")):
                with self.assertRaises(RuntimeError):
                    dispatch_governed_response(conn, self.incident_id, recs, approved_by="UNIT_TEST_RUNNER")

            # Verify neither new command nor new lease was committed
            current_cmds = len(conn.execute("SELECT * FROM endpoint_commands").fetchall())
            self.assertEqual(current_cmds, initial_cmds)
            current_leases = len(conn.execute("SELECT * FROM action_leases").fetchall())
            self.assertEqual(current_leases, initial_leases)

    def test_api_governance_approve_and_reject_flow(self):
        dec_id = str(uuid.uuid4())
        assessment_id = str(uuid.uuid4())
        analysis_id = str(uuid.uuid4())

        analysis_output = {
            "analysis_id": analysis_id,
            "incident_id": self.incident_id,
            "recommendations": [
                {"type": "ISOLATE_HOST", "reason": "High severity multi-stage attack", "supporting_claims": []}
            ]
        }

        with get_db_connection() as conn:
            from app.governance_binding import build_authorized_action_set, compute_incident_evidence_revision
            from app.canonical import compute_payload_hash
            conn.execute("""
                UPDATE incidents SET latest_assessment_id = ?, latest_analysis_id = ? WHERE incident_id = ?
            """, (assessment_id, analysis_id, self.incident_id))

            conn.execute("""
                INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at)
                VALUES (?, ?, ?, '{}', 'COMPLETED', 'test', '{}', ?, ?)
            """, (analysis_id, self.incident_id, assessment_id, json.dumps(analysis_output), self.now_iso))

            ev_rev = compute_incident_evidence_revision(conn, self.incident_id)
            auth_actions = build_authorized_action_set(conn, self.incident_id, analysis_output["recommendations"])
            auth_digest = compute_payload_hash({"authorized_actions": auth_actions})
            gd_snap = json.dumps({
                "evidence_revision": ev_rev,
                "authorized_actions": auth_actions,
                "authorized_actions_digest": auth_digest,
            })

            conn.execute("""
                INSERT INTO governance_decisions (decision_id, incident_id, assessment_id, analysis_id, decision, reason, input_snapshot, policy_version, config_version, evidence_revision, authorized_actions_digest, created_at)
                VALUES (?, ?, ?, ?, 'HUMAN_APPROVAL', 'High risk incident requires manual approval', ?, 'v1.0', 'v1.0', ?, ?, ?)
            """, (dec_id, self.incident_id, assessment_id, analysis_id, gd_snap, ev_rev, auth_digest, self.now_iso))

            conn.execute("""
                INSERT INTO governance_state (incident_id, assessment_id, analysis_id, status, decision_id, approval_status, evidence_revision, authorized_actions_digest, attempts, updated_at)
                VALUES (?, ?, ?, 'DECIDED', ?, 'PENDING', ?, ?, 0, ?)
            """, (self.incident_id, assessment_id, analysis_id, dec_id, ev_rev, auth_digest, self.now_iso))

            conn.commit()

        # Check initial status
        res_get = self.client.get(f"/api/v1/incidents/{self.incident_id}/governance", headers=self.headers)
        self.assertEqual(res_get.status_code, 200)
        data_get = res_get.json()
        self.assertEqual(data_get["approval_status"], "PENDING")
        self.assertEqual(data_get["decision"], "HUMAN_APPROVAL")
        self.assertEqual(len(data_get["dispatched_commands"]), 0)

        # Approve mitigation via API
        approve_payload = {
            "decision_id": dec_id,
            "analyst_name": "lead_soc_analyst",
            "reason": "Threat verified, isolating endpoint"
        }
        res_approve = self.client.post(
            f"/api/v1/incidents/{self.incident_id}/governance/approve",
            json=approve_payload,
            headers=self.headers
        )
        self.assertEqual(res_approve.status_code, 200)
        approve_data = res_approve.json()
        self.assertTrue(approve_data["acknowledged"])
        self.assertEqual(approve_data["approval_status"], "APPROVED")
        self.assertEqual(approve_data["dispatched_count"], 1)

        # Verify status after approval
        res_after = self.client.get(f"/api/v1/incidents/{self.incident_id}/governance", headers=self.headers)
        self.assertEqual(res_after.status_code, 200)
        after_data = res_after.json()
        self.assertEqual(after_data["approval_status"], "APPROVED")
        self.assertEqual(len(after_data["dispatched_commands"]), 1)
        self.assertEqual(after_data["dispatched_commands"][0]["command_type"], "ISOLATE_HOST")

        # Test idempotency (approving again)
        res_again = self.client.post(
            f"/api/v1/incidents/{self.incident_id}/governance/approve",
            json=approve_payload,
            headers=self.headers
        )
        self.assertEqual(res_again.status_code, 200)
        self.assertEqual(res_again.json()["dispatched_count"], 0)

    def test_api_governance_reject(self):
        dec_id = str(uuid.uuid4())
        assessment_id = str(uuid.uuid4())
        analysis_id = str(uuid.uuid4())

        with get_db_connection() as conn:
            conn.execute("""
                INSERT INTO governance_decisions (decision_id, incident_id, assessment_id, analysis_id, decision, reason, input_snapshot, policy_version, config_version, created_at)
                VALUES (?, ?, ?, ?, 'HUMAN_APPROVAL', 'Test rejection', '{}', 'v1.0', 'v1.0', ?)
            """, (dec_id, self.incident_id, assessment_id, analysis_id, self.now_iso))

            conn.execute("""
                INSERT INTO governance_state (incident_id, assessment_id, analysis_id, status, decision_id, approval_status, attempts, updated_at)
                VALUES (?, ?, ?, 'DECIDED', ?, 'PENDING', 0, ?)
            """, (self.incident_id, assessment_id, analysis_id, dec_id, self.now_iso))
            conn.commit()

        reject_payload = {
            "decision_id": dec_id,
            "analyst_name": "lead_soc_analyst",
            "reason": "Authorized red team exercise, false alarm"
        }
        res = self.client.post(
            f"/api/v1/incidents/{self.incident_id}/governance/reject",
            json=reject_payload,
            headers=self.headers
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["approval_status"], "REJECTED")

        # Verify no commands were dispatched
        with get_db_connection() as conn:
            row = conn.execute("SELECT count(*) as c FROM endpoint_commands WHERE agent_id = ?", (self.agent_id,)).fetchone()
            self.assertEqual(row["c"], 0)

    def test_unauthorized_access(self):
        res = self.client.get(f"/api/v1/incidents/{self.incident_id}/governance")
        self.assertEqual(res.status_code, 401)

        res2 = self.client.post(f"/api/v1/incidents/{self.incident_id}/governance/approve")
        self.assertEqual(res2.status_code, 401)

    # =========================================================================
    # WP-1C Acceptance Test Cases: 1A, 1B, 2A, 2B, 2C, 2D
    # =========================================================================

    def test_case_1a_multiple_records_same_local_account_fails_closed(self):
        # Multiple detection records targeting the same LOCAL_SAM\admin account on the same endpoint
        r1 = AccountTargetRecord(
            target_account_id="LOCAL_SAM\\admin",
            target_user="admin",
            target_domain=None,
            domain_status="LOCAL_SAM",
            domain_namespace="LOCAL_SAM",
            target_agent_id="agent-01",
            target_hostname="WIN-TEST-01",
            originating_detection_event_id="det-001"
        )
        r2 = AccountTargetRecord(
            target_account_id="LOCAL_SAM\\admin",
            target_user="admin",
            target_domain=None,
            domain_status="LOCAL_SAM",
            domain_namespace="LOCAL_SAM",
            target_agent_id="agent-01",
            target_hostname="WIN-TEST-01",
            originating_detection_event_id="det-002"
        )
        # Without disambiguating governance filter -> strictly raises ValueError (fail closed)
        with self.assertRaises(ValueError) as ctx:
            select_account_target_record("inc-01", [r1, r2])
        self.assertIn("Ambiguous account target", str(ctx.exception))

    def test_case_1b_resolved_via_originating_detection_event_id(self):
        r1 = AccountTargetRecord(
            target_account_id="LOCAL_SAM\\admin",
            target_user="admin",
            target_domain=None,
            domain_status="LOCAL_SAM",
            domain_namespace="LOCAL_SAM",
            target_agent_id="agent-01",
            target_hostname="WIN-TEST-01",
            originating_detection_event_id="det-001"
        )
        r2 = AccountTargetRecord(
            target_account_id="LOCAL_SAM\\admin",
            target_user="admin",
            target_domain=None,
            domain_status="LOCAL_SAM",
            domain_namespace="LOCAL_SAM",
            target_agent_id="agent-01",
            target_hostname="WIN-TEST-01",
            originating_detection_event_id="det-002"
        )
        # Disambiguating parameter resolves to exactly one candidate
        selected = select_account_target_record(
            "inc-01",
            [r1, r2],
            custom_params={"originating_detection_event_id": "det-002"}
        )
        self.assertEqual(selected.originating_detection_event_id, "det-002")

    def test_case_2a_local_sam_permitted_strictly_targeted_not_broadcast(self):
        inc_id = str(uuid.uuid4())
        agent_1 = str(uuid.uuid4())
        agent_2 = str(uuid.uuid4())
        det_id = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).isoformat()

        with get_db_connection() as conn:
            conn.execute("INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at) VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)", (inc_id, now_str, now_str, now_str, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'HOST-1', 'windows', 'ONLINE', ?)", (agent_1, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'HOST-2', 'windows', 'ONLINE', ?)", (agent_2, now_str))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_1))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_2))

            ev_data = {
                "detection_event_id": det_id,
                "agent_id": agent_1,
                "hostname": "HOST-1",
                "evidence": {
                    "target_user": "attacker",
                    "target_account_id": "LOCAL_SAM\\attacker",
                    "domain_status": "LOCAL_SAM",
                    "domain_namespace": "LOCAL_SAM"
                }
            }
            conn.execute("""
                INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
            """, (agent_1, now_str))
            conn.execute("INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)", (det_id, agent_1, json.dumps(ev_data)))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc_id, det_id))
            conn.commit()

            dispatched = dispatch_governed_response(
                conn,
                inc_id,
                recommendations=[{"type": "DISABLE_ACCOUNT", "reason": "Local account compromise"}]
            )

            # Strictly 1 command dispatched, ONLY to agent_1 (never broadcast to agent_2)
            self.assertEqual(len(dispatched), 1)
            self.assertEqual(dispatched[0]["agent_id"], agent_1)
            self.assertEqual(dispatched[0]["command_type"], "DISABLE_ACCOUNT")
            self.assertEqual(dispatched[0]["parameters"]["domain"], "LOCAL_SAM")
            self.assertEqual(dispatched[0]["parameters"]["username"], "attacker")

            # Verify endpoint_commands table contains zero commands for agent_2
            r2 = conn.execute("SELECT count(*) as c FROM endpoint_commands WHERE agent_id = ?", (agent_2,)).fetchone()
            self.assertEqual(r2["c"], 0)

    def test_case_2b_domain_account_escalated_zero_dispatch(self):
        inc_id = str(uuid.uuid4())
        agent_id = str(uuid.uuid4())
        det_id = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).isoformat()

        with get_db_connection() as conn:
            conn.execute("INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at) VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)", (inc_id, now_str, now_str, now_str, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'WIN-DC-01', 'windows', 'ONLINE', ?)", (agent_id, now_str))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_id))

            ev_data = {
                "detection_event_id": det_id,
                "agent_id": agent_id,
                "hostname": "WIN-DC-01",
                "evidence": {
                    "target_user": "bob",
                    "target_domain": "CORP",
                    "target_account_id": "DOMAIN:CORP\\bob",
                    "domain_status": "OBSERVED_DOMAIN",
                    "domain_namespace": "DOMAIN:CORP"
                }
            }
            conn.execute("""
                INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
            """, (agent_id, now_str))
            conn.execute("INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)", (det_id, agent_id, json.dumps(ev_data)))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc_id, det_id))
            conn.commit()

            dispatched = dispatch_governed_response(
                conn,
                inc_id,
                recommendations=[{"type": "DISABLE_ACCOUNT", "reason": "Enterprise domain account compromise"}]
            )

            # Zero commands dispatched to endpoints
            self.assertEqual(len(dispatched), 0)
            rows = conn.execute("SELECT count(*) as c FROM endpoint_commands WHERE agent_id = ?", (agent_id,)).fetchone()
            self.assertEqual(rows["c"], 0)

    def test_case_2c_unverified_account_rejected(self):
        inc_id = str(uuid.uuid4())
        agent_id = str(uuid.uuid4())
        det_id = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).isoformat()

        with get_db_connection() as conn:
            conn.execute("INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at) VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)", (inc_id, now_str, now_str, now_str, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'WIN-TEST-01', 'windows', 'ONLINE', ?)", (agent_id, now_str))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_id))

            ev_data = {
                "detection_event_id": det_id,
                "agent_id": agent_id,
                "hostname": "WIN-TEST-01",
                "evidence": {
                    "target_user": "unknown_user",
                    "domain_status": "UNVERIFIED",
                    "domain_namespace": "UNVERIFIED"
                }
            }
            conn.execute("""
                INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
            """, (agent_id, now_str))
            conn.execute("INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)", (det_id, agent_id, json.dumps(ev_data)))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc_id, det_id))
            conn.commit()

            with self.assertRaises(ValueError) as ctx:
                dispatch_governed_response(
                    conn,
                    inc_id,
                    recommendations=[{"type": "DISABLE_ACCOUNT", "reason": "Attempting to disable unverified account"}]
                )
            self.assertIn("UNVERIFIED", str(ctx.exception))

    def test_case_2d_contradictory_identity_rejected(self):
        inc_id = str(uuid.uuid4())
        agent_id = str(uuid.uuid4())
        det_id = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).isoformat()

        with get_db_connection() as conn:
            conn.execute("INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at) VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)", (inc_id, now_str, now_str, now_str, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'WIN-TEST-01', 'windows', 'ONLINE', ?)", (agent_id, now_str))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_id))

            # Contradictory: domain_status is LOCAL_SAM but namespace is DOMAIN:CORP
            ev_data = {
                "detection_event_id": det_id,
                "agent_id": agent_id,
                "hostname": "WIN-TEST-01",
                "evidence": {
                    "target_user": "admin",
                    "target_account_id": "LOCAL_SAM\\admin",
                    "domain_status": "LOCAL_SAM",
                    "domain_namespace": "DOMAIN:CORP"
                }
            }
            conn.execute("""
                INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
            """, (agent_id, now_str))
            conn.execute("INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)", (det_id, agent_id, json.dumps(ev_data)))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc_id, det_id))
            conn.commit()

            with self.assertRaises(ValueError) as ctx:
                dispatch_governed_response(
                    conn,
                    inc_id,
                    recommendations=[{"type": "DISABLE_ACCOUNT", "reason": "Contradictory attack"}]
                )
            self.assertIn("Contradictory", str(ctx.exception))

    def test_case_2e_contradictory_domain_prefix_rejected(self):
        inc_id = str(uuid.uuid4())
        agent_id = str(uuid.uuid4())
        det_id = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).isoformat()

        with get_db_connection() as conn:
            conn.execute("INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at) VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)", (inc_id, now_str, now_str, now_str, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'WIN-DC-01', 'windows', 'ONLINE', ?)", (agent_id, now_str))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_id))

            # Contradictory: target_account_id is missing DOMAIN: prefix (e.g. CORP\bob instead of DOMAIN:CORP\bob)
            ev_data = {
                "detection_event_id": det_id,
                "agent_id": agent_id,
                "hostname": "WIN-DC-01",
                "evidence": {
                    "target_user": "bob",
                    "target_domain": "CORP",
                    "target_account_id": "CORP\\bob",
                    "domain_status": "OBSERVED_DOMAIN",
                    "domain_namespace": "DOMAIN:CORP"
                }
            }
            conn.execute("""
                INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
            """, (agent_id, now_str))
            conn.execute("INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)", (det_id, agent_id, json.dumps(ev_data)))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc_id, det_id))
            conn.commit()

            with self.assertRaises(ValueError) as ctx:
                dispatch_governed_response(
                    conn,
                    inc_id,
                    recommendations=[{"type": "DISABLE_ACCOUNT", "reason": "Malformed domain account id"}]
                )
            self.assertIn("Contradictory identity", str(ctx.exception))

    def test_kill_process_target_normalization_scoping_and_validation(self):
        inc_id = str(uuid.uuid4())
        agent_net = str(uuid.uuid4())
        agent_proc = str(uuid.uuid4())
        det_bad = str(uuid.uuid4())
        det_net = str(uuid.uuid4())
        det_good = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).isoformat()

        with get_db_connection() as conn:
            conn.execute("INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at) VALUES (?, 'OPEN', 'HIGH', ?, ?, ?, ?)", (inc_id, now_str, now_str, now_str, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'WIN-NET', 'windows', 'ONLINE', ?)", (agent_net, now_str))
            conn.execute("INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'WIN-PROC', 'windows', 'ONLINE', ?)", (agent_proc, now_str))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_net))
            conn.execute("INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)", (inc_id, agent_proc))

            for aid in (agent_net, agent_proc):
                conn.execute(
                    "INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES (?, 'Security', 1, 'ACTIVE', ?)",
                    (aid, now_str),
                )

            # Event 1 on agent_net: network brute force with no child process_id (parent_process_id only)
            ev_net = {
                "detection_event_id": det_net,
                "agent_id": agent_net,
                "hostname": "WIN-NET",
                "evidence": {"source_ip": "198.51.100.44", "parent_process_id": "8804"},
            }
            # Event 2 on agent_proc: malformed/parent-equal PID must be ignored
            ev_bad = {
                "detection_event_id": det_bad,
                "agent_id": agent_proc,
                "hostname": "WIN-PROC",
                "evidence": {"process_id": "0x0", "parent_process_id": "8804"},
            }
            # Event 3 on agent_proc: valid hex child PID and distinct parent PID
            ev_good = {
                "detection_event_id": det_good,
                "agent_id": agent_proc,
                "hostname": "WIN-PROC",
                "evidence": {
                    "process_id": "0x1668",
                    "parent_process_id": "8804",
                    "process_name": "whoami.exe",
                },
            }
            for det_id, aid, payload in ((det_net, agent_net, ev_net), (det_bad, agent_proc, ev_bad), (det_good, agent_proc, ev_good)):
                conn.execute(
                    "INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)",
                    (det_id, aid, json.dumps(payload)),
                )
                conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)", (inc_id, det_id))
            conn.commit()

            targets = get_incident_endpoint_targets(conn, inc_id)
            self.assertEqual(targets["process_ids"], ["5736"])

            # Multi-agent dispatch must scope KILL_PROCESS only to agent_proc, not leak PID to agent_net
            dispatched = dispatch_governed_response(
                conn,
                inc_id,
                recommendations=[{"type": "KILL_PROCESS", "reason": "Terminate child process"}],
                approved_by="UNIT_TEST_RUNNER",
            )
            self.assertEqual(len(dispatched), 1)
            self.assertEqual(dispatched[0]["agent_id"], agent_proc)
            self.assertEqual(dispatched[0]["parameters"]["process_id"], "5736")
            self.assertEqual(dispatched[0]["parameters"]["process_name"], "whoami.exe")

            # Custom invalid or protected PIDs must fail closed
            for bad_custom in ("-1", "0", "0x0", "0x4", "deadbeef", True):
                with self.assertRaises(ValueError):
                    build_endpoint_command_params(
                        "KILL_PROCESS", targets, "bad custom pid", inc_id,
                        custom_params={"process_id": bad_custom},
                        target_agent_id=agent_proc,
                    )


if __name__ == '__main__':
    unittest.main()
