import json
import os
import sqlite3
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

import app.database as database
from app.main import app, get_db


class TestP0SecurityAndAuthorization(unittest.TestCase):
    def setUp(self):
        self._orig_env = dict(os.environ)
        os.environ["DISABLE_STARTUP_WORKERS"] = "1"
        self.db_fd, self.temp_db = tempfile.mkstemp(suffix=".db")
        os.close(self.db_fd)
        self._orig_db_path = database.DB_PATH
        database.DB_PATH = self.temp_db
        database.init_db()

        def override_get_db():
            conn = sqlite3.connect(self.temp_db, check_same_thread=False)
            conn.execute("PRAGMA foreign_keys = ON")
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)

        self.env_patch = patch.dict(
            os.environ,
            {
                "SOC_API_TOKEN": "op-secret-token",
                "SOC_ADMIN_API_TOKEN": "admin-secret-token",
                "SOC_AGENT_API_TOKENS": json.dumps(
                    {
                        "agent-alpha": "alpha-secret-token",
                        "agent-beta": "beta-secret-token",
                    }
                ),
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        app.dependency_overrides.clear()
        database.DB_PATH = self._orig_db_path
        if os.path.exists(self.temp_db):
            try:
                os.remove(self.temp_db)
            except OSError:
                pass
        os.environ.clear()
        os.environ.update(self._orig_env)

    @staticmethod
    def _headers(token: str):
        return {"Authorization": f"Bearer {token}"}

    def _seed_incident(self, decision: str, approval_status: str = "PENDING", include_ip: bool = True, rec_type: str = "ISOLATE_HOST") -> str:
        inc_id = f"inc-{uuid.uuid4().hex[:8]}"
        ev_id = f"det-{uuid.uuid4().hex[:8]}"
        ass_id = f"ass-{uuid.uuid4().hex[:8]}"
        an_id = f"an-{uuid.uuid4().hex[:8]}"
        dec_id = f"dec-{uuid.uuid4().hex[:8]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        ev_payload = {
            "detection_event_id": ev_id,
            "agent_id": "agent-alpha",
            "hostname": "HOST-ALPHA",
            "evidence": {"source_ip": "198.51.100.77"} if include_ip else {},
        }
        if include_ip:
            ev_payload["source_ip"] = "198.51.100.77"
        an_output = {
            "status": "COMPLETED",
            "incident_summary": "Test summary",
            "recommendations": [{"type": rec_type, "reason": "Test recommendation", "supporting_claims": ["c1"]}],
            "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
        }
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO endpoints (agent_id, hostname, os, status, last_heartbeat) VALUES (?, 'HOST-ALPHA', 'windows', 'ONLINE', ?)",
                ("agent-alpha", now_iso),
            )
            conn.execute(
                "INSERT OR REPLACE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES (?, 'Security', 1, 'ACTIVE', ?)",
                ("agent-alpha", now_iso),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?)",
                (ev_id, "agent-alpha", json.dumps(ev_payload)),
            )
            conn.execute(
                """
                INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at, latest_assessment_id, latest_analysis_id)
                VALUES (?, 'DECIDED', 'HIGH', ?, ?, ?, ?, ?, ?)
                """,
                (inc_id, now_iso, now_iso, now_iso, now_iso, ass_id, an_id),
            )
            conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES (?, ?)",
                (inc_id, ev_id),
            )
            conn.execute(
                "INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', 'agent-alpha')",
                (inc_id,),
            )
            if include_ip:
                conn.execute(
                    "INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'source_ip', '198.51.100.77')",
                    (inc_id,),
                )
            conn.execute(
                """
                INSERT INTO assessments (assessment_id, incident_id, trust_score, risk_score, status, formula_version, config_version, input_snapshot, created_at)
                VALUES (?, ?, 0.75, 0.65, 'COMPLETED', 'v1.0', 'v1.0', '{}', ?)
                """,
                (ass_id, inc_id, now_iso),
            )
            conn.execute(
                """
                INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at)
                VALUES (?, ?, ?, '{}', 'COMPLETED', 'mock', '{}', ?, ?)
                """,
                (an_id, inc_id, ass_id, json.dumps(an_output), now_iso),
            )
            from app.governance_binding import build_authorized_action_set, compute_incident_evidence_revision
            from app.canonical import compute_payload_hash
            ev_rev = compute_incident_evidence_revision(conn, inc_id)
            auth_actions = build_authorized_action_set(conn, inc_id, an_output["recommendations"])
            auth_digest = compute_payload_hash({"authorized_actions": auth_actions})
            gd_snap = json.dumps({
                "evidence_revision": ev_rev,
                "authorized_actions": auth_actions,
                "authorized_actions_digest": auth_digest,
            })
            conn.execute(
                """
                INSERT INTO governance_decisions (decision_id, incident_id, assessment_id, analysis_id, decision, reason, input_snapshot, policy_version, config_version, evidence_revision, authorized_actions_digest, created_at)
                VALUES (?, ?, ?, ?, ?, 'Unit test decision', ?, 'v2.0', 'v2.0', ?, ?, ?)
                """,
                (dec_id, inc_id, ass_id, an_id, decision, gd_snap, ev_rev, auth_digest, now_iso),
            )
            conn.execute(
                """
                INSERT INTO governance_state (incident_id, assessment_id, analysis_id, status, decision_id, approval_status, evidence_revision, policy_version, config_version, authorized_actions_digest, attempts, updated_at)
                VALUES (?, ?, ?, 'DECIDED', ?, ?, ?, 'v2.0', 'v2.0', ?, 0, ?)
                """,
                (inc_id, ass_id, an_id, dec_id, approval_status, ev_rev, auth_digest, now_iso),
            )
            conn.commit()
        if not hasattr(self, "_dec_ids"):
            self._dec_ids = {}
        self._dec_ids[inc_id] = dec_id
        return inc_id

    def test_operator_routes_reject_agent_tokens_and_accept_operator_or_admin(self):
        inc_id = self._seed_incident("HUMAN_APPROVAL", "PENDING")

        read_routes = [
            ("GET", "/api/v1/incidents"),
            ("GET", f"/api/v1/incidents/{inc_id}"),
            ("GET", f"/api/v1/incidents/{inc_id}/evidence"),
            ("GET", f"/api/v1/incidents/{inc_id}/entities"),
            ("GET", f"/api/v1/incidents/{inc_id}/mitre"),
            ("GET", f"/api/v1/incidents/{inc_id}/assessment"),
            ("GET", f"/api/v1/incidents/{inc_id}/analysis"),
            ("GET", f"/api/v1/incidents/{inc_id}/decision"),
            ("GET", f"/api/v1/incidents/{inc_id}/history"),
            ("GET", f"/api/v1/incidents/{inc_id}/governance"),
            ("GET", "/api/v1/mitre/matrix"),
            ("GET", "/api/v1/conflicts"),
            ("GET", "/api/v1/conflicts/nonexistent-evt"),
            ("GET", "/api/v1/reasoning/health"),
            ("GET", "/api/v1/governance/policy"),
            ("GET", "/api/v1/endpoints"),
            ("GET", "/api/v1/endpoints/agent-alpha/commands"),
            ("GET", "/api/v1/ml/shadow-scores"),
            ("GET", "/api/v1/ml/drift-summary"),
        ]

        for method, path in read_routes:
            r_unauth = self.client.request(method, path)
            self.assertEqual(r_unauth.status_code, 401, msg=f"Missing auth should be 401 on {path}")

            r_agent = self.client.request(method, path, headers=self._headers("alpha-secret-token"))
            self.assertEqual(r_agent.status_code, 403, msg=f"Agent token must be 403 on {path}")

            r_op = self.client.request(method, path, headers=self._headers("op-secret-token"))
            self.assertEqual(r_op.status_code, 200, msg=f"Operator token failed on {path}: {r_op.text}")

            r_admin = self.client.request(method, path, headers=self._headers("admin-secret-token"))
            self.assertEqual(r_admin.status_code, 200, msg=f"Admin token failed on {path}: {r_admin.text}")

        # Mutation operator routes must also reject per-agent tokens with 403
        self.assertEqual(
            self.client.post("/api/v1/endpoints/agent-alpha/commands", json={"command_type": "PING"}, headers=self._headers("alpha-secret-token")).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_id}/governance/approve", json={}, headers=self._headers("alpha-secret-token")).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_id}/governance/reject", json={"reason": "test"}, headers=self._headers("alpha-secret-token")).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_id}/governance/override", json={"action": "X", "reason": "Y"}, headers=self._headers("alpha-secret-token")).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete("/api/v1/endpoints/agent-alpha", headers=self._headers("alpha-secret-token")).status_code,
            403,
        )

    def test_endpoint_routes_enforce_agent_identity_binding_and_reject_admin_token(self):
        # 1. Heartbeat identity binding
        hb_alpha = {"agent_id": "agent-alpha", "hostname": "HOST-ALPHA", "os": "windows"}
        hb_beta = {"agent_id": "agent-beta", "hostname": "HOST-BETA", "os": "windows"}
        self.assertEqual(self.client.post("/api/v1/endpoints/heartbeat", json=hb_beta, headers=self._headers("alpha-secret-token")).status_code, 403)
        self.assertEqual(self.client.post("/api/v1/endpoints/heartbeat", json=hb_alpha, headers=self._headers("admin-secret-token")).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/endpoints/heartbeat", json=hb_alpha, headers=self._headers("alpha-secret-token")).status_code, 200)

        # 2. Detection event ingestion identity binding
        ev = {
            "detection_event_id": "det-bind-001",
            "timestamp": "2026-10-03T20:00:00Z",
            "agent_id": "agent-beta",
            "hostname": "HOST-BETA",
            "os": "Windows",
            "source_event_id": "src-bind-001",
            "detection_type": "windows_bruteforce_rule",
            "confidence": 0.9,
            "severity": "high",
            "detector_name": "det",
            "evidence": {"user": "admin"},
        }
        self.assertEqual(self.client.post("/api/v1/detection-events", json=ev, headers=self._headers("alpha-secret-token")).status_code, 403)
        self.assertEqual(self.client.post("/api/v1/detection-events", json=ev, headers=self._headers("admin-secret-token")).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/detection-events", json=ev, headers=self._headers("beta-secret-token")).status_code, 201)

        # 3. Command result identity binding
        cmd_resp = self.client.post("/api/v1/endpoints/agent-alpha/commands", json={"command_type": "PING"}, headers=self._headers("op-secret-token"))
        self.assertEqual(cmd_resp.status_code, 201)
        cmd_id = cmd_resp.json()["command_id"]
        self.assertEqual(
            self.client.post(f"/api/v1/endpoints/agent-alpha/commands/{cmd_id}/result", json={"status": "EXECUTED", "result": {"ok": True}}, headers=self._headers("beta-secret-token")).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/endpoints/agent-alpha/commands/{cmd_id}/result", json={"status": "EXECUTED", "result": {"ok": True}}, headers=self._headers("alpha-secret-token")).status_code,
            200,
        )

    def test_malformed_and_duplicate_agent_tokens_fail_closed(self):
        with patch.dict(os.environ, {"SOC_AGENT_API_TOKENS": "{bad-json"}, clear=False):
            self.assertEqual(self.client.get("/api/v1/incidents", headers=self._headers("op-secret-token")).status_code, 503)
            self.assertEqual(self.client.get("/api/v1/governance/policy", headers=self._headers("admin-secret-token")).status_code, 503)

        dup_map = json.dumps({"agent-1": "shared-agent-tok", "agent-2": "shared-agent-tok"})
        with patch.dict(os.environ, {"SOC_AGENT_API_TOKENS": dup_map}, clear=False):
            self.assertEqual(self.client.get("/api/v1/incidents", headers=self._headers("op-secret-token")).status_code, 503)

        # allocate_epoch rejects colliding admin token equal to endpoint token
        with patch.dict(os.environ, {"SOC_ADMIN_API_TOKEN": "op-secret-token"}, clear=False):
            res = self.client.post(
                "/api/v1/agents/agent-alpha/channels/Security/allocate_epoch",
                json={"recovery_request_id": "rec-1", "recovery_reason": "ADMINISTRATIVE_RESET"},
                headers=self._headers("op-secret-token"),
            )
            self.assertEqual(res.status_code, 403)

    def test_governance_state_transitions_and_target_validation(self):
        # HOLD and REJECT decisions cannot be approved or rejected via human-approval endpoints
        for blocked_decision in ("HOLD", "REJECT"):
            inc_id = self._seed_incident(blocked_decision, "NOT_REQUIRED")
            dec_id = self._dec_ids[inc_id]
            self.assertEqual(
                self.client.post(f"/api/v1/incidents/{inc_id}/governance/approve", json={"decision_id": dec_id}, headers=self._headers("op-secret-token")).status_code,
                409,
            )
            self.assertEqual(
                self.client.post(f"/api/v1/incidents/{inc_id}/governance/reject", json={"decision_id": dec_id, "reason": "test"}, headers=self._headers("op-secret-token")).status_code,
                409,
            )

        # Already REJECTED cannot be later APPROVED
        inc_rej = self._seed_incident("HUMAN_APPROVAL", "PENDING")
        dec_rej = self._dec_ids[inc_rej]
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_rej}/governance/reject", json={"decision_id": dec_rej, "reason": "No action"}, headers=self._headers("op-secret-token")).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_rej}/governance/approve", json={"decision_id": dec_rej}, headers=self._headers("op-secret-token")).status_code,
            409,
        )

        # Already APPROVED cannot be later REJECTED
        inc_app = self._seed_incident("HUMAN_APPROVAL", "PENDING")
        dec_app = self._dec_ids[inc_app]
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_app}/governance/approve", json={"decision_id": dec_app}, headers=self._headers("op-secret-token")).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_app}/governance/reject", json={"decision_id": dec_app, "reason": "Late reject"}, headers=self._headers("op-secret-token")).status_code,
            409,
        )

        # Unsupported or unrecommended action cannot bypass allowlist
        inc_act = self._seed_incident("HUMAN_APPROVAL", "PENDING", rec_type="ISOLATE_HOST")
        dec_act = self._dec_ids[inc_act]
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_act}/governance/approve", json={"decision_id": dec_act, "action": "RUN_SHELL"}, headers=self._headers("op-secret-token")).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/incidents/{inc_act}/governance/approve", json={"decision_id": dec_act, "action": "BLOCK_SOURCE"}, headers=self._headers("op-secret-token")).status_code,
            409,
        )

        # BLOCK_SOURCE missing IP fails closed (no 127.0.0.1 fallback)
        inc_no_ip = self._seed_incident("HUMAN_APPROVAL", "PENDING", include_ip=False, rec_type="BLOCK_SOURCE")
        dec_no_ip = self._dec_ids[inc_no_ip]
        res_no_ip = self.client.post(f"/api/v1/incidents/{inc_no_ip}/governance/approve", json={"decision_id": dec_no_ip}, headers=self._headers("op-secret-token"))
        self.assertEqual(res_no_ip.status_code, 422)
        with database.get_db_connection() as conn:
            cmds = conn.execute("SELECT parameters FROM endpoint_commands WHERE command_type = 'BLOCK_SOURCE'").fetchall()
            self.assertEqual(len(cmds), 0)

    def test_input_validation_duplicate_keys_and_command_limits(self):
        # Duplicate JSON keys rejected on resolve_gap and allocate_epoch
        dup_body = b'{"target_epoch": 2, "target_epoch": 3, "resolution_reason": "ok"}'
        r_gap = self.client.post(
            "/api/v1/agents/agent-alpha/channels/Security/resolve_gap",
            content=dup_body,
            headers={**self._headers("admin-secret-token"), "Content-Type": "application/json"},
        )
        self.assertEqual(r_gap.status_code, 400)
        self.assertIn("Duplicate key rejected", r_gap.json()["detail"])

        # Non-dict JSON body rejected with 400 (not 500 AttributeError)
        r_list = self.client.post(
            "/api/v1/agents/agent-alpha/channels/Security/resolve_gap",
            content=b"[]",
            headers={**self._headers("admin-secret-token"), "Content-Type": "application/json"},
        )
        self.assertEqual(r_list.status_code, 400)

        # Lowercase transition_type normalizes cleanly to EPOCH_ADVANCE
        r_tr = self.client.post(
            "/api/v1/events/transition",
            json={"transition_id": "tr-lower-1", "agent_id": "agent-alpha", "source_channel": "Security", "target_epoch": 2, "transition_type": "epoch_advance"},
            headers=self._headers("alpha-secret-token"),
        )
        self.assertEqual(r_tr.status_code, 200)

        # Negative/unbounded limit rejected with 422
        self.assertEqual(
            self.client.get("/api/v1/endpoints/agent-alpha/commands?limit=-1", headers=self._headers("op-secret-token")).status_code,
            422,
        )
        self.assertEqual(
            self.client.get("/api/v1/endpoints/agent-alpha/commands?limit=5000", headers=self._headers("op-secret-token")).status_code,
            422,
        )
