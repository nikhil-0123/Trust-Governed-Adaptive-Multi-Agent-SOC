import contextlib
import json
import os
import sqlite3
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import database
from app.command_lifecycle import (
    COMMAND_CONTRACT_VERSION,
    W4_ENDPOINT_CAPABILITY,
    sweep_expired_and_stale_commands,
)
from app.governance_binding import (
    build_authorized_action_set,
    compute_incident_evidence_revision,
    compute_policy_fingerprint,
)
from app.main import app
from app.response_bridge import SUPPORTED_RESPONSE_ACTIONS, dispatch_governed_response


class TestW4ACommandLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self.tmp.name, "soc_w4a_test.db")
        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.init_db()

        self.agent_id = "win-w4a-agent-01"
        self.other_agent_id = "win-w4a-agent-02"
        self.op_token = "w4a-op-token-001"
        self.agent_token = "w4a-agent-token-001"
        self.other_agent_token = "w4a-agent-token-002"
        self.env_patch = patch.dict(
            os.environ,
            {
                "SOC_DB_PATH": self.db_path,
                "EXECUTION_MODE": "TEST",
                "SOC_API_TOKEN": self.op_token,
                "SOC_AGENT_API_TOKENS": json.dumps(
                    {
                        self.agent_id: self.agent_token,
                        self.other_agent_id: self.other_agent_token,
                    }
                ),
                "SOC_COMMAND_TTL_SECONDS": "300",
                "SOC_COMMAND_DELIVERY_LEASE_SECONDS": "60",
                "SOC_COMMAND_EXECUTION_LEASE_SECONDS": "30",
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

    def _agent_headers(self, token=None):
        return {"Authorization": f"Bearer {token or self.agent_token}"}

    def _heartbeat(self, agent_id=None, caps=None, headers=None):
        aid = agent_id or self.agent_id
        return self.client.post(
            "/api/v1/endpoints/heartbeat",
            json={
                "agent_id": aid,
                "hostname": f"HOST-{aid}",
                "os": "windows",
                "ip_address": "10.0.0.10",
                "agent_version": "1.1.0",
                "capabilities": [W4_ENDPOINT_CAPABILITY, "BLOCK_SOURCE"] if caps is None else caps,
            },
            headers=headers or self._agent_headers(self.agent_token if aid == self.agent_id else self.other_agent_token),
        )

    def _seed_approved_incident_command(self, action_type="BLOCK_SOURCE", extra_ev_ip="203.0.113.55"):
        self.assertEqual(self._heartbeat().status_code, 200)
        now_iso = datetime.now(timezone.utc).isoformat()
        ev_id = f"det-{uuid.uuid4().hex[:8]}"
        src_id = f"src-{uuid.uuid4().hex[:8]}"
        inc_id = f"inc-{uuid.uuid4().hex[:8]}"
        ass_id = f"ass-{uuid.uuid4().hex[:8]}"
        ana_id = f"ana-{uuid.uuid4().hex[:8]}"
        dec_id = f"dec-{uuid.uuid4().hex[:8]}"

        ev_payload = {
            "detection_event_id": ev_id,
            "source_event_id": src_id,
            "timestamp": now_iso,
            "agent_id": self.agent_id,
            "hostname": f"HOST-{self.agent_id}",
            "os": "windows",
            "event_type": "authentication",
            "source_ip": extra_ev_ip,
            "username": "labuser",
            "severity": "high",
            "detection_type": "windows_bruteforce_rule",
            "confidence": 0.9,
            "channel": "Security",
            "channel_epoch": 1,
            "evidence": {"source_ip": extra_ev_ip},
        }
        recs = [{"recommendation_id": "rec-1", "type": action_type, "reason": "Confirmed lab brute force"}]

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
                ON CONFLICT(agent_id, channel) DO UPDATE SET current_epoch=1, status='ACTIVE', updated_at=excluded.updated_at
                """,
                (self.agent_id, now_iso),
            )
            conn.execute(
                """
                INSERT INTO events (
                    detection_event_id, data, ingested_at, agent_id, channel, channel_epoch, quarantine_status
                ) VALUES (?, ?, ?, ?, 'Security', 1, 'ACTIVE_VERIFIED')
                """,
                (ev_id, json.dumps(ev_payload), now_iso, self.agent_id),
            )
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, created_at, updated_at, first_seen, last_seen,
                    max_severity, status, latest_assessment_id, latest_analysis_id
                ) VALUES (?, ?, ?, ?, ?, 'high', 'OPEN', ?, ?)
                """,
                (inc_id, now_iso, now_iso, now_iso, now_iso, ass_id, ana_id),
            )
            conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                (inc_id, ev_id),
            )
            conn.execute(
                "INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'agent_id', ?)",
                (inc_id, self.agent_id),
            )
            conn.execute(
                "INSERT INTO incident_entities (incident_id, entity_type, entity_value) VALUES (?, 'source_ip', ?)",
                (inc_id, extra_ev_ip),
            )
            conn.execute(
                """
                INSERT INTO assessments (
                    assessment_id, incident_id, trust_score, risk_score, status,
                    formula_version, config_version, input_snapshot, created_at
                ) VALUES (?, ?, 0.8, 0.7, 'COMPLETED', 'evidence_quality_v1+severity_anchored_v2', 'v2.0-experimental', '{}', ?)
                """,
                (ass_id, inc_id, now_iso),
            )
            conn.execute(
                """
                INSERT INTO analyses (
                    analysis_id, incident_id, assessment_id, assessment_snapshot,
                    status, model_provenance, prompt_versions, analysis_output, created_at
                ) VALUES (?, ?, ?, '{}', 'COMPLETED', 'mock', '{}', ?, ?)
                """,
                (ana_id, inc_id, ass_id, json.dumps({"recommendations": recs}), now_iso),
            )
            ev_rev = compute_incident_evidence_revision(conn, inc_id)
            bound_actions = build_authorized_action_set(conn, inc_id, recs)
            pol_fp = compute_policy_fingerprint({"policy_version": "v2.0", "config_version": "v2.0"})
            snap = {
                "authorized_actions": bound_actions,
                "evidence_revision": ev_rev,
                "policy_fingerprint": pol_fp,
            }
            conn.execute(
                """
                INSERT INTO governance_decisions (
                    decision_id, incident_id, assessment_id, analysis_id, decision, reason,
                    input_snapshot, policy_version, config_version, evidence_revision, policy_fingerprint, created_at
                ) VALUES (?, ?, ?, ?, 'HUMAN_APPROVAL', 'Requires analyst approval', ?, 'v2.0', 'v2.0', ?, ?, ?)
                """,
                (dec_id, inc_id, ass_id, ana_id, json.dumps(snap), ev_rev, pol_fp, now_iso),
            )
            conn.execute(
                """
                INSERT INTO governance_state (
                    incident_id, assessment_id, analysis_id, status, decision_id, approval_status,
                    evidence_revision, policy_version, config_version, policy_fingerprint, approved_by, decided_at, updated_at
                ) VALUES (?, ?, ?, 'DECIDED', ?, 'APPROVED', ?, 'v2.0', 'v2.0', ?, 'analyst_1', ?, ?)
                """,
                (inc_id, ass_id, ana_id, dec_id, ev_rev, pol_fp, now_iso, now_iso),
            )
            dispatched = dispatch_governed_response(
                conn,
                inc_id,
                recommendations=recs,
                approved_by="analyst_1",
                commit=False,
                decision_id=dec_id,
            )
            conn.commit()
        return {
            "incident_id": inc_id,
            "decision_id": dec_id,
            "assessment_id": ass_id,
            "analysis_id": ana_id,
            "command_id": dispatched[0]["command_id"],
            "event_id": ev_id,
            "ev_rev": ev_rev,
        }

    def test_01_valid_governed_command_full_lifecycle(self):
        ctx = self._seed_approved_incident_command()
        hb = self._heartbeat()
        self.assertEqual(hb.status_code, 200)
        cmds = hb.json()["commands"]
        self.assertEqual(len(cmds), 1)
        cmd = cmds[0]
        self.assertEqual(cmd["status"], "SENT")
        self.assertEqual(cmd["envelope"]["contract_version"], COMMAND_CONTRACT_VERSION)
        self.assertEqual(cmd["envelope"]["decision_id"], ctx["decision_id"])
        self.assertTrue(cmd["envelope"]["simulation_only"])
        self.assertEqual(cmd["envelope"]["execution_mode"], "TEST")

        ack = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/ack",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        self.assertEqual(ack.status_code, 200)
        self.assertEqual(ack.json()["status"], "ACKED")

        authz = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/authorize-execution",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        self.assertEqual(authz.status_code, 200)
        self.assertTrue(authz.json()["authorized"])
        self.assertTrue(authz.json()["simulation_only"])
        exec_lease = authz.json()["execution_lease_id"]

        res = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
            json={
                "status": "SIMULATED",
                "result": {"simulated": True, "action": "BLOCK_SOURCE"},
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "execution_lease_id": exec_lease,
            },
            headers=self._agent_headers(),
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "SIMULATED")

    def test_02_revalidation_revokes_on_supersession_stale_pointers_evidence_policy_endpoint_epoch(self):
        # 1. Superseded decision
        c1 = self._seed_approved_incident_command()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE governance_state SET approval_status = 'SUPERSEDED' WHERE incident_id = ?", (c1["incident_id"],))
            conn.commit()
        self.assertEqual(self._heartbeat().json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            st = conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (c1["command_id"],)).fetchone()[0]
            self.assertEqual(st, "REVOKED")

        # 2. Stale assessment/analysis pointer
        c2 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.56")
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE incidents SET latest_analysis_id = 'ana-newer' WHERE incident_id = ?", (c2["incident_id"],))
            conn.commit()
        self.assertEqual(self._heartbeat().json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (c2["command_id"],)).fetchone()[0], "REVOKED")

        # 3. Changed evidence content
        c3 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.57")
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE events SET data = '{\"tampered\":true}' WHERE detection_event_id = ?", (c3["event_id"],))
            conn.commit()
        self.assertEqual(self._heartbeat().json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (c3["command_id"],)).fetchone()[0], "REVOKED")

        # 4. Effective policy drift
        c4 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.58")
        fake_worker = SimpleNamespace(
            is_valid=True,
            engine=SimpleNamespace(config={"policy_version": "v2.0", "config_version": "v2.0", "approval_timeout_seconds": 999}),
            adaptive_trust_config=None,
        )
        with patch("app.main.governance_worker", fake_worker):
            self.assertEqual(self._heartbeat().json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (c4["command_id"],)).fetchone()[0], "REVOKED")

        # 5. Endpoint quarantine / retirement
        c5 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.59")
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE endpoints SET eligibility_status = 'QUARANTINED' WHERE agent_id = ?", (self.agent_id,))
            conn.commit()
        self.assertEqual(self._heartbeat().json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (c5["command_id"],)).fetchone()[0], "REVOKED")
            conn.execute("UPDATE endpoints SET eligibility_status = 'ACTIVE' WHERE agent_id = ?", (self.agent_id,))
            conn.commit()

        # 6. Channel epoch mismatch / quarantine
        c6 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.60")
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE agent_channel_epochs SET current_epoch = 2 WHERE agent_id = ? AND channel = 'Security'", (self.agent_id,))
            conn.commit()
        self.assertEqual(self._heartbeat().json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (c6["command_id"],)).fetchone()[0], "REVOKED")

    def test_03_auth_hardening_shared_token_cross_agent_and_incompatible_endpoint(self):
        ctx = self._seed_approved_incident_command()
        # Shared SOC_API_TOKEN must NOT deliver governed command
        hb_shared = self._heartbeat(headers=self._op_headers())
        self.assertEqual(hb_shared.status_code, 200)
        self.assertEqual(hb_shared.json()["commands"], [])

        # Incompatible legacy endpoint (no COMMAND_CONTRACT_W4_V1) must NOT receive governed command
        hb_legacy = self._heartbeat(caps=["BLOCK_SOURCE"])
        self.assertEqual(hb_legacy.status_code, 200)
        self.assertEqual(hb_legacy.json()["commands"], [])

        # Cross-agent heartbeat / ack / authorize / result rejected 403
        self.assertEqual(self._heartbeat(agent_id=self.agent_id, headers=self._agent_headers(self.other_agent_token)).status_code, 403)
        self.assertEqual(
            self.client.post(
                f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/ack",
                json={"delivery_lease_id": "x", "action_fingerprint": "y", "envelope_digest": "z"},
                headers=self._op_headers(),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/authorize-execution",
                json={"delivery_lease_id": "x", "action_fingerprint": "y", "envelope_digest": "z"},
                headers=self._agent_headers(self.other_agent_token),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
                json={"status": "SIMULATED", "result": {"simulated": True}},
                headers=self._op_headers(),
            ).status_code,
            403,
        )

    def test_04_expiry_before_and_at_deadline_and_concurrent_heartbeat(self):
        ctx = self._seed_approved_incident_command()
        with sqlite3.connect(self.db_path) as conn:
            exp_str = conn.execute("SELECT expires_at FROM endpoint_commands WHERE command_id = ?", (ctx["command_id"],)).fetchone()[0]
        exp_dt = datetime.fromisoformat(exp_str)

        # At deadline -> EXPIRED
        with patch("app.main._utc_now", return_value=exp_dt):
            hb = self._heartbeat()
            self.assertEqual(hb.json()["commands"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (ctx["command_id"],)).fetchone()[0], "EXPIRED")

        # 1s before deadline -> concurrent delivery delivers at most once
        ctx2 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.61")
        with sqlite3.connect(self.db_path) as conn:
            exp2_str = conn.execute("SELECT expires_at FROM endpoint_commands WHERE command_id = ?", (ctx2["command_id"],)).fetchone()[0]
        exp2_dt = datetime.fromisoformat(exp2_str) - timedelta(seconds=1)

        def _poll():
            c = TestClient(app)
            return c.post(
                "/api/v1/endpoints/heartbeat",
                json={
                    "agent_id": self.agent_id,
                    "hostname": f"HOST-{self.agent_id}",
                    "os": "windows",
                    "capabilities": [W4_ENDPOINT_CAPABILITY, "BLOCK_SOURCE"],
                },
                headers=self._agent_headers(),
            ).json()["commands"]

        with patch("app.main._utc_now", return_value=exp2_dt):
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_poll)
                f2 = pool.submit(_poll)
                r1, r2 = f1.result(), f2.result()

        self.assertEqual(len(r1) + len(r2), 1)
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT attempt_count, expires_at FROM endpoint_commands WHERE command_id = ?", (ctx2["command_id"],)).fetchone()
            self.assertEqual(row[0], 1)
            self.assertEqual(row[1], exp2_str)  # Deadline never extended

    def test_05_execution_start_revocation_and_result_integrity_and_leases(self):
        ctx = self._seed_approved_incident_command()
        cmd = self._heartbeat().json()["commands"][0]
        ack = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/ack",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        self.assertEqual(ack.status_code, 200)

        # Out-of-order result before authorize-execution must fail 409
        bad_res = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
            json={"status": "SIMULATED", "result": {"simulated": True}},
            headers=self._agent_headers(),
        )
        self.assertEqual(bad_res.status_code, 409)

        # Revoke/supersede between ACKED and authorize-execution -> 409 + REVOKED
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE governance_state SET approval_status = 'SUPERSEDED' WHERE incident_id = ?", (ctx["incident_id"],))
            conn.commit()
        authz_denied = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/authorize-execution",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        self.assertEqual(authz_denied.status_code, 409)

        # Late result after REVOKED -> 409 and LATE_EXECUTION_EVIDENCE audit preserved
        late_res = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
            json={"status": "SIMULATED", "result": {"simulated": True}},
            headers=self._agent_headers(),
        )
        self.assertEqual(late_res.status_code, 409)
        with sqlite3.connect(self.db_path) as conn:
            audit_ev = conn.execute(
                "SELECT event_type FROM endpoint_command_audit WHERE command_id = ? ORDER BY created_at DESC LIMIT 1",
                (ctx["command_id"],),
            ).fetchone()[0]
            self.assertEqual(audit_ev, "LATE_EXECUTION_EVIDENCE")

    def test_06_duplicate_conflicting_simulation_mismatch_and_lease_timeout(self):
        ctx = self._seed_approved_incident_command(extra_ev_ip="203.0.113.62")
        cmd = self._heartbeat().json()["commands"][0]
        self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/ack",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        authz = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/authorize-execution",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        exec_lease = authz.json()["execution_lease_id"]

        # Simulation-only command reporting real EXECUTED -> 409
        sim_violation = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
            json={
                "status": "EXECUTED",
                "result": {"applied": True},
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "execution_lease_id": exec_lease,
            },
            headers=self._agent_headers(),
        )
        self.assertEqual(sim_violation.status_code, 409)

        # Valid SIMULATED + identical duplicate + conflicting duplicate
        payload = {
            "status": "SIMULATED",
            "result": {"simulated": True, "rule": "TGAM-SOC-Block-203.0.113.62"},
            "action_fingerprint": cmd["envelope"]["action_fingerprint"],
            "execution_lease_id": exec_lease,
        }
        r_ok = self.client.post(f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result", json=payload, headers=self._agent_headers())
        self.assertEqual(r_ok.status_code, 200)
        self.assertFalse(r_ok.json()["idempotent_duplicate"])

        r_dup = self.client.post(f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result", json=payload, headers=self._agent_headers())
        self.assertEqual(r_dup.status_code, 200)
        self.assertTrue(r_dup.json()["idempotent_duplicate"])

        r_conflict = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
            json={**payload, "status": "FAILED"},
            headers=self._agent_headers(),
        )
        self.assertEqual(r_conflict.status_code, 409)

        # Lost delivery lease -> OUTCOME_UNKNOWN
        ctx2 = self._seed_approved_incident_command(extra_ev_ip="203.0.113.63")
        cmd2 = self._heartbeat().json()["commands"][0]
        lease_exp = datetime.fromisoformat(cmd2["delivery_lease_expires_at"]) + timedelta(seconds=1)
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            counts = sweep_expired_and_stale_commands(conn, now_dt=lease_exp)
            conn.commit()
            self.assertEqual(counts, {"expired": 0, "outcome_unknown": 1})
            st = conn.execute("SELECT status FROM endpoint_commands WHERE command_id = ?", (ctx2["command_id"],)).fetchone()[0]
            self.assertEqual(st, "OUTCOME_UNKNOWN")

    def test_07_legacy_migration_and_quarantine_file_disabled(self):
        self.assertNotIn("QUARANTINE_FILE", SUPPORTED_RESPONSE_ACTIONS)
        ctx = self._seed_approved_incident_command(extra_ev_ip="203.0.113.64")
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            with self.assertRaises(ValueError):
                dispatch_governed_response(conn, ctx["incident_id"], recommendations=[], target_action="QUARANTINE_FILE")

        # Simulate legacy unbound PENDING and SENT commands and run init_db() migration twice
        now_iso = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO endpoint_commands (command_id, agent_id, command_type, parameters, status, incident_id, created_at, updated_at)
                VALUES ('leg-pend', ?, 'BLOCK_SOURCE', '{}', 'PENDING', ?, ?, ?)
                """,
                (self.agent_id, ctx["incident_id"], now_iso, now_iso),
            )
            conn.execute(
                """
                INSERT INTO endpoint_commands (command_id, agent_id, command_type, parameters, status, incident_id, created_at, updated_at)
                VALUES ('leg-sent', ?, 'ISOLATE_HOST', '{}', 'SENT', ?, ?, ?)
                """,
                (self.agent_id, ctx["incident_id"], now_iso, now_iso),
            )
            conn.commit()

        database.init_db()
        database.init_db()
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = 'leg-pend'").fetchone()[0], "REVOKED")
            self.assertEqual(conn.execute("SELECT status FROM endpoint_commands WHERE command_id = 'leg-sent'").fetchone()[0], "OUTCOME_UNKNOWN")

    def test_08_w4a_closure_real_containment_disabled_lease_clamp_and_alt_sim_outcomes(self):
        ctx = self._seed_approved_incident_command(extra_ev_ip="203.0.113.65")
        cmd = self._heartbeat().json()["commands"][0]
        self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/ack",
            json={
                "delivery_lease_id": cmd["delivery_lease_id"],
                "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                "envelope_digest": cmd["envelope"]["envelope_digest"],
            },
            headers=self._agent_headers(),
        )
        # Execution lease clamped to command expires_at when command is near expiry
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            exp_str = conn.execute("SELECT expires_at FROM endpoint_commands WHERE command_id = ?", (ctx["command_id"],)).fetchone()[0]
        near_exp = datetime.fromisoformat(exp_str) - timedelta(seconds=5)
        with patch("app.main._utc_now", return_value=near_exp):
            authz = self.client.post(
                f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/authorize-execution",
                json={
                    "delivery_lease_id": cmd["delivery_lease_id"],
                    "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                    "envelope_digest": cmd["envelope"]["envelope_digest"],
                },
                headers=self._agent_headers(),
            )
            self.assertEqual(authz.status_code, 200)
            self.assertLessEqual(
                datetime.fromisoformat(authz.json()["execution_lease_expires_at"]),
                datetime.fromisoformat(exp_str),
            )

        # Simulation-only command cannot report real PARTIAL_SUCCESS or VERIFICATION_FAILED without simulated=True
        for alt_status in ("PARTIAL_SUCCESS", "VERIFICATION_FAILED"):
            res = self.client.post(
                f"/api/v1/endpoints/{self.agent_id}/commands/{ctx['command_id']}/result",
                json={
                    "status": alt_status,
                    "result": {"applied": True},
                    "action_fingerprint": cmd["envelope"]["action_fingerprint"],
                    "execution_lease_id": authz.json()["execution_lease_id"],
                },
                headers=self._agent_headers(),
            )
            self.assertEqual(res.status_code, 409)
