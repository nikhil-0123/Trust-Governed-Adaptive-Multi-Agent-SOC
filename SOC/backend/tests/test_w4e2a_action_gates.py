import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app.command_lifecycle import (
    build_governed_command_envelope,
    compute_command_envelope_digest,
    is_real_action_allowed,
    is_real_containment_enabled,
    revalidate_governed_command,
)
from app.database import init_db
from app.governance_binding import compute_action_fingerprint


class TestW4E2AActionGates(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_w4e2a.db")
        with patch("app.database.DB_PATH", self.db_path):
            init_db()
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row

    def tearDown(self):
        self.conn.close()
        self.tmpdir.cleanup()

    def test_01_default_deny_and_narrow_allowlist(self):
        with patch.dict(os.environ, {"EXECUTION_MODE": "PRODUCTION", "SOC_REAL_CONTAINMENT_ENABLED": "true", "SOC_REAL_EXECUTION_ALLOWED_ACTIONS": ""}, clear=False):
            self.assertTrue(is_real_containment_enabled())
            self.assertFalse(is_real_action_allowed("BLOCK_SOURCE"))
            self.assertFalse(is_real_action_allowed("KILL_PROCESS"))

        with patch.dict(os.environ, {"EXECUTION_MODE": "PRODUCTION", "SOC_REAL_CONTAINMENT_ENABLED": "true", "SOC_REAL_EXECUTION_ALLOWED_ACTIONS": "BLOCK_SOURCE,UNBLOCK_SOURCE"}, clear=False):
            self.assertTrue(is_real_action_allowed("BLOCK_SOURCE"))
            self.assertTrue(is_real_action_allowed("UNBLOCK_SOURCE"))
            self.assertFalse(is_real_action_allowed("KILL_PROCESS"))
            self.assertFalse(is_real_action_allowed("ISOLATE_HOST"))
            self.assertFalse(is_real_action_allowed("RESTORE_HOST"))
            self.assertFalse(is_real_action_allowed("DISABLE_ACCOUNT"))
            self.assertFalse(is_real_action_allowed("ENABLE_ACCOUNT"))

        with patch.dict(os.environ, {"EXECUTION_MODE": "DEMONSTRATION", "SOC_REAL_CONTAINMENT_ENABLED": "true", "SOC_REAL_EXECUTION_ALLOWED_ACTIONS": "BLOCK_SOURCE"}, clear=False):
            self.assertFalse(is_real_action_allowed("BLOCK_SOURCE"))

    def test_02_delivery_revalidation_revokes_disallowed_real_action(self):
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        exp_iso = (now + timedelta(minutes=15)).isoformat()
        self.conn.execute(
            "INSERT INTO endpoints (agent_id, hostname, os, last_heartbeat, status, capabilities, eligibility_status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("agent-1", "WIN-LAB", "windows", now_iso, "ONLINE", json.dumps(["COMMAND_CONTRACT_W4_V1"]), "ACTIVE"),
        )
        self.conn.execute(
            "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status, latest_assessment_id, latest_analysis_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("inc-1", now_iso, now_iso, now_iso, now_iso, "HIGH", "OPEN", "ass-1", "ana-1"),
        )
        self.conn.execute(
            "INSERT INTO governance_decisions (decision_id, incident_id, decision, reason, input_snapshot, created_at, assessment_id, analysis_id, evidence_revision, policy_version, config_version, policy_fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("dec-1", "inc-1", "HUMAN_APPROVAL", "ok", "{}", now_iso, "ass-1", "ana-1", "rev-1", "v2.0", "v2.0", "pf-1"),
        )
        fp = compute_action_fingerprint("KILL_PROCESS", "agent-1", "pid:1234", {"pid": 1234})
        env = build_governed_command_envelope(
            command_id="cmd-kill-1",
            incident_id="inc-1",
            decision_id="dec-1",
            assessment_id="ass-1",
            analysis_id="ana-1",
            recommendation_id="rec-1",
            agent_id="agent-1",
            channel_epochs=[1],
            action_type="KILL_PROCESS",
            canonical_params={"pid": 1234},
            target_key="pid:1234",
            action_fingerprint=fp,
            evidence_revision="rev-1",
            policy_fingerprint="pf-1",
            created_at=now_iso,
            expires_at=exp_iso,
            execution_mode="PRODUCTION",
            simulation_only=False,
        )
        digest = compute_command_envelope_digest(env)
        self.conn.execute(
            """
            INSERT INTO endpoint_commands (
                command_id, agent_id, command_type, parameters, status,
                incident_id, decision_id, action_fingerprint, contract_version,
                assessment_id, analysis_id, recommendation_id, channel_epochs,
                target_key, evidence_revision, policy_fingerprint, envelope_digest,
                execution_mode, simulation_only, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?, 'w4_command_v1', ?, ?, ?, ?, ?, ?, ?, ?, 'PRODUCTION', 0, ?, ?, ?)
            """,
            (
                "cmd-kill-1", "agent-1", "KILL_PROCESS", json.dumps({"pid": 1234}),
                "inc-1", "dec-1", fp, "ass-1", "ana-1", "rec-1", json.dumps([1]),
                "pid:1234", "rev-1", "pf-1", digest, exp_iso, now_iso, now_iso,
            ),
        )
        self.conn.commit()
        row = self.conn.execute("SELECT * FROM endpoint_commands WHERE command_id = 'cmd-kill-1'").fetchone()

        with patch.dict(os.environ, {"EXECUTION_MODE": "PRODUCTION", "SOC_REAL_CONTAINMENT_ENABLED": "true", "SOC_REAL_EXECUTION_ALLOWED_ACTIONS": "BLOCK_SOURCE,UNBLOCK_SOURCE"}, clear=False):
            ok, term, reason, _ = revalidate_governed_command(self.conn, row, now_dt=now)
            self.assertFalse(ok)
            self.assertEqual(term, "REVOKED")
            self.assertIn("KILL_PROCESS", reason)


if __name__ == "__main__":
    unittest.main()
