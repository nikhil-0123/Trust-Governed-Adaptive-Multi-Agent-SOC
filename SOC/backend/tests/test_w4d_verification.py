import contextlib
import json
import os
import sqlite3
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import database
from app.canonical import compute_payload_hash
from app.command_lifecycle import VERIFICATION_SCHEMA_VERSION, W4_ENDPOINT_CAPABILITY
from app.main import app


def _make_verification_record(
    *,
    command_id: str,
    agent_id: str,
    action_fingerprint: str,
    envelope_digest: str,
    status: str = "PASSED",
    synthetic: bool = False,
    parent_command_id: str = None,
):
    obs = {"rule_exists": True, "owner": "TGAM-SOC"}
    rec = {
        "verification_schema_version": VERIFICATION_SCHEMA_VERSION,
        "command_id": command_id,
        "action_type": "BLOCK_SOURCE",
        "action_fingerprint": action_fingerprint,
        "envelope_digest": envelope_digest,
        "pre_action_state_digest": "a" * 64,
        "parent_command_id": parent_command_id,
        "agent_id": agent_id,
        "affected_resource": "ip:203.0.113.50",
        "expected_post_action_state": {"rule_exists": True},
        "observed_post_action_state": obs,
        "verification_method": "firewall_inspector_readonly",
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "verification_status": status,
        "verification_failure_reason": None if status == "PASSED" else "Verification failed",
        "observed_resource_state_digest": compute_payload_hash(obs),
        "synthetic_observation": synthetic,
        "os_operation_succeeded": True,
        "mitigation_effectiveness": "CONFIGURED_ONLY_TRAFFIC_NOT_MEASURED",
    }
    rec["verification_digest"] = compute_payload_hash({"schema": VERIFICATION_SCHEMA_VERSION, "record": rec})
    return rec


class TestW4DBackendVerificationIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self.tmp.name, "soc_w4d_test.db")
        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.init_db()

        self.agent_id = "win-w4d-agent-01"
        self.op_token = "w4d-op-token-001"
        self.agent_token = "w4d-agent-token-001"
        self.env_patch = patch.dict(
            os.environ,
            {
                "SOC_DB_PATH": self.db_path,
                "EXECUTION_MODE": "PRODUCTION",
                "SOC_REAL_CONTAINMENT_ENABLED": "true",
                "SOC_API_TOKEN": self.op_token,
                "SOC_AGENT_API_TOKENS": json.dumps({self.agent_id: self.agent_token}),
            },
            clear=False,
        )
        self.env_patch.start()
        self.client = TestClient(app, base_url="https://testserver")

    def tearDown(self):
        self.env_patch.stop()
        database.DB_PATH = self.orig_db_path
        self.tmp.cleanup()

    def _seed_executing_command(self, *, sim_only: int = 0, parent_cmd_id: str = None) -> dict:
        cmd_id = str(uuid.uuid4())
        fp = "1" * 64
        env_dig = "2" * 64
        exec_lease = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        exp = (now + timedelta(minutes=10)).isoformat()
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat, eligibility_status, capabilities)
                VALUES (?, 'WIN-HOST', 'Windows', 'ONLINE', ?, 'ACTIVE', ?)
                """,
                (self.agent_id, now.isoformat(), json.dumps([W4_ENDPOINT_CAPABILITY])),
            )
            conn.execute(
                """
                INSERT INTO endpoint_commands (
                    command_id, agent_id, command_type, parameters, status, incident_id, decision_id,
                    action_fingerprint, contract_version, execution_mode, simulation_only,
                    expires_at, envelope_digest, execution_lease_id, parent_command_id, created_at, updated_at
                ) VALUES (?, ?, 'BLOCK_SOURCE', ?, 'EXECUTING', 'inc-1', 'dec-1', ?, 'w4_command_v1', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cmd_id, self.agent_id, json.dumps({"ip": "203.0.113.50"}), fp,
                    "PRODUCTION" if sim_only == 0 else "DEMONSTRATION", sim_only, exp, env_dig,
                    exec_lease, parent_cmd_id, now.isoformat(), now.isoformat(),
                ),
            )
            conn.commit()
        return {"command_id": cmd_id, "fp": fp, "env_dig": env_dig, "exec_lease": exec_lease}

    def test_01_executed_requires_passed_non_synthetic_verification(self):
        seeded = self._seed_executing_command(sim_only=0)
        headers = {"Authorization": f"Bearer {self.agent_token}"}
        url = f"/api/v1/endpoints/{self.agent_id}/commands/{seeded['command_id']}/result"

        # Missing verification -> 409
        r_missing = self.client.post(
            url,
            headers=headers,
            json={
                "status": "EXECUTED",
                "result": {"applied": True},
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r_missing.status_code, 409)

        # Synthetic verification for EXECUTED -> 409
        v_synth = _make_verification_record(
            command_id=seeded["command_id"], agent_id=self.agent_id,
            action_fingerprint=seeded["fp"], envelope_digest=seeded["env_dig"],
            status="PASSED", synthetic=True,
        )
        r_synth = self.client.post(
            url,
            headers=headers,
            json={
                "status": "EXECUTED",
                "result": {"applied": True},
                "verification": v_synth,
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r_synth.status_code, 409)

        # Valid PASSED non-synthetic verification -> 200 and persisted
        v_ok = _make_verification_record(
            command_id=seeded["command_id"], agent_id=self.agent_id,
            action_fingerprint=seeded["fp"], envelope_digest=seeded["env_dig"],
            status="PASSED", synthetic=False,
        )
        r_ok = self.client.post(
            url,
            headers=headers,
            json={
                "status": "EXECUTED",
                "result": {"applied": True},
                "verification": v_ok,
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertFalse(r_ok.json()["idempotent_duplicate"])

        # Duplicate identical result -> idempotent 200
        r_dup = self.client.post(
            url,
            headers=headers,
            json={
                "status": "EXECUTED",
                "result": {"applied": True},
                "verification": v_ok,
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r_dup.status_code, 200)
        self.assertTrue(r_dup.json()["idempotent_duplicate"])

        # Conflicting result -> 409
        r_conf = self.client.post(
            url,
            headers=headers,
            json={
                "status": "FAILED",
                "result": {"error": "late conflict"},
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r_conf.status_code, 409)

        # GET commands exposes verification_status and verification
        r_get = self.client.get(
            f"/api/v1/endpoints/{self.agent_id}/commands",
            headers={"Authorization": f"Bearer {self.op_token}"},
        )
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_get.json()[0]["verification_status"], "PASSED")
        self.assertEqual(r_get.json()[0]["verification"]["verification_schema_version"], VERIFICATION_SCHEMA_VERSION)

    def test_02_tampered_verification_digest_rejected(self):
        seeded = self._seed_executing_command(sim_only=0)
        v_bad = _make_verification_record(
            command_id=seeded["command_id"], agent_id=self.agent_id,
            action_fingerprint=seeded["fp"], envelope_digest=seeded["env_dig"],
            status="PASSED", synthetic=False,
        )
        v_bad["verification_digest"] = "f" * 64
        r = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{seeded['command_id']}/result",
            headers={"Authorization": f"Bearer {self.agent_token}"},
            json={
                "status": "EXECUTED",
                "result": {"applied": True},
                "verification": v_bad,
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r.status_code, 409)

    def test_03_simulation_only_rejects_non_synthetic_verification(self):
        seeded = self._seed_executing_command(sim_only=1)
        v_real = _make_verification_record(
            command_id=seeded["command_id"], agent_id=self.agent_id,
            action_fingerprint=seeded["fp"], envelope_digest=seeded["env_dig"],
            status="SIMULATED", synthetic=False,
        )
        r = self.client.post(
            f"/api/v1/endpoints/{self.agent_id}/commands/{seeded['command_id']}/result",
            headers={"Authorization": f"Bearer {self.agent_token}"},
            json={
                "status": "SIMULATED",
                "result": {"simulated": True},
                "verification": v_real,
                "action_fingerprint": seeded["fp"],
                "execution_lease_id": seeded["exec_lease"],
            },
        )
        self.assertEqual(r.status_code, 409)


if __name__ == "__main__":
    unittest.main()
