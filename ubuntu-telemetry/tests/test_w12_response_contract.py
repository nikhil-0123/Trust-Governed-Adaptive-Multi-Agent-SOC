from datetime import datetime, timedelta, timezone
import unittest

from response.contract import (
    COMMAND_CONTRACT_VERSION,
    build_verification_record,
    compute_command_envelope_digest,
    validate_governed_command_envelope,
)


class TestUbuntuW4CommandContract(unittest.TestCase):
    def _make_cmd(self, agent_id: str = "ubu-1", expires_in_s: int = 300, tamper: bool = False):
        exp = (datetime.now(timezone.utc) + timedelta(seconds=expires_in_s)).isoformat()
        env = {
            "contract_version": COMMAND_CONTRACT_VERSION,
            "agent_id": agent_id,
            "command_id": "cmd-1",
            "expires_at": exp,
            "simulation_only": True,
        }
        env["envelope_digest"] = compute_command_envelope_digest(env)
        if tamper:
            env["agent_id"] = "other-agent"
        return {
            "command_id": "cmd-1",
            "command_type": "BLOCK_SOURCE",
            "parameters": {"ip": "198.51.100.5"},
            "envelope": env,
        }

    def test_valid_envelope_accepted_and_forces_simulation_outside_prod(self):
        cmd = self._make_cmd("ubu-1")
        validated, err = validate_governed_command_envelope(
            cmd, local_agent_id="ubu-1", local_execution_mode="DEMONSTRATION"
        )
        self.assertIsNone(err)
        self.assertTrue(validated["simulation_only"])

    def test_tampered_digest_rejected(self):
        cmd = self._make_cmd("ubu-1", tamper=True)
        validated, err = validate_governed_command_envelope(
            cmd, local_agent_id="other-agent", local_execution_mode="DEMONSTRATION"
        )
        self.assertIsNone(validated)
        self.assertIn("digest", err.lower())

    def test_agent_mismatch_and_expired_rejected(self):
        cmd_mismatch = self._make_cmd("ubu-1")
        v1, e1 = validate_governed_command_envelope(
            cmd_mismatch, local_agent_id="ubu-2", local_execution_mode="DEMONSTRATION"
        )
        self.assertIsNone(v1)
        self.assertIn("identity", e1.lower())

        cmd_expired = self._make_cmd("ubu-1", expires_in_s=-10)
        v2, e2 = validate_governed_command_envelope(
            cmd_expired, local_agent_id="ubu-1", local_execution_mode="DEMONSTRATION"
        )
        self.assertIsNone(v2)
        self.assertIn("expired", e2.lower())

    def test_verification_record_marks_simulated(self):
        rec = build_verification_record(
            command_id="cmd-1",
            action_type="BLOCK_SOURCE",
            status="PASSED",
            simulated=True,
        )
        self.assertEqual(rec["status"], "SIMULATED")
        self.assertTrue(rec["synthetic_observation"])


if __name__ == "__main__":
    unittest.main()
