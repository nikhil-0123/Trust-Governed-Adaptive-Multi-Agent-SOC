import json
import logging
import os
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from config.settings import config
from response.contract import (
    COMMAND_CONTRACT_VERSION,
    ROLLBACK_CONTRACT_VERSION,
    VERIFICATION_SCHEMA_VERSION,
    W4_ENDPOINT_CAPABILITY,
    compute_action_fingerprint,
    compute_command_envelope_digest,
    compute_rollback_envelope_digest,
    extract_canonical_params,
    extract_target_key,
)
from transport.heartbeat import HeartbeatWorker


class TestUbuntuW4GovernedResponseLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.ledger_path = os.path.join(self.tmpdir.name, "response_commands.db")
        self.logger = logging.getLogger("TestUbuntuW4")
        self.agent_id = "9aa3a389-c707-46c1-b92b-201183d2c19b"
        self.t0 = datetime(2026, 12, 23, 10, 0, 0, tzinfo=timezone.utc)
        self._orig_mode = config.execution_mode
        config.execution_mode = "DEMONSTRATION"

    def tearDown(self):
        config.execution_mode = self._orig_mode
        self.tmpdir.cleanup()

    def _make_worker(self, token="ubuntu-per-agent-secret-token-0123456789"):
        return HeartbeatWorker(
            agent_id=self.agent_id,
            os_type="linux",
            soc_api_url="http://127.0.0.1:8000/api/v1/detection-events",
            api_token=token,
            logger=self.logger,
            ledger_db_path=self.ledger_path,
            channel_epoch_provider=lambda: {"auth.log": 1},
            utc_clock=lambda: self.t0,
            monotonic_clock=lambda: 100.0,
            strict_w4_envelope=True,
            simulation_mode=True,
        )

    def _make_governed_cmd(
        self,
        *,
        cmd_id=None,
        action_type="BLOCK_SOURCE",
        ip="203.0.113.99",
        expires_delta_s=900,
        lease_delta_s=60,
        agent_id=None,
        tamper_param_ip=None,
        tamper_digest=False,
    ):
        cid = cmd_id or str(uuid.uuid4())
        aid = agent_id or self.agent_id
        params = {"ip": ip, "direction": "inbound", "action": "block"}
        target_key = extract_target_key(action_type, params, aid)
        fp = compute_action_fingerprint(action_type, aid, target_key, params)
        env = {
            "contract_version": COMMAND_CONTRACT_VERSION,
            "command_id": cid,
            "incident_id": "inc-ubu-1",
            "decision_id": "dec-ubu-1",
            "assessment_id": "ass-ubu-1",
            "analysis_id": "ana-ubu-1",
            "recommendation_id": "rec-1",
            "agent_id": aid,
            "action_type": action_type,
            "target_key": target_key,
            "canonical_params": extract_canonical_params(params),
            "channel_epochs": [1],
            "evidence_revision": "evrev-1",
            "policy_fingerprint": "polfp-1",
            "action_fingerprint": fp,
            "execution_mode": "DEMONSTRATION",
            "simulation_only": True,
            "created_at": self.t0.isoformat(),
            "expires_at": (self.t0 + timedelta(seconds=expires_delta_s)).isoformat(),
        }
        env["envelope_digest"] = compute_command_envelope_digest(env)
        if tamper_digest:
            env["envelope_digest"] = "0" * 64
        out_params = {**params}
        if tamper_param_ip is not None:
            out_params["ip"] = tamper_param_ip
        return {
            "command_id": cid,
            "agent_id": aid,
            "command_type": action_type,
            "parameters": out_params,
            "delivery_lease_id": "del-lease-1",
            "delivery_lease_expires_at": (self.t0 + timedelta(seconds=lease_delta_s)).isoformat(),
            "envelope": env,
        }

    def _make_rollback_cmd(self, parent_cmd_id: str, ip: str = "203.0.113.99"):
        cid = str(uuid.uuid4())
        params = {"ip": ip, "parent_command_id": parent_cmd_id}
        target_key = extract_target_key("UNBLOCK_SOURCE", params, self.agent_id)
        fp = compute_action_fingerprint("UNBLOCK_SOURCE", self.agent_id, target_key, params)
        env = {
            "contract_version": ROLLBACK_CONTRACT_VERSION,
            "command_id": cid,
            "parent_command_id": parent_cmd_id,
            "rollback_auth_id": "rb-auth-1",
            "incident_id": "inc-ubu-1",
            "decision_id": "dec-ubu-1",
            "agent_id": self.agent_id,
            "action_type": "UNBLOCK_SOURCE",
            "target_key": target_key,
            "canonical_params": extract_canonical_params(params),
            "action_fingerprint": fp,
            "pre_action_state_digest": "pre-dig-1",
            "policy_fingerprint": "polfp-1",
            "execution_mode": "DEMONSTRATION",
            "simulation_only": True,
            "created_at": self.t0.isoformat(),
            "expires_at": (self.t0 + timedelta(seconds=900)).isoformat(),
        }
        env["envelope_digest"] = compute_rollback_envelope_digest(env)
        return {
            "command_id": cid,
            "agent_id": self.agent_id,
            "command_type": "UNBLOCK_SOURCE",
            "parameters": params,
            "delivery_lease_id": "del-lease-rb-1",
            "delivery_lease_expires_at": (self.t0 + timedelta(seconds=60)).isoformat(),
            "envelope": env,
        }

    def test_capability_registration_requires_per_agent_token(self):
        w_ok = self._make_worker("ubuntu-per-agent-secret-token-0123456789")
        self.assertTrue(w_ok._w4_ready)
        self.assertIn(W4_ENDPOINT_CAPABILITY, w_ok.capabilities)

        w_bad = self._make_worker("dev-token-123")
        self.assertFalse(w_bad._w4_ready)
        self.assertNotIn(W4_ENDPOINT_CAPABILITY, w_bad.capabilities)

    @patch("subprocess.run")
    @patch("urllib.request.urlopen")
    def test_valid_w4_command_lifecycle_ack_authz_simulate_result_and_duplicate_suppression(self, mock_urlopen, mock_subproc):
        worker = self._make_worker()
        cmd = self._make_governed_cmd()
        calls = []

        def fake_urlopen(req, timeout=5.0):
            body = json.loads(req.data.decode("utf-8"))
            calls.append((req.full_url, body))
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            if req.full_url.endswith("/authorize-execution"):
                resp.read.return_value = json.dumps(
                    {
                        "authorized": True,
                        "execution_lease_id": "exec-lease-1",
                        "execution_lease_expires_at": (self.t0 + timedelta(seconds=30)).isoformat(),
                        "simulation_only": True,
                    }
                ).encode("utf-8")
            else:
                resp.read.return_value = json.dumps({"acknowledged": True}).encode("utf-8")
            return resp

        mock_urlopen.side_effect = fake_urlopen
        worker._handle_command(cmd)

        # Must NEVER execute real OS subprocess in DEMONSTRATION mode
        mock_subproc.assert_not_called()
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[0][0].endswith(f"/commands/{cmd['command_id']}/ack"))
        self.assertTrue(calls[1][0].endswith(f"/commands/{cmd['command_id']}/authorize-execution"))
        self.assertTrue(calls[2][0].endswith(f"/commands/{cmd['command_id']}/result"))

        res_payload = calls[2][1]
        self.assertEqual(res_payload["status"], "SIMULATED")
        self.assertEqual(res_payload["action_fingerprint"], cmd["envelope"]["action_fingerprint"])
        self.assertEqual(res_payload["execution_lease_id"], "exec-lease-1")
        ver = res_payload["verification"]
        self.assertEqual(ver["verification_schema_version"], VERIFICATION_SCHEMA_VERSION)
        self.assertEqual(ver["verification_status"], "SIMULATED")
        self.assertTrue(ver["synthetic_observation"])
        self.assertEqual(ver["agent_id"], self.agent_id)

        # Duplicate redelivery must be suppressed without re-executing or re-acking
        calls.clear()
        worker._handle_command(cmd)
        mock_subproc.assert_not_called()
        self.assertEqual(len(calls), 0)

    @patch("subprocess.run")
    @patch("urllib.request.urlopen")
    def test_missing_tampered_target_substitution_and_expired_rejected(self, mock_urlopen, mock_subproc):
        worker = self._make_worker()
        reported = []

        def fake_urlopen(req, timeout=5.0):
            reported.append((req.full_url, json.loads(req.data.decode("utf-8"))))
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            resp.read.return_value = b"{}"
            return resp

        mock_urlopen.side_effect = fake_urlopen

        # 1. Missing envelope
        worker._handle_command({"command_id": "c-miss", "command_type": "BLOCK_SOURCE", "parameters": {"ip": "203.0.113.99"}})
        # 2. Tampered digest
        worker._handle_command(self._make_governed_cmd(cmd_id="c-tamp", tamper_digest=True))
        # 3. Target IP substitution
        worker._handle_command(self._make_governed_cmd(cmd_id="c-sub", tamper_param_ip="198.51.100.77"))
        # 4. Expired command
        worker._handle_command(self._make_governed_cmd(cmd_id="c-exp", expires_delta_s=-5))
        # 5. Agent mismatch
        worker._handle_command(self._make_governed_cmd(cmd_id="c-agent", agent_id="other-agent"))

        mock_subproc.assert_not_called()
        self.assertEqual(len(reported), 5)
        for url, payload in reported:
            self.assertIn("/result", url)
            self.assertEqual(payload["status"], "REJECTED")

    @patch("subprocess.run")
    @patch("urllib.request.urlopen")
    def test_denied_and_expired_execution_authorization_blocks_execution(self, mock_urlopen, mock_subproc):
        worker = self._make_worker()
        cmd = self._make_governed_cmd(cmd_id="c-deny")
        calls = []

        def fake_deny(req, timeout=5.0):
            calls.append(req.full_url)
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            if req.full_url.endswith("/authorize-execution"):
                resp.read.return_value = json.dumps({"authorized": False}).encode("utf-8")
            else:
                resp.read.return_value = json.dumps({"acknowledged": True}).encode("utf-8")
            return resp

        mock_urlopen.side_effect = fake_deny
        worker._handle_command(cmd)
        mock_subproc.assert_not_called()
        self.assertEqual(worker.ledger.get_command("c-deny")["terminal_status"], "REJECTED")

        # Expired execution lease
        cmd2 = self._make_governed_cmd(cmd_id="c-exp-lease")

        def fake_exp_lease(req, timeout=5.0):
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            if req.full_url.endswith("/authorize-execution"):
                resp.read.return_value = json.dumps(
                    {
                        "authorized": True,
                        "execution_lease_id": "exec-exp",
                        "execution_lease_expires_at": (self.t0 - timedelta(seconds=1)).isoformat(),
                        "simulation_only": True,
                    }
                ).encode("utf-8")
            else:
                resp.read.return_value = json.dumps({"acknowledged": True}).encode("utf-8")
            return resp

        mock_urlopen.side_effect = fake_exp_lease
        worker._handle_command(cmd2)
        mock_subproc.assert_not_called()
        self.assertEqual(worker.ledger.get_command("c-exp-lease")["terminal_status"], "REJECTED")

    @patch("urllib.request.urlopen")
    def test_network_failure_retains_pending_result_and_recovers_and_rollback(self, mock_urlopen):
        worker = self._make_worker()
        cmd = self._make_governed_cmd(cmd_id="c-net")
        phase = {"fail_result": True}

        def fake_urlopen(req, timeout=5.0):
            if req.full_url.endswith("/result") and phase["fail_result"]:
                raise ConnectionError("Simulated network outage")
            resp = MagicMock()
            resp.status = 200
            resp.__enter__.return_value = resp
            if req.full_url.endswith("/authorize-execution"):
                resp.read.return_value = json.dumps(
                    {
                        "authorized": True,
                        "execution_lease_id": "exec-net-1",
                        "execution_lease_expires_at": (self.t0 + timedelta(seconds=30)).isoformat(),
                        "simulation_only": True,
                    }
                ).encode("utf-8")
            else:
                resp.read.return_value = json.dumps({"acknowledged": True}).encode("utf-8")
            return resp

        mock_urlopen.side_effect = fake_urlopen
        worker._handle_command(cmd)
        self.assertEqual(worker.ledger.get_command("c-net")["local_status"], "RESULT_PENDING")

        # Network recovers; advance clock past backoff and retry pending reports
        phase["fail_result"] = False
        self.t0 = self.t0 + timedelta(seconds=120)
        worker._report_pending_results()
        self.assertEqual(worker.ledger.get_command("c-net")["local_status"], "REPORTED")

        # Rollback lifecycle (w4_rollback_v1)
        rb_cmd = self._make_rollback_cmd("c-net")
        worker._handle_command(rb_cmd)
        rb_row = worker.ledger.get_command(rb_cmd["command_id"])
        self.assertEqual(rb_row["terminal_status"], "SIMULATED")
        self.assertEqual(rb_row["local_status"], "REPORTED")
        rb_ver = json.loads(rb_row["verification_json"])
        self.assertEqual(rb_ver["parent_command_id"], "c-net")
        self.assertTrue(rb_ver["synthetic_observation"])


if __name__ == "__main__":
    unittest.main()
