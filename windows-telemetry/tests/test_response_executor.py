import unittest
from unittest.mock import patch, MagicMock
import os
import json
import logging
from response.executor import WindowsResponseExecutor, PROTECTED_WINDOWS_PROCESSES
from transport.heartbeat import HeartbeatWorker

class TestWindowsResponseExecutor(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("TestWindowsResponse")
        self.executor = WindowsResponseExecutor(soc_base_url="http://192.168.1.50:8000", logger=self.logger)

    def test_block_source_validation(self):
        # Missing IP
        with self.assertRaises(ValueError):
            self.executor.block_source({})

        # Invalid IP string (injection attempt)
        with self.assertRaises(ValueError):
            self.executor.block_source({"ip": "10.0.0.1; rm -rf /"})

        # Loopback protection
        with self.assertRaises(ValueError):
            self.executor.block_source({"ip": "127.0.0.1"})

    def test_block_source_simulation(self):
        res = self.executor.block_source({"ip": "198.51.100.4", "simulate": True})
        self.assertEqual(res["action"], "BLOCK_SOURCE")
        self.assertEqual(res["target_ip"], "198.51.100.4")
        self.assertTrue(res["simulated"])
        self.assertIn("netsh advfirewall firewall add rule", res["command"])
        self.assertIn("remoteip=198.51.100.4", res["command"])

    @patch("subprocess.run")
    def test_block_source_execution(self, mock_run):
        self.executor.simulation_mode = False  # Exercise the production result with subprocess mocked.
        self.executor.firewall_inspector = lambda r: {"rule_exists": False, "inspection_status": "ABSENT"}
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = "Ok.\r\n"
        mock_res.stderr = ""
        mock_run.return_value = mock_res

        res = self.executor.block_source({"ip": "203.0.113.50", "command_id": "cmd-test-exec"})
        self.assertTrue(res["applied"])
        self.assertEqual(res["target_ip"], "203.0.113.50")
        self.assertEqual(res["rule_name"], "TGAM-SOC-Block-203.0.113.50-cmd-test-exec")

    def test_unblock_source_simulation(self):
        res = self.executor.unblock_source({"ip": "198.51.100.4", "simulate": True})
        self.assertEqual(res["action"], "UNBLOCK_SOURCE")
        self.assertTrue(res["simulated"])
        self.assertIn("netsh advfirewall firewall delete rule", res["command"])

    def test_kill_process_safety_checks(self):
        # Protected system PID
        with self.assertRaises(PermissionError):
            self.executor.kill_process({"process_id": 4})

        # Protected current process PID
        with self.assertRaises(PermissionError):
            self.executor.kill_process({"process_id": os.getpid()})

        # Protected image names
        with self.assertRaises(PermissionError):
            self.executor.kill_process({"process_name": "lsass.exe"})

        with self.assertRaises(PermissionError):
            self.executor.kill_process({"process_name": "csrss.exe"})

        # Missing parameters
        with self.assertRaises(ValueError):
            self.executor.kill_process({})

    def test_kill_process_simulation(self):
        res = self.executor.kill_process({"process_id": 9999, "simulate": True})
        self.assertEqual(res["action"], "KILL_PROCESS")
        self.assertEqual(res["target_pid"], 9999)
        self.assertTrue(res["simulated"])
        self.assertEqual(res["command"], "taskkill /F /PID 9999")

        res2 = self.executor.kill_process({"process_name": "mimikatz.exe", "simulate": True})
        self.assertEqual(res2["target_process_name"], "mimikatz.exe")
        self.assertEqual(res2["command"], "taskkill /F /IM mimikatz.exe")

    @patch("subprocess.run")
    def test_kill_process_execution(self, mock_run):
        self.executor.simulation_mode = False  # Exercise the production result with subprocess mocked.
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = "SUCCESS: The process with PID 8888 has been terminated."
        mock_res.stderr = ""
        mock_run.return_value = mock_res

        res = self.executor.kill_process({"process_id": 8888})
        self.assertTrue(res["terminated"])
        self.assertEqual(res["target_pid"], 8888)

    def test_isolate_host_simulation(self):
        res = self.executor.isolate_host({"simulate": True})
        self.assertEqual(res["action"], "ISOLATE_HOST")
        self.assertEqual(res["preserved_soc_ip"], "192.168.1.50")
        self.assertTrue(res["simulated"])
        # Check SOC exclusion rule is created
        cmds_str = " ".join(res["commands"])
        self.assertIn("AllowSOC", cmds_str)
        self.assertIn("BlockOut", cmds_str)

    def test_restore_host_simulation(self):
        res = self.executor.restore_host({"simulate": True})
        self.assertEqual(res["action"], "RESTORE_HOST")
        self.assertTrue(res["simulated"])

    def test_disable_account_safety_and_simulation(self):
        # Protected account
        with self.assertRaises(PermissionError):
            self.executor.disable_account({"username": "Administrator", "domain": "LOCAL_SAM"})

        # Missing username
        with self.assertRaises(ValueError):
            self.executor.disable_account({"domain": "LOCAL_SAM"})

        # Username command injection attempts rejected by regex
        for injection_payload in [
            "attacker; calc.exe",
            "attacker & whoami",
            "attacker|dir",
            "attacker`calc`",
            "attacker\nwhoami",
            "attacker\"whoami",
            "attacker'whoami",
            "attacker $(whoami)",
            "attacker>out.txt"
        ]:
            with self.assertRaises(ValueError):
                self.executor.disable_account({"username": injection_payload, "domain": "LOCAL_SAM"})

        # Missing or unverified domain
        with self.assertRaises(ValueError):
            self.executor.disable_account({"username": "compromised_user"})

        with self.assertRaises(ValueError):
            self.executor.disable_account({"username": "compromised_user", "domain": "UNVERIFIED"})

        # OBSERVED_DOMAIN status name passed as namespace
        with self.assertRaises(ValueError):
            self.executor.disable_account({"username": "compromised_user", "domain": "OBSERVED_DOMAIN"})

        # Remote AD domain account rejected for local execution
        with self.assertRaises(PermissionError):
            self.executor.disable_account({"username": "alice", "domain": "DOMAIN:CORP"})

        # Machine account rejected
        with self.assertRaises(ValueError):
            self.executor.disable_account({"username": "ws-01$", "domain": "LOCAL_SAM"})

        # Inconsistent target_account_id rejected
        with self.assertRaises(ValueError):
            self.executor.disable_account({
                "username": "bob",
                "domain": "LOCAL_SAM",
                "target_account_id": "LOCAL_SAM\\alice"
            })

        # Endpoint mismatch rejected
        executor_with_id = WindowsResponseExecutor(
            agent_id="agent-local-123",
            hostname="WS-LOCAL-01",
            logger=self.logger
        )
        with self.assertRaises(PermissionError):
            executor_with_id.disable_account({
                "username": "compromised_user",
                "domain": "LOCAL_SAM",
                "target_agent_id": "agent-remote-999"
            })

        # Valid simulation on matching endpoint
        res = executor_with_id.disable_account({
            "username": "compromised_user",
            "domain": "LOCAL_SAM",
            "target_account_id": "LOCAL_SAM\\compromised_user",
            "target_agent_id": "agent-local-123",
            "target_hostname": "WS-LOCAL-01",
            "simulate": True
        })
        self.assertEqual(res["action"], "DISABLE_ACCOUNT")
        self.assertEqual(res["target_user"], "compromised_user")
        self.assertEqual(res["command"], "net user compromised_user /active:no")
        self.assertTrue(res["simulated"])

    @patch("urllib.request.urlopen")
    def test_heartbeat_worker_dispatches_mitigation(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        mock_urlopen.return_value = mock_resp

        worker = HeartbeatWorker(
            agent_id="win-agent-test",
            os_type="windows",
            soc_api_url="http://127.0.0.1:8000/api/v1",
            api_token="test-token",
            logger=self.logger
        )

        cmd = {
            "command_id": "cmd-block-1",
            "command_type": "BLOCK_SOURCE",
            "parameters": {"ip": "198.51.100.99", "simulate": True}
        }
        worker._handle_command(cmd)

        self.assertTrue(mock_urlopen.called)
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/commands/cmd-block-1/result", req.full_url)
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["status"], "SIMULATED")
        self.assertTrue(payload["result"]["simulated"])
        self.assertEqual(payload["result"]["target_ip"], "198.51.100.99")

if __name__ == "__main__":
    unittest.main()

def test_demo_heartbeat_forces_simulation_and_rejects_unknown(monkeypatch):
    from config.settings import config
    monkeypatch.setattr(config, "execution_mode", "DEMONSTRATION")
    worker = HeartbeatWorker("demo", "windows", "http://localhost", "fixture", logging.getLogger("demo"))
    with patch("subprocess.run") as operating_system, patch.object(worker, "_report_command_result") as ack:
        worker._handle_command({"command_id": "demo", "command_type": "BLOCK_SOURCE",
                                "parameters": {"ip": "192.0.2.1", "simulate": False}})
        assert ack.call_args.args[1] == "SIMULATED"
        assert ack.call_args.args[2]["simulated"] is True
        worker._handle_command({"command_id": "demo", "command_type": "UNKNOWN"})
        assert ack.call_args.args[1] == "REJECTED"
        operating_system.assert_not_called()


def test_kill_process_normalizes_hex_and_rejects_unsafe_inputs():
    logger = logging.getLogger("TestKillProcHardening")
    executor = WindowsResponseExecutor(logger=logger, simulation_mode=True)

    with patch("subprocess.run") as mock_run:
        res_hex = executor.kill_process({"process_id": "0x1668"})
        assert res_hex["simulated"] is True
        assert res_hex["target_pid"] == 5736
        assert res_hex["command"] == "taskkill /F /PID 5736"

        res_dec = executor.kill_process({"process_id": "5736"})
        assert res_dec["target_pid"] == 5736
        mock_run.assert_not_called()

    # Protected PIDs in hex and protected names alongside numeric PIDs
    for protected_params in (
        {"process_id": "0x4"},
        {"process_id": "0x1"},
        {"process_id": 5736, "process_name": "lsass.exe"},
        {"process_id": 5736, "process_name": "csrss.exe"},
    ):
        try:
            executor.kill_process(protected_params)
            raise AssertionError(f"Expected PermissionError for {protected_params}")
        except PermissionError:
            pass

    # Missing, empty, bool, zero, negative, malformed, or ambiguous unprefixed hex
    for invalid_pid in ("", "   ", "-5", "0", "0x0", "-0x5", "deadbeef", "123;calc", True, False, 12.5):
        try:
            executor.kill_process({"process_id": invalid_pid})
            raise AssertionError(f"Expected ValueError for {invalid_pid!r}")
        except ValueError:
            pass


def test_heartbeat_kill_process_hex_pid_simulated_only():
    logger = logging.getLogger("TestHeartbeatHexKill")
    worker = HeartbeatWorker("demo-win", "windows", "http://127.0.0.1:8000", "fixture-tok", logger)
    with patch("subprocess.run") as mock_run, patch.object(worker, "_report_command_result") as ack:
        worker._handle_command({
            "command_id": "cmd-hex-kill",
            "command_type": "KILL_PROCESS",
            "parameters": {"process_id": "0x1668", "simulate": True},
        })
        assert ack.call_args.args[1] == "SIMULATED"
        assert ack.call_args.args[2]["target_pid"] == 5736
        mock_run.assert_not_called()
