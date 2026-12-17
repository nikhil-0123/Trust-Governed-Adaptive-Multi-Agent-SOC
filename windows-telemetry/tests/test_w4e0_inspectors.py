import json
import logging
import os
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from response.contract import W4_ENDPOINT_CAPABILITY
from response.inspectors import (
    inspect_account_detailed,
    inspect_infrastructure_state,
    inspect_process_detailed,
    live_account_inspector,
    live_firewall_inspector,
    live_process_inspector,
)
from transport.heartbeat import HeartbeatWorker


class TestW4E0LiveInspectors(unittest.TestCase):
    def test_01_firewall_inspector_ownership_and_failure_modes(self):
        # 1a. Genuine owned rule via Description metadata
        owned_stdout = (
            "Rule Name:                            TGAM-SOC-Block-203.0.113.50-cmd12345\n"
            "Enabled:                              Yes\n"
            "Direction:                            In\n"
            "Profiles:                             Domain,Private,Public\n"
            "Action:                               Block\n"
            "RemoteIP:                             203.0.113.50\n"
            "LocalIP:                              Any\n"
            "InterfaceTypes:                       Any\n"
            "Description:                          TGAM-SOC|command_id=cmd12345-full\n"
        )
        res_owned = live_firewall_inspector(
            "TGAM-SOC-Block-203.0.113.50-cmd12345",
            runner=lambda *a, **kw: SimpleNamespace(returncode=0, stdout=owned_stdout, stderr=""),
        )
        self.assertTrue(res_owned["rule_exists"])
        self.assertEqual(res_owned["inspection_status"], "FOUND")
        self.assertEqual(res_owned["owner"], "TGAM-SOC")
        self.assertEqual(res_owned["command_id"], "cmd12345-full")
        self.assertTrue(res_owned["ownership_verified"])
        self.assertFalse(res_owned["synthetic_observation"])

        # 1b. Rule with TGAM-SOC prefix in name ONLY (no Description ownership tag) -> ownership NOT verified
        spoofed_stdout = owned_stdout.replace("TGAM-SOC|command_id=cmd12345-full", "Manual admin rule")
        res_unowned = live_firewall_inspector(
            "TGAM-SOC-Block-203.0.113.50-cmd12345",
            runner=lambda *a, **kw: SimpleNamespace(returncode=0, stdout=spoofed_stdout, stderr=""),
        )
        self.assertTrue(res_unowned["rule_exists"])
        self.assertIsNone(res_unowned["owner"])
        self.assertFalse(res_unowned["ownership_verified"])

        # 1c. Absent rule
        res_abs = live_firewall_inspector(
            "MissingRule",
            runner=lambda *a, **kw: SimpleNamespace(returncode=1, stdout="No rules match the specified criteria.", stderr=""),
        )
        self.assertFalse(res_abs["rule_exists"])
        self.assertEqual(res_abs["inspection_status"], "ABSENT")

        # 1d. Access denied -> rule_exists is None (not False!)
        res_den = live_firewall_inspector(
            "AnyRule",
            runner=lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="The requested operation requires elevation (Run as administrator)."),
        )
        self.assertIsNone(res_den["rule_exists"])
        self.assertEqual(res_den["inspection_status"], "ACCESS_DENIED")

        # 1e. Malformed output
        res_mal = live_firewall_inspector(
            "AnyRule",
            runner=lambda *a, **kw: SimpleNamespace(returncode=0, stdout="garbage output", stderr=""),
        )
        self.assertIsNone(res_mal["rule_exists"])
        self.assertEqual(res_mal["inspection_status"], "MALFORMED")

    def test_02_infrastructure_inspector_valid_and_fail_closed(self):
        ps_out = json.dumps([
            {
                "IPv4DefaultGateway": ["192.168.100.1"],
                "IPv6DefaultGateway": [],
                "DNSServer": ["192.168.100.1", "8.8.8.8"],
            }
        ])
        infra = inspect_infrastructure_state(
            "http://192.168.100.50:8000",
            runner=lambda *a, **kw: SimpleNamespace(returncode=0, stdout=ps_out, stderr=""),
        )
        self.assertIn("192.168.100.50", infra["soc_ips"])
        self.assertIn("192.168.100.1", infra["gateways"])
        self.assertIn("8.8.8.8", infra["dns_servers"])
        self.assertFalse(infra["synthetic_observation"])

        # Fail closed when both psutil and powershell fail
        with patch("response.inspectors.psutil", None):
            with self.assertRaises(RuntimeError):
                inspect_infrastructure_state(
                    "http://127.0.0.1:8000",
                    runner=lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="failed"),
                )

    def test_03_process_inspector_states_and_missing_psutil(self):
        # Current process -> PRESENT
        cur = live_process_inspector(os.getpid())
        self.assertIsNotNone(cur)
        self.assertEqual(cur["inspection_status"], "PRESENT")
        self.assertIn(":", cur["process_instance_id"])

        # Absent PID -> None
        self.assertIsNone(live_process_inspector(9999999))

        # AccessDenied -> PermissionError
        import psutil as real_psutil
        with patch("response.inspectors.psutil.Process", side_effect=real_psutil.AccessDenied(pid=4)):
            det = inspect_process_detailed(4)
            self.assertEqual(det["inspection_status"], "ACCESS_DENIED")
            with self.assertRaises(PermissionError):
                live_process_inspector(4)

        # Missing dependency -> RuntimeError
        with patch("response.inspectors.psutil", None):
            with self.assertRaises(RuntimeError):
                live_process_inspector(os.getpid())

    def test_04_account_inspector_states_and_validation(self):
        ok_out = json.dumps({"Name": "labuser", "Enabled": True, "SID": "S-1-5-21-100-1001"})
        res_ok = live_account_inspector(
            "labuser",
            runner=lambda *a, **kw: SimpleNamespace(returncode=0, stdout=ok_out, stderr=""),
        )
        self.assertEqual(res_ok["inspection_status"], "FOUND")
        self.assertEqual(res_ok["sid"], "S-1-5-21-100-1001")
        self.assertTrue(res_ok["enabled"])

        res_abs = live_account_inspector(
            "ghost",
            runner=lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="User ghost was not found."),
        )
        self.assertIsNone(res_abs)

        with self.assertRaises(PermissionError):
            live_account_inspector(
                "locked",
                runner=lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="Access is denied."),
            )

        det_bad_user = inspect_account_detailed("bad;user")
        self.assertEqual(det_bad_user["inspection_status"], "ERROR")

    def test_05_runtime_wiring_and_capability_preservation(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            hw = HeartbeatWorker(
                agent_id="win-e0-test",
                os_type="windows",
                soc_api_url="http://127.0.0.1:8000",
                api_token="x" * 32,
                logger=logging.getLogger("TestW4E0Wiring"),
                ledger_db_path=os.path.join(tmp, "ledger.db"),
            )
            self.assertTrue(hw._w4_ready)
            self.assertTrue(hw.executor.simulation_mode)
            self.assertIsNotNone(hw.executor.firewall_inspector)
            self.assertIsNotNone(hw.executor.infrastructure_resolver)
            self.assertIsNotNone(hw.executor.process_inspector)
            self.assertIsNotNone(hw.executor.account_inspector)
            self.assertIn(W4_ENDPOINT_CAPABILITY, hw.capabilities)


if __name__ == "__main__":
    unittest.main()
