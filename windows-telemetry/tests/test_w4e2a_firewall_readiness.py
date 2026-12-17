import logging
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from response.contract import (
    is_local_real_action_allowed,
    is_local_real_containment_enabled,
)
from response.executor import WindowsResponseExecutor
from response.inspectors import live_firewall_inspector
from response.verifier import ResponseVerifier


class TestW4E2AFirewallReadiness(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("test-w4e2a")
        self.cmd_id = "e1c5794d-4bb2-4c35-a8fa-3c4d3c85c4bb"
        self.action_fp = "8eaa4e32acfe292e0b4e359dcff518ab3b7b65b596b12c83bd7045cb25adb90d"

    def test_01_netsh_cidr_normalization_and_ownership_metadata(self):
        stdout = (
            f"Rule Name:                            TGAM-SOC-Block-203.0.113.77-{self.cmd_id}\n"
            "Enabled:                              Yes\n"
            "Direction:                            In\n"
            "Profiles:                             Domain,Private,Public\n"
            "RemoteIP:                             203.0.113.77/32\n"
            "Action:                               Block\n"
            f"Description:                          TGAM-SOC|command_id={self.cmd_id}|fp={self.action_fp}\n"
        )
        fake_run = MagicMock(return_value=subprocess.CompletedProcess(["netsh"], 0, stdout=stdout, stderr=""))
        info = live_firewall_inspector(f"TGAM-SOC-Block-203.0.113.77-{self.cmd_id}", runner=fake_run)
        self.assertTrue(info["rule_exists"])
        self.assertEqual(info["inspection_status"], "FOUND")
        self.assertEqual(info["remoteip"], "203.0.113.77")
        self.assertEqual(info["remoteip_raw"], "203.0.113.77/32")
        self.assertEqual(info["owner"], "TGAM-SOC")
        self.assertEqual(info["command_id"], self.cmd_id)
        self.assertEqual(info["action_fingerprint"], self.action_fp)
        self.assertTrue(info["ownership_verified"])

    def test_02_duplicate_rule_identity_detected_and_rejected(self):
        rule_name = f"TGAM-SOC-Block-203.0.113.77-{self.cmd_id}"
        dup_stdout = (
            f"Rule Name:                            {rule_name}\n"
            "Enabled:                              Yes\n"
            "Direction:                            In\n"
            "RemoteIP:                             203.0.113.77/32\n"
            "Action:                               Block\n"
            f"Rule Name:                            {rule_name}\n"
            "Enabled:                              Yes\n"
            "Direction:                            In\n"
            "RemoteIP:                             203.0.113.77/32\n"
            "Action:                               Block\n"
        )
        fake_run = MagicMock(return_value=subprocess.CompletedProcess(["netsh"], 0, stdout=dup_stdout, stderr=""))
        info = live_firewall_inspector(rule_name, runner=fake_run)
        self.assertEqual(info["inspection_status"], "AMBIGUOUS_DUPLICATE")
        self.assertFalse(info["ownership_verified"])

        executor = WindowsResponseExecutor(
            logger=self.logger,
            simulation_mode=False,
            firewall_inspector=lambda r: info,
            infrastructure_resolver=lambda: {"local_ips": ["10.0.0.10"]},
        )
        executor.simulation_mode = False
        with self.assertRaises(PermissionError):
            executor.block_source({"ip": "203.0.113.77", "command_id": self.cmd_id, "action_fingerprint": self.action_fp})
        with self.assertRaises(PermissionError):
            executor.unblock_source({
                "ip": "203.0.113.77",
                "parent_command_id": self.cmd_id,
                "pre_action_state_digest": "a" * 64,
            })

    def test_03_unrelated_rule_collision_and_inspection_failure_fail_closed(self):
        # Unrelated/unowned rule collision
        unowned = {"rule_exists": True, "inspection_status": "FOUND", "owner": None, "command_id": None, "ownership_verified": False}
        ex_col = WindowsResponseExecutor(
            logger=self.logger,
            simulation_mode=False,
            firewall_inspector=lambda r: unowned,
            infrastructure_resolver=lambda: {"local_ips": ["10.0.0.10"]},
        )
        ex_col.simulation_mode = False
        with self.assertRaises(PermissionError):
            ex_col.block_source({"ip": "203.0.113.77", "command_id": self.cmd_id, "action_fingerprint": self.action_fp})

        # Inspection failure / access denied must never be treated as absent
        denied = {"rule_exists": None, "inspection_status": "ACCESS_DENIED", "error": "Access is denied."}
        ex_den = WindowsResponseExecutor(
            logger=self.logger,
            simulation_mode=False,
            firewall_inspector=lambda r: denied,
            infrastructure_resolver=lambda: {"local_ips": ["10.0.0.10"]},
        )
        ex_den.simulation_mode = False
        with self.assertRaises(RuntimeError):
            ex_den.block_source({"ip": "203.0.113.77", "command_id": self.cmd_id, "action_fingerprint": self.action_fp})
        with self.assertRaises(RuntimeError):
            ex_den.unblock_source({
                "ip": "203.0.113.77",
                "parent_command_id": self.cmd_id,
                "pre_action_state_digest": "a" * 64,
            })

    def test_04_full_command_id_description_and_exact_rollback_preserves_other_rules(self):
        rule_a = f"TGAM-SOC-Block-203.0.113.77-{self.cmd_id}"
        other_cmd = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        calls = []

        def mock_subproc(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

        # 1. Pre-action state capture + add rule with full command_id & description
        ex_add = WindowsResponseExecutor(
            logger=self.logger,
            simulation_mode=False,
            firewall_inspector=lambda r: {"rule_exists": False, "inspection_status": "ABSENT"},
            infrastructure_resolver=lambda: {"local_ips": ["10.0.0.10"], "gateways": ["10.0.0.1"], "dns_servers": ["10.0.0.2"], "soc_ips": ["10.0.0.5"]},
        )
        ex_add.simulation_mode = False
        pre_state, pre_digest = ex_add.capture_pre_action_state(
            "BLOCK_SOURCE",
            {"ip": "203.0.113.77"},
            command_id=self.cmd_id,
            decision_id="dec-1",
            agent_id="agent-1",
            channel_epochs=[1],
            action_fingerprint=self.action_fp,
            is_simulated=False,
        )
        self.assertEqual(pre_state["ownership_metadata"]["rule_name"], rule_a)
        self.assertEqual(pre_state["ownership_metadata"]["action_fingerprint"], self.action_fp)
        self.assertTrue(pre_state["rollback_eligible"])

        with patch("response.executor.subprocess.run", side_effect=mock_subproc):
            res_add = ex_add.block_source({
                "ip": "203.0.113.77",
                "command_id": self.cmd_id,
                "action_fingerprint": self.action_fp,
            })
        self.assertTrue(res_add["applied"])
        self.assertEqual(res_add["rule_name"], rule_a)
        self.assertIn(f"description=TGAM-SOC|command_id={self.cmd_id}|fp={self.action_fp}", calls[0])

        # 2. Rollback deletes ONLY rule_a (never other_cmd or prefix)
        owned_a = {
            "rule_exists": True,
            "inspection_status": "FOUND",
            "rule_name": rule_a,
            "owner": "TGAM-SOC",
            "ownership_verified": True,
            "command_id": self.cmd_id,
            "action_fingerprint": self.action_fp,
            "remoteip": "203.0.113.77",
            "direction": "in",
            "action": "block",
            "enabled": True,
        }
        ex_del = WindowsResponseExecutor(
            logger=self.logger,
            simulation_mode=False,
            firewall_inspector=lambda r: owned_a if r == rule_a else {"rule_exists": True, "command_id": other_cmd},
        )
        ex_del.simulation_mode = False
        with patch("response.executor.subprocess.run", side_effect=mock_subproc):
            res_del = ex_del.unblock_source({
                "ip": "203.0.113.77",
                "parent_command_id": self.cmd_id,
                "pre_action_state_digest": pre_digest,
                "expected_rule_name": rule_a,
                "expected_action_fingerprint": self.action_fp,
            })
        self.assertTrue(res_del["removed"])
        self.assertEqual(calls[1], ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_a}"])

        # 3. Verifier rejects truncated/unverified ownership
        verifier = ResponseVerifier(
            agent_id="agent-1",
            firewall_inspector=lambda r: {**owned_a, "ownership_verified": False},
        )
        status, rec = verifier.verify_action(
            command_id=self.cmd_id,
            action_type="BLOCK_SOURCE",
            parameters={"ip": "203.0.113.77"},
            execution_result={"applied": True, "rule_name": rule_a},
            envelope={"simulation_only": False, "action_fingerprint": self.action_fp, "envelope_digest": "e" * 64},
        )
        self.assertEqual(status, "VERIFICATION_FAILED")
        self.assertEqual(rec["verification_status"], "FAILED")

    def test_05_protected_infrastructure_targets_blocked(self):
        ex = WindowsResponseExecutor(
            logger=self.logger,
            simulation_mode=False,
            firewall_inspector=lambda r: {"rule_exists": False, "inspection_status": "ABSENT"},
            infrastructure_resolver=lambda: {"local_ips": ["192.168.29.216"], "gateways": ["192.168.29.1"], "dns_servers": ["8.8.8.8"], "soc_ips": ["192.168.100.1"]},
        )
        ex.simulation_mode = False
        for bad_ip in ["127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "0.0.0.0"]:
            with self.assertRaises(ValueError):
                ex.block_source({"ip": bad_ip, "command_id": self.cmd_id})
        for infra_ip in ["192.168.29.216", "192.168.29.1", "8.8.8.8", "192.168.100.1"]:
            with self.assertRaises(PermissionError):
                ex.block_source({"ip": infra_ip, "command_id": self.cmd_id})

    def test_06_action_specific_real_execution_gates(self):
        with patch.dict("os.environ", {"WINDOWS_REAL_CONTAINMENT_ENABLED": "false", "SOC_REAL_CONTAINMENT_ENABLED": "false", "WINDOWS_REAL_EXECUTION_ALLOWED_ACTIONS": ""}, clear=False):
            self.assertFalse(is_local_real_containment_enabled("PRODUCTION"))
            self.assertFalse(is_local_real_action_allowed("PRODUCTION", "BLOCK_SOURCE"))

        with patch.dict("os.environ", {"WINDOWS_REAL_CONTAINMENT_ENABLED": "true", "WINDOWS_REAL_EXECUTION_ALLOWED_ACTIONS": ""}, clear=False):
            self.assertTrue(is_local_real_containment_enabled("PRODUCTION"))
            self.assertFalse(is_local_real_action_allowed("PRODUCTION", "BLOCK_SOURCE"))

        with patch.dict("os.environ", {"WINDOWS_REAL_CONTAINMENT_ENABLED": "true", "WINDOWS_REAL_EXECUTION_ALLOWED_ACTIONS": "BLOCK_SOURCE,UNBLOCK_SOURCE"}, clear=False):
            self.assertTrue(is_local_real_action_allowed("PRODUCTION", "BLOCK_SOURCE"))
            self.assertTrue(is_local_real_action_allowed("PRODUCTION", "UNBLOCK_SOURCE"))
            self.assertFalse(is_local_real_action_allowed("PRODUCTION", "KILL_PROCESS"))
            self.assertFalse(is_local_real_action_allowed("PRODUCTION", "ISOLATE_HOST"))
            self.assertFalse(is_local_real_action_allowed("PRODUCTION", "DISABLE_ACCOUNT"))
            self.assertFalse(is_local_real_action_allowed("DEMONSTRATION", "BLOCK_SOURCE"))


if __name__ == "__main__":
    unittest.main()
