import logging
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

_TELEMETRY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _TELEMETRY_ROOT)

from config.settings import config
from response.contract import (
    ROLLBACK_CONTRACT_VERSION,
    compute_action_fingerprint,
    compute_rollback_envelope_digest,
    extract_target_key,
    validate_governed_rollback_envelope,
)
from response.executor import WindowsResponseExecutor
from response.ledger import CommandLedger
from response.watchdog import IsolationWatchdog


class TestW4CRollbackAndWatchdog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.ledger_path = os.path.join(self.tmp.name, "response_commands.db")
        self.logger = logging.getLogger("TestW4C")
        self.orig_mode = config.execution_mode
        config.execution_mode = "TEST"
        self.fixed_now = datetime(2026, 12, 17, 6, 30, 0, tzinfo=timezone.utc)

    def tearDown(self):
        config.execution_mode = self.orig_mode
        self.tmp.cleanup()

    def test_01_rollback_envelope_backend_parity_and_validation(self):
        backend_root = os.path.abspath(os.path.join(_TELEMETRY_ROOT, "..", "SOC", "backend"))
        if backend_root not in sys.path:
            sys.path.insert(0, backend_root)
        from app.command_lifecycle import (
            build_governed_rollback_envelope as be_rb_env,
            compute_rollback_envelope_digest as be_rb_dig,
        )

        params = {"ip": "203.0.113.88", "expected_rule_name": "TGAM-SOC-Block-203.0.113.88-cmd12345", "parent_command_id": "cmd12345", "pre_action_state_digest": "pre-001"}
        tkey = extract_target_key("UNBLOCK_SOURCE", params, "win-w4c-01")
        afp = compute_action_fingerprint("UNBLOCK_SOURCE", "win-w4c-01", tkey, params)
        canonical_params = {k: params[k] for k in sorted(params.keys())}
        env = be_rb_env(
            command_id="rb-001",
            parent_command_id="cmd12345",
            rollback_auth_id="rba-001",
            incident_id="inc-001",
            decision_id="dec-001",
            agent_id="win-w4c-01",
            channel_epochs=[1],
            action_type="UNBLOCK_SOURCE",
            canonical_params=canonical_params,
            target_key=tkey,
            action_fingerprint=afp,
            pre_action_state_digest="pre-001",
            policy_fingerprint="pol-001",
            created_at=self.fixed_now.isoformat(),
            expires_at=(self.fixed_now + timedelta(seconds=300)).isoformat(),
            execution_mode="TEST",
            simulation_only=True,
        )
        env["envelope_digest"] = be_rb_dig(env)
        self.assertEqual(env["envelope_digest"], compute_rollback_envelope_digest(env))

        cmd = {
            "command_id": "rb-001",
            "parameters": params,
            "delivery_lease_id": "dl-rb-001",
            "delivery_lease_expires_at": (self.fixed_now + timedelta(seconds=60)).isoformat(),
            "envelope": env,
        }
        ok, err = validate_governed_rollback_envelope(cmd, local_agent_id="win-w4c-01", local_execution_mode="TEST", now_dt=self.fixed_now)
        self.assertIsNotNone(ok)
        self.assertIsNone(err)
        self.assertEqual(ok["contract_version"], ROLLBACK_CONTRACT_VERSION)

    def test_02_pre_action_state_capture_and_irreversible_kill(self):
        ex_enabled = WindowsResponseExecutor(
            logger=self.logger, agent_id="win-w4c-01", hostname="HOST-01",
            account_inspector=lambda u: {"enabled": True, "sid": "S-1-5-21-1001"},
            firewall_inspector=lambda r: {"rule_exists": False},
        )
        st_blk, dig_blk = ex_enabled.capture_pre_action_state(
            "BLOCK_SOURCE", {"ip": "203.0.113.88"},
            command_id="cmd-blk-1", decision_id="dec-1", agent_id="win-w4c-01",
            channel_epochs=[1], action_fingerprint="afp-1", is_simulated=True,
        )
        self.assertTrue(st_blk["rollback_eligible"])
        self.assertTrue(st_blk["synthetic_state"])
        self.assertTrue(len(dig_blk) == 64)

        st_acct, _ = ex_enabled.capture_pre_action_state(
            "DISABLE_ACCOUNT", {"username": "labuser", "target_account_id": "LOCAL_SAM\\labuser"},
            command_id="cmd-acc-1", decision_id="dec-1", agent_id="win-w4c-01",
            channel_epochs=[1], action_fingerprint="afp-2", is_simulated=False,
        )
        self.assertTrue(st_acct["rollback_eligible"])
        self.assertFalse(st_acct["synthetic_state"])
        self.assertEqual(st_acct["ownership_metadata"]["account_sid"], "S-1-5-21-1001")

        # Originally disabled account must NOT be rollback-eligible
        ex_disabled = WindowsResponseExecutor(
            logger=self.logger, agent_id="win-w4c-01", hostname="HOST-01",
            account_inspector=lambda u: {"enabled": False, "sid": "S-1-5-21-1002"},
        )
        st_dis, _ = ex_disabled.capture_pre_action_state(
            "DISABLE_ACCOUNT", {"username": "olduser"},
            command_id="cmd-acc-2", decision_id="dec-1", agent_id="win-w4c-01",
            channel_epochs=[1], action_fingerprint="afp-3", is_simulated=False,
        )
        self.assertFalse(st_dis["rollback_eligible"])

        # KILL_PROCESS is always rollback_eligible=False
        st_kill, _ = ex_enabled.capture_pre_action_state(
            "KILL_PROCESS", {"process_id": 5555, "process_name": "evil.exe"},
            command_id="cmd-kill-1", decision_id="dec-1", agent_id="win-w4c-01",
            channel_epochs=[1], action_fingerprint="afp-4", is_simulated=True,
        )
        self.assertFalse(st_kill["rollback_eligible"])

    def test_03_firewall_ownership_and_account_sid_and_restore_host_guards(self):
        # Conflicting firewall ownership & unrelated rule preservation
        ex_fw = WindowsResponseExecutor(
            logger=self.logger, agent_id="win-w4c-01", hostname="HOST-01",
            firewall_inspector=lambda r: {"rule_exists": True, "owner": "THIRD_PARTY", "remoteip": "203.0.113.88", "command_id": "other"},
        )
        ex_fw.simulation_mode = False
        with self.assertRaises(PermissionError):
            ex_fw.unblock_source({"ip": "203.0.113.88", "parent_command_id": "cmd-123", "pre_action_state_digest": "d1"})
        with self.assertRaises(PermissionError):
            ex_fw.unblock_source({"ip": "203.0.113.88", "expected_rule_name": "WindowsDefenderAllowAll", "parent_command_id": "cmd-123", "pre_action_state_digest": "d1"})
        with self.assertRaises(PermissionError):
            ex_fw.restore_host({"expected_rule_names": ["ThirdPartyVPNRule"], "parent_command_id": "cmd-123", "pre_action_state_digest": "d1"})

        # Already absent rule -> verified no-change
        ex_absent = WindowsResponseExecutor(
            logger=self.logger, agent_id="win-w4c-01", hostname="HOST-01",
            firewall_inspector=lambda r: {"rule_exists": False},
        )
        ex_absent.simulation_mode = False
        res_abs = ex_absent.unblock_source({"ip": "203.0.113.88", "parent_command_id": "cmd-123", "pre_action_state_digest": "d1"})
        self.assertTrue(res_abs["removed"])
        self.assertTrue(res_abs["already_absent"])

        # Account SID mismatch (replaced account) rejected; protected account rejected; real modification disabled
        ex_acct = WindowsResponseExecutor(
            logger=self.logger, agent_id="win-w4c-01", hostname="HOST-01",
            account_inspector=lambda u: {"enabled": False, "sid": "S-1-5-21-NEW-SID"},
        )
        ex_acct.simulation_mode = False
        with self.assertRaises(PermissionError):
            ex_acct.enable_account({
                "target_agent_id": "win-w4c-01", "domain": "LOCAL_SAM", "username": "labuser",
                "account_sid": "S-1-5-21-OLD-SID", "parent_command_id": "cmd-a1", "pre_action_state_digest": "d1",
            })
        with self.assertRaises(PermissionError):
            ex_acct.enable_account({
                "target_agent_id": "win-w4c-01", "domain": "LOCAL_SAM", "username": "administrator",
                "parent_command_id": "cmd-a1", "pre_action_state_digest": "d1",
            })
        with self.assertRaises(PermissionError):
            ex_acct.enable_account({
                "target_agent_id": "win-w4c-01", "domain": "LOCAL_SAM", "username": "labuser",
                "account_sid": "S-1-5-21-NEW-SID", "parent_command_id": "cmd-a1", "pre_action_state_digest": "d1",
            })

    def test_04_emergency_isolation_watchdog_transient_sustained_and_timeout(self):
        ledger = CommandLedger(self.ledger_path, max_report_attempts=3)
        removed_calls = []
        wd = IsolationWatchdog(
            ledger=ledger,
            rule_remover=lambda rules: (removed_calls.append(rules) or {"restored": True}),
            logger=self.logger,
        )
        wd.arm(
            command_id="iso-cmd-1",
            agent_id="win-w4c-01",
            owned_rule_names=["TGAM-SOC-Isolate-AllowSOC-iso1", "TGAM-SOC-Isolate-BlockOut-iso1"],
            recovery_policy={"mode": "bounded_local_watchdog"},
            max_duration_seconds=120,
            consecutive_failures_threshold=3,
            now_dt=self.fixed_now,
        )

        # Transient single failure does NOT trigger recovery
        r1 = wd.evaluate_and_recover("iso-cmd-1", soc_reachable=False, now_dt=self.fixed_now + timedelta(seconds=15))
        self.assertFalse(r1["triggered"])
        self.assertEqual(r1["consecutive_failures"], 1)
        self.assertEqual(len(removed_calls), 0)

        # Reachable heartbeat resets failure count
        r2 = wd.evaluate_and_recover("iso-cmd-1", soc_reachable=True, now_dt=self.fixed_now + timedelta(seconds=30))
        self.assertFalse(r2["triggered"])
        self.assertEqual(r2["consecutive_failures"], 0)

        # Sustained failures (3 consecutive) triggers owned-rule recovery
        wd.evaluate_and_recover("iso-cmd-1", soc_reachable=False, now_dt=self.fixed_now + timedelta(seconds=45))
        wd.evaluate_and_recover("iso-cmd-1", soc_reachable=False, now_dt=self.fixed_now + timedelta(seconds=60))
        r5 = wd.evaluate_and_recover("iso-cmd-1", soc_reachable=False, now_dt=self.fixed_now + timedelta(seconds=75))
        self.assertTrue(r5["triggered"])
        self.assertEqual(r5["status"], "RECOVERED")
        self.assertEqual(r5["reason"], "SUSTAINED_SOC_LOSS")
        self.assertEqual(len(removed_calls), 1)

        # Timeout triggers recovery even if consecutive failures < threshold
        wd.arm(
            command_id="iso-cmd-2",
            agent_id="win-w4c-01",
            owned_rule_names=["TGAM-SOC-Isolate-BlockOut-iso2"],
            recovery_policy={"mode": "bounded_local_watchdog"},
            max_duration_seconds=60,
            consecutive_failures_threshold=3,
            now_dt=self.fixed_now,
        )
        rt = wd.evaluate_and_recover("iso-cmd-2", soc_reachable=True, now_dt=self.fixed_now + timedelta(seconds=60))
        self.assertTrue(rt["triggered"])
        self.assertEqual(rt["status"], "RECOVERED")
        self.assertEqual(rt["reason"], "TIMEOUT")


if __name__ == "__main__":
    unittest.main()
