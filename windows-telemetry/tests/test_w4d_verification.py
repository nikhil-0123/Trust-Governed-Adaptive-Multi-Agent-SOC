import json
import logging
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from response.contract import VERIFICATION_SCHEMA_VERSION
from response.executor import WindowsResponseExecutor
from response.ledger import CommandLedger, CommandLedgerError
from response.verifier import ResponseVerifier
from response.watchdog import IsolationWatchdog
from transport.heartbeat import HeartbeatWorker


def _make_envelope(cmd_id="cmd-1", action_type="BLOCK_SOURCE", agent_id="agent-win-1", sim=False, parent_cmd_id=None):
    return {
        "command_id": cmd_id,
        "action_type": action_type,
        "agent_id": agent_id,
        "incident_id": "inc-1",
        "decision_id": "dec-1",
        "target_key": "ip:203.0.113.50",
        "action_fingerprint": "a" * 64,
        "envelope_digest": "b" * 64,
        "execution_mode": "PRODUCTION" if not sim else "DEMONSTRATION",
        "simulation_only": sim,
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "parent_command_id": parent_cmd_id,
    }


class TestW4DVerificationAndReconciliation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self.tmpdir.name, "response_commands.db")
        self.ledger = CommandLedger(self.db_path, max_reported_rows=100, max_report_attempts=3)
        self.now = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_01_block_source_passed_and_failed_verification(self):
        env = _make_envelope("cmd-blk-1", "BLOCK_SOURCE", sim=False)
        params = {"ip": "203.0.113.50"}

        # 1a. Passing firewall inspector -> EXECUTED + PASSED
        v_ok = ResponseVerifier(
            agent_id="agent-win-1",
            firewall_inspector=lambda rname: {
                "rule_exists": True,
                "rule_name": rname,
                "owner": "TGAM-SOC",
                "command_id": "cmd-blk-1",
                "remoteip": "203.0.113.50",
                "enabled": True,
                "action": "block",
                "direction": "in",
            },
        )
        outcome, rec = v_ok.verify_action(
            command_id="cmd-blk-1",
            action_type="BLOCK_SOURCE",
            parameters=params,
            execution_result={"applied": True, "rule_name": "TGAM-SOC-Block-203.0.113.50-cmd-blk-"},
            envelope=env,
            now_dt=self.now,
        )
        self.assertEqual(outcome, "EXECUTED")
        self.assertEqual(rec["verification_schema_version"], VERIFICATION_SCHEMA_VERSION)
        self.assertEqual(rec["verification_status"], "PASSED")
        self.assertFalse(rec["synthetic_observation"])
        self.assertEqual(rec["mitigation_effectiveness"], "CONFIGURED_ONLY_TRAFFIC_NOT_MEASURED")

        # 1b. Ownership conflict -> VERIFICATION_FAILED
        v_conflict = ResponseVerifier(
            agent_id="agent-win-1",
            firewall_inspector=lambda rname: {
                "rule_exists": True,
                "rule_name": rname,
                "owner": "THIRD_PARTY",
                "remoteip": "203.0.113.50",
                "enabled": True,
                "action": "block",
                "direction": "in",
            },
        )
        outcome2, rec2 = v_conflict.verify_action(
            command_id="cmd-blk-1",
            action_type="BLOCK_SOURCE",
            parameters=params,
            execution_result={"applied": True, "rule_name": "TGAM-SOC-Block-203.0.113.50-cmd-blk-"},
            envelope=env,
            now_dt=self.now,
        )
        self.assertEqual(outcome2, "VERIFICATION_FAILED")
        self.assertEqual(rec2["verification_status"], "FAILED")

        # 1c. Unavailable inspector -> UNAVAILABLE -> VERIFICATION_FAILED (never fabricated PASSED)
        v_unavail = ResponseVerifier(agent_id="agent-win-1")
        outcome3, rec3 = v_unavail.verify_action(
            command_id="cmd-blk-1",
            action_type="BLOCK_SOURCE",
            parameters=params,
            execution_result={"applied": True},
            envelope=env,
            now_dt=self.now,
        )
        self.assertEqual(outcome3, "VERIFICATION_FAILED")
        self.assertEqual(rec3["verification_status"], "UNAVAILABLE")

    def test_02_unblock_source_preserves_unrelated_rules(self):
        env = _make_envelope("cmd-unblk-1", "UNBLOCK_SOURCE", sim=False, parent_cmd_id="cmd-blk-1")
        params = {"ip": "203.0.113.50", "parent_command_id": "cmd-blk-1", "pre_action_state_digest": "c" * 64}
        pre_state = {"unrelated_rules_snapshot": ["Other-Corp-Rule", "TGAM-SOC-Block-198.51.100.9-other"]}

        # Unrelated rule missing -> VERIFICATION_FAILED
        v_bad = ResponseVerifier(
            agent_id="agent-win-1",
            firewall_inspector=lambda r: {"rule_exists": False},
            firewall_list_inspector=lambda: [{"rule_name": "Other-Corp-Rule"}],
        )
        outcome, rec = v_bad.verify_action(
            command_id="cmd-unblk-1",
            action_type="UNBLOCK_SOURCE",
            parameters=params,
            execution_result={"removed": True},
            envelope=env,
            pre_action_state=pre_state,
            pre_action_state_digest="c" * 64,
            now_dt=self.now,
        )
        self.assertEqual(outcome, "VERIFICATION_FAILED")
        self.assertIn("Unrelated firewall rules were removed", rec["verification_failure_reason"])

        # All unrelated rules preserved -> EXECUTED
        v_good = ResponseVerifier(
            agent_id="agent-win-1",
            firewall_inspector=lambda r: {"rule_exists": False},
            firewall_list_inspector=lambda: [
                {"rule_name": "Other-Corp-Rule"},
                {"rule_name": "TGAM-SOC-Block-198.51.100.9-other"},
            ],
        )
        outcome_ok, rec_ok = v_good.verify_action(
            command_id="cmd-unblk-1",
            action_type="UNBLOCK_SOURCE",
            parameters=params,
            execution_result={"removed": True},
            envelope=env,
            pre_action_state=pre_state,
            pre_action_state_digest="c" * 64,
            now_dt=self.now,
        )
        self.assertEqual(outcome_ok, "EXECUTED")
        self.assertEqual(rec_ok["verification_status"], "PASSED")

    def test_03_kill_process_exact_instance_and_pid_reuse(self):
        env = _make_envelope("cmd-kill-1", "KILL_PROCESS", sim=False)
        params = {"process_id": 4242, "process_name": "evil.exe", "process_creation_time": "2026-12-17T09:00:00Z"}

        # 3a. Still running same instance -> VERIFICATION_FAILED
        v_still = ResponseVerifier(
            agent_id="agent-win-1",
            process_inspector=lambda pid: {"process_name": "evil.exe", "creation_time": "2026-12-17T09:00:00Z"},
        )
        out1, rec1 = v_still.verify_action(
            command_id="cmd-kill-1", action_type="KILL_PROCESS", parameters=params,
            execution_result={"terminated": True, "target_pid": 4242}, envelope=env, now_dt=self.now,
        )
        self.assertEqual(out1, "VERIFICATION_FAILED")

        # 3b. PID reused by benign process -> EXECUTED with pid_reused=True
        v_reused = ResponseVerifier(
            agent_id="agent-win-1",
            process_inspector=lambda pid: {"process_name": "notepad.exe", "creation_time": "2026-12-17T10:00:00Z"},
        )
        out2, rec2 = v_reused.verify_action(
            command_id="cmd-kill-1", action_type="KILL_PROCESS", parameters=params,
            execution_result={"terminated": True, "target_pid": 4242}, envelope=env, now_dt=self.now,
        )
        self.assertEqual(out2, "EXECUTED")
        self.assertTrue(rec2["observed_post_action_state"]["pid_reused"])

        # 3c. Process was already absent before kill -> VERIFICATION_FAILED (causation unestablished)
        v_absent = ResponseVerifier(agent_id="agent-win-1", process_inspector=lambda pid: None)
        out3, rec3 = v_absent.verify_action(
            command_id="cmd-kill-1", action_type="KILL_PROCESS", parameters=params,
            execution_result={"terminated": True, "target_pid": 4242}, envelope=env,
            pre_action_state={"state_before": {"process_present_before": False}}, now_dt=self.now,
        )
        self.assertEqual(out3, "VERIFICATION_FAILED")
        self.assertEqual(rec3["mitigation_effectiveness"], "CAUSATION_UNESTABLISHED")

    def test_04_account_sid_mismatch_and_original_state_preservation(self):
        env_dis = _make_envelope("cmd-dis-1", "DISABLE_ACCOUNT", sim=False)
        params_dis = {"username": "jdoe", "account_sid": "S-1-5-21-1001"}
        v_sid = ResponseVerifier(
            agent_id="agent-win-1",
            account_inspector=lambda u: {"username": u, "sid": "S-1-5-21-9999", "enabled": False},
        )
        out_dis, rec_dis = v_sid.verify_action(
            command_id="cmd-dis-1", action_type="DISABLE_ACCOUNT", parameters=params_dis,
            execution_result={"disabled": True}, envelope=env_dis, now_dt=self.now,
        )
        self.assertEqual(out_dis, "VERIFICATION_FAILED")
        self.assertEqual(rec_dis["mitigation_effectiveness"], "IDENTITY_MISMATCH")

        # Never verify ENABLE_ACCOUNT if originally disabled
        env_en = _make_envelope("cmd-en-1", "ENABLE_ACCOUNT", sim=False, parent_cmd_id="cmd-dis-1")
        params_en = {
            "username": "jdoe", "account_sid": "S-1-5-21-1001",
            "parent_command_id": "cmd-dis-1", "pre_action_state_digest": "d" * 64, "was_enabled_before": False,
        }
        v_en = ResponseVerifier(
            agent_id="agent-win-1",
            account_inspector=lambda u: {"username": u, "sid": "S-1-5-21-1001", "enabled": True},
        )
        out_en, rec_en = v_en.verify_action(
            command_id="cmd-en-1", action_type="ENABLE_ACCOUNT", parameters=params_en,
            execution_result={"restored": True}, envelope=env_en, now_dt=self.now,
        )
        self.assertEqual(out_en, "VERIFICATION_FAILED")
        self.assertEqual(rec_en["mitigation_effectiveness"], "NOT_ELIGIBLE")

    def test_05_isolation_connectivity_and_partial_restoration(self):
        env_iso = _make_envelope("cmd-iso-1", "ISOLATE_HOST", sim=False)
        # Policy applied, SOC connectivity failed -> PARTIAL_SUCCESS
        v_iso_fail = ResponseVerifier(
            agent_id="agent-win-1",
            firewall_inspector=lambda r: {"rule_exists": True, "owner": "TGAM-SOC"},
            soc_connectivity_probe=lambda: False,
        )
        out_iso, rec_iso = v_iso_fail.verify_action(
            command_id="cmd-iso-1", action_type="ISOLATE_HOST", parameters={},
            execution_result={"applied": True}, envelope=env_iso, watchdog_armed=True, now_dt=self.now,
        )
        self.assertEqual(out_iso, "PARTIAL_SUCCESS")
        self.assertEqual(rec_iso["verification_status"], "PARTIAL")

        # Partial host restoration (one rule still present) -> PARTIAL_SUCCESS
        env_rest = _make_envelope("cmd-rest-1", "RESTORE_HOST", sim=False, parent_cmd_id="cmd-iso-1")
        v_rest_partial = ResponseVerifier(
            agent_id="agent-win-1",
            firewall_inspector=lambda r: {"rule_exists": "BlockOut" in r},
            soc_connectivity_probe=lambda: True,
        )
        out_rest, rec_rest = v_rest_partial.verify_action(
            command_id="cmd-rest-1", action_type="RESTORE_HOST",
            parameters={"parent_command_id": "cmd-iso-1", "pre_action_state_digest": "e" * 64},
            execution_result={"restored": True}, envelope=env_rest,
            pre_action_state_digest="e" * 64, now_dt=self.now,
        )
        self.assertEqual(out_rest, "PARTIAL_SUCCESS")
        self.assertEqual(rec_rest["verification_status"], "PARTIAL")

    def test_06_watchdog_verification_scheduling_and_synthetic_guard(self):
        removed_calls = []
        wd = IsolationWatchdog(
            self.ledger,
            rule_remover=lambda rules: removed_calls.append(rules) or {"restored": True},
            post_recovery_verifier=lambda rules: {"verified": False, "error": "Rule still present"},
        )
        wd.arm(
            command_id="cmd-iso-wd",
            agent_id="agent-win-1",
            owned_rule_names=["TGAM-SOC-Isolate-AllowSOC-1", "TGAM-SOC-Isolate-BlockOut-1"],
            recovery_policy={"pre_action_state_digest": "f" * 64, "synthetic_state": False},
            max_duration_seconds=300,
            consecutive_failures_threshold=2,
            now_dt=self.now,
        )
        # Single transient failure does not trigger
        r1 = wd.evaluate_active_watchdogs(soc_reachable=False, now_dt=self.now + timedelta(seconds=10))
        self.assertEqual(r1[0]["status"], "ARMED")
        self.assertEqual(len(removed_calls), 0)

        # Second consecutive failure triggers recovery, post_recovery_verifier fails -> RECOVERY_VERIFICATION_FAILED
        r2 = wd.evaluate_active_watchdogs(soc_reachable=False, now_dt=self.now + timedelta(seconds=20))
        self.assertEqual(r2[0]["status"], "RECOVERY_VERIFICATION_FAILED")
        self.assertEqual(len(removed_calls), 1)

    def test_07_reconciliation_preserves_immutable_outcome_and_distinguishes_causation(self):
        env = _make_envelope("cmd-unk-1", "BLOCK_SOURCE", sim=False)
        self.ledger.record_received(
            env, {"ip": "203.0.113.50"}, "dl-1",
            (self.now + timedelta(seconds=60)).isoformat(), now_iso=self.now.isoformat(),
        )
        self.ledger.transition_cas("cmd-unk-1", ("RECEIVED",), "EXECUTING", "OS_EXECUTION_STARTED", now_iso=self.now.isoformat())
        # Simulate restart during EXECUTING -> OUTCOME_UNKNOWN
        rec_counts = self.ledger.recover_interrupted_on_startup(now_iso=self.now.isoformat())
        self.assertEqual(rec_counts["outcome_unknown"], 1)

        verifier = ResponseVerifier(agent_id="agent-win-1", firewall_inspector=lambda r: {"rule_exists": False})
        row = self.ledger.get_command("cmd-unk-1")
        obs = verifier.reconcile_uncertain_command(row, now_dt=self.now + timedelta(seconds=5))
        self.assertEqual(obs["reconciliation_status"], "OBSERVED_ABSENT_CAUSATION_UNCERTAIN")
        self.assertFalse(obs["causation_established"])

        self.ledger.record_reconciliation_observation("cmd-unk-1", obs, now_iso=self.now.isoformat())
        updated = self.ledger.get_command("cmd-unk-1")
        # Immutable terminal_status remains OUTCOME_UNKNOWN
        self.assertEqual(updated["local_status"], "OUTCOME_UNKNOWN")
        self.assertEqual(updated["terminal_status"], "OUTCOME_UNKNOWN")
        self.assertEqual(updated["reconciliation_status"], "OBSERVED_ABSENT_CAUSATION_UNCERTAIN")

        import contextlib
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            audits = conn.execute(
                "SELECT event_type FROM response_command_audit WHERE command_id = ?", ("cmd-unk-1",)
            ).fetchall()
            self.assertIn("RECONCILIATION_OBSERVATION", [a[0] for a in audits])

    def test_08_ledger_loss_marker_and_report_exhaustion_preservation(self):
        # Verify exhaustion preserves result_json & verification_json
        env = _make_envelope("cmd-exh-1", "BLOCK_SOURCE", sim=True)
        self.ledger.record_received(
            env, {"ip": "203.0.113.50"}, "dl-2",
            (self.now + timedelta(seconds=60)).isoformat(), now_iso=self.now.isoformat(),
        )
        v_rec = ResponseVerifier(agent_id="agent-win-1").verify_action(
            command_id="cmd-exh-1", action_type="BLOCK_SOURCE", parameters={"ip": "203.0.113.50"},
            execution_result={"simulated": True}, envelope=env, now_dt=self.now,
        )[1]
        self.ledger.record_result_pending(
            "cmd-exh-1", ("RECEIVED",), "SIMULATED", {"simulated": True},
            verification_record=v_rec, now_iso=self.now.isoformat(),
        )
        for _ in range(3):
            self.ledger.mark_report_outcome(
                "cmd-exh-1", reported=False, reconciliation_status="PENDING_REPORT",
                error_msg="HTTP 503", now_dt=self.now,
            )
        row = self.ledger.get_command("cmd-exh-1")
        self.assertEqual(row["local_status"], "OUTCOME_UNKNOWN")
        self.assertEqual(row["reconciliation_status"], "UNRESOLVED_REPORT_EXHAUSTED")
        self.assertIsNotNone(row["verification_json"])

        # Unexpected ledger loss detection via .initialized marker
        os.remove(self.db_path)
        with self.assertRaises(CommandLedgerError):
            CommandLedger(self.db_path)


if __name__ == "__main__":
    unittest.main()
