import contextlib
import json
import logging
import os
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

_TELEMETRY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _TELEMETRY_ROOT)

from config.settings import config
from response.contract import (
    COMMAND_CONTRACT_VERSION,
    W4_ENDPOINT_CAPABILITY,
    compute_action_fingerprint,
    compute_command_envelope_digest,
    extract_target_key,
    validate_governed_command_envelope,
)
from response.executor import WindowsResponseExecutor
from response.ledger import CommandLedger, CommandLedgerError
from transport.heartbeat import HeartbeatWorker


def _make_governed_cmd(
    *,
    command_id="cmd-w4b-001",
    agent_id="win-w4b-01",
    action_type="BLOCK_SOURCE",
    parameters=None,
    execution_mode="TEST",
    simulation_only=True,
    channel_epochs=None,
    now_dt=None,
    ttl_sec=300,
    lease_sec=60,
):
    now = now_dt or datetime(2026, 12, 17, 6, 0, 0, tzinfo=timezone.utc)
    params = parameters if parameters is not None else {"ip": "203.0.113.77", "direction": "inbound", "action": "block"}
    tkey = extract_target_key(action_type, params, agent_id)
    afp = compute_action_fingerprint(action_type, agent_id, tkey, params)
    canonical_params = {
        k: params[k] for k in sorted(params.keys()) if k not in ("reason", "approved_by", "incident_id", "dispatched_at")
    }
    envelope = {
        "contract_version": COMMAND_CONTRACT_VERSION,
        "command_id": command_id,
        "incident_id": "inc-w4b-001",
        "decision_id": "dec-w4b-001",
        "assessment_id": "ass-w4b-001",
        "analysis_id": "ana-w4b-001",
        "recommendation_id": "rec-1",
        "agent_id": agent_id,
        "channel_epochs": channel_epochs if channel_epochs is not None else [1],
        "action_type": action_type,
        "canonical_params": canonical_params,
        "target_key": tkey,
        "action_fingerprint": afp,
        "evidence_revision": "evrev-001",
        "policy_fingerprint": "polfp-001",
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_sec)).isoformat(),
        "execution_mode": execution_mode,
        "simulation_only": simulation_only,
    }
    envelope["envelope_digest"] = compute_command_envelope_digest(envelope)
    return {
        "command_id": command_id,
        "agent_id": agent_id,
        "command_type": action_type,
        "parameters": params,
        "delivery_lease_id": f"dl-{command_id}",
        "delivery_lease_expires_at": (now + timedelta(seconds=lease_sec)).isoformat(),
        "envelope": envelope,
    }


class TestW4BExecutionSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.ledger_path = os.path.join(self.tmp.name, "response_commands.db")
        self.logger = logging.getLogger("TestW4B")
        self.orig_mode = config.execution_mode
        config.execution_mode = "TEST"
        self.fixed_now = datetime(2026, 12, 17, 6, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        config.execution_mode = self.orig_mode
        self.tmp.cleanup()

    def test_01_backend_endpoint_canonical_hash_parity(self):
        # Cross-verify against SOC/backend/app/governance_binding.py & command_lifecycle.py
        backend_root = os.path.abspath(os.path.join(_TELEMETRY_ROOT, "..", "SOC", "backend"))
        if backend_root not in sys.path:
            sys.path.insert(0, backend_root)
        from app.governance_binding import (
            compute_action_fingerprint as be_afp,
            extract_target_key as be_tkey,
        )
        from app.command_lifecycle import (
            build_governed_command_envelope as be_env,
            compute_command_envelope_digest as be_dig,
        )

        params = {"ip": "198.51.100.42", "direction": "inbound", "action": "block", "reason": "test", "incident_id": "inc-1"}
        ep_tkey = extract_target_key("BLOCK_SOURCE", params, "agent-1")
        be_key = be_tkey("BLOCK_SOURCE", params, "agent-1")
        self.assertEqual(ep_tkey, be_key)

        ep_afp = compute_action_fingerprint("BLOCK_SOURCE", "agent-1", ep_tkey, params)
        be_fp = be_afp("BLOCK_SOURCE", "agent-1", be_key, params)
        self.assertEqual(ep_afp, be_fp)

        env = _make_governed_cmd(agent_id="agent-1", parameters=params, now_dt=self.fixed_now)["envelope"]
        be_e = be_env(
            command_id=env["command_id"],
            incident_id=env["incident_id"],
            decision_id=env["decision_id"],
            assessment_id=env["assessment_id"],
            analysis_id=env["analysis_id"],
            recommendation_id=env["recommendation_id"],
            agent_id="agent-1",
            channel_epochs=[1],
            action_type="BLOCK_SOURCE",
            canonical_params=env["canonical_params"],
            target_key=be_key,
            action_fingerprint=be_fp,
            evidence_revision=env["evidence_revision"],
            policy_fingerprint=env["policy_fingerprint"],
            created_at=env["created_at"],
            expires_at=env["expires_at"],
            execution_mode=env["execution_mode"],
            simulation_only=env["simulation_only"],
        )
        self.assertEqual(env["envelope_digest"], be_dig(be_e))

    def test_02_envelope_validation_rejects_tampered_version_agent_epoch_expiry_mode(self):
        base = _make_governed_cmd(now_dt=self.fixed_now)
        ok_env, err = validate_governed_command_envelope(
            base, local_agent_id="win-w4b-01", local_execution_mode="TEST", local_channel_epochs={"Security": 1}, now_dt=self.fixed_now
        )
        self.assertIsNotNone(ok_env)
        self.assertIsNone(err)

        # Unknown contract version
        bad_ver = _make_governed_cmd(now_dt=self.fixed_now)
        bad_ver["envelope"]["contract_version"] = "w3_old"
        self.assertIsNone(validate_governed_command_envelope(bad_ver, local_agent_id="win-w4b-01", local_execution_mode="TEST", now_dt=self.fixed_now)[0])

        # Wrong agent
        self.assertIsNone(validate_governed_command_envelope(base, local_agent_id="other-agent", local_execution_mode="TEST", now_dt=self.fixed_now)[0])

        # Stale channel epoch (envelope epoch 2 > local epoch 1)
        bad_ep = _make_governed_cmd(channel_epochs=[2], now_dt=self.fixed_now)
        self.assertIsNone(validate_governed_command_envelope(bad_ep, local_agent_id="win-w4b-01", local_execution_mode="TEST", local_channel_epochs={"Security": 1}, now_dt=self.fixed_now)[0])

        # Expired command & expired delivery lease
        self.assertIsNone(validate_governed_command_envelope(base, local_agent_id="win-w4b-01", local_execution_mode="TEST", now_dt=self.fixed_now + timedelta(seconds=300))[0])
        self.assertIsNone(validate_governed_command_envelope(base, local_agent_id="win-w4b-01", local_execution_mode="TEST", now_dt=self.fixed_now + timedelta(seconds=60))[0])

        # Non-production cannot accept simulation_only=False
        real_cmd = _make_governed_cmd(execution_mode="PRODUCTION", simulation_only=False, now_dt=self.fixed_now)
        self.assertIsNone(validate_governed_command_envelope(real_cmd, local_agent_id="win-w4b-01", local_execution_mode="TEST", now_dt=self.fixed_now)[0])

    def test_03_ledger_corruption_and_tombstone_replay_prevention(self):
        # Corrupted DB must fail closed (never silently recreate)
        with open(self.ledger_path, "wb") as f:
            f.write(b"NOT_A_VALID_SQLITE_DATABASE_HEADER")
        with self.assertRaises(CommandLedgerError):
            CommandLedger(self.ledger_path)

        worker = HeartbeatWorker(
            agent_id="win-w4b-01",
            os_type="windows",
            soc_api_url="http://127.0.0.1:8000",
            api_token="per-agent-secret-01",
            logger=self.logger,
            ledger_db_path=self.ledger_path,
        )
        self.assertFalse(worker._w4_ready)
        self.assertNotIn(W4_ENDPOINT_CAPABILITY, worker.capabilities)

        # Fresh ledger: test bounded pruning + tombstone replay block
        os.remove(self.ledger_path)
        ledger = CommandLedger(self.ledger_path, max_reported_rows=100)
        for i in range(105):
            c = _make_governed_cmd(command_id=f"cmd-prune-{i}", now_dt=self.fixed_now)
            st, _ = ledger.record_received(c["envelope"], c["parameters"], c["delivery_lease_id"], c["delivery_lease_expires_at"], now_iso=self.fixed_now.isoformat())
            self.assertEqual(st, "NEW")
            ledger.record_result_pending(c["command_id"], ("RECEIVED",), "SIMULATED", {"simulated": True}, now_iso=self.fixed_now.isoformat())
            ledger.mark_report_outcome(c["command_id"], reported=True, reconciliation_status="REPORTED", now_dt=self.fixed_now)

        # Oldest 5 were pruned to tombstones; replaying cmd-prune-0 must return DUPLICATE
        c0 = _make_governed_cmd(command_id="cmd-prune-0", now_dt=self.fixed_now)
        st0, _ = ledger.record_received(c0["envelope"], c0["parameters"], c0["delivery_lease_id"], c0["delivery_lease_expires_at"])
        self.assertEqual(st0, "DUPLICATE")

        # Conflicting fingerprint for same command_id must return CONFLICT
        c0_bad = _make_governed_cmd(command_id="cmd-prune-0", parameters={"ip": "203.0.113.99"}, now_dt=self.fixed_now)
        st_bad, _ = ledger.record_received(c0_bad["envelope"], c0_bad["parameters"], c0_bad["delivery_lease_id"], c0_bad["delivery_lease_expires_at"])
        self.assertEqual(st_bad, "CONFLICT")

    def test_04_protocol_order_duplicate_prevention_and_durable_result_retry(self):
        call_order = []
        exec_calls = []

        class FakeExecutor(WindowsResponseExecutor):
            def execute(self, command_type, parameters):
                exec_calls.append((command_type, dict(parameters)))
                return {"action": command_type, "simulated": True}

        now_box = [self.fixed_now]
        worker = HeartbeatWorker(
            agent_id="win-w4b-01",
            os_type="windows",
            soc_api_url="http://127.0.0.1:8000",
            api_token="per-agent-secret-01",
            logger=self.logger,
            ledger_db_path=self.ledger_path,
            utc_clock=lambda: now_box[0],
            executor=FakeExecutor(simulation_mode=True, logger=self.logger),
        )
        self.assertTrue(worker._w4_ready)
        self.assertIn(W4_ENDPOINT_CAPABILITY, worker.capabilities)

        cmd = _make_governed_cmd(now_dt=self.fixed_now)
        result_fail_once = [True]

        def fake_post(url, payload, timeout=5.0):
            call_order.append(url.split("/")[-1])
            if url.endswith("/ack"):
                # Durable RECEIVED must already exist before /ack
                row = worker.ledger.get_command(cmd["command_id"])
                self.assertEqual(row["local_status"], "RECEIVED")
                return 200, {"acknowledged": True, "status": "ACKED"}
            if url.endswith("/authorize-execution"):
                row = worker.ledger.get_command(cmd["command_id"])
                self.assertEqual(row["local_status"], "ACKED")
                return 200, {
                    "authorized": True,
                    "execution_lease_id": "el-001",
                    "execution_lease_expires_at": (self.fixed_now + timedelta(seconds=30)).isoformat(),
                    "simulation_only": True,
                }
            if url.endswith("/result"):
                if result_fail_once[0]:
                    result_fail_once[0] = False
                    raise urllib.error.URLError("transient disconnect")
                return 200, {"acknowledged": True, "status": "SIMULATED", "idempotent_duplicate": False}
            return 404, {}

        with patch.object(worker, "_http_post_json", side_effect=fake_post):
            worker._handle_command(cmd)
            self.assertEqual(call_order, ["ack", "authorize-execution", "result"])
            self.assertEqual(len(exec_calls), 1)
            row = worker.ledger.get_command(cmd["command_id"])
            self.assertEqual(row["local_status"], "RESULT_PENDING")

            # Advance clock past backoff & retry reporting -> must NOT re-execute OS action
            now_box[0] = self.fixed_now + timedelta(seconds=5)
            worker._report_pending_results()
            self.assertEqual(len(exec_calls), 1)
            row2 = worker.ledger.get_command(cmd["command_id"])
            self.assertEqual(row2["local_status"], "REPORTED")

            # Duplicate command delivery -> must NOT re-execute
            worker._handle_command(cmd)
            self.assertEqual(len(exec_calls), 1)

    def test_05_startup_recovery_and_409_reconciliation(self):
        ledger = CommandLedger(self.ledger_path)
        c_exec = _make_governed_cmd(command_id="cmd-exec-crash", now_dt=self.fixed_now)
        ledger.record_received(c_exec["envelope"], c_exec["parameters"], c_exec["delivery_lease_id"], c_exec["delivery_lease_expires_at"])
        ledger.transition_cas("cmd-exec-crash", ("RECEIVED",), "ACKED", "ACK")
        ledger.transition_cas("cmd-exec-crash", ("ACKED",), "EXECUTION_AUTHORIZED", "AUTHZ")
        ledger.transition_cas("cmd-exec-crash", ("EXECUTION_AUTHORIZED",), "EXECUTING", "EXEC")

        c_ack = _make_governed_cmd(command_id="cmd-ack-crash", now_dt=self.fixed_now)
        ledger.record_received(c_ack["envelope"], c_ack["parameters"], c_ack["delivery_lease_id"], c_ack["delivery_lease_expires_at"])
        ledger.transition_cas("cmd-ack-crash", ("RECEIVED",), "ACKED", "ACK")

        counts = ledger.recover_interrupted_on_startup()
        self.assertEqual(counts["outcome_unknown"], 1)
        self.assertEqual(counts["rejected_pre_os"], 1)
        self.assertEqual(ledger.get_command("cmd-exec-crash")["local_status"], "OUTCOME_UNKNOWN")
        self.assertEqual(ledger.get_command("cmd-ack-crash")["local_status"], "REJECTED")
        unresolved = ledger.get_unresolved_reconciliation()
        self.assertGreaterEqual(len(unresolved), 2)

    def test_06_action_specific_safety_block_kill_isolate_disable(self):
        ex = WindowsResponseExecutor(
            soc_base_url="https://10.10.0.5:8000",
            logger=self.logger,
            agent_id="win-w4b-01",
            hostname="HOST-01",
            simulation_mode=False,
            infrastructure_resolver=lambda: {"local_ips": ["10.10.0.20"], "gateways": ["10.10.0.1"], "dns_servers": ["10.10.0.2"]},
            process_inspector=lambda pid: {"process_name": "evil.exe", "creation_time": "2026-12-17T05:00:00Z"} if pid == 4444 else None,
            strict_process_identity=True,
        )
        # In TEST mode, executor forces simulation_mode=True; override for mocked real-mode safety tests
        self.assertTrue(ex.simulation_mode)
        ex.simulation_mode = False

        # BLOCK_SOURCE infrastructure & special-purpose IP protection
        for bad_ip in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "255.255.255.255"):
            with self.assertRaises(ValueError):
                ex.block_source({"ip": bad_ip})
        for infra_ip in ("10.10.0.5", "10.10.0.20", "10.10.0.1", "10.10.0.2"):
            with self.assertRaises(PermissionError):
                ex.block_source({"ip": infra_ip})

        # KILL_PROCESS protected full paths, missing instance identity, PID reuse
        with self.assertRaises(PermissionError):
            ex.kill_process({"process_id": 4444, "process_name": r"C:\Windows\System32\lsass.exe", "process_creation_time": "t1"})
        with self.assertRaises(ValueError):
            ex.kill_process({"process_id": 4444})
        with self.assertRaises(PermissionError):
            ex.kill_process({"process_id": 4444, "process_name": "evil.exe", "process_creation_time": "DIFFERENT_TIME"})

        # ISOLATE_HOST & DISABLE_ACCOUNT real execution remain blocked in W4-B
        with self.assertRaises(PermissionError):
            ex.isolate_host({})
        with self.assertRaises(PermissionError):
            ex.disable_account({
                "target_agent_id": "win-w4b-01",
                "target_hostname": "HOST-01",
                "domain": "LOCAL_SAM",
                "username": "lab_user",
                "target_account_id": "LOCAL_SAM\\lab_user",
            })

    def test_07_non_loopback_https_and_shared_token_rejected_for_w4(self):
        w = HeartbeatWorker(
            agent_id="win-w4b-01",
            os_type="windows",
            soc_api_url="http://192.168.10.50:8000",
            api_token="dev-token-123",
            logger=self.logger,
            ledger_db_path=self.ledger_path,
        )
        self.assertFalse(w._transport_valid)
        self.assertFalse(w._per_agent_auth_ok)
        self.assertFalse(w._w4_ready)
        self.assertNotIn(W4_ENDPOINT_CAPABILITY, w.capabilities)


if __name__ == "__main__":
    unittest.main()
