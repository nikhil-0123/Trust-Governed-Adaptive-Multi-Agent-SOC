import json
import logging
import os
import sqlite3
from unittest.mock import MagicMock, patch

import pytest

from config.settings import Settings, config
from pipeline import UbuntuDetectionPipeline
from response.executor import LinuxResponseExecutor
from transport.client import TransitionTransportClient, TransportClient
from transport.heartbeat import HeartbeatWorker
from transport.outbox import Outbox, OutboxFullError, OutboxPayloadConflictError


def _sample_event(event_id: str = "evt-ubuntu-1", confidence: float = 0.95) -> dict:
    return {
        "detection_event_id": event_id,
        "timestamp": "2026-11-29T10:00:00+00:00",
        "agent_id": "ubuntu-agent-1",
        "hostname": "pc3-ubuntu",
        "os": "Linux",
        "source_event_id": "src-1",
        "detection_type": "brute_force",
        "confidence": confidence,
        "severity": "HIGH",
        "detector_name": "linux_ssh_bruteforce_rule",
        "channel": "auth.log",
        "channel_epoch": 1,
        "evidence": {"channel": "auth.log", "channel_epoch": 1, "source_ip": "203.0.113.5", "username": "bob"},
    }


def test_ubuntu_execution_mode_and_state_path_isolation(tmp_path, monkeypatch):
    base = tmp_path / "pc3"
    monkeypatch.setenv("DATA_DIR", str(base))
    monkeypatch.setenv("EXECUTION_MODE", "DEMONSTRATION")
    s_demo = Settings()
    assert str(s_demo.data_dir).endswith(".tgam-mode-demonstration")
    s_demo.ensure_directories()

    with pytest.raises(ValueError, match="Conflicting"):
        with patch.dict(os.environ, {"TGAM_EXECUTION_MODE": "PRODUCTION"}):
            Settings()

    with pytest.raises(ValueError, match="escapes"):
        with patch.dict(os.environ, {"OUTBOX_DB_PATH": str(tmp_path / "escape.db")}):
            Settings()


def test_outbox_saturation_fails_closed_and_halts_checkpoint(tmp_path, monkeypatch):
    log_path = tmp_path / "auth.log"
    # First 5 failures -> alert1; next 5 failures (different user/ip) -> alert2 should hit outbox capacity=1
    lines = [
        f"Oct 11 21:00:0{i} pc3 sshd[{100+i}]: Failed password for alice from 203.0.113.10 port 4000 ssh2\n"
        for i in range(5)
    ] + [
        f"Oct 11 21:02:0{i} pc3 sshd[{200+i}]: Failed password for bob from 203.0.113.11 port 4001 ssh2\n"
        for i in range(5)
    ]
    log_path.write_text("".join(lines), encoding="utf-8")

    monkeypatch.setattr(config, "auth_log_path", str(log_path))
    monkeypatch.setattr(config, "outbox_max_pending_records", 1)
    monkeypatch.setattr(config, "ubuntu_event_batch_size", 20)

    pipe = UbuntuDetectionPipeline(logging.getLogger("SatTest"), execution_mode="TEST")
    pipe.collector.initialize()
    pipe.process_batch()

    # Only first alert stored durably; second rejected at capacity, halting before record 10 checkpoint advance
    assert pipe.outbox.get_pending_count() == 1
    ckpt = pipe.collector.checkpoint_manager.load_checkpoint()
    assert ckpt["last_record_id"] < 10

    # Direct fail-closed Outbox check
    with pytest.raises(OutboxFullError):
        pipe.outbox.add_event(_sample_event("evt-overflow-strict"), fail_on_full=True)


def test_outbox_unequal_payload_collision_audits_durably_without_overwriting(tmp_path):
    db_path = str(tmp_path / "outbox.db")
    outbox = Outbox(db_path, logging.getLogger("ConflictTest"), fail_on_full=True)
    ev1 = _sample_event("evt-same", confidence=0.9)
    ev2 = _sample_event("evt-same", confidence=0.5)

    assert outbox.add_event(ev1) is True
    # Identical retry succeeds idempotently
    assert outbox.add_event(dict(ev1)) is True

    with pytest.raises(OutboxPayloadConflictError) as exc_info:
        outbox.add_event(ev2)

    conflict = outbox.get_conflict(exc_info.value.conflict_id)
    assert conflict is not None
    assert conflict["detection_event_id"] == "evt-same"
    with sqlite3.connect(db_path) as conn:
        stored = json.loads(conn.execute("SELECT event_data FROM outbox WHERE detection_event_id='evt-same'").fetchone()[0])
    assert stored["confidence"] == 0.9


def test_transport_client_rejects_unverified_ack_and_shared_transition_token(monkeypatch):
    client = TransportClient("http://127.0.0.1:8000/api/v1/detection-events", "tok", logging.getLogger("AckTest"))
    bad_resp = MagicMock(status=201)
    bad_resp.read.return_value = json.dumps({"accepted": True, "detection_event_id": "wrong-id"}).encode("utf-8")
    with patch("urllib.request.urlopen") as m:
        m.return_value.__enter__.return_value = bad_resp
        ok, dup, err = client.send_event({"detection_event_id": "evt-1"})
    assert ok is False and "Contract violation" in err

    monkeypatch.setenv("SOC_API_TOKEN", "shared-secret")
    with pytest.raises(ValueError, match="SOC_API_TOKEN"):
        TransitionTransportClient("http://127.0.0.1:8000/api/v1/events/transition", "shared-secret")


def test_demo_heartbeat_forces_simulation_rejects_unknown_and_reports_degraded_health(monkeypatch):
    monkeypatch.setattr(config, "execution_mode", "DEMONSTRATION")
    worker = HeartbeatWorker(
        agent_id="pc3-demo",
        os_type="linux",
        soc_api_url="http://127.0.0.1:8000/api/v1/detection-events",
        api_token="tok",
        logger=logging.getLogger("DemoUbuntu"),
        channel_health_provider=lambda: [{"channel": "auth.log", "status": "UNAVAILABLE"}],
    )
    with patch("subprocess.run") as os_cmd, patch.object(worker, "_report_command_result") as ack:
        worker._handle_command({"command_id": "c1", "command_type": "BLOCK_SOURCE", "parameters": {"ip": "198.51.100.7", "simulate": False}})
        assert ack.call_args.args[1] == "SIMULATED"
        assert ack.call_args.args[2]["simulated"] is True

        worker._handle_command({"command_id": "c2", "command_type": "GET_HEALTH"})
        assert ack.call_args.args[1] == "EXECUTED"
        assert ack.call_args.args[2]["status"] == "DEGRADED"

        worker._handle_command({"command_id": "c3", "command_type": "NO_SUCH_CMD"})
        assert ack.call_args.args[1] == "REJECTED"

        worker._handle_command({"command_id": "c4", "command_type": "DISABLE_ACCOUNT", "parameters": {"username": "root", "simulate": False}})
        assert ack.call_args.args[1] == "REJECTED"
        os_cmd.assert_not_called()

    # Even direct LinuxResponseExecutor rejects override in DEMONSTRATION mode
    exec_demo = LinuxResponseExecutor(simulation_mode=False)
    assert exec_demo.simulation_mode is True
    assert exec_demo.block_source({"ip": "198.51.100.8", "simulate": False})["simulated"] is True
