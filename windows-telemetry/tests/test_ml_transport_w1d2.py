"""
Targeted Slice W1-D.2 regression tests for isolated endpoint ML transport,
`MLOutbox`, `MLTransportClient`, `MLDeliveryManager`, `MLDeliveryWorker`,
deterministic multi-channel ordering, gap separation, crash boundaries, and
operational continuity.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import http.server
import json
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from config.settings import Settings, config
from detection.native_features import (
    DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    WindowsNativeFeatureExtractor,
    build_windows_native_extractor_revision,
    sort_windows_events_deterministically,
)
from pipeline import WindowsDetectionPipeline
from transport.ml_client import (
    MLDeliveryManager,
    MLDeliveryWorker,
    MLTransportClient,
    sanitize_ml_error,
    validate_ml_transport_url,
    validate_per_agent_token,
)
from transport.ml_outbox import MLOutbox, build_wire_observation


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _make_auth_ev(
    source_id: str,
    ts: float,
    *,
    agent_id: str = "agt-w1d2",
    hostname: str = "WIN-LAB-01",
    win_id: int = 4625,
    det_id: str | None = None,
):
    return {
        "event_id": source_id,
        "source_event_id": source_id,
        "detection_event_id": det_id,
        "timestamp": _iso(ts),
        "agent_id": agent_id,
        "hostname": hostname,
        "os": "Windows",
        "event_type": "windows_security_event",
        "source_ip": "198.51.100.77",
        "username": "alice",
        "severity": "medium" if det_id else "low",
        "detection_type": "windows_bruteforce_rule" if det_id else None,
        "confidence": 0.9 if det_id else None,
        "evidence": {
            "windows_event_id": win_id,
            "record_id": 1001,
            "log_name": "Security",
            "logon_type": 3,
            "target_user": "alice",
            "target_domain": "CORP",
            "channel_epoch": 1,
        },
    }


def _make_raw_collector_event(
    *,
    channel: str,
    record_id: int,
    win_id: int,
    ts: float,
    username: str = "alice",
    source_ip: str = "198.51.100.88",
    process_name: str | None = None,
    command_line: str | None = None,
):
    ev = {
        "record_id": record_id,
        "epoch": 1,
        "timestamp": _iso(ts),
        "event_id": win_id,
        "log_name": channel,
        "username": username,
        "source_ip": source_ip,
        "target_user": username,
        "target_domain": "CORP",
        "logon_type": 3,
        "is_simulated": True,
    }
    if process_name:
        ev["process_name"] = process_name
    if command_line:
        ev["command_line"] = command_line
    return ev


class _MockMLServerFixture:
    """Isolated local loopback HTTP server fixture testing W1-D.2 transport contracts."""

    def __init__(self, expected_token: str = "agt-secret-w1d2-token-01"):
        self.expected_token = expected_token
        self.received_batches = []
        self.received_headers = []
        self.mode = "valid_ack"  # bare_200 | wrong_batch_id | bad_hash | partial_ack | 429 | 401 | 500 | 422
        self.lock = threading.Lock()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw)
                auth = self.headers.get("Authorization", "")
                with parent.lock:
                    parent.received_headers.append(dict(self.headers))
                    if auth != f"Bearer {parent.expected_token}" or parent.mode == "401":
                        self.send_response(401)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"detail":"Invalid agent bearer"}')
                        return

                    parent.received_batches.append(body)
                    mode = parent.mode
                    if mode == "429":
                        self.send_response(429)
                        self.send_header("Retry-After", "2")
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"detail":"rate limited"}')
                        return
                    if mode == "500":
                        self.send_response(500)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"detail":"internal error"}')
                        return
                    if mode == "422":
                        self.send_response(422)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"detail":"validation failed"}')
                        return
                    if mode == "bare_200":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"ok":true}')
                        return

                    obs_list = body.get("observations", [])
                    gaps = body.get("gap_events", [])
                    resp_batch_id = "wrong-batch" if mode == "wrong_batch_id" else body["batch_id"]

                    results = []
                    for idx, obs in enumerate(obs_list):
                        if mode == "partial_ack" and idx > 0:
                            continue
                        ph = ("0" * 64) if mode == "bad_hash" else obs["payload_hash"]
                        results.append(
                            {
                                "observation_id": obs["observation_id"],
                                "payload_hash": ph,
                                "status": "INGESTED",
                            }
                        )

                    resp_obj = {
                        "accepted": True,
                        "batch_id": resp_batch_id,
                        "agent_id": body["agent_id"],
                        "total_received": len(obs_list),
                        "ingested_count": len(results),
                        "duplicate_count": 0,
                        "conflict_count": 0,
                        "rejected_count": 0,
                        "gaps_recorded": len(gaps),
                        "results": results,
                        "gap_results": [
                            {"gap_id": g["gap_id"], "status": "RECORDED"}
                            for g in gaps
                        ],
                    }
                    raw_resp = json.dumps(resp_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw_resp)))
                    self.end_headers()
                    self.wfile.write(raw_resp)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/api/v1/ml/observations"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.server.shutdown()
        self.server.server_close()


class TestW1D2IsolatedMLTransport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.logger = logging.getLogger("test_w1d2")
        self.logger.setLevel(logging.CRITICAL)

        self._orig_cfg = {
            "data_dir": config.data_dir,
            "outbox_db_path": config.outbox_db_path,
            "ml_outbox_db_path": config.ml_outbox_db_path,
            "checkpoint_dir": config.checkpoint_dir,
            "detection_output_dir": config.detection_output_dir,
            "normalized_export_dir": config.normalized_export_dir,
            "execution_mode": config.execution_mode,
            "windows_ml_transport_enabled": config.windows_ml_transport_enabled,
            "soc_ml_observations_url": config.soc_ml_observations_url,
            "soc_agent_api_token": config.soc_agent_api_token,
            "windows_ml_transport_min_send_interval_seconds": config.windows_ml_transport_min_send_interval_seconds,
            "windows_ml_extractor_retention_seconds": config.windows_ml_extractor_retention_seconds,
            "windows_ml_extractor_max_events_per_host": config.windows_ml_extractor_max_events_per_host,
        }
        config.data_dir = self.root
        config.outbox_db_path = os.path.join(self.root, "outbox.db")
        config.ml_outbox_db_path = os.path.join(self.root, "ml_outbox.db")
        config.checkpoint_dir = os.path.join(self.root, "state")
        config.detection_output_dir = os.path.join(self.root, "detections")
        config.normalized_export_dir = os.path.join(self.root, "research_normalized")
        config.execution_mode = "TEST"
        config.windows_ml_transport_enabled = False
        config.windows_ml_transport_min_send_interval_seconds = 0.0

    def tearDown(self):
        for k, v in self._orig_cfg.items():
            setattr(config, k, v)
        try:
            self.tmp.cleanup()
        except PermissionError:
            shutil.rmtree(self.root, ignore_errors=True)

    def test_01_settings_disabled_by_default_and_pipeline_creates_no_ml_db(self):
        with patch.dict(os.environ, {"DATA_DIR": os.path.join(self.root, "env_state")}, clear=False):
            os.environ.pop("WINDOWS_ML_TRANSPORT_ENABLED", None)
            s = Settings()
            self.assertFalse(s.windows_ml_transport_enabled)

        pipe = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
        pipe.initialize()
        try:
            self.assertFalse(pipe.ml_transport_enabled)
            self.assertIsNone(pipe.ml_delivery_worker)
            self.assertFalse(os.path.exists(config.ml_outbox_db_path))
        finally:
            pipe.shutdown()

    def test_02_durable_queue_restart_recovery_and_duplicate_conflict_identities(self):
        db_path = os.path.join(self.root, "ml_restart.db")
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_200_000.0
        v1 = ext.process_event(_make_auth_ev("src-r1", t0))
        v1_det = ext.process_event(_make_auth_ev("src-r1", t0, det_id="det-r1"))

        wire1 = build_wire_observation(v1, rule_triggered=True, rule_detection_types=["windows_bruteforce_rule"])
        wire_det = build_wire_observation(v1_det, rule_triggered=True, rule_detection_types=["windows_bruteforce_rule"])

        outbox_a = MLOutbox(db_path, self.logger)
        self.assertEqual(outbox_a.enqueue_vector(wire1), "enqueued")
        self.assertEqual(outbox_a.enqueue_vector(wire1), "duplicate")
        self.assertEqual(outbox_a.enqueue_vector(wire_det), "enqueued")

        # Mutate payload with same observation_id -> durable conflict, original retained
        wire1_tampered = dict(wire1)
        wire1_tampered["payload_hash"] = "f" * 64
        self.assertEqual(outbox_a.enqueue_vector(wire1_tampered), "conflict")
        outbox_a.checkpoint()

        # Re-open in fresh instance simulating process restart
        outbox_b = MLOutbox(db_path, self.logger)
        metrics = outbox_b.get_metrics()
        self.assertEqual(metrics["pending_vectors"], 2)
        self.assertEqual(metrics["conflicts"], 1)
        self.assertEqual(metrics["accounting"]["duplicate_skipped_total"], 1)
        self.assertEqual(metrics["accounting"]["conflict_total"], 1)

        with _MockMLServerFixture() as srv:
            client = MLTransportClient(srv.url, "agt-w1d2", srv.expected_token, self.logger, execution_mode="TEST")
            mgr = MLDeliveryManager(
                outbox_b,
                client,
                self.logger,
                agent_id="agt-w1d2",
                telemetry_origin="simulated_test_fixture",
                execution_mode="TEST",
                min_send_interval_seconds=0.0,
            )
            res = mgr.process_once()
            self.assertEqual(res["delivered_obs"], 2)
            self.assertEqual(outbox_b.get_metrics()["pending_vectors"], 0)
            self.assertEqual(outbox_b.get_metrics()["delivered_vectors"], 2)

    def test_03_exact_ack_verification_rejects_bare_200_wrong_batch_bad_hash_and_partial(self):
        db_path = os.path.join(self.root, "ml_ack.db")
        outbox = MLOutbox(db_path, self.logger)
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_201_000.0
        w1 = build_wire_observation(ext.process_event(_make_auth_ev("ack-1", t0)))
        w2 = build_wire_observation(ext.process_event(_make_auth_ev("ack-2", t0 + 1.0)))
        outbox.enqueue_vector(w1)
        outbox.enqueue_vector(w2)

        with _MockMLServerFixture() as srv:
            client = MLTransportClient(srv.url, "agt-w1d2", srv.expected_token, self.logger, execution_mode="TEST")
            mgr = MLDeliveryManager(
                outbox,
                client,
                self.logger,
                agent_id="agt-w1d2",
                telemetry_origin="simulated_test_fixture",
                execution_mode="TEST",
                min_send_interval_seconds=0.0,
                max_retries=10,
            )

            for bad_mode in ("bare_200", "wrong_batch_id", "bad_hash"):
                srv.mode = bad_mode
                mgr.process_once(now_iso="2099-01-01T00:00:00Z")
                self.assertEqual(outbox.get_metrics()["pending_vectors"], 2, f"Failed on {bad_mode}")
                self.assertEqual(outbox.get_metrics()["delivered_vectors"], 0)

            # Partial ack delivers ONLY verified item w1 and keeps w2 pending
            srv.mode = "partial_ack"
            mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(outbox.get_metrics()["delivered_vectors"], 1)
            self.assertEqual(outbox.get_metrics()["pending_vectors"], 1)

            srv.mode = "valid_ack"
            mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(outbox.get_metrics()["delivered_vectors"], 2)
            self.assertEqual(outbox.get_metrics()["pending_vectors"], 0)

    def test_04_queue_saturation_bounded_storage_and_source_vs_transport_loss(self):
        db_path = os.path.join(self.root, "ml_bound.db")
        outbox = MLOutbox(
            db_path,
            self.logger,
            max_pending=10,
            max_db_bytes=262144,
            max_gaps=5,
        )
        ext = WindowsNativeFeatureExtractor(max_gap_records_per_host=2)
        t0 = 1_701_202_000.0
        for i in range(18):
            w = build_wire_observation(ext.process_event(_make_auth_ev(f"sat-{i}", t0 + i * 20.0)))
            outbox.enqueue_vector(w)

        m = outbox.get_metrics()
        self.assertLessEqual(m["pending_vectors"], 10)
        self.assertEqual(m["accounting"]["evicted_pending_total"], 8)
        self.assertGreaterEqual(m["pending_gaps"], 1)

        # Exceed max_gaps -> table remains <= max_gaps and coalesces dropped counts
        for g in range(8):
            outbox.record_gap(channel="Security", gap_kind="ml_transport_queue_eviction", dropped_count=1, reason=f"g{g}")
        m2 = outbox.get_metrics()
        self.assertLessEqual(m2["pending_gaps"], 5)

        # Crucially: transport eviction did NOT call notify_source_gap -> extractor history stays healthy!
        ext.process_event(_make_auth_ev("warm-baseline", t0 - 950.0, win_id=4624))
        healthy = ext.process_event(_make_auth_ev("after-evict", t0 + 400.0, win_id=4625))
        self.assertEqual(healthy.availability_flags["win_fail_5m_available"], 1)

        # Bounded gap-record eviction in extractor MUST NOT silently clear active TELEMETRY_GAP_DETECTED
        for k in range(5):
            ext.notify_source_gap(
                "WIN-LAB-01",
                t0 + 401.0 + k,
                t0 + 401.5 + k,
                reason=f"src-gap-{k}",
                channel="Security",
            )
        self.assertEqual(len(ext._source_gaps["WIN-LAB-01"]), 2)
        post_gap = ext.process_event(_make_auth_ev("after-src-gap", t0 + 410.0, win_id=4625))
        self.assertEqual(post_gap.availability_flags["win_fail_5m_available"], 0)
        self.assertEqual(post_gap.unavailable_reasons["win_fail_5m"], "TELEMETRY_GAP_DETECTED")

    def test_05_retry_429_401_500_422_and_gap_only_delivery(self):
        db_path = os.path.join(self.root, "ml_retry.db")
        outbox = MLOutbox(db_path, self.logger)
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_203_000.0
        w1 = build_wire_observation(ext.process_event(_make_auth_ev("r-1", t0)))
        w2 = build_wire_observation(ext.process_event(_make_auth_ev("r-2", t0 + 1.0)))
        outbox.enqueue_vector(w1)
        outbox.enqueue_vector(w2)

        with _MockMLServerFixture() as srv:
            client = MLTransportClient(srv.url, "agt-w1d2", srv.expected_token, self.logger, execution_mode="TEST")
            mgr = MLDeliveryManager(
                outbox,
                client,
                self.logger,
                agent_id="agt-w1d2",
                telemetry_origin="simulated_test_fixture",
                execution_mode="TEST",
                max_retries=2,
                min_send_interval_seconds=0.0,
            )

            # 401 and 429 must backoff WITHOUT consuming max_retries quarantine budget
            srv.mode = "401"
            r401 = mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(r401["action"], "RETRY_AUTH")
            srv.mode = "429"
            r429 = mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(r429["action"], "RETRY_429")
            self.assertEqual(r429["retry_delay"], 2.0)
            self.assertEqual(outbox.get_metrics()["pending_vectors"], 2)

            # 422 on batch > 1 splits batch first, then quarantines bad singleton
            srv.mode = "422"
            rsplit = mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(rsplit["action"], "SPLIT_BATCH")
            rquar = mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(rquar["action"], "QUARANTINE_SINGLETON")
            self.assertEqual(outbox.get_metrics()["quarantined_vectors"], 1)

            # 500 consumes attempts until max_retries=2 quarantines remaining item
            srv.mode = "500"
            mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(outbox.get_metrics()["quarantined_vectors"], 2)
            self.assertEqual(outbox.get_metrics()["pending_vectors"], 0)

            # Gap-only batch (0 pending vectors, 1 pending gap)
            outbox.record_gap(
                channel="Microsoft-Windows-Sysmon/Operational",
                gap_kind="source_collection_gap",
                dropped_count=0,
                reason="sysmon_gap_only",
            )
            srv.mode = "valid_ack"
            rgap = mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(rgap["delivered_gaps"], 1)
            self.assertEqual(outbox.get_metrics()["pending_gaps"], 0)
            self.assertEqual(srv.received_batches[-1]["observations"], [])
            self.assertEqual(len(srv.received_batches[-1]["gap_events"]), 1)

    def test_06_auth_url_validation_and_secret_redaction(self):
        secret = "ultra-secret-agent-bearer-xyz"
        with self.assertRaises(ValueError):
            validate_per_agent_token("")
        with self.assertRaises(ValueError):
            validate_per_agent_token("dev-token-123")
        with self.assertRaises(ValueError):
            validate_ml_transport_url("http://192.168.1.50:8000/api/v1/ml/observations", execution_mode="TEST")
        with self.assertRaises(ValueError):
            validate_ml_transport_url("http://127.0.0.1:8000/api/v1/ml/observations", execution_mode="PRODUCTION")
        with self.assertRaises(ValueError):
            validate_ml_transport_url("https://user:pass@soc.example/api/v1/ml/observations", execution_mode="PRODUCTION")

        client = MLTransportClient(
            "https://soc.example.internal/api/v1/ml/observations",
            "agt-sec",
            secret,
            self.logger,
            execution_mode="PRODUCTION",
        )
        self.assertNotIn(secret, repr(client))
        self.assertNotIn(secret, json.dumps(client.health_metadata()))
        redacted = sanitize_ml_error(f"Failed sending Authorization: Bearer {secret} & token={secret}", secret)
        self.assertNotIn(secret, redacted)

    def test_07_pipeline_multichannel_ordering_nondefault_config_crash_boundary_and_continuity(self):
        t0 = 1_701_205_000.0
        # Configure non-default extractor retention & enable ML transport against dead port + mock
        os.environ["WINDOWS_ML_EXTRACTOR_RETENTION_SECONDS"] = "600"
        try:
            config.windows_ml_transport_enabled = True
            config.windows_ml_extractor_retention_seconds = 600.0
            config.soc_ml_observations_url = "http://127.0.0.1:1/api/v1/ml/observations"  # unreachable!
            config.soc_agent_api_token = "agt-test-token-w1d2"

            pipe = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
            pipe.initialize()
            try:
                expected_rev = build_windows_native_extractor_revision(retention_seconds=600.0)
                self.assertEqual(pipe.native_feature_extractor.extractor_revision, expected_rev)
                self.assertNotEqual(expected_rev, DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION)

                # Feed out-of-order timestamps across Security and Sysmon:
                # Security poll has t0+10 and t0+20..t0+26 (brute force!), Sysmon has t0+5
                sec_events = [
                    _make_raw_collector_event(channel="Security", record_id=101 + i, win_id=4625, ts=t0 + 10.0 + i)
                    for i in range(6)
                ]
                sysmon_events = [
                    _make_raw_collector_event(
                        channel="Microsoft-Windows-Sysmon/Operational",
                        record_id=201,
                        win_id=1,
                        ts=t0 + 5.0,
                        process_name=r"C:\Windows\System32\whoami.exe",
                        command_line="whoami.exe /all",
                    )
                ]
                pipe.collector.collect_once = lambda raise_on_error=True: sec_events
                pipe.collector.update_checkpoint = lambda rid: None
                if pipe.sysmon_collector:
                    pipe.sysmon_collector.is_initialized = True
                    pipe.sysmon_collector.collect_once = lambda raise_on_error=True: sysmon_events
                    pipe.sysmon_collector.update_checkpoint = lambda rid: None
                if pipe.system_collector:
                    pipe.system_collector.collect_once = lambda raise_on_error=True: []

                pipe.process_batch(force_all=True)

                # Operational detections and outbox MUST succeed even though ML endpoint is down
                with contextlib.closing(sqlite3.connect(config.outbox_db_path)) as oconn:
                    op_cnt = oconn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
                    self.assertGreaterEqual(op_cnt, 1)

                # MLOutbox rows MUST be ordered chronologically: Sysmon t0+5 BEFORE Security t0+10..
                pending = pipe.ml_outbox.get_pending_vectors(limit=50, now_iso="2099-01-01T00:00:00Z")
                observed_epochs = [r_ts for r_ts in (json.loads(p["payload_json"])["observed_epoch"] for p in pending)]
                self.assertEqual(observed_epochs, sorted(observed_epochs))
                first_payload = json.loads(pending[0]["payload_json"])
                self.assertEqual(first_payload["event_family"], "sysmon_proc")
                self.assertEqual(first_payload["feature_extractor_revision"], expected_rev)

                # Simulate crash during ML persistence AFTER operational checkpoint advancement:
                ckpt_updates = []
                pipe.collector.collect_once = lambda raise_on_error=True: [
                    _make_raw_collector_event(channel="Security", record_id=200, win_id=4625, ts=t0 + 30.0)
                ]
                pipe.collector.update_checkpoint = lambda rid: ckpt_updates.append(rid)
                if pipe.sysmon_collector:
                    pipe.sysmon_collector.collect_once = lambda raise_on_error=True: []
                with patch.object(pipe.ml_outbox, "enqueue_vector", side_effect=RuntimeError("simulated crash")):
                    pipe.process_batch(force_all=True)
                self.assertEqual(ckpt_updates, [200])
            finally:
                pipe.shutdown()

            # Restart with prior checkpoints/outbox history -> explicit restart_recovery gap emitted
            os.makedirs(config.checkpoint_dir, exist_ok=True)
            with open(os.path.join(config.checkpoint_dir, "security.json"), "w", encoding="utf-8") as f:
                json.dump({"last_record_id": 200}, f)

            pipe2 = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
            pipe2.initialize()
            try:
                gaps = pipe2.ml_outbox.get_pending_gaps(limit=20, now_iso="2099-01-01T00:00:00Z")
                self.assertTrue(any(g["gap_kind"] == "restart_recovery" for g in gaps))
            finally:
                pipe2.shutdown()
        finally:
            os.environ.pop("WINDOWS_ML_EXTRACTOR_RETENTION_SECONDS", None)

    def test_08_worker_lifecycle_clean_shutdown(self):
        db_path = os.path.join(self.root, "ml_worker.db")
        outbox = MLOutbox(db_path, self.logger)
        ext = WindowsNativeFeatureExtractor()
        outbox.enqueue_vector(build_wire_observation(ext.process_event(_make_auth_ev("wrk-1", 1_701_206_000.0))))

        with _MockMLServerFixture() as srv:
            client = MLTransportClient(srv.url, "agt-w1d2", srv.expected_token, self.logger, execution_mode="TEST")
            mgr = MLDeliveryManager(
                outbox,
                client,
                self.logger,
                agent_id="agt-w1d2",
                telemetry_origin="simulated_test_fixture",
                execution_mode="TEST",
                min_send_interval_seconds=0.0,
            )
            worker = MLDeliveryWorker(mgr, self.logger, poll_interval=0.1, maintenance_interval_seconds=5.0)
            worker.start()
            for _ in range(30):
                if outbox.get_metrics()["delivered_vectors"] == 1:
                    break
                threading.Event().wait(0.05)
            worker.stop(timeout=3.0)
            self.assertFalse(worker.is_alive())
            self.assertEqual(outbox.get_metrics()["delivered_vectors"], 1)

    def test_09_invalid_credentials_fail_closed_and_same_timestamp_causal_parity(self):
        # Missing/default ML token must NOT block deterministic rule detection or operational outbox
        config.windows_ml_transport_enabled = True
        config.soc_ml_observations_url = "http://127.0.0.1:8000/api/v1/ml/observations"
        config.soc_agent_api_token = ""
        pipe = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
        pipe.initialize()
        try:
            self.assertFalse(pipe.ml_transport_enabled)
            self.assertIsNotNone(pipe._ml_init_error)
            t0 = 1_701_207_000.0
            sec_events = [
                _make_raw_collector_event(channel="Security", record_id=301 + i, win_id=4625, ts=t0 + i)
                for i in range(6)
            ]
            pipe.collector.collect_once = lambda raise_on_error=True: sec_events
            pipe.collector.update_checkpoint = lambda rid: None
            if pipe.sysmon_collector:
                pipe.sysmon_collector.collect_once = lambda raise_on_error=True: []
            if pipe.system_collector:
                pipe.system_collector.collect_once = lambda raise_on_error=True: []
            pipe.process_batch(force_all=True)
            with contextlib.closing(sqlite3.connect(config.outbox_db_path)) as oconn:
                self.assertGreaterEqual(oconn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 1)
        finally:
            pipe.shutdown()

        # Same-timestamp routine_source + multiple derived_detections obey causal [t - W, t) without peer leakage
        t0 = 1_701_208_000.0
        ext_online = WindowsNativeFeatureExtractor()
        ext_offline = WindowsNativeFeatureExtractor()
        raw_stream = [
            _make_auth_ev("s-base", t0 - 950.0, win_id=4624),
            _make_auth_ev("s-same", t0, win_id=4625, det_id="det-b"),
            _make_auth_ev("s-same", t0, win_id=4625, det_id=None),
            _make_auth_ev("s-same", t0, win_id=4625, det_id="det-a"),
        ]
        vecs_online = [ext_online.process_event(e) for e in sort_windows_events_deterministically(raw_stream)]
        vecs_offline = [ext_offline.process_event(e) for e in sort_windows_events_deterministically(raw_stream)]
        self.assertEqual([v.observation_id for v in vecs_online], [v.observation_id for v in vecs_offline])
        self.assertEqual([v.feature_values for v in vecs_online], [v.feature_values for v in vecs_offline])
        # Same-timestamp observations after baseline must NOT count each other inside win_fail_5m
        for v in vecs_online[1:]:
            self.assertEqual(v.feature_values["win_fail_5m"], 0.0)

    def test_10_storage_saturation_post_ack_and_byte_budget_recovery(self):
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_209_000.0
        # 1. Enqueue 70 vectors and ACK all 70 under 2 MiB budget -> post-ACK delivered count MUST strictly obey max_delivered_rows=50
        outbox_ack = MLOutbox(
            os.path.join(self.root, "ml_ack_bound.db"),
            self.logger,
            max_pending=500,
            max_db_bytes=2 * 1024 * 1024,
            max_delivered_rows=50,
            max_wal_bytes=65536,
        )
        submitted = []
        ack_items = []
        for i in range(70):
            vec = ext.process_event(_make_auth_ev(f"sat-ack-{i}", t0 + i))
            wire = build_wire_observation(vec)
            self.assertEqual(outbox_ack.enqueue_vector(wire), "enqueued")
            submitted.append((wire["observation_id"], wire["payload_hash"]))
            ack_items.append({"observation_id": wire["observation_id"], "payload_hash": wire["payload_hash"], "status": "INGESTED"})

        applied = outbox_ack.apply_verified_batch_ack(
            submitted_vectors=submitted,
            ack_items=ack_items,
            submitted_gap_ids=[],
            ack_gap_items=[],
        )
        self.assertEqual(applied["delivered_obs"], 70)
        m1 = outbox_ack.get_metrics()
        self.assertLessEqual(m1["delivered_vectors"], 50)
        self.assertEqual(m1["accounting"]["evicted_pending_total"], 0)

        # 2. Enqueue 120 pending vectors under tight max_db_bytes=262144 -> bounds storage & records eviction gaps
        outbox = MLOutbox(
            os.path.join(self.root, "ml_sat.db"),
            self.logger,
            max_pending=500,
            max_db_bytes=262144,
            max_delivered_rows=50,
            max_wal_bytes=65536,
        )
        for i in range(120):
            vec = ext.process_event(_make_auth_ev(f"sat-pend-{i}", t0 + 100 + i))
            outbox.enqueue_vector(build_wire_observation(vec))
        m2 = outbox.get_metrics()
        self.assertGreater(m2["accounting"]["evicted_pending_total"], 0)
        self.assertGreaterEqual(m2["accounting"]["transport_gaps_recorded_total"], 1)

    def test_11_cross_poll_reorder_holdback_prevents_false_late_events(self):
        from pipeline import WindowsDetectionPipeline

        config.windows_ml_transport_enabled = True
        config.soc_ml_observations_url = "http://127.0.0.1:1/api/v1/ml/observations"
        config.soc_agent_api_token = "agt-test-token-w1d2"
        config.windows_ml_reorder_holdback_seconds = 2.0
        config.windows_ml_reorder_buffer_max_items = 100

        t0 = 1_701_210_000.0
        pipe = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
        pipe.initialize()
        try:
            self.assertTrue(pipe.ml_transport_enabled)
            # Poll 1: Sysmon arrives at t0 + 10.5s
            pipe.collector.collect_once = lambda raise_on_error=True: []
            pipe.collector.update_checkpoint = lambda rid: None
            if pipe.sysmon_collector:
                pipe.sysmon_collector.is_initialized = True
                pipe.sysmon_collector.collect_once = lambda raise_on_error=True: [
                    _make_raw_collector_event(channel="Sysmon", record_id=10, win_id=1, ts=t0 + 10.5)
                ]
                pipe.sysmon_collector.update_checkpoint = lambda rid: None
            if pipe.system_collector:
                pipe.system_collector.collect_once = lambda raise_on_error=True: []

            pipe.process_batch(force_all=True)
            # Held inside reorder buffer; not yet flushed to ml_outbox
            self.assertEqual(pipe.ml_outbox.get_metrics()["pending_vectors"], 0)

            # Poll 2: Security arrives at t0 + 10.0s (0.5s earlier than Sysmon) + newer Sysmon at t0 + 15.0s
            pipe.collector.collect_once = lambda raise_on_error=True: [
                _make_raw_collector_event(channel="Security", record_id=11, win_id=4625, ts=t0 + 10.0)
            ]
            if pipe.sysmon_collector:
                pipe.sysmon_collector.collect_once = lambda raise_on_error=True: [
                    _make_raw_collector_event(channel="Sysmon", record_id=12, win_id=1, ts=t0 + 15.0)
                ]
            pipe.process_batch(force_all=True)

            # t0 + 10.0 and t0 + 10.5 are both <= (t0 + 15.0 - 2.0), so they flush in chronological order!
            pending = pipe.ml_outbox.get_pending_vectors(limit=20, now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(len(pending), 2)
            payloads = [json.loads(p["payload_json"]) for p in pending]
            self.assertEqual([p["observed_epoch"] for p in payloads], [t0 + 10.0, t0 + 10.5])
            for p in payloads:
                self.assertNotIn("LATE_OUT_OF_ORDER", p["unavailable_reasons"].values())
        finally:
            pipe.shutdown()

    def test_12_graceful_shutdown_drain_and_durable_pending_preservation(self):
        from pipeline import WindowsDetectionPipeline

        with _MockMLServerFixture(expected_token="agt-test-token-w1d2") as srv:
            config.windows_ml_transport_enabled = True
            config.soc_ml_observations_url = srv.url
            config.soc_agent_api_token = "agt-test-token-w1d2"
            config.windows_ml_reorder_holdback_seconds = 2.0

            t0 = 1_701_211_000.0
            pipe = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
            pipe.initialize()
            pipe.collector.collect_once = lambda raise_on_error=True: [
                _make_raw_collector_event(channel="Security", record_id=20 + i, win_id=4625, ts=t0 + i * 0.2)
                for i in range(4)
            ]
            pipe.collector.update_checkpoint = lambda rid: None
            if pipe.sysmon_collector:
                pipe.sysmon_collector.collect_once = lambda raise_on_error=True: []
            if pipe.system_collector:
                pipe.system_collector.collect_once = lambda raise_on_error=True: []

            pipe.process_batch(force_all=True)
            # Buffered in reorder buffer before shutdown
            self.assertEqual(pipe.ml_outbox.get_metrics()["pending_vectors"], 0)

            # Shutdown must flush reorder buffer and drain all 4 vectors to the running mock server
            pipe.shutdown(worker_join_timeout=5.0)
            m_ok = pipe.ml_outbox.get_metrics()
            self.assertEqual(m_ok["delivered_vectors"], 4)
            self.assertEqual(m_ok["pending_vectors"], 0)

        # Now test unreachable endpoint: shutdown must flush reorder buffer and preserve pending rows durably
        with tempfile.TemporaryDirectory() as offline_dir:
            config.data_dir = offline_dir
            config.checkpoint_dir = os.path.join(offline_dir, "state")
            config.detection_output_dir = os.path.join(offline_dir, "detections")
            config.outbox_db_path = os.path.join(offline_dir, "outbox.db")
            config.ml_outbox_db_path = os.path.join(offline_dir, "ml_outbox.db")
            config.normalized_export_dir = os.path.join(offline_dir, "research_normalized")
            config.soc_ml_observations_url = "http://127.0.0.1:1/api/v1/ml/observations"
            config.windows_ml_reorder_holdback_seconds = 2.0

            pipe2 = WindowsDetectionPipeline(self.logger, execution_mode="TEST")
            pipe2.initialize()
            pipe2.collector.collect_once = lambda raise_on_error=True: [
                _make_raw_collector_event(channel="Security", record_id=30 + i, win_id=4625, ts=t0 + 10.0 + i * 0.2)
                for i in range(3)
            ]
            pipe2.collector.update_checkpoint = lambda rid: None
            if pipe2.sysmon_collector:
                pipe2.sysmon_collector.collect_once = lambda raise_on_error=True: []
            if pipe2.system_collector:
                pipe2.system_collector.collect_once = lambda raise_on_error=True: []
            pipe2.process_batch(force_all=True)
            pipe2.shutdown(worker_join_timeout=2.0)
            m_off = pipe2.ml_outbox.get_metrics()
            self.assertEqual(m_off["pending_vectors"], 3)
            self.assertEqual(m_off["delivered_vectors"], 0)
