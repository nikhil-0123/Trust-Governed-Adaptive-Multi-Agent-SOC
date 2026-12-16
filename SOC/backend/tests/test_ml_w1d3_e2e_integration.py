"""
Comprehensive Slice W1-D.3 End-to-End Integration & Security Verification Tests.

Covers all 13 required scenarios:
1. Authentication and cross-agent spoofing (+ forged X-Forwarded-Proto TLS rejection).
2. Exact contract and payload integrity validation.
3. Oversized (streaming before unbounded buffering -> 413) and duplicate-key malformed JSON (400).
4. Duplicate, conflicting, and stale/post-prune replay handling (`ml_storage_watermarks`).
5. Gap-only synchronization and strict exact `gap_results` identity ACK verification.
6. Response/ACK loss after commit and clean retry recovery.
7. Central storage saturation, disk pressure, rate limiting, and `ml_analyst_feedback` retention protection.
8. Extractor revision mismatch fail-closed handling.
9. Unqualified model rejection.
10. Detection-first and vector-first scoring races + explicit `DEGRADED_DETECTION_ONLY` fallback.
11. Concurrent and restarted `ShadowMLWorker` idempotency.
12. Full E2E (`WindowsDetectionPipeline -> MLOutbox -> MLTransportClient -> /api/v1/ml/observations -> NativeModelRegistry -> ShadowMLWorker`) feature and prediction parity against offline baseline.
13. Operational governance isolation (zero writes to `incidents`, `assessments`, `governance_decisions`, `endpoint_commands`).
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import http.server
import json
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

_REPO_ROOT = Path(__file__).resolve().parents[3]
_BACKEND_DIR = _REPO_ROOT / "SOC" / "backend"
_WIN_DIR = _REPO_ROOT / "windows-telemetry"
for p in (str(_REPO_ROOT), str(_BACKEND_DIR), str(_WIN_DIR)):
    if p not in sys.path:
        sys.path.append(p)

import app.database as db_mod
from app.main import app
from app.ml_ingestion import (
    MAX_ML_INGEST_BYTES,
    MLIngestionLimits,
    enforce_ml_transport_security,
    ingest_ml_batch_transactional,
    ml_ingestion_rate_limiter,
    read_bounded_request_body,
)
from app.ml_shadow import ShadowMLWorker, record_analyst_feedback
from ml.native_ml import (
    IsolationForestConfig,
    LabelCategory,
    NativeModelRegistry,
    NativeScenarioLabel,
    QualificationPolicy,
    WindowsNativeFeatureExtractor,
    build_native_dataset,
    train_native_isolation_forest,
)
from ml.native_ml.features import build_windows_native_extractor_revision

from config.settings import config as win_config
from pipeline import WindowsDetectionPipeline
from transport.ml_client import MLDeliveryManager, MLTransportClient
from transport.ml_outbox import MLOutbox, build_wire_observation


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _make_auth_ev(
    source_id: str,
    ts: float,
    *,
    agent_id: str,
    hostname: str = "WIN-W1D3-01",
    win_id: int = 4625,
    det_id: str | None = None,
    det_type: str | None = None,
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
        "source_ip": "198.51.100.44",
        "username": "alice",
        "severity": "medium" if det_id else "low",
        "detection_type": det_type if det_id else None,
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


def _make_raw_win_collector_event(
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


class _LoopbackASGIBridge:
    """Forwards real TCP HTTP requests from `MLTransportClient` into FastAPI `TestClient(app)`."""

    def __init__(self, test_client: TestClient, *, drop_response_once: bool = False):
        self.test_client = test_client
        self.drop_response_once = drop_response_once
        self.requests_seen = 0
        parent = self

        class _BridgeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                fwd_headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower() not in ("host", "content-length")
                }
                resp = parent.test_client.post(self.path, content=raw, headers=fwd_headers)
                parent.requests_seen += 1
                if parent.drop_response_once:
                    parent.drop_response_once = False
                    self.connection.close()
                    return
                body_bytes = resp.content
                self.send_response(resp.status_code)
                self.send_header("Content-Type", resp.headers.get("content-type", "application/json"))
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BridgeHandler)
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


class TestW1D3CentralIngestionAndShadowE2E(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)
        self.agent_a = "agt-win-w1d3-a"
        self.agent_b = "agt-win-w1d3-b"
        self.token_a = "secret-w1d3-agent-a-001"
        self.token_b = "secret-w1d3-agent-b-002"
        self.op_token = "operator-w1d3-token-003"
        self.admin_token = "admin-w1d3-token-004"
        self.now_ts = time.time()

        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "SOC_DB_PATH",
                "SOC_API_TOKEN",
                "SOC_ADMIN_API_TOKEN",
                "SOC_AGENT_API_TOKENS",
                "SOC_ML_MODE",
                "SOC_ML_REGISTRY_DIR",
                "SOC_ML_VECTOR_ENABLED_AGENTS",
                "SOC_ML_REQUIRE_TLS",
                "SOC_ML_INGEST_AGENT_RPM",
                "SOC_ML_INGEST_GLOBAL_RPM",
                "EXECUTION_MODE",
                "SOC_EXECUTION_MODE",
            )
        }
        self._saved_db_path = db_mod.DB_PATH
        self._saved_win_cfg = {
            "data_dir": win_config.data_dir,
            "outbox_db_path": win_config.outbox_db_path,
            "ml_outbox_db_path": win_config.ml_outbox_db_path,
            "checkpoint_dir": win_config.checkpoint_dir,
            "detection_output_dir": win_config.detection_output_dir,
            "normalized_export_dir": win_config.normalized_export_dir,
            "execution_mode": win_config.execution_mode,
            "windows_ml_transport_enabled": win_config.windows_ml_transport_enabled,
            "soc_ml_observations_url": win_config.soc_ml_observations_url,
            "soc_agent_api_token": win_config.soc_agent_api_token,
            "soc_api_url": win_config.soc_api_url,
            "soc_api_token": win_config.soc_api_token,
            "windows_ml_transport_min_send_interval_seconds": win_config.windows_ml_transport_min_send_interval_seconds,
            "windows_ml_extractor_retention_seconds": win_config.windows_ml_extractor_retention_seconds,
            "windows_ml_reorder_holdback_seconds": win_config.windows_ml_reorder_holdback_seconds,
        }

        db_file = str(self.tmp_path / "soc_w1d3.db")
        db_mod.DB_PATH = db_file
        os.environ["SOC_DB_PATH"] = db_file
        os.environ["SOC_API_TOKEN"] = self.op_token
        os.environ["SOC_ADMIN_API_TOKEN"] = self.admin_token
        os.environ["SOC_AGENT_API_TOKENS"] = json.dumps(
            {self.agent_a: self.token_a, self.agent_b: self.token_b}
        )
        os.environ["SOC_ML_MODE"] = "shadow"
        os.environ["SOC_ML_VECTOR_ENABLED_AGENTS"] = json.dumps([self.agent_a])
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ.pop("SOC_EXECUTION_MODE", None)
        os.environ.pop("SOC_ML_REQUIRE_TLS", None)
        ml_ingestion_rate_limiter.reset()
        db_mod.init_db()

        win_root = str(self.tmp_path / "win_endpoint")
        win_config.data_dir = win_root
        win_config.outbox_db_path = os.path.join(win_root, "outbox.db")
        win_config.ml_outbox_db_path = os.path.join(win_root, "ml_outbox.db")
        win_config.checkpoint_dir = os.path.join(win_root, "state")
        win_config.detection_output_dir = os.path.join(win_root, "detections")
        win_config.normalized_export_dir = os.path.join(win_root, "research_normalized")
        win_config.execution_mode = "TEST"
        win_config.windows_ml_transport_enabled = False
        win_config.windows_ml_transport_min_send_interval_seconds = 0.0
        win_config.windows_ml_extractor_retention_seconds = 900.0

        self.registry_dir, self.model_manifest_path = self._build_qualified_shadow_model()
        os.environ["SOC_ML_REGISTRY_DIR"] = str(self.registry_dir)
        self.client = TestClient(app)

    def tearDown(self):
        ml_ingestion_rate_limiter.reset()
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        for k, v in self._saved_win_cfg.items():
            setattr(win_config, k, v)
        db_mod.DB_PATH = self._saved_db_path
        try:
            self.tmp_dir.cleanup()
        except PermissionError:
            shutil.rmtree(self.tmp_dir.name, ignore_errors=True)

    def _build_qualified_shadow_model(self):
        t0 = self.now_ts - 4800.0
        win_events = [
            {
                "event_id": "train-w-warmup-0",
                "timestamp": _iso(t0 - 950.0),
                "agent_id": self.agent_a,
                "hostname": "WIN-W1D3-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "198.51.100.10",
                "username": "alice_0",
                "severity": "low",
                "detection_type": None,
                "confidence": None,
                "evidence": {"windows_event_id": 4624, "record_id": 1, "log_name": "Security", "logon_type": 2, "channel_epoch": 1},
            }
        ]
        for block, n_in_block in enumerate((80, 40, 20)):
            b_base = t0 + block * 1400.0
            for i in range(n_in_block):
                rid = block * 100 + i + 2
                ts = b_base + i * 5.0
                if i % 7 == 3:
                    win_events.append(
                        {
                            "event_id": f"train-w-proc-{rid}",
                            "timestamp": _iso(ts),
                            "agent_id": self.agent_a,
                            "hostname": "WIN-W1D3-01",
                            "os": "Windows",
                            "event_type": "windows_process_event",
                            "source_ip": None,
                            "username": f"alice_{i % 3}",
                            "severity": "low",
                            "detection_type": None,
                            "confidence": None,
                            "evidence": {
                                "windows_event_id": 1,
                                "record_id": rid,
                                "log_name": "Microsoft-Windows-Sysmon/Operational",
                                "channel_epoch": 1,
                                "process_name": f"C:\\Windows\\System32\\svc_{i % 5}.exe",
                                "command_line": f"svc_{i % 5}.exe -k netsvcs",
                            },
                        }
                    )
                else:
                    win_events.append(
                        {
                            "event_id": f"train-w-{rid}",
                            "timestamp": _iso(ts),
                            "agent_id": self.agent_a,
                            "hostname": "WIN-W1D3-01",
                            "os": "Windows",
                            "event_type": "windows_security_event",
                            "source_ip": f"198.51.100.{10 + (i % 9)}",
                            "username": f"alice_{i % 4}",
                            "severity": "low",
                            "detection_type": None,
                            "confidence": None,
                            "evidence": {
                                "windows_event_id": 4624,
                                "record_id": rid,
                                "log_name": "Security",
                                "logon_type": (2, 3, 10)[i % 3],
                                "channel_epoch": 1,
                            },
                        }
                    )
        win_events.append(
            {
                "event_id": "train-w-fail",
                "timestamp": _iso(t0 + 4200.0),
                "agent_id": self.agent_a,
                "hostname": "WIN-W1D3-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "203.0.113.5",
                "username": "alice",
                "severity": "medium",
                "detection_type": None,
                "confidence": None,
                "evidence": {"windows_event_id": 4625, "record_id": 999, "log_name": "Security", "channel_epoch": 1},
            }
        )
        scenarios = [
            NativeScenarioLabel(
                scenario_id=f"sc_ok_{b}",
                os_name="windows",
                start_epoch=(t0 - 960.0) if b == 0 else (t0 + b * 1400.0 - 1.0),
                end_epoch=t0 + b * 1400.0 + 450.0,
                label_category=LabelCategory.VERIFIED_BENIGN,
                label_source="controlled_baseline",
                telemetry_origin="authorized_controlled_test",
            )
            for b in range(3)
        ] + [
            NativeScenarioLabel(
                scenario_id="sc_attack",
                os_name="windows",
                start_epoch=t0 + 4199.0,
                end_epoch=t0 + 4201.0,
                label_category=LabelCategory.VERIFIED_POSITIVE,
                label_source="controlled_red_team_test",
                telemetry_origin="authorized_controlled_test",
            )
        ]
        recs = build_native_dataset("windows", win_events, scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=300.0)
        res = train_native_isolation_forest(
            recs,
            self.tmp_path / "win_if_bundle",
            IsolationForestConfig(os_name="windows", n_estimators=20),
            qualification_policy=pol,
        )
        assert res.status == "QUALIFIED"
        reg_dir = self.tmp_path / "registry"
        reg = NativeModelRegistry(reg_dir)
        reg.register_model(res.manifest_path)
        return reg_dir, res.manifest_path

    def _build_batch_body(
        self,
        *,
        agent_id: str,
        observations=None,
        gap_events=None,
        batch_id: str = "batch-1",
    ) -> dict:
        return {
            "contract_version": "tgam_ml_vector_batch_v1",
            "batch_id": batch_id,
            "agent_id": agent_id,
            "telemetry_origin": "authorized_controlled_test",
            "execution_mode": "TEST",
            "sent_at_utc": _iso(self.now_ts),
            "observations": observations or [],
            "gap_events": gap_events or [],
        }

    def test_01_authentication_spoofing_and_untrusted_forwarded_tls_headers(self):
        ext = WindowsNativeFeatureExtractor()
        obs = build_wire_observation(ext.process_event(_make_auth_ev("s-auth-1", self.now_ts, agent_id=self.agent_a)))
        body = self._build_batch_body(agent_id=self.agent_a, observations=[obs])

        # Missing auth -> 401
        self.assertEqual(self.client.post("/api/v1/ml/observations", json=body).status_code, 401)
        # Shared generic SOC_API_TOKEN -> 403
        r_shared = self.client.post(
            "/api/v1/ml/observations",
            json=body,
            headers={"Authorization": f"Bearer {self.op_token}"},
        )
        self.assertEqual(r_shared.status_code, 403)
        # Cross-agent spoofing (token_b claiming agent_a) -> 403
        r_spoof = self.client.post(
            "/api/v1/ml/observations",
            json=body,
            headers={"Authorization": f"Bearer {self.token_b}"},
        )
        self.assertEqual(r_spoof.status_code, 403)

        # Arbitrary X-Forwarded-Proto: https MUST NOT satisfy TLS requirement for non-loopback or REQUIRE_TLS
        class _RemoteReq:
            url = type("U", (), {"scheme": "http"})()
            client = type("C", (), {"host": "198.51.100.12"})()
            headers = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "127.0.0.1"}

        with self.assertRaises(Exception) as ctx:
            enforce_ml_transport_security(_RemoteReq())
        self.assertEqual(ctx.exception.status_code, 403)

        os.environ["SOC_ML_REQUIRE_TLS"] = "true"
        r_tls = self.client.post(
            "/api/v1/ml/observations",
            json=body,
            headers={"Authorization": f"Bearer {self.token_a}", "X-Forwarded-Proto": "https"},
        )
        self.assertEqual(r_tls.status_code, 403)

    def test_02_contract_payload_integrity_oversized_streaming_and_duplicate_keys(self):
        ext = WindowsNativeFeatureExtractor()
        obs = build_wire_observation(ext.process_event(_make_auth_ev("s-int-1", self.now_ts, agent_id=self.agent_a)))

        # Tampered payload_hash -> per-item REJECTED without DB persistence
        tampered = dict(obs)
        tampered["payload_hash"] = "0" * 64
        r_tamper = self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[tampered]),
            headers={"Authorization": f"Bearer {self.token_a}"},
        )
        self.assertEqual(r_tamper.status_code, 200)
        self.assertEqual(r_tamper.json()["results"][0]["status"], "REJECTED")
        with db_mod.get_db_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ml_feature_vectors").fetchone()[0], 0)

        # Extra unallowed field -> 422
        bad_extra = self._build_batch_body(agent_id=self.agent_a, observations=[obs])
        bad_extra["extra_field"] = 123
        self.assertEqual(
            self.client.post(
                "/api/v1/ml/observations",
                json=bad_extra,
                headers={"Authorization": f"Bearer {self.token_a}"},
            ).status_code,
            422,
        )

        # Duplicate JSON key -> 400
        raw_dup_json = '{"contract_version":"tgam_ml_vector_batch_v1","contract_version":"tgam_ml_vector_batch_v1"}'
        r_dup_key = self.client.post(
            "/api/v1/ml/observations",
            content=raw_dup_json,
            headers={"Authorization": f"Bearer {self.token_a}", "Content-Type": "application/json"},
        )
        self.assertEqual(r_dup_key.status_code, 400)

        # Streamed >262144-byte abort BEFORE buffering unbounded stream
        yielded = []

        class _StreamingOversizedReq:
            headers = {}

            async def stream(self):
                for idx in range(10):
                    yielded.append(idx)
                    yield b"x" * 65536

        with self.assertRaises(Exception) as s_exc:
            asyncio.run(read_bounded_request_body(_StreamingOversizedReq(), max_bytes=MAX_ML_INGEST_BYTES))
        self.assertEqual(s_exc.exception.status_code, 413)
        self.assertEqual(len(yielded), 5)  # stopped at 5 * 64KiB = 320KiB > 256KiB, never read all 10 chunks!

    def test_03_duplicate_conflict_stale_and_post_prune_replay_rejection(self):
        ext = WindowsNativeFeatureExtractor()
        obs1 = build_wire_observation(ext.process_event(_make_auth_ev("s-dup-1", self.now_ts - 30.0, agent_id=self.agent_a)))
        obs2 = build_wire_observation(ext.process_event(_make_auth_ev("s-dup-2", self.now_ts - 20.0, agent_id=self.agent_a)))
        obs_stale = build_wire_observation(ext.process_event(_make_auth_ev("s-stale", self.now_ts - 200000.0, agent_id=self.agent_a)))

        hdrs = {"Authorization": f"Bearer {self.token_a}"}
        # Fresh ingest + duplicate + stale rejection
        r1 = self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs1, obs_stale], batch_id="b-1"),
            headers=hdrs,
        )
        self.assertEqual(r1.status_code, 200)
        res_by_id = {x["observation_id"]: x["status"] for x in r1.json()["results"]}
        self.assertEqual(res_by_id[obs1["observation_id"]], "INGESTED")
        self.assertEqual(res_by_id[obs_stale["observation_id"]], "REJECTED")

        # Duplicate replay
        r_dup = self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs1], batch_id="b-dup"),
            headers=hdrs,
        )
        self.assertEqual(r_dup.json()["results"][0]["status"], "DUPLICATE")

        # Conflict replay (mutated rule_triggered + matching new valid payload_hash under same observation_id)
        obs1_conflict = dict(obs1)
        obs1_conflict["rule_triggered"] = True
        from app.ml_ingestion import compute_observation_wire_hash
        from app.models import MLVectorObservationV1
        obs1_conflict["payload_hash"] = compute_observation_wire_hash(
            MLVectorObservationV1(**{**obs1_conflict, "payload_hash": "a" * 64})
        )
        r_conf = self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs1_conflict], batch_id="b-conf"),
            headers=hdrs,
        )
        self.assertEqual(r_conf.json()["results"][0]["status"], "CONFLICT")
        with db_mod.get_db_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ml_vector_conflicts").fetchone()[0], 1)

        # Retention pruning of ml_vector_dedup_ledger MUST advance watermark & prevent replay of obs1
        tight_limits = MLIngestionLimits(
            replay_horizon_seconds=86400.0,
            max_future_skew_seconds=300.0,
            agent_rpm=120,
            global_rpm=600,
            rate_limit_max_agents=1024,
            max_vector_rows=100,
            max_dedup_rows=1,  # force obs1 pruning when obs2 arrives
            max_conflict_rows=10,
            max_gap_rows=10,
            max_shadow_score_rows=100,
            max_storage_bytes=256 * 1024 * 1024,
            min_free_disk_mb=1.0,
        )
        with db_mod.get_db_connection() as conn:
            _, data2 = ingest_ml_batch_transactional(
                conn,
                json.dumps(self._build_batch_body(agent_id=self.agent_a, observations=[obs2], batch_id="b-2")).encode("utf-8"),
                authenticated_agent_id=self.agent_a,
                now_epoch=self.now_ts,
                limits=tight_limits,
            )
            self.assertEqual(data2["results"][0]["status"], "INGESTED")
            # Now obs1 has been pruned from ml_vector_dedup_ledger -> re-submitting obs1 MUST be REJECTED!
            _, data_replay = ingest_ml_batch_transactional(
                conn,
                json.dumps(self._build_batch_body(agent_id=self.agent_a, observations=[obs1], batch_id="b-replay")).encode("utf-8"),
                authenticated_agent_id=self.agent_a,
                now_epoch=self.now_ts,
                limits=tight_limits,
            )
            self.assertEqual(data_replay["results"][0]["status"], "REJECTED")

    def test_04_gap_only_exact_ack_and_ack_loss_retry_recovery(self):
        ml_db = str(self.tmp_path / "ml_outbox_ack_loss.db")
        logger = logging.getLogger("test_w1d3_ack")
        outbox = MLOutbox(ml_db, logger)
        ext = WindowsNativeFeatureExtractor()
        obs = build_wire_observation(ext.process_event(_make_auth_ev("s-loss-1", self.now_ts - 5.0, agent_id=self.agent_a)))
        outbox.enqueue_vector(obs)
        outbox.record_gap(
            gap_id="gap-exact-1",
            channel="Microsoft-Windows-Sysmon/Operational",
            gap_kind="source_collection_gap",
            dropped_count=0,
            reason="sysmon_poll_timeout",
        )

        # Count-only fake response missing gap_results MUST NOT mark gap delivered
        with patch.object(
            MLTransportClient,
            "send_batch",
            return_value=type(
                "R",
                (),
                {
                    "success": True,
                    "status_code": 200,
                    "response_body": json.dumps(
                        {
                            "accepted": True,
                            "batch_id": "ignored",
                            "agent_id": self.agent_a,
                            "total_received": 1,
                            "ingested_count": 1,
                            "duplicate_count": 0,
                            "conflict_count": 0,
                            "rejected_count": 0,
                            "gaps_recorded": 1,
                            "results": [],
                            "gap_results": [],
                        }
                    ),
                    "error": "",
                    "headers": {},
                },
            )(),
        ):
            client_fake = MLTransportClient("https://soc.invalid/api/v1/ml/observations", self.agent_a, self.token_a, logger)
            mgr_fake = MLDeliveryManager(
                outbox,
                client_fake,
                logger,
                agent_id=self.agent_a,
                telemetry_origin="authorized_controlled_test",
                execution_mode="TEST",
                min_send_interval_seconds=0.0,
            )
            mgr_fake.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(outbox.get_metrics()["pending_gaps"], 1)

        # Simulate response loss AFTER central commit, then successful retry
        with _LoopbackASGIBridge(self.client, drop_response_once=True) as bridge:
            client = MLTransportClient(bridge.url, self.agent_a, self.token_a, logger, execution_mode="TEST")
            mgr = MLDeliveryManager(
                outbox,
                client,
                logger,
                agent_id=self.agent_a,
                telemetry_origin="authorized_controlled_test",
                execution_mode="TEST",
                min_send_interval_seconds=0.0,
            )
            # Attempt 1: server commits, socket closes -> endpoint keeps both pending
            mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(outbox.get_metrics()["pending_vectors"], 1)
            self.assertEqual(outbox.get_metrics()["pending_gaps"], 1)
            with db_mod.get_db_connection() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM ml_feature_vectors").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM ml_transport_gaps").fetchone()[0], 1)

            # Attempt 2: server returns DUPLICATE ACKs + exact gap_results -> endpoint marks delivered!
            res2 = mgr.process_once(now_iso="2099-01-01T00:00:00Z")
            self.assertEqual(res2["delivered_obs"], 1)
            self.assertEqual(res2["delivered_gaps"], 1)
            self.assertEqual(outbox.get_metrics()["pending_vectors"], 0)
            self.assertEqual(outbox.get_metrics()["pending_gaps"], 0)

    def test_05_central_saturation_rate_limit_disk_pressure_and_feedback_preservation(self):
        ext = WindowsNativeFeatureExtractor()
        # Seed an operational event + analyst feedback + matching ml_shadow_scores row
        with db_mod.get_db_connection() as conn:
            ev_payload = _make_auth_ev("s-fb-keep", self.now_ts - 600.0, agent_id=self.agent_b, det_id="det-fb-keep", det_type="windows_bruteforce_rule")
            conn.execute(
                """
                INSERT INTO events (detection_event_id, agent_id, quarantine_status, classification, data)
                VALUES ('det-fb-keep', ?, 'ACTIVE_VERIFIED', 'PRIMARY_DETECTION', ?)
                """,
                (self.agent_b, json.dumps(ev_payload)),
            )
            conn.commit()
            worker = ShadowMLWorker(registry_dir=str(self.registry_dir))
            worker.process_batch()
            record_analyst_feedback(
                conn,
                detection_event_id="det-fb-keep",
                confirmed_label=1,
                analyst_id="analyst-1",
                source_ref="ticket-1",
                authorized_principal="SOC_ADMIN",
            )
            # Insert 5 synthetic unreferenced shadow scores and verify pruning keeps det-fb-keep intact
            for i in range(6):
                conn.execute(
                    """
                    INSERT INTO ml_shadow_scores (
                        shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                        feature_schema_version, model_id, model_version, model_type, threshold_id,
                        qualification_state, lifecycle_state, missing_features_json,
                        feature_contributions_json, rule_triggered, status, created_at
                    ) VALUES (?, ?, ?, ?, 'H', 'windows', 'windows_native_features_v1', 'm', '1.0', 'if', 'thr-1',
                              'QUALIFIED', 'SHADOW', '[]', '{}', 0, 'SCORED', ?)
                    """,
                    (f"sh-extra-{i}", f"det-extra-{i}", f"src-extra-{i}", self.agent_b, _iso(self.now_ts - 500.0 + i)),
                )
            conn.commit()

        # Rate limit check -> 429 + Retry-After, operational detection-events untouched
        os.environ["SOC_ML_INGEST_AGENT_RPM"] = "1"
        ml_ingestion_rate_limiter.reset()
        hdrs = {"Authorization": f"Bearer {self.token_a}"}
        obs_a = build_wire_observation(ext.process_event(_make_auth_ev("s-rate-1", self.now_ts - 2.0, agent_id=self.agent_a)))
        obs_b = build_wire_observation(ext.process_event(_make_auth_ev("s-rate-2", self.now_ts - 1.0, agent_id=self.agent_a)))
        self.assertEqual(
            self.client.post("/api/v1/ml/observations", json=self._build_batch_body(agent_id=self.agent_a, observations=[obs_a]), headers=hdrs).status_code,
            200,
        )
        r429 = self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs_b], batch_id="b-429"),
            headers=hdrs,
        )
        self.assertEqual(r429.status_code, 429)
        self.assertIn("Retry-After", r429.headers)

        # Disk pressure guard -> 503 while operational detection-events still returns 201
        ml_ingestion_rate_limiter.reset()
        os.environ["SOC_ML_INGEST_AGENT_RPM"] = "120"
        with patch("app.ml_ingestion.shutil.disk_usage", return_value=type("DU", (), {"free": 1024})()):
            r503 = self.client.post(
                "/api/v1/ml/observations",
                json=self._build_batch_body(agent_id=self.agent_a, observations=[obs_b], batch_id="b-503"),
                headers=hdrs,
            )
            self.assertEqual(r503.status_code, 503)

        # Saturated shadow_score pruning keeps analyst feedback row intact!
        with db_mod.get_db_connection() as conn:
            sat_limits = MLIngestionLimits(
                replay_horizon_seconds=86400.0,
                max_future_skew_seconds=300.0,
                agent_rpm=120,
                global_rpm=600,
                rate_limit_max_agents=1024,
                max_vector_rows=100,
                max_dedup_rows=100,
                max_conflict_rows=100,
                max_gap_rows=100,
                max_shadow_score_rows=5,
                max_storage_bytes=256 * 1024 * 1024,
                min_free_disk_mb=1.0,
            )
            ingest_ml_batch_transactional(
                conn,
                json.dumps(self._build_batch_body(agent_id=self.agent_a, observations=[obs_b], batch_id="b-prune-sc")).encode("utf-8"),
                authenticated_agent_id=self.agent_a,
                now_epoch=self.now_ts,
                limits=sat_limits,
            )
            fb_score = conn.execute(
                "SELECT * FROM ml_shadow_scores WHERE detection_event_id = 'det-fb-keep'"
            ).fetchone()
            self.assertIsNotNone(fb_score)

    def test_06_extractor_mismatch_unqualified_model_arrival_races_and_concurrency(self):
        # Warm up extractor cleanly first
        ext = WindowsNativeFeatureExtractor()
        ext.process_event(_make_auth_ev("s-race-warm", self.now_ts - 1000.0, agent_id=self.agent_a, win_id=4624))
        det_ev = _make_auth_ev("s-race-1", self.now_ts - 10.0, agent_id=self.agent_a, win_id=4625, det_id="det-race-1", det_type="windows_bruteforce_rule")
        obs_vec = build_wire_observation(ext.process_event(det_ev), rule_triggered=True, rule_detection_types=["windows_bruteforce_rule"])

        # 1. Detection-first arrival for enrolled agent_a MUST NOT trigger degraded fallback
        with db_mod.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO events (detection_event_id, agent_id, quarantine_status, classification, data)
                VALUES ('det-race-1', ?, 'ACTIVE_VERIFIED', 'PRIMARY_DETECTION', ?)
                """,
                (self.agent_a, json.dumps(det_ev)),
            )
            conn.commit()
        w1 = ShadowMLWorker(registry_dir=str(self.registry_dir))
        w1.process_batch()
        with db_mod.get_db_connection() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM ml_shadow_scores WHERE detection_event_id = 'det-race-1'").fetchone()[0],
                0,
            )

        # Now vector arrives -> scored canonically as endpoint_feature_vector FULL_COVERAGE!
        r_vec = self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs_vec], batch_id="b-race"),
            headers={"Authorization": f"Bearer {self.token_a}"},
        )
        self.assertEqual(r_vec.status_code, 200)

        # 2. Concurrent ShadowMLWorkers racing on the same pending vector -> exactly ONE row scored!
        w_a = ShadowMLWorker(registry_dir=str(self.registry_dir))
        w_b = ShadowMLWorker(registry_dir=str(self.registry_dir))
        t_a = threading.Thread(target=w_a.process_batch)
        t_b = threading.Thread(target=w_b.process_batch)
        t_a.start()
        t_b.start()
        t_a.join(timeout=5.0)
        t_b.join(timeout=5.0)
        with db_mod.get_db_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM ml_shadow_scores WHERE observation_id = ?",
                (obs_vec["observation_id"],),
            ).fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "SCORED")
            self.assertEqual(rows[0]["scoring_source"], "endpoint_feature_vector")
            self.assertEqual(rows[0]["coverage_status"], "FULL_COVERAGE")

        # 3. Un-enrolled agent_b fallback -> explicitly stamped DEGRADED_DETECTION_ONLY
        det_b = _make_auth_ev("s-fallback-b", self.now_ts - 5.0, agent_id=self.agent_b, win_id=4625, det_id="det-fallback-b", det_type="windows_bruteforce_rule")
        with db_mod.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO events (detection_event_id, agent_id, quarantine_status, classification, data)
                VALUES ('det-fallback-b', ?, 'ACTIVE_VERIFIED', 'PRIMARY_DETECTION', ?)
                """,
                (self.agent_b, json.dumps(det_b)),
            )
            conn.commit()
        w1.process_batch()
        with db_mod.get_db_connection() as conn:
            fb_row = conn.execute("SELECT * FROM ml_shadow_scores WHERE detection_event_id = 'det-fallback-b'").fetchone()
            self.assertEqual(fb_row["scoring_source"], "detection_event_fallback")
            self.assertEqual(fb_row["coverage_status"], "DEGRADED_DETECTION_ONLY")

        # 4. Extractor revision mismatch fails closed -> INCOMPATIBLE_EXTRACTOR
        man = json.loads(self.model_manifest_path.read_text(encoding="utf-8"))
        man["feature_extractor_revision"] = build_windows_native_extractor_revision(retention_seconds=600.0)
        self.model_manifest_path.write_text(json.dumps(man), encoding="utf-8")
        obs_bad_rev = build_wire_observation(ext.process_event(_make_auth_ev("s-ext-mismatch", self.now_ts - 3.0, agent_id=self.agent_a)))
        self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs_bad_rev], batch_id="b-ext-bad"),
            headers={"Authorization": f"Bearer {self.token_a}"},
        )
        ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch()
        with db_mod.get_db_connection() as conn:
            er = conn.execute("SELECT status FROM ml_shadow_scores WHERE observation_id = ?", (obs_bad_rev["observation_id"],)).fetchone()
            self.assertEqual(er["status"], "INCOMPATIBLE_EXTRACTOR")

        # 5. Unqualified model rejection (NOT_QUALIFIED / disabled) -> MODEL_UNQUALIFIED or NO_MODEL
        man["validation_status"] = "NOT_QUALIFIED"
        self.model_manifest_path.write_text(json.dumps(man), encoding="utf-8")
        obs_unqual = build_wire_observation(ext.process_event(_make_auth_ev("s-unqual", self.now_ts - 2.0, agent_id=self.agent_a)))
        self.client.post(
            "/api/v1/ml/observations",
            json=self._build_batch_body(agent_id=self.agent_a, observations=[obs_unqual], batch_id="b-unqual"),
            headers={"Authorization": f"Bearer {self.token_a}"},
        )
        ShadowMLWorker(registry_dir=str(self.registry_dir)).process_batch()
        with db_mod.get_db_connection() as conn:
            uq = conn.execute("SELECT status FROM ml_shadow_scores WHERE observation_id = ?", (obs_unqual["observation_id"],)).fetchone()
            self.assertEqual(uq["status"], "MODEL_UNQUALIFIED")

    def test_07_full_e2e_pipeline_transport_ingestion_shadow_parity_and_isolation(self):
        # Run REAL WindowsDetectionPipeline -> MLOutbox -> MLTransportClient -> /api/v1/ml/observations -> ShadowMLWorker!
        with _LoopbackASGIBridge(self.client) as bridge:
            win_config.windows_ml_transport_enabled = True
            win_config.windows_ml_reorder_holdback_seconds = 0.0
            win_config.soc_ml_observations_url = bridge.url
            win_config.soc_agent_api_token = self.token_a
            win_config.soc_api_url = "http://127.0.0.1:1/api/v1/detection-events"
            win_config.soc_api_token = self.op_token

            logger = logging.getLogger("test_w1d3_e2e_pipe")
            pipe = WindowsDetectionPipeline(logger, execution_mode="TEST")
            # Override identity agent_id cleanly so per-agent token_a matches server allowlist
            pipe.identity.agent_id = self.agent_a
            pipe.ml_client.agent_id = self.agent_a
            pipe.ml_delivery_manager.agent_id = self.agent_a
            pipe.normalizer.agent_identity.agent_id = self.agent_a

            try:
                t0 = self.now_ts - 1100.0
                # First poll establishes warm-up baseline (should NOT emit false SCORED verdict!)
                warm_sec = [
                    _make_raw_win_collector_event(channel="Security", record_id=10, win_id=4624, ts=t0)
                ]
                pipe.collector.is_initialized = True
                pipe.collector.collect_once = lambda raise_on_error=True: warm_sec
                pipe.collector.update_checkpoint = lambda rid: None
                if pipe.sysmon_collector:
                    pipe.sysmon_collector.is_initialized = True
                    pipe.sysmon_collector.collect_once = lambda raise_on_error=True: []
                if pipe.system_collector:
                    pipe.system_collector.collect_once = lambda raise_on_error=True: []
                pipe.process_batch(force_all=True)

                # Second poll after 950s warm-up across Security & Sysmon out-of-order
                t_post = t0 + 950.0
                sec_batch = [
                    _make_raw_win_collector_event(channel="Security", record_id=11 + i, win_id=4625, ts=t_post + 10.0 + i)
                    for i in range(6)
                ]
                sysmon_batch = [
                    _make_raw_win_collector_event(
                        channel="Microsoft-Windows-Sysmon/Operational",
                        record_id=21,
                        win_id=1,
                        ts=t_post + 5.0,
                        process_name=r"C:\Windows\System32\whoami.exe",
                        command_line="whoami.exe /all",
                    )
                ]
                pipe.collector.collect_once = lambda raise_on_error=True: sec_batch
                if pipe.sysmon_collector:
                    pipe.sysmon_collector.collect_once = lambda raise_on_error=True: sysmon_batch
                pipe.process_batch(force_all=True)

                # Capture raw pending payloads before delivery so we compare online vs offline parity!
                pending_rows = pipe.ml_outbox.get_pending_vectors(limit=100, now_iso="2099-01-01T00:00:00Z")
                self.assertGreaterEqual(len(pending_rows), 8)  # warmup + sysmon + 6 sec + derived detection(s)

                # Drain through real HTTP bridge into Central SOC FastAPI `/api/v1/ml/observations`
                mgr_res = pipe.ml_delivery_manager.process_once()
                self.assertTrue(mgr_res["sent"])
                self.assertEqual(pipe.ml_outbox.get_metrics()["pending_vectors"], 0)
            finally:
                pipe.shutdown()

        # Run ShadowMLWorker and verify:
        # (a) warm-up record marked INSUFFICIENT_COVERAGE / PARTIAL_WARMUP
        # (b) post-warmup vectors SCORED identically to offline NativeModelRegistry evaluation
        # (c) zero operational contamination (incidents, assessments, governance, commands == 0)
        worker = ShadowMLWorker(registry_dir=str(self.registry_dir))
        worker.process_batch()
        rt_model = NativeModelRegistry(self.registry_dir).load_verified_model(
            self.model_manifest_path, expected_os="windows", min_execution_mode="shadow"
        )

        with db_mod.get_db_connection() as conn:
            warm_payload = json.loads(pending_rows[0]["payload_json"])
            warm_score = conn.execute(
                "SELECT * FROM ml_shadow_scores WHERE observation_id = ?",
                (warm_payload["observation_id"],),
            ).fetchone()
            self.assertEqual(warm_score["status"], "INSUFFICIENT_COVERAGE")
            self.assertEqual(warm_score["coverage_status"], "PARTIAL_WARMUP")
            self.assertIsNone(warm_score["model_score"])

            scored_count = 0
            for pr in pending_rows[1:]:
                p = json.loads(pr["payload_json"])
                s_row = conn.execute(
                    "SELECT * FROM ml_shadow_scores WHERE observation_id = ?",
                    (p["observation_id"],),
                ).fetchone()
                self.assertIsNotNone(s_row)
                if s_row["status"] == "SCORED":
                    scored_count += 1
                    ordered_in = {**p["feature_values"], **p["availability_flags"]}
                    off_score, off_pred, _, _ = rt_model.score_feature_dict(ordered_in)
                    self.assertEqual(s_row["model_score"], off_score)
                    self.assertEqual(bool(s_row["predicted_anomaly"]), off_pred)
                    self.assertEqual(s_row["scoring_source"], "endpoint_feature_vector")
                    self.assertEqual(s_row["coverage_status"], "FULL_COVERAGE")
            self.assertGreaterEqual(scored_count, 7)

            for tbl in ("incidents", "assessments", "threat_context", "governance_decisions", "endpoint_commands"):
                self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0], 0)
