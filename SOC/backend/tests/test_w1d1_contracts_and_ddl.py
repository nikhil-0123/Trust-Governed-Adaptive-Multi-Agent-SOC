"""
Targeted Slice W1-D.1 tests for isolated central ML vector storage DDL,
non-collapsing multi-detection identity storage, and strict transport contract validation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

from pydantic import ValidationError

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import app.database as db_mod
from app.models import MLVectorBatchRequestV1
from ml.native_ml.features import WindowsNativeFeatureExtractor


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _vector_to_wire_obs(vec, *, rule_triggered: bool = False):
    payload_core = {
        "availability_flags": vec.availability_flags,
        "can_predict": vec.can_predict,
        "channel": vec.channel,
        "channel_epoch": vec.channel_epoch,
        "detection_event_id": vec.detection_event_id,
        "event_family": vec.event_family,
        "feature_extractor_revision": vec.extractor_revision,
        "feature_schema_version": vec.feature_schema_version,
        "feature_values": vec.feature_values,
        "observation_id": vec.observation_id,
        "observation_kind": vec.observation_kind,
        "observed_at_utc": vec.observed_at_utc,
        "observed_epoch": vec.observed_epoch,
        "rule_triggered": rule_triggered,
        "source_event_id": vec.source_event_id,
        "unavailable_reasons": vec.unavailable_reasons,
    }
    p_hash = hashlib.sha256(
        json.dumps(payload_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        **payload_core,
        "rule_detection_types": ["windows_bruteforce_rule"] if rule_triggered else [],
        "payload_hash": p_hash,
    }


class TestW1D1CentralStorageAndContracts(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = db_mod.DB_PATH
        self._tmp = tempfile.TemporaryDirectory()
        db_mod.DB_PATH = str(Path(self._tmp.name) / "w1d1_soc.db")
        db_mod.init_db()

    def tearDown(self):
        db_mod.DB_PATH = self._orig_db_path
        self._tmp.cleanup()

    def test_database_ddl_creates_isolated_tables_and_preserves_distinct_observations(self):
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_100_000.0
        base_ev = {
            "event_id": "src-001",
            "source_event_id": "src-001",
            "timestamp": _iso(t0),
            "agent_id": "agt-01",
            "hostname": "WIN-01",
            "os": "Windows",
            "event_type": "windows_security_event",
            "source_ip": "198.51.100.10",
            "username": "alice",
            "severity": "low",
            "detection_type": None,
            "confidence": None,
            "evidence": {"windows_event_id": 4625, "record_id": 1, "log_name": "Security", "logon_type": 3, "channel_epoch": 1},
        }
        v_routine = ext.process_event(base_ev)
        v_det1 = ext.process_event({**base_ev, "detection_event_id": "det-1", "detection_type": "windows_bruteforce_rule"})
        v_det2 = ext.process_event({**base_ev, "detection_event_id": "det-2", "detection_type": "windows_auth_anomaly"})

        with db_mod.get_db_connection() as conn:
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            for req_tbl in (
                "ml_feature_vectors",
                "ml_vector_dedup_ledger",
                "ml_vector_conflicts",
                "ml_transport_gaps",
                "ml_shadow_scores",
            ):
                self.assertIn(req_tbl, tables)

            for idx, vec in enumerate((v_routine, v_det1, v_det2)):
                conn.execute(
                    """
                    INSERT INTO ml_feature_vectors (
                        observation_id, agent_id, source_event_id, detection_event_id,
                        observation_kind, feature_schema_version, extractor_revision,
                        channel, channel_epoch, observed_at_utc, observed_epoch, event_family,
                        can_predict, rule_triggered, rule_detection_types_json,
                        feature_vector_json, availability_flags_json, unavailable_reasons_json,
                        telemetry_origin_assertion, execution_mode_assertion, payload_hash,
                        batch_id, shadow_status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '{}', '{}', '{}',
                              'authorized_controlled_test', 'TEST', ?, 'b1', 'PENDING', ?, ?)
                    """,
                    (
                        vec.observation_id,
                        vec.agent_id,
                        vec.source_event_id,
                        vec.detection_event_id,
                        vec.observation_kind,
                        vec.feature_schema_version,
                        vec.extractor_revision,
                        vec.channel,
                        vec.channel_epoch,
                        vec.observed_at_utc,
                        vec.observed_epoch,
                        vec.event_family,
                        1 if vec.can_predict else 0,
                        1 if vec.detection_event_id else 0,
                        f"{idx:064x}",
                        _iso(t0),
                        _iso(t0),
                    ),
                )
            conn.commit()
            cnt = conn.execute(
                "SELECT COUNT(*) FROM ml_feature_vectors WHERE source_event_id='src-001'"
            ).fetchone()[0]
            self.assertEqual(cnt, 3)

            # Transactional unique index enforces (observation_id, model_id, model_version, model_revision)
            conn.execute(
                """
                INSERT INTO ml_shadow_scores (
                    shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                    feature_schema_version, model_id, model_version, model_type,
                    model_score, predicted_anomaly, threshold_id, threshold_value,
                    qualification_state, lifecycle_state, scoring_latency_ms,
                    missing_feature_count, missing_features_json, feature_contributions_json,
                    rule_triggered, status, error_detail, created_at,
                    observation_id, model_revision, extractor_revision, scoring_source, coverage_status
                ) VALUES (
                    'sh1', 'obs:src-001', 'src-001', 'agt-01', 'WIN-01', 'windows',
                    'windows_native_features_v1', 'm1', '1.0.0', 'isolation_forest',
                    0.1, 0, 't1', 0.5, 'QUALIFIED', 'SHADOW', 1.0,
                    0, '[]', '{}', 0, 'SCORED', NULL, ?,
                    ?, 'rev-a', ?, 'vector_transport', 'FULL_COVERAGE'
                )
                """,
                (_iso(t0), v_routine.observation_id, v_routine.extractor_revision),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO ml_shadow_scores (
                        shadow_id, detection_event_id, source_event_id, agent_id, hostname, os,
                        feature_schema_version, model_id, model_version, model_type,
                        model_score, predicted_anomaly, threshold_id, threshold_value,
                        qualification_state, lifecycle_state, scoring_latency_ms,
                        missing_feature_count, missing_features_json, feature_contributions_json,
                        rule_triggered, status, error_detail, created_at,
                        observation_id, model_revision, extractor_revision, scoring_source, coverage_status
                    ) VALUES (
                        'sh2', 'other-key', 'src-001', 'agt-01', 'WIN-01', 'windows',
                        'windows_native_features_v1', 'm1', '1.0.0', 'isolation_forest',
                        0.2, 0, 't1', 0.5, 'QUALIFIED', 'SHADOW', 1.0,
                        0, '[]', '{}', 0, 'SCORED', NULL, ?,
                        ?, 'rev-a', ?, 'vector_transport', 'FULL_COVERAGE'
                    )
                    """,
                    (_iso(t0), v_routine.observation_id, v_routine.extractor_revision),
                )

    def test_strict_batch_and_vector_contract_validation(self):
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_100_000.0
        vec = ext.process_event(
            {
                "event_id": "src-v-1",
                "source_event_id": "src-v-1",
                "timestamp": _iso(t0),
                "agent_id": "agt-win-01",
                "hostname": "WIN-01",
                "os": "Windows",
                "event_type": "windows_security_event",
                "source_ip": "198.51.100.10",
                "username": "alice",
                "severity": "low",
                "detection_type": None,
                "confidence": None,
                "evidence": {"windows_event_id": 4625, "record_id": 1, "log_name": "Security", "logon_type": 3, "channel_epoch": 1},
            }
        )
        wire_obs = _vector_to_wire_obs(vec)
        valid_batch = {
            "contract_version": "tgam_ml_vector_batch_v1",
            "batch_id": "batch-001",
            "agent_id": "agt-win-01",
            "telemetry_origin": "authorized_controlled_test",
            "execution_mode": "TEST",
            "sent_at_utc": _iso(t0 + 1.0),
            "observations": [wire_obs],
            "gap_events": [],
        }
        parsed = MLVectorBatchRequestV1(**valid_batch)
        self.assertEqual(len(parsed.observations), 1)

        # Gap-only synchronization accepted cleanly
        gap_only = MLVectorBatchRequestV1(
            contract_version="tgam_ml_vector_batch_v1",
            batch_id="batch-gap-only",
            agent_id="agt-win-01",
            telemetry_origin="authorized_controlled_test",
            execution_mode="TEST",
            sent_at_utc=_iso(t0 + 2.0),
            observations=[],
            gap_events=[
                {
                    "gap_id": "gap-1",
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "gap_kind": "ml_transport_queue_eviction",
                    "gap_start_utc": _iso(t0),
                    "gap_end_utc": _iso(t0 + 1.0),
                    "dropped_count": 12,
                    "reason": "ml_outbox_capacity_eviction",
                }
            ],
        )
        self.assertEqual(len(gap_only.gap_events), 1)

        # Reject empty batch, raw sensitive extra field, forged observation_id, and family mismatch
        with self.assertRaises(ValidationError):
            MLVectorBatchRequestV1(**{**valid_batch, "observations": [], "gap_events": []})

        with self.assertRaises(ValidationError):
            MLVectorBatchRequestV1(
                **{**valid_batch, "observations": [{**wire_obs, "command_line": "secret"}]}
            )

        with self.assertRaises(ValidationError):
            MLVectorBatchRequestV1(
                **{**valid_batch, "observations": [{**wire_obs, "observation_id": "f" * 64}]}
            )

        bad_family_vals = dict(wire_obs["feature_values"])
        bad_family_vals["event_family_code"] = 4.0
        with self.assertRaises(ValidationError):
            MLVectorBatchRequestV1(
                **{**valid_batch, "observations": [{**wire_obs, "feature_values": bad_family_vals}]}
            )
