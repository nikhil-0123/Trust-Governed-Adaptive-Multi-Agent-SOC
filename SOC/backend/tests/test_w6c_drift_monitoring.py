import builtins
import json
import math
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import app.database as database
import app.main as app_main
from app.adaptive_trust import _compute_beta_uncertainty
from app.ml_shadow import _ensure_repo_ml_on_path, compute_soc_drift_summary, register_drift_baseline

_ensure_repo_ml_on_path()
from ml.native_ml.features import DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION, WINDOWS_NATIVE_SCHEMA_VERSION
from ml.native_ml.registry import (
    build_drift_reference_baseline,
    compute_feature_distribution_drift,
    validate_drift_baseline_manifest,
)


class TestW6CDriftMonitoring(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w6c-operator-token"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w6c-admin-token"
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.op_headers = {"Authorization": "Bearer w6c-operator-token"}
        self.client = TestClient(app_main.app)
        self.t0 = datetime(2026, 12, 17, 14, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        os.close(self.fd)
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def _build_ref_baseline(self, *, ext_rev: str = DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION, n_ref: int = 40):
        ref_vecs = []
        for i in range(n_ref):
            ref_vecs.append(
                {
                    "features": {
                        "win_fail_5m": float(i % 5),
                        "win_const_feat": 1.0,
                        "win_dns_max_entropy": 2.5 + (i % 4) * 0.2,
                    },
                    "availability_flags": {
                        "win_fail_5m_available": True,
                        "win_const_feat_available": True,
                        "win_dns_max_entropy_available": True,
                    },
                }
            )
        return build_drift_reference_baseline(
            baseline_id="base-win-w6c-1",
            os_name="windows",
            feature_schema=WINDOWS_NATIVE_SCHEMA_VERSION,
            extractor_revision=ext_rev,
            dataset_hash="sha256-ref-dataset",
            reference_vectors=ref_vecs,
            reference_start_utc=(self.t0 - timedelta(hours=48)).isoformat(),
            reference_end_utc=(self.t0 - timedelta(hours=24)).isoformat(),
            feature_families=["auth", "sysmon_dns"],
            telemetry_provenance="OPERATIONAL_VERIFIED",
            baseline_kind="feature_reference",
        )

    def _insert_vector(
        self,
        obs_id: str,
        *,
        agent_id: str = "agent-w6c-1",
        obs_dt: datetime | None = None,
        fail_5m: float | None = 1.0,
        const_v: float = 1.0,
        dns_ent: float | None = 2.7,
        avail_override: dict | None = None,
        reasons: dict | None = None,
        ext_rev: str = DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
        telemetry_origin: str = "genuine_windows",
        exec_mode: str = "PRODUCTION",
        family: str = "auth",
    ):
        dt = obs_dt or (self.t0 - timedelta(minutes=10))
        feats = {"win_fail_5m": fail_5m, "win_const_feat": const_v, "win_dns_max_entropy": dns_ent}
        avail = {
            "win_fail_5m_available": fail_5m is not None,
            "win_const_feat_available": True,
            "win_dns_max_entropy_available": dns_ent is not None,
        }
        if avail_override:
            avail.update(avail_override)
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO ml_feature_vectors (
                    observation_id, agent_id, source_event_id, detection_event_id,
                    observation_kind, feature_schema_version, extractor_revision,
                    channel, channel_epoch, observed_at_utc, observed_epoch,
                    event_family, can_predict, rule_triggered, rule_detection_types_json,
                    feature_vector_json, availability_flags_json, unavailable_reasons_json,
                    telemetry_origin_assertion, execution_mode_assertion, payload_hash,
                    batch_id, shadow_status, created_at, updated_at
                ) VALUES (?, ?, ?, NULL, 'routine_source', ?, ?, 'Security', 1, ?, ?, ?, 1, 0, '[]', ?, ?, ?, ?, ?, 'h', 'b1', 'SCORED', ?, ?)
                """,
                (
                    obs_id,
                    agent_id,
                    f"src-{obs_id}",
                    WINDOWS_NATIVE_SCHEMA_VERSION,
                    ext_rev,
                    dt.isoformat(),
                    dt.timestamp(),
                    family,
                    json.dumps(feats),
                    json.dumps(avail),
                    json.dumps(reasons or {}),
                    telemetry_origin,
                    exec_mode,
                    dt.isoformat(),
                    dt.isoformat(),
                ),
            )
            conn.commit()

    def test_baseline_unavailable_incompatible_and_compatible_no_drift(self):
        with database.get_db_connection() as conn:
            # 1. No baseline -> BASELINE_UNAVAILABLE
            s0 = compute_soc_drift_summary(conn, os_name="windows", eval_dt=self.t0)
            self.assertEqual(s0["baseline_status"], "BASELINE_UNAVAILABLE")
            self.assertEqual(s0["overall_drift_status"], "BASELINE_UNAVAILABLE")
            self.assertEqual(s0["concept_drift"]["status"], "CONCEPT_DRIFT_UNAVAILABLE")
            self.assertEqual(s0["model_score_drift"]["status"], "MODEL_SCORE_DRIFT_UNAVAILABLE")
            self.assertEqual(s0["detector_alert_rates"]["local_rate_status"], "LOCAL_RATE_UNAVAILABLE")

            # 2. Incompatible extractor revision -> BASELINE_INCOMPATIBLE
            bad_base = self._build_ref_baseline(ext_rev="old-pre-w5-rev")
            register_drift_baseline(conn, bad_base)
            s_bad = compute_soc_drift_summary(conn, os_name="windows", eval_dt=self.t0)
            self.assertEqual(s_bad["baseline_status"], "BASELINE_INCOMPATIBLE")

            # 3. Compatible baseline + matching current distribution -> NO_DRIFT_DETECTED
            good_base = self._build_ref_baseline()
            register_drift_baseline(conn, good_base)
            for i in range(35):
                self._insert_vector(
                    f"obs-ok-{i}",
                    fail_5m=float(i % 5),
                    const_v=1.0,
                    dns_ent=2.5 + (i % 4) * 0.2,
                )
            # Also insert synthetic, demo, and incompatible-rev vectors -> must be excluded!
            self._insert_vector("obs-syn", telemetry_origin="simulated_test_fixture", fail_5m=999.0)
            self._insert_vector("obs-demo", exec_mode="DEMONSTRATION", fail_5m=999.0)
            self._insert_vector("obs-oldrev", ext_rev="old-rev", fail_5m=999.0)

            s_ok = compute_soc_drift_summary(conn, os_name="windows", eval_dt=self.t0, min_samples=30)
            self.assertEqual(s_ok["baseline_status"], "COMPATIBLE")
            self.assertEqual(s_ok["overall_drift_status"], "NO_DRIFT_DETECTED")
            self.assertEqual(s_ok["sample_counts"]["eligible_vectors"], 35)
            self.assertEqual(s_ok["eligibility_exclusions"]["synthetic_excluded"], 1)
            self.assertEqual(s_ok["eligibility_exclusions"]["demonstration_excluded"], 1)
            self.assertEqual(s_ok["eligibility_exclusions"]["incompatible_extractor_excluded"], 1)
            self.assertFalse(s_ok["review_deduplication"]["is_duplicate_window_evaluation"])

            # 4. Repeated evaluation of identical window deduplicates review notification
            s_dup = compute_soc_drift_summary(conn, os_name="windows", eval_dt=self.t0, min_samples=30)
            self.assertTrue(s_dup["review_deduplication"]["is_duplicate_window_evaluation"])
            self.assertEqual(s_dup["review_deduplication"]["evaluation_count"], 2)

    def test_distribution_shift_constant_nonfinite_missingness_and_coverage(self):
        base = self._build_ref_baseline()
        # Non-finite input & constant-feature shift check directly on helper
        dist = compute_feature_distribution_drift(
            base["feature_stats"],
            {
                "win_fail_5m": [50.0, 60.0, 70.0, float("nan"), float("inf")] * 8,
                "win_const_feat": [2.0] * 32,
                "win_dns_max_entropy": [2.7] * 32,
            },
        )
        self.assertEqual(dist["status"], "REVIEW_REQUIRED")
        self.assertEqual(dist["non_finite_rejected"], 16)
        self.assertIn("win_fail_5m", dist["drifted_features"])
        self.assertIn("win_const_feat", dist["drifted_features"])

        with database.get_db_connection() as conn:
            register_drift_baseline(conn, base)
            for i in range(30):
                self._insert_vector(
                    f"obs-miss-{i}",
                    agent_id="agent-cov",
                    fail_5m=None,
                    avail_override={"win_fail_5m_available": False},
                    reasons={"win_fail_5m": "MISSING_IP_OR_TARGET_ACCOUNT"},
                )
            # Transport gap + unhealthy channel -> COVERAGE_DEGRADED / REVIEW_REQUIRED
            conn.execute(
                """
                INSERT INTO ml_transport_gaps (gap_id, agent_id, channel, gap_kind, dropped_count, reason, reported_at_utc)
                VALUES ('gap-1', 'agent-cov', 'Security', 'source_gap', 5, '1102', ?)
                """,
                ((self.t0 - timedelta(minutes=5)).isoformat(),),
            )
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES ('agent-cov', 'Security', 1, 'FROZEN_GAP', ?)
                """,
                (self.t0.isoformat(),),
            )
            conn.commit()

            s_cov = compute_soc_drift_summary(
                conn, os_name="windows", agent_id="agent-cov", eval_dt=self.t0, min_samples=30
            )
            self.assertEqual(s_cov["missingness_and_coverage"]["status"], "COVERAGE_DEGRADED")
            self.assertEqual(s_cov["missingness_and_coverage"]["unexpected_missing_count"], 30)
            self.assertEqual(s_cov["missingness_and_coverage"]["transport_gap_count"], 1)
            self.assertEqual(len(s_cov["missingness_and_coverage"]["unhealthy_channels"]), 1)

    def test_alert_rates_api_compatibility_and_scipy_fallback(self):
        with database.get_db_connection() as conn:
            for i in range(10):
                self._insert_vector(f"obs-ar-{i}", agent_id="agent-ar")
            ev_payload = {
                "detection_event_id": "det-ar-1",
                "agent_id": "agent-ar",
                "os": "windows",
                "detection_type": "windows_bruteforce_rule",
                "timestamp": (self.t0 - timedelta(minutes=5)).isoformat(),
            }
            conn.execute(
                """
                INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch)
                VALUES ('det-ar-1', ?, 'ACTIVE_VERIFIED', 'agent-ar', 'Security', 1)
                """,
                (json.dumps(ev_payload),),
            )
            conn.commit()
            s_ar = compute_soc_drift_summary(conn, os_name="windows", agent_id="agent-ar", eval_dt=self.t0)
            bf = s_ar["detector_alert_rates"]["forwarded_by_detector"]["windows_bruteforce_rule"]
            self.assertEqual(bf["forwarded_count"], 1)
            self.assertAlmostEqual(bf["forwarded_rate_per_1k_obs"], 100.0, places=4)

        r_api = self.client.get("/api/v1/ml/drift-summary?os_name=windows&window_hours=12", headers=self.op_headers)
        self.assertEqual(r_api.status_code, 200, msg=r_api.text)
        body = r_api.json()
        self.assertIn("overall_drift_status", body)
        self.assertIn("concept_drift", body)
        self.assertTrue(body["advisory_only"])
        self.assertFalse(body["auto_retraining_allowed"])

        # Focused W6-B compatibility check: if scipy is absent, uncertainty degrades safely without fabrication
        orig_import = builtins.__import__
        orig_scipy = sys.modules.pop("scipy.stats", None)

        def _block_scipy(name, *args, **kwargs):
            if name == "scipy.stats" or name.startswith("scipy"):
                raise ImportError("simulated missing scipy")
            return orig_import(name, *args, **kwargs)

        builtins.__import__ = _block_scipy
        try:
            unc = _compute_beta_uncertainty(5.0, 5.0)
            self.assertIsNone(unc["credible_interval_95"])
            self.assertEqual(unc["uncertainty_status"], "UNAVAILABLE_SCIPY_MISSING")
            self.assertAlmostEqual(unc["posterior_variance"], 25.0 / 1100.0, places=8)
        finally:
            builtins.__import__ = orig_import
            if orig_scipy is not None:
                sys.modules["scipy.stats"] = orig_scipy


if __name__ == "__main__":
    unittest.main()
