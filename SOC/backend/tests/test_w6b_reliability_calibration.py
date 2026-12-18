import json
import math
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import app.database as database
import app.main as app_main
from app.adaptive_trust import (
    compute_detector_calibration,
    compute_detector_reliability,
    evaluate_incident_detector_reliability,
    extract_detector_identity_from_event_data,
    load_adaptive_trust_config,
    record_detector_feedback,
)
from app.canonical import compute_payload_hash
from app.epoch_governance import validate_correlation_evidence_contract
from app.governance import GovernancePolicyEngine


class TestW6BReliabilityUncertaintyCalibration(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w6b-operator-token"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w6b-admin-token"
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.op_headers = {"Authorization": "Bearer w6b-operator-token"}
        self.client = TestClient(app_main.app)
        self.t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)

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

    def _seed_incident(
        self,
        inc_id: str,
        ev_id: str,
        *,
        agent_id: str = "agent-w6b-1",
        source_event_id: str = "src-1",
        related_ids: list[str] | None = None,
        det_rev: str = "rev-w6b-1",
        confidence: float = 0.85,
        extra_ev: dict | None = None,
    ):
        now_iso = self.t0.isoformat()
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, 'Security', 1, 'ACTIVE', ?)
                ON CONFLICT(agent_id, channel) DO NOTHING
                """,
                (agent_id, now_iso),
            )
            conn.execute(
                """
                INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status)
                VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')
                """,
                (inc_id, now_iso, now_iso, now_iso, now_iso),
            )
            inner = {"detector_revision": det_rev}
            if related_ids is not None:
                inner["related_source_event_ids"] = related_ids
            ev_data = {
                "detection_event_id": ev_id,
                "source_event_id": source_event_id,
                "agent_id": agent_id,
                "hostname": f"HOST-{agent_id}",
                "os": "windows",
                "detection_type": "windows_bruteforce_rule",
                "detector_name": "win_bruteforce_rule",
                "confidence": confidence,
                "evidence": inner,
            }
            if extra_ev:
                ev_data.update(extra_ev)
            conn.execute(
                """
                INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch)
                VALUES (?, ?, 'ACTIVE_VERIFIED', ?, 'Security', 1)
                """,
                (ev_id, json.dumps(ev_data), agent_id),
            )
            conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                (inc_id, ev_id),
            )
            conn.commit()
            ident, err = extract_detector_identity_from_event_data(ev_data)
            self.assertIsNone(err)
            return ident["detector_key"]

    def test_cold_start_ess_and_uncertainty_analytical_bounds(self):
        dkey = self._seed_incident("inc-cs", "ev-cs")
        with database.get_db_connection() as conn:
            cold = compute_detector_reliability(conn, dkey, eval_dt=self.t0)
            self.assertEqual(cold["status"], "COLD_START")
            self.assertEqual(cold["effective_sample_size"], 0.0)
            self.assertAlmostEqual(cold["reliability_estimate"], 0.5, places=6)
            # Beta(5,5) variance = 25 / (100 * 11) = 0.02272727...
            self.assertAlmostEqual(cold["posterior_variance"], 25.0 / 1100.0, places=8)
            self.assertEqual(cold["uncertainty_status"], "PSEUDO_POSTERIOR_BETA_QUANTILES")
            ci = cold["credible_interval_95"]
            self.assertIsNotNone(ci)
            self.assertLess(ci[0], 0.5)
            self.assertGreater(ci[1], 0.5)
            self.assertAlmostEqual(ci[0] + ci[1], 1.0, places=5)

            # Unequal weights: w1=1.0 (age=0d), w2=0.5 (age=30d) -> ESS = (1.5)^2 / (1 + 0.25) = 1.8
            self._seed_incident("inc-ess-1", "ev-ess-1", source_event_id="src-ess-1")
            self._seed_incident("inc-ess-2", "ev-ess-2", source_event_id="src-ess-2")
            record_detector_feedback(
                conn,
                incident_id="inc-ess-1",
                detection_event_id="ev-ess-1",
                outcome="TRUE_POSITIVE",
                analyst_id="alice",
                authorized_principal="analyst:alice",
                justification="fresh",
                observed_at=self.t0.isoformat(),
                now_dt=self.t0,
            )
            record_detector_feedback(
                conn,
                incident_id="inc-ess-2",
                detection_event_id="ev-ess-2",
                outcome="FALSE_POSITIVE",
                analyst_id="bob",
                authorized_principal="analyst:bob",
                justification="30d old",
                observed_at=(self.t0 - timedelta(days=30)).isoformat(),
                now_dt=self.t0,
            )
            est = compute_detector_reliability(conn, dkey, eval_dt=self.t0)
            self.assertEqual(est["independent_evidence_count"], 2)
            self.assertAlmostEqual(est["total_decayed_feedback_mass"], 1.5, places=6)
            self.assertAlmostEqual(est["effective_sample_size"], 1.8, places=6)

    def test_overlap_dedup_conflicts_cross_agent_and_asof_chains(self):
        # 1. Two incidents sharing source_event_id on same agent -> collapsed to 1
        dkey = self._seed_incident("inc-ov-1", "ev-ov-1", source_event_id="src-shared")
        self._seed_incident("inc-ov-2", "ev-ov-2", source_event_id="src-shared")
        # 2. Transitive overlap via related_source_event_ids
        self._seed_incident(
            "inc-ov-3", "ev-ov-3", source_event_id="src-trans-a", related_ids=["src-shared", "src-trans-b"]
        )
        # 3. Same source_event_id on a DIFFERENT agent -> independent (2nd trial)
        self._seed_incident("inc-ag2", "ev-ag2", agent_id="agent-w6b-2", source_event_id="src-shared")
        # 4. Conflicting TP vs FP in overlapping incidents -> excluded
        self._seed_incident("inc-conf-1", "ev-conf-1", source_event_id="src-conf")
        self._seed_incident("inc-conf-2", "ev-conf-2", source_event_id="src-conf")

        t1 = self.t0 + timedelta(minutes=5)
        t2 = self.t0 + timedelta(minutes=10)
        with database.get_db_connection() as conn:
            f1 = record_detector_feedback(
                conn, incident_id="inc-ov-1", detection_event_id="ev-ov-1", outcome="TRUE_POSITIVE",
                analyst_id="a1", authorized_principal="analyst:a1", justification="tp", now_dt=self.t0,
            )
            record_detector_feedback(
                conn, incident_id="inc-ov-2", detection_event_id="ev-ov-2", outcome="TRUE_POSITIVE",
                analyst_id="a1", authorized_principal="analyst:a1", justification="tp dup", now_dt=self.t0,
            )
            record_detector_feedback(
                conn, incident_id="inc-ov-3", detection_event_id="ev-ov-3", outcome="TRUE_POSITIVE",
                analyst_id="a1", authorized_principal="analyst:a1", justification="tp trans", now_dt=self.t0,
            )
            record_detector_feedback(
                conn, incident_id="inc-ag2", detection_event_id="ev-ag2", outcome="TRUE_POSITIVE",
                analyst_id="a2", authorized_principal="analyst:a2", justification="tp ag2", now_dt=self.t0,
            )
            record_detector_feedback(
                conn, incident_id="inc-conf-1", detection_event_id="ev-conf-1", outcome="TRUE_POSITIVE",
                analyst_id="a1", authorized_principal="analyst:a1", justification="tp", now_dt=self.t0,
            )
            record_detector_feedback(
                conn, incident_id="inc-conf-2", detection_event_id="ev-conf-2", outcome="FALSE_POSITIVE",
                analyst_id="a2", authorized_principal="analyst:a2", justification="fp", now_dt=self.t0,
            )

            # Correct f1 at t1 -> FALSE_POSITIVE, then revoke at t2
            f1_corr = record_detector_feedback(
                conn, incident_id="inc-ov-1", detection_event_id="ev-ov-1", outcome="FALSE_POSITIVE",
                analyst_id="a1", authorized_principal="analyst:a1", justification="corrected",
                supersedes_feedback_id=f1["feedback_id"], now_dt=t1,
            )
            # Conflicting supersession branch (superseding already-superseded f1) must fail
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-ov-1", detection_event_id="ev-ov-1", outcome="TRUE_POSITIVE",
                    analyst_id="a1", authorized_principal="analyst:a1", justification="branch",
                    supersedes_feedback_id=f1["feedback_id"], now_dt=t2,
                )

            # As-of t0: inc-ov-1..3 unanimous TP (1 group, 2 excluded), inc-ag2 TP (1), conf group excluded (1)
            est_t0 = compute_detector_reliability(conn, dkey, eval_dt=self.t0)
            self.assertEqual(est_t0["raw_tp_count"], 2)
            self.assertEqual(est_t0["raw_fp_count"], 0)
            self.assertEqual(est_t0["overlap_excluded_count"], 2)
            self.assertEqual(est_t0["conflicting_overlap_count"], 1)

            # As-of t1: inc-ov-1 corrected to FP while inc-ov-2/3 still TP -> now conflicting overlap!
            est_t1 = compute_detector_reliability(conn, dkey, eval_dt=t1)
            self.assertEqual(est_t1["raw_tp_count"], 1)  # only inc-ag2
            self.assertEqual(est_t1["conflicting_overlap_count"], 2)

            # Revoke f1_corr at t2 -> cannot be reactivated
            record_detector_feedback(
                conn, incident_id="inc-ov-1", detection_event_id="ev-ov-1", outcome="REVOKED",
                analyst_id="a1", authorized_principal="analyst:a1", justification="revoked",
                supersedes_feedback_id=f1_corr["feedback_id"], now_dt=t2,
            )
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-ov-1", detection_event_id="ev-ov-1", outcome="TRUE_POSITIVE",
                    analyst_id="a1", authorized_principal="analyst:a1", justification="reactivate",
                    supersedes_feedback_id=f1_corr["feedback_id"], now_dt=t2,
                )

    def test_w6a_followup_contradictory_provenance_and_dns_duplicates(self):
        # Contradictory telemetry_origin & persisted DEMONSTRATION under runtime TEST
        self._seed_incident(
            "inc-contra", "ev-contra",
            extra_ev={"telemetry_origin": "genuine_windows", "evidence": {"detector_revision": "rev-1", "telemetry_origin": "simulated_test_fixture"}},
        )
        self._seed_incident(
            "inc-persisted-demo", "ev-persisted-demo",
            extra_ev={"execution_mode": "DEMONSTRATION"},
        )
        for inc_id, ev_id in (("inc-contra", "ev-contra"), ("inc-persisted-demo", "ev-persisted-demo")):
            r = self.client.post(
                "/api/v1/governance/detector-feedback",
                headers=self.op_headers,
                json={
                    "incident_id": inc_id,
                    "detection_event_id": ev_id,
                    "outcome": "TRUE_POSITIVE",
                    "analyst_id": "alice",
                    "justification": "must fail",
                },
            )
            self.assertEqual(r.status_code, 422, msg=r.text)

        # DNS duplicate & contradictory distinct_queries rejected
        rel_ids = ["s1", "s2", "s3", "s4", "s5"]
        corr_id = compute_payload_hash(
            {
                "anchor_event_id": "s1",
                "correlation_schema_version": "w5_correlation_v1",
                "detector_name": "windows_dns_failure_burst_rule",
                "entity_key": "dns_fail|a|h|g",
                "related_source_event_ids": sorted(rel_ids),
                "window_end_utc": "2026-12-17T12:02:00Z",
                "window_start_utc": "2026-12-17T12:00:00Z",
            }
        )
        payload = {
            "detection_type": "windows_dns_failure_burst",
            "detector_name": "windows_dns_failure_burst_rule",
            "agent_id": "a",
            "source_event_id": "s1",
            "evidence": {
                "correlation_schema_version": "w5_correlation_v1",
                "correlation_id": corr_id,
                "detector_revision": "rev-dns",
                "anchor_event_id": "s1",
                "related_source_event_ids": rel_ids,
                "supporting_observation_count": 5,
                "distinct_entity_count": 5,
                "correlation_entity": "dns_fail|a|h|g",
                "window_start_utc": "2026-12-17T12:00:00Z",
                "window_end_utc": "2026-12-17T12:02:00Z",
                "channel_epochs": {"Microsoft-Windows-Sysmon/Operational": 1},
                "coverage_status": "COMPLETE_WINDOW",
                "distinct_queries": ["a.bad", "a.bad", "b.bad", "c.bad", "d.bad"],
            },
        }
        err_dup = validate_correlation_evidence_contract(
            payload, resolved_channel="Microsoft-Windows-Sysmon/Operational", resolved_epoch=1
        )
        self.assertIsNotNone(err_dup)
        self.assertIn("unique", err_dup)

    def test_calibration_brier_ece_unavailable_and_advisory_unchanged(self):
        dkey = self._seed_incident("inc-cal-empty", "ev-cal-empty")
        with database.get_db_connection() as conn:
            # 0 operational feedback -> CALIBRATION_UNAVAILABLE
            cal0 = compute_detector_calibration(conn, dkey, eval_dt=self.t0)
            self.assertEqual(cal0["calibration_status"], "CALIBRATION_UNAVAILABLE")
            self.assertIsNone(cal0["brier_score"])
            self.assertIsNone(cal0["expected_calibration_error"])

            # 20 analytical samples: 10 at conf=0.80 (8 TP, 2 FP) + 10 at conf=0.40 (4 TP, 6 FP)
            # Perfect bin calibration -> ECE = 0.0; Brier = (10*(0.8*0.04 + 0.2*0.64) + 10*(0.4*0.36 + 0.6*0.16)) / 20 = 0.20
            for i in range(20):
                inc_id = f"inc-cal-{i}"
                ev_id = f"ev-cal-{i}"
                conf = 0.80 if i < 10 else 0.40
                if i < 10:
                    outcome = "TRUE_POSITIVE" if i < 8 else "FALSE_POSITIVE"
                else:
                    outcome = "TRUE_POSITIVE" if (i - 10) < 4 else "FALSE_POSITIVE"
                self._seed_incident(inc_id, ev_id, source_event_id=f"src-cal-{i}", confidence=conf)
                record_detector_feedback(
                    conn,
                    incident_id=inc_id,
                    detection_event_id=ev_id,
                    outcome=outcome,
                    analyst_id="cal_analyst",
                    authorized_principal="analyst:cal",
                    justification="calibration test",
                    now_dt=self.t0,
                )

            cal_ready = compute_detector_calibration(conn, dkey, eval_dt=self.t0, min_samples=20)
            self.assertEqual(cal_ready["calibration_status"], "CALIBRATION_DIAGNOSTIC_READY")
            self.assertEqual(cal_ready["sample_count"], 20)
            self.assertAlmostEqual(cal_ready["expected_calibration_error"], 0.0, places=8)
            self.assertAlmostEqual(cal_ready["brier_score"], 0.20, places=8)

            # Insufficient samples gate
            cal_insuff = compute_detector_calibration(conn, dkey, eval_dt=self.t0, min_samples=25)
            self.assertEqual(cal_insuff["calibration_status"], "INSUFFICIENT_VERIFIED_FEEDBACK")
            self.assertIsNone(cal_insuff["brier_score"])

            # API compatibility with include_calibration=true
            r_api = self.client.get(
                f"/api/v1/governance/detector-reliability?detector_key={dkey}&include_calibration=true",
                headers=self.op_headers,
            )
            self.assertEqual(r_api.status_code, 200)
            det_obj = r_api.json()["detectors"][0]
            self.assertIn("effective_sample_size", det_obj)
            self.assertIn("calibration", det_obj)
            self.assertEqual(det_obj["calibration"]["calibration_status"], "CALIBRATION_DIAGNOSTIC_READY")

            # Advisory governance remains unchanged even if reliability is low
            cfg = load_adaptive_trust_config()
            self.assertEqual(cfg["governance_mode"], "advisory")
            rel_snap = evaluate_incident_detector_reliability(conn, "inc-cal-0", eval_dt=self.t0, config=cfg)
            rel_snap["min_qualified_reliability"] = 0.10
            gov_cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "governance_config.json")
            with open(gov_cfg_path, "r", encoding="utf-8") as gf:
                gov_cfg = json.load(gf)
            gov = GovernancePolicyEngine(gov_cfg)
            dec = gov.evaluate(
                {
                    "status": "COMPLETED",
                    "recommendations": [{"type": "NO_ACTION", "supporting_claims": ["c1"]}],
                    "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
                    "uncertainty": {"overall_confidence": 0.99},
                    "_server_confidence_calibration": {"is_calibrated": True, "calibrator_version": "srv-v1"},
                },
                {
                    "status": "COMPLETED",
                    "trust_score": 0.95,
                    "risk_score": 0.10,
                    "input_snapshot": {"confidence_coverage": 1.0, "confidence_coverage_complete": True},
                },
                "LOW",
                adaptive_reliability=rel_snap,
            )
            self.assertEqual(dec.decision, "AUTO_APPROVE")


if __name__ == "__main__":
    unittest.main()
