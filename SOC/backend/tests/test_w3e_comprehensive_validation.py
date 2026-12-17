import copy
import json
import math
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import app.database as database
from app.adaptive_trust import (
    compute_detector_reliability,
    extract_detector_identity_from_event_data,
    load_adaptive_trust_config,
    record_detector_feedback,
)
from app.governance import GovernancePolicyEngine
from scripts.eval_w3_calibration import compute_risk_v2, compute_trust_score


class TestW3EComprehensiveValidation(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()
        self.t0 = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)
        self.cfg = load_adaptive_trust_config()

    def tearDown(self):
        os.close(self.fd)
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def test_w3e_beta_prior_analytical_consistency(self):
        lam = math.log(2.0) / (30.0 * 86400.0)
        expected_mass = sum(math.exp(-lam * ((12 - d) * 86400.0)) for d in range(12))
        with database.get_db_connection() as conn:
            conn.execute("INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('a1', 'Security', 1, 'ACTIVE', ?)", (self.t0.isoformat(),))
            dkey = None
            for day in range(12):
                inc, ev = f"inc-an-{day}", f"ev-an-{day}"
                ts = (self.t0 + timedelta(days=day)).isoformat()
                ev_data = {"detection_event_id": ev, "agent_id": "a1", "hostname": "H1", "os": "windows", "detection_type": "windows_bruteforce_rule", "detector_name": "det_an", "evidence": {"detector_revision": "rev_an"}}
                if dkey is None:
                    dkey = extract_detector_identity_from_event_data(ev_data)[0]["detector_key"]
                conn.execute("INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')", (inc, ts, ts, ts, ts))
                conn.execute("INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES (?, ?, 'ACTIVE_VERIFIED', 'a1', 'Security', 1)", (ev, json.dumps(ev_data)))
                conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')", (inc, ev))
                conn.commit()
                record_detector_feedback(conn, incident_id=inc, detection_event_id=ev, outcome="TRUE_POSITIVE", analyst_id="a1", authorized_principal="op", justification="tp", observed_at=ts, now_dt=self.t0 + timedelta(days=day), config=self.cfg)

            eval_dt = self.t0 + timedelta(days=12)
            for a0, b0 in ((1.0, 1.0), (2.0, 2.0), (5.0, 5.0)):
                c = copy.deepcopy(self.cfg)
                c["prior_alpha"], c["prior_beta"] = a0, b0
                est = compute_detector_reliability(conn, dkey, eval_dt=eval_dt, config=c)
                expected_h = (a0 + expected_mass) / (a0 + b0 + expected_mass)
                self.assertAlmostEqual(est["total_decayed_feedback_mass"], expected_mass, places=7)
                self.assertAlmostEqual(est["reliability_estimate"], expected_h, places=7)

    def test_w3e_historical_as_of_integrity_delayed_and_future_correction_revocation(self):
        with database.get_db_connection() as conn:
            conn.execute("INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('a1', 'Security', 1, 'ACTIVE', ?)", (self.t0.isoformat(),))
            ev_data = {"detection_event_id": "ev-h1", "agent_id": "a1", "hostname": "H1", "os": "windows", "detection_type": "windows_bruteforce_rule", "detector_name": "det_h", "evidence": {"detector_revision": "rev_h"}}
            dkey = extract_detector_identity_from_event_data(ev_data)[0]["detector_key"]
            conn.execute("INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) VALUES ('inc-h1', ?, ?, ?, ?, 'HIGH', 'OPEN')", (self.t0.isoformat(), self.t0.isoformat(), self.t0.isoformat(), self.t0.isoformat()))
            conn.execute("INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('ev-h1', ?, 'ACTIVE_VERIFIED', 'a1', 'Security', 1)", (json.dumps(ev_data),))
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES ('inc-h1', 'ev-h1', 'PRIMARY_DETECTION')")
            conn.commit()

            # Delayed submission recorded at t0 + 5 days (observed at t0)
            fb1 = record_detector_feedback(
                conn, incident_id="inc-h1", detection_event_id="ev-h1", outcome="TRUE_POSITIVE",
                analyst_id="a1", authorized_principal="op", justification="delayed",
                observed_at=self.t0.isoformat(), now_dt=self.t0 + timedelta(days=5), config=self.cfg,
            )
            # As-of t0 + 1 day: delayed submission was not recorded yet -> COLD_START
            self.assertEqual(compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(days=1), config=self.cfg)["status"], "COLD_START")

            # Correction recorded at t0 + 10 days
            fb2 = record_detector_feedback(
                conn, incident_id="inc-h1", detection_event_id="ev-h1", outcome="FALSE_POSITIVE",
                analyst_id="a1", authorized_principal="op", justification="corrected",
                observed_at=self.t0.isoformat(), supersedes_feedback_id=fb1["feedback_id"],
                now_dt=self.t0 + timedelta(days=10), config=self.cfg,
            )
            # As-of t0 + 6 days: original TP still effective!
            est_d6 = compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(days=6), config=self.cfg)
            self.assertEqual(est_d6["raw_tp_count"], 1)
            self.assertEqual(est_d6["raw_fp_count"], 0)

            # Revocation recorded at t0 + 15 days
            record_detector_feedback(
                conn, incident_id="inc-h1", detection_event_id="ev-h1", outcome="REVOKED",
                analyst_id="a1", authorized_principal="op", justification="revoked",
                supersedes_feedback_id=fb2["feedback_id"], now_dt=self.t0 + timedelta(days=15), config=self.cfg,
            )
            # As-of t0 + 12 days: FP still effective; as-of t0 + 16 days: COLD_START
            self.assertEqual(compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(days=12), config=self.cfg)["raw_fp_count"], 1)
            self.assertEqual(compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(days=16), config=self.cfg)["status"], "COLD_START")

    def test_w3e_trust_non_monotonicity_note_and_governance_matrix_boundaries(self):
        # Adding low-confidence evidence can decrease Trust by lowering mean confidence
        t1 = compute_trust_score(1, [0.95], k=0.1, w_vol=0.5, w_conf=0.5)["trust_score"]
        t2 = compute_trust_score(2, [0.95, 0.10], k=0.1, w_vol=0.5, w_conf=0.5)["trust_score"]
        self.assertLess(t2, t1)

        # Governance boundary thresholds: below, equal, above
        gov_cfg_path = REPO_ROOT / "SOC" / "backend" / "app" / "governance_config.json"
        gov_cfg = json.loads(gov_cfg_path.read_text(encoding="utf-8"))
        engine = GovernancePolicyEngine(gov_cfg)
        an = {
            "status": "COMPLETED",
            "recommendations": [{"type": "BLOCK_SOURCE", "supporting_claims": ["c1"]}],
            "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
            "authoritative_mitre_context": [],
            "uncertainty": {"overall_confidence": 0.9},
            "_server_confidence_calibration": {"is_calibrated": True, "calibrator_version": "srv-v1"},
        }
        snap_ok = {"confidence_coverage": 1.0, "confidence_coverage_complete": True}

        # Trust boundary: global_reject=0.2, auto_approve=0.35
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.199, "risk_score": 0.1, "input_snapshot": snap_ok}, "LOW").decision, "REJECT")
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.200, "risk_score": 0.1, "input_snapshot": snap_ok}, "LOW").decision, "HUMAN_APPROVAL")
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.349, "risk_score": 0.1, "input_snapshot": snap_ok}, "LOW").decision, "HUMAN_APPROVAL")
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.350, "risk_score": 0.1, "input_snapshot": snap_ok}, "LOW").decision, "AUTO_APPROVE")

        # Risk boundary: auto_approve_max_risk=0.4 (high risk never REJECTs)
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.8, "risk_score": 0.400, "input_snapshot": snap_ok}, "LOW").decision, "AUTO_APPROVE")
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.8, "risk_score": 0.401, "input_snapshot": snap_ok}, "LOW").decision, "HUMAN_APPROVAL")
        self.assertEqual(engine.evaluate(an, {"status": "COMPLETED", "trust_score": 0.8, "risk_score": 1.000, "input_snapshot": snap_ok}, "LOW").decision, "HUMAN_APPROVAL")


if __name__ == "__main__":
    unittest.main()
