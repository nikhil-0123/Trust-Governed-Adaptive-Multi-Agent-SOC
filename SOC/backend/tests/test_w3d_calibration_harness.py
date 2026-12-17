import json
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
from scripts.eval_w3_calibration import compute_risk_v2, compute_trust_score, run_evaluation


class TestW3DCalibrationHarness(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()
        self.t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        os.close(self.fd)
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def test_parameter_validation(self):
        with self.assertRaises(ValueError):
            compute_trust_score(1, [0.8], k=0.0, w_vol=0.5, w_conf=0.5)
        with self.assertRaises(ValueError):
            compute_trust_score(1, [0.8], k=0.1, w_vol=0.7, w_conf=0.7)
        with self.assertRaises(ValueError):
            compute_risk_v2("HIGH", 1, b=0.0, beta_c=0.5)
        with self.assertRaises(ValueError):
            compute_risk_v2("HIGH", 1, b=0.3, beta_c=1.2)
        with self.assertRaises(ValueError):
            compute_risk_v2("EXTREME", 1, b=0.3, beta_c=0.5)

    def test_principal_rate_limit_prevents_analyst_id_rotation_and_as_of_excludes_future_observed_at(self):
        cfg = load_adaptive_trust_config()
        cfg["rate_limit_max_per_analyst_hour"] = 10
        cfg["rate_limit_max_per_principal_hour"] = 2

        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('a1', 'Security', 1, 'ACTIVE', ?)",
                (self.t0.isoformat(),),
            )
            dkey = None
            for i in range(3):
                inc = f"inc-pr-{i}"
                ev = f"ev-pr-{i}"
                ts = (self.t0 + timedelta(seconds=i)).isoformat()
                ev_data = {
                    "detection_event_id": ev,
                    "agent_id": "a1",
                    "hostname": "H1",
                    "os": "windows",
                    "detection_type": "windows_bruteforce_rule",
                    "detector_name": "det_pr",
                    "evidence": {"detector_revision": "rev_pr"},
                }
                if dkey is None:
                    dkey = extract_detector_identity_from_event_data(ev_data)[0]["detector_key"]
                conn.execute(
                    "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')",
                    (inc, ts, ts, ts, ts),
                )
                conn.execute(
                    "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES (?, ?, 'ACTIVE_VERIFIED', 'a1', 'Security', 1)",
                    (ev, json.dumps(ev_data)),
                )
                conn.execute(
                    "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                    (inc, ev),
                )
                conn.commit()

            # Rotating analyst_id still hits principal-level rate limit on 3rd submission
            record_detector_feedback(
                conn, incident_id="inc-pr-0", detection_event_id="ev-pr-0", outcome="TRUE_POSITIVE",
                analyst_id="rot-1", authorized_principal="shared-op", justification="j0",
                now_dt=self.t0, config=cfg,
            )
            record_detector_feedback(
                conn, incident_id="inc-pr-1", detection_event_id="ev-pr-1", outcome="TRUE_POSITIVE",
                analyst_id="rot-2", authorized_principal="shared-op", justification="j1",
                now_dt=self.t0 + timedelta(seconds=1), config=cfg,
            )
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-pr-2", detection_event_id="ev-pr-2", outcome="TRUE_POSITIVE",
                    analyst_id="rot-3", authorized_principal="shared-op", justification="j2",
                    now_dt=self.t0 + timedelta(seconds=2), config=cfg,
                )

            # As-of before second record excludes future record
            est_early = compute_detector_reliability(conn, dkey, eval_dt=self.t0, config=cfg)
            self.assertEqual(est_early["raw_tp_count"], 1)

    def test_eval_harness_isolated_end_to_end_outputs(self):
        with database.get_db_connection() as conn:
            ts = self.t0.isoformat()
            ev_data = {
                "detection_event_id": "ev-h1",
                "agent_id": "a1",
                "hostname": "H1",
                "os": "windows",
                "detection_type": "windows_bruteforce_rule",
                "detector_name": "det_h",
                "confidence": 0.9,
                "evidence": {"detector_revision": "rev_h"},
            }
            conn.execute(
                "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) VALUES ('inc-h1', ?, ?, ?, ?, 'HIGH', 'OPEN')",
                (ts, ts, ts, ts),
            )
            conn.execute(
                "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES ('ev-h1', ?, 'ACTIVE_VERIFIED', 'a1', 'Security', 1)",
                (json.dumps(ev_data),),
            )
            conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES ('inc-h1', 'ev-h1', 'PRIMARY_DETECTION')")
            conn.execute("INSERT INTO threat_context (context_id, incident_id, technique_id, technique_name, tactic, mitre_version, mapping_method) VALUES ('ctx-1', 'inc-h1', 'T1110', 'Brute Force', 'Credential Access', 'v15.0', 'catalog')")
            conn.commit()

        with tempfile.TemporaryDirectory() as out_dir:
            summary = run_evaluation({"ISO_TEST": Path(self.db_path)}, Path(out_dir), eval_dt=self.t0)
            self.assertEqual(summary["calibration_readiness"]["status"], "CALIBRATION_BLOCKED_INSUFFICIENT_VERIFIED_FEEDBACK")
            self.assertEqual(summary["calibration_readiness"]["distinct_incidents_available"], 1)
            for fname in (
                "w3d_evaluation_summary.json",
                "w3d_incident_scores.csv",
                "w3d_parameter_sensitivity.csv",
                "w3d_synthetic_reliability_trajectories.json",
                "w3d_explainability_report.md",
            ):
                self.assertTrue((Path(out_dir) / fname).exists(), f"Missing {fname}")


if __name__ == "__main__":
    unittest.main()
