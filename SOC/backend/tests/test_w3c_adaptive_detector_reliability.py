import copy
import json
import math
import os
import sqlite3
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import app.database as database
import app.main as app_main
from app.adaptive_trust import (
    compute_detector_reliability,
    evaluate_incident_detector_reliability,
    extract_detector_identity_from_event_data,
    load_adaptive_trust_config,
    record_detector_feedback,
)
from app.governance import GovernancePolicyEngine


class TestW3CAdaptiveDetectorReliability(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w3c-operator-token"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w3c-admin-token"
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.headers = {"Authorization": "Bearer w3c-operator-token"}
        self.client = TestClient(app_main.app)
        self.t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
        self.cfg = load_adaptive_trust_config()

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
        incident_id: str,
        *,
        det_name: str = "win_bruteforce_rule",
        det_rev: str = "rev-1",
        det_type: str = "windows_bruteforce_rule",
        os_name: str = "windows",
        quarantine_status: str = "ACTIVE_VERIFIED",
        num_events: int = 1,
        include_rev: bool = True,
    ):
        now_iso = self.t0.isoformat()
        ev_ids = []
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES ('agent-c1', 'Security', 1, 'ACTIVE', ?)
                ON CONFLICT(agent_id, channel) DO NOTHING
                """,
                (now_iso,),
            )
            conn.execute(
                """
                INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status)
                VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')
                """,
                (incident_id, now_iso, now_iso, now_iso, now_iso),
            )
            for idx in range(num_events):
                ev_id = f"ev-{incident_id}-{idx}"
                ev_ids.append(ev_id)
                ev_payload = {
                    "detection_event_id": ev_id,
                    "agent_id": "agent-c1",
                    "hostname": "WIN-C1",
                    "os": os_name,
                    "detection_type": det_type,
                    "detector_name": det_name,
                    "evidence": {"detector_revision": det_rev} if include_rev else {},
                }
                conn.execute(
                    """
                    INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch)
                    VALUES (?, ?, ?, 'agent-c1', 'Security', 1)
                    """,
                    (ev_id, json.dumps(ev_payload), quarantine_status),
                )
                conn.execute(
                    "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                    (incident_id, ev_id),
                )
            conn.commit()
        return ev_ids

    def test_cold_start_tp_fp_inconclusive_and_time_decay(self):
        ev0 = self._seed_incident("inc-cs-0")[0]
        with database.get_db_connection() as conn:
            ident, err = extract_detector_identity_from_event_data(
                json.loads(conn.execute("SELECT data FROM events WHERE detection_event_id = ?", (ev0,)).fetchone()["data"])
            )
            self.assertIsNone(err)
            dkey = ident["detector_key"]

            # 1. Cold start -> prior 5/(5+5) = 0.5
            cs = compute_detector_reliability(conn, dkey, eval_dt=self.t0, config=self.cfg)
            self.assertEqual(cs["status"], "COLD_START")
            self.assertAlmostEqual(cs["reliability_estimate"], 0.5)
            self.assertIsInstance(cs["credible_interval_95"], list)
            self.assertEqual(len(cs["credible_interval_95"]), 2)
            self.assertEqual(cs["uncertainty_status"], "PSEUDO_POSTERIOR_BETA_QUANTILES")

            # 2. INCONCLUSIVE produces no TP/FP update
            record_detector_feedback(
                conn,
                incident_id="inc-cs-0",
                detection_event_id=ev0,
                outcome="INCONCLUSIVE",
                analyst_id="analyst-1",
                authorized_principal="operator",
                justification="Need PCAP",
                now_dt=self.t0,
                config=self.cfg,
            )
            after_inc = compute_detector_reliability(conn, dkey, eval_dt=self.t0, config=self.cfg)
            self.assertEqual(after_inc["status"], "COLD_START")
            self.assertEqual(after_inc["raw_inconclusive_count"], 1)
            self.assertAlmostEqual(after_inc["reliability_estimate"], 0.5)

        # 3. 11 TPs -> QUALIFIED_EXPERIMENTAL (decayed mass >= 10.0), reliability > 0.5
        for i in range(1, 12):
            ev_i = self._seed_incident(f"inc-tp-{i}")[0]
            with database.get_db_connection() as conn:
                record_detector_feedback(
                    conn,
                    incident_id=f"inc-tp-{i}",
                    detection_event_id=ev_i,
                    outcome="TRUE_POSITIVE",
                    analyst_id="analyst-1",
                    authorized_principal="operator",
                    justification=f"Verified TP #{i}",
                    now_dt=self.t0 + timedelta(seconds=i),
                    config=self.cfg,
                )
        with database.get_db_connection() as conn:
            q_est = compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(seconds=20), config=self.cfg)
            self.assertEqual(q_est["status"], "QUALIFIED_EXPERIMENTAL")
            self.assertEqual(q_est["raw_tp_count"], 11)
            self.assertAlmostEqual(q_est["reliability_estimate"], 16.0 / 21.0, places=4)

            # Time decay after 120 days (4 half-lives) moves reliability back toward prior 0.5 and mass drops below 10
            decayed = compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(days=120), config=self.cfg)
            self.assertLess(decayed["reliability_estimate"], q_est["reliability_estimate"])
            self.assertGreater(decayed["reliability_estimate"], 0.5)
            self.assertEqual(decayed["status"], "INSUFFICIENT_FEEDBACK")

            # Reproducibility as of earlier timestamp
            repro = compute_detector_reliability(conn, dkey, eval_dt=self.t0 + timedelta(seconds=20), config=self.cfg)
            self.assertAlmostEqual(repro["reliability_estimate"], q_est["reliability_estimate"])

    def test_deduplication_conflicts_correction_revocation_and_poisoning_guards(self):
        evs = self._seed_incident("inc-dedup", num_events=3)
        with database.get_db_connection() as conn:
            # Duplicate / correlated events from same incident produce 1 observation
            r1 = record_detector_feedback(
                conn, incident_id="inc-dedup", detection_event_id=evs[0], outcome="TRUE_POSITIVE",
                analyst_id="analyst-a", authorized_principal="operator", justification="Confirmed",
                idempotency_key="idem-1", now_dt=self.t0, config=self.cfg,
            )
            r2 = record_detector_feedback(
                conn, incident_id="inc-dedup", detection_event_id=evs[1], outcome="TRUE_POSITIVE",
                analyst_id="analyst-b", authorized_principal="operator", justification="Correlated event",
                now_dt=self.t0 + timedelta(seconds=1), config=self.cfg,
            )
            self.assertEqual(r1["feedback_id"], r2["feedback_id"])

            # Conflicting outcome without supersedes_feedback_id raises ValueError
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-dedup", detection_event_id=evs[0], outcome="FALSE_POSITIVE",
                    analyst_id="analyst-c", authorized_principal="operator", justification="Conflict",
                    now_dt=self.t0 + timedelta(seconds=2), config=self.cfg,
                )

            # Audited correction via supersedes_feedback_id updates active outcome
            r_corr = record_detector_feedback(
                conn, incident_id="inc-dedup", detection_event_id=evs[0], outcome="FALSE_POSITIVE",
                analyst_id="analyst-lead", authorized_principal="operator", justification="Re-adjudicated FP",
                supersedes_feedback_id=r1["feedback_id"], now_dt=self.t0 + timedelta(seconds=3), config=self.cfg,
            )
            est = compute_detector_reliability(conn, r1["detector_key"], eval_dt=self.t0 + timedelta(seconds=4), config=self.cfg)
            self.assertEqual(est["raw_tp_count"], 0)
            self.assertEqual(est["raw_fp_count"], 1)

            # Revocation removes observation from counts
            record_detector_feedback(
                conn, incident_id="inc-dedup", detection_event_id=evs[0], outcome="REVOKED",
                analyst_id="analyst-lead", authorized_principal="operator", justification="Withdrawn",
                supersedes_feedback_id=r_corr["feedback_id"], now_dt=self.t0 + timedelta(seconds=5), config=self.cfg,
            )
            est_rev = compute_detector_reliability(conn, r1["detector_key"], eval_dt=self.t0 + timedelta(seconds=6), config=self.cfg)
            self.assertEqual(est_rev["status"], "COLD_START")

            # Append-only trigger prevents UPDATE/DELETE
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE detector_feedback SET outcome = 'TRUE_POSITIVE'")

            # Reject automated/LLM source, future timestamp, missing detector identity, and quarantined evidence
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-dedup", detection_event_id=evs[0], outcome="TRUE_POSITIVE",
                    analyst_id="llm_auto_agent", authorized_principal="operator", justification="auto",
                    now_dt=self.t0, config=self.cfg,
                )
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-dedup", detection_event_id=evs[0], outcome="TRUE_POSITIVE",
                    analyst_id="analyst-a", authorized_principal="operator", justification="future",
                    observed_at=(self.t0 + timedelta(hours=2)).isoformat(), now_dt=self.t0, config=self.cfg,
                )

        ev_norev = self._seed_incident("inc-norev", include_rev=False)[0]
        with database.get_db_connection() as conn:
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-norev", detection_event_id=ev_norev, outcome="TRUE_POSITIVE",
                    analyst_id="analyst-a", authorized_principal="operator", justification="no rev",
                    now_dt=self.t0, config=self.cfg,
                )

        ev_quar = self._seed_incident("inc-quar", quarantine_status="QUARANTINED")[0]
        with database.get_db_connection() as conn:
            with self.assertRaises(ValueError):
                record_detector_feedback(
                    conn, incident_id="inc-quar", detection_event_id=ev_quar, outcome="TRUE_POSITIVE",
                    analyst_id="analyst-a", authorized_principal="operator", justification="quarantined",
                    now_dt=self.t0, config=self.cfg,
                )

    def test_revision_isolation_api_auth_and_concurrency(self):
        ev_r1 = self._seed_incident("inc-r1", det_rev="rev-A")[0]
        ev_r2 = self._seed_incident("inc-r2", det_rev="rev-B")[0]

        # Unauthorized HTTP POST/GET rejected
        self.assertEqual(self.client.get("/api/v1/governance/detector-reliability").status_code, 401)
        self.assertEqual(self.client.post("/api/v1/governance/detector-feedback", json={}).status_code, 401)

        res1 = self.client.post(
            "/api/v1/governance/detector-feedback",
            json={
                "incident_id": "inc-r1",
                "detection_event_id": ev_r1,
                "outcome": "TRUE_POSITIVE",
                "analyst_id": "analyst-1",
                "justification": "Rev A TP",
            },
            headers=self.headers,
        )
        self.assertEqual(res1.status_code, 201, res1.text)

        res2 = self.client.post(
            "/api/v1/governance/detector-feedback",
            json={
                "incident_id": "inc-r2",
                "detection_event_id": ev_r2,
                "outcome": "FALSE_POSITIVE",
                "analyst_id": "analyst-1",
                "justification": "Rev B FP",
            },
            headers=self.headers,
        )
        self.assertEqual(res2.status_code, 201, res2.text)
        self.assertNotEqual(res1.json()["detector_key"], res2.json()["detector_key"])

        rel_resp = self.client.get("/api/v1/governance/detector-reliability", headers=self.headers)
        self.assertEqual(rel_resp.status_code, 200)
        self.assertEqual(len(rel_resp.json()["detectors"]), 2)

        # Concurrent identical submissions
        ev_conc = self._seed_incident("inc-conc-fb", det_rev="rev-C")[0]
        def _submit(_):
            with database.get_db_connection() as c:
                return record_detector_feedback(
                    c, incident_id="inc-conc-fb", detection_event_id=ev_conc, outcome="TRUE_POSITIVE",
                    analyst_id="analyst-1", authorized_principal="operator", justification="concurrent",
                    now_dt=self.t0, config=self.cfg,
                )["feedback_id"]

        with ThreadPoolExecutor(max_workers=4) as pool:
            ids = list(pool.map(_submit, range(4)))
        self.assertEqual(len(set(ids)), 1)

    def test_governance_advisory_demotion_only_and_untrusted_calibration(self):
        gov_cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "governance_config.json")
        with open(gov_cfg_path, "r", encoding="utf-8") as f:
            gov_cfg = json.load(f)
        engine = GovernancePolicyEngine(gov_cfg)

        # LLM-generated uncertainty.calibrated=True must NOT satisfy server-side calibration gate
        llm_spoofed = {
            "status": "COMPLETED",
            "recommendations": [{"type": "BLOCK_SOURCE", "supporting_claims": ["c1"]}],
            "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
            "authoritative_mitre_context": [],
            "uncertainty": {"overall_confidence": 0.99, "calibrated": True},
        }
        ass_ok = {
            "status": "COMPLETED",
            "trust_score": 0.95,
            "risk_score": 0.1,
            "input_snapshot": {"confidence_coverage": 1.0, "confidence_coverage_complete": True},
        }
        self.assertEqual(engine.evaluate(llm_spoofed, ass_ok, "LOW").decision, "HUMAN_APPROVAL")

        # With server attestation, advisory mode keeps AUTO_APPROVE even when reliability is low,
        # whereas demotion_only mode demotes AUTO_APPROVE -> HUMAN_APPROVAL
        server_ok = copy.deepcopy(llm_spoofed)
        server_ok["_server_confidence_calibration"] = {"is_calibrated": True, "calibrator_version": "srv-v1"}
        low_rel_adv = {"governance_mode": "advisory", "min_qualified_reliability": 0.15, "demotion_min_reliability": 0.35}
        low_rel_dem = {"governance_mode": "demotion_only", "min_qualified_reliability": 0.15, "demotion_min_reliability": 0.35}
        self.assertEqual(engine.evaluate(server_ok, ass_ok, "LOW", adaptive_reliability=low_rel_adv).decision, "AUTO_APPROVE")
        self.assertEqual(engine.evaluate(server_ok, ass_ok, "LOW", adaptive_reliability=low_rel_dem).decision, "HUMAN_APPROVAL")

        # High reliability never promotes HOLD, REJECT, or HIGH severity HUMAN_APPROVAL
        high_rel_dem = {"governance_mode": "demotion_only", "min_qualified_reliability": 0.99, "demotion_min_reliability": 0.35}
        self.assertEqual(engine.evaluate(server_ok, ass_ok, "HIGH", adaptive_reliability=high_rel_dem).decision, "HUMAN_APPROVAL")

    def test_simulated_feedback_trajectories(self):
        """Run synthetic trajectories (explicitly labeled synthetic) to verify mathematical behavior."""
        cfg = copy.deepcopy(self.cfg)
        cfg["min_unique_observations"] = 5
        cfg["min_decayed_feedback_mass"] = 4.0

        def _run_seq(tag: str, seq):
            ev_first = self._seed_incident(f"sim-{tag}-0", det_rev=f"rev-{tag}")[0]
            with database.get_db_connection() as conn:
                ident, _ = extract_detector_identity_from_event_data(
                    json.loads(conn.execute("SELECT data FROM events WHERE detection_event_id = ?", (ev_first,)).fetchone()["data"])
                )
                dkey = ident["detector_key"]
                for idx, (day_offset, out) in enumerate(seq, start=1):
                    ev_i = ev_first if idx == 1 else self._seed_incident(f"sim-{tag}-{idx}", det_rev=f"rev-{tag}")[0]
                    record_detector_feedback(
                        conn, incident_id=f"sim-{tag}-{0 if idx == 1 else idx}", detection_event_id=ev_i,
                        outcome=out, analyst_id="sim-analyst", authorized_principal="operator",
                        justification=f"Synthetic trajectory {tag} step {idx}",
                        observed_at=(self.t0 + timedelta(days=day_offset)).isoformat(),
                        now_dt=self.t0 + timedelta(days=day_offset), config=cfg,
                    )
                end_dt = self.t0 + timedelta(days=max(d for d, _ in seq))
                return compute_detector_reliability(conn, dkey, eval_dt=end_dt, config=cfg), dkey

        tp_est, _ = _run_seq("tp", [(0, "TRUE_POSITIVE"), (1, "TRUE_POSITIVE"), (2, "TRUE_POSITIVE"), (3, "TRUE_POSITIVE"), (4, "TRUE_POSITIVE"), (5, "TRUE_POSITIVE")])
        fp_est, _ = _run_seq("fp", [(0, "FALSE_POSITIVE"), (1, "FALSE_POSITIVE"), (2, "FALSE_POSITIVE"), (3, "FALSE_POSITIVE"), (4, "FALSE_POSITIVE"), (5, "FALSE_POSITIVE")])
        rec_est, _ = _run_seq("rec", [(0, "FALSE_POSITIVE"), (1, "FALSE_POSITIVE"), (2, "FALSE_POSITIVE"), (20, "TRUE_POSITIVE"), (21, "TRUE_POSITIVE"), (22, "TRUE_POSITIVE"), (23, "TRUE_POSITIVE"), (24, "TRUE_POSITIVE")])

        self.assertGreater(tp_est["reliability_estimate"], 0.65)
        self.assertLess(fp_est["reliability_estimate"], 0.35)
        self.assertGreater(rec_est["reliability_estimate"], fp_est["reliability_estimate"])


if __name__ == "__main__":
    unittest.main()
