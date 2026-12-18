import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient

import app.database as database
import app.main as app_main
from app.adaptive_trust import (
    compute_detector_reliability,
    load_adaptive_trust_config,
    record_detector_feedback,
)
from app.canonical import compute_payload_hash
from app.epoch_governance import validate_correlation_evidence_contract
from app.ml_shadow import get_qualified_ml_feedback, record_analyst_feedback


class TestW6AFeedbackProvenanceAndDNS(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "SOC_AGENT_API_TOKENS", "SOC_DB_PATH", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w6a-operator-token"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w6a-admin-token"
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.op_headers = {"Authorization": "Bearer w6a-operator-token"}
        self.admin_headers = {"Authorization": "Bearer w6a-admin-token"}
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

    def _seed_event_and_incident(
        self,
        inc_id: str,
        ev_id: str,
        *,
        quarantine_status: str = "ACTIVE_VERIFIED",
        synthetic_fixture: bool = False,
        telemetry_origin: str | None = None,
        extra_events: list[dict] | None = None,
    ):
        now_iso = self.t0.isoformat()
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
                VALUES ('agent-w6', 'Security', 1, 'ACTIVE', ?)
                ON CONFLICT(agent_id, channel) DO NOTHING
                """,
                (now_iso,),
            )
            conn.execute(
                """
                INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status)
                VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')
                """,
                (inc_id, now_iso, now_iso, now_iso, now_iso),
            )
            ev_data = {
                "detection_event_id": ev_id,
                "agent_id": "agent-w6",
                "hostname": "WIN-W6",
                "os": "windows",
                "detection_type": "windows_bruteforce_rule",
                "detector_name": "win_bruteforce_rule",
                "evidence": {"detector_revision": "rev-w6"},
            }
            if synthetic_fixture:
                ev_data["synthetic_fixture"] = True
            if telemetry_origin:
                ev_data["telemetry_origin"] = telemetry_origin

            conn.execute(
                """
                INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch)
                VALUES (?, ?, ?, 'agent-w6', 'Security', 1)
                """,
                (ev_id, json.dumps(ev_data), quarantine_status),
            )
            conn.execute(
                "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                (inc_id, ev_id),
            )
            for ex in extra_events or []:
                ex_id = ex["detection_event_id"]
                conn.execute(
                    """
                    INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch)
                    VALUES (?, ?, ?, 'agent-w6', 'Security', 1)
                    """,
                    (ex_id, json.dumps(ex), quarantine_status),
                )
                conn.execute(
                    "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                    (inc_id, ex_id),
                )
            conn.commit()

    def test_synthetic_demo_lab_mixed_and_quarantined_provenance_isolation(self):
        self._seed_event_and_incident("inc-syn", "ev-syn", synthetic_fixture=True)
        self._seed_event_and_incident("inc-lab", "ev-lab", telemetry_origin="authorized_controlled_test")
        self._seed_event_and_incident("inc-quar", "ev-quar", quarantine_status="QUARANTINED")
        self._seed_event_and_incident(
            "inc-mix",
            "ev-mix-real",
            extra_events=[
                {
                    "detection_event_id": "ev-mix-syn",
                    "agent_id": "agent-w6",
                    "hostname": "WIN-W6",
                    "os": "windows",
                    "detection_type": "windows_bruteforce_rule",
                    "detector_name": "win_bruteforce_rule",
                    "synthetic_fixture": True,
                    "evidence": {"detector_revision": "rev-w6"},
                }
            ],
        )

        # 1. API rejects synthetic, quarantined, and mixed-origin incidents
        for inc_id, ev_id in (("inc-syn", "ev-syn"), ("inc-quar", "ev-quar"), ("inc-mix", "ev-mix-real")):
            r_det = self.client.post(
                "/api/v1/governance/detector-feedback",
                headers=self.op_headers,
                json={
                    "incident_id": inc_id,
                    "detection_event_id": ev_id,
                    "outcome": "TRUE_POSITIVE",
                    "analyst_id": "alice",
                    "justification": "test rejection",
                },
            )
            self.assertEqual(r_det.status_code, 422, msg=f"Expected 422 for {inc_id}, got {r_det.text}")

            r_ml = self.client.post(
                "/api/v1/ml/feedback",
                headers=self.admin_headers,
                json={
                    "detection_event_id": ev_id,
                    "incident_id": inc_id,
                    "confirmed_label": 1,
                    "analyst_id": "alice",
                    "source_ref": "ticket-1",
                },
            )
            self.assertEqual(r_ml.status_code, 422, msg=f"Expected 422 ML for {inc_id}, got {r_ml.text}")

        # 2. DEMONSTRATION mode rejected for operational feedback
        self._seed_event_and_incident("inc-op", "ev-op")
        os.environ["EXECUTION_MODE"] = "DEMONSTRATION"
        os.environ["SOC_DB_PATH"] = self.db_path
        os.environ["SOC_AGENT_API_TOKENS"] = json.dumps({"agent-w6": "w6a-agent-token"})
        r_demo = self.client.post(
            "/api/v1/governance/detector-feedback",
            headers=self.op_headers,
            json={
                "incident_id": "inc-op",
                "detection_event_id": "ev-op",
                "outcome": "TRUE_POSITIVE",
                "analyst_id": "alice",
                "justification": "demo should not be operational",
            },
        )
        self.assertEqual(r_demo.status_code, 422)
        os.environ["EXECUTION_MODE"] = "TEST"

        # 3. Controlled lab feedback is stored as CONTROLLED_LAB_VERIFIED (operational_eligible=0)
        #    and synthetic with allow_experimental=True is also operational_eligible=0
        with database.get_db_connection() as conn:
            lab_det = record_detector_feedback(
                conn,
                incident_id="inc-lab",
                detection_event_id="ev-lab",
                outcome="TRUE_POSITIVE",
                analyst_id="alice",
                authorized_principal="SOC_OPERATOR",
                justification="controlled lab run",
                now_dt=self.t0,
            )
            self.assertEqual(lab_det["provenance_class"], "CONTROLLED_LAB_VERIFIED")
            self.assertEqual(lab_det["operational_eligible"], 0)

            syn_det = record_detector_feedback(
                conn,
                incident_id="inc-syn",
                detection_event_id="ev-syn",
                outcome="FALSE_POSITIVE",
                analyst_id="alice",
                authorized_principal="SOC_OPERATOR",
                justification="experimental fixture",
                allow_experimental=True,
                now_dt=self.t0,
            )
            self.assertEqual(syn_det["provenance_class"], "SYNTHETIC_FIXTURE")
            self.assertEqual(syn_det["operational_eligible"], 0)

            rel = compute_detector_reliability(conn, lab_det["detector_key"], eval_dt=self.t0)
            self.assertEqual(rel["status"], "COLD_START")
            self.assertEqual(rel["unique_adjudicated_count"], 0)
            self.assertEqual(rel["excluded_non_operational_count"], 2)

            lab_ml = record_analyst_feedback(
                conn,
                detection_event_id="ev-lab",
                incident_id="inc-lab",
                confirmed_label=1,
                analyst_id="alice",
                source_ref="lab-B2",
                authorized_principal="SOC_ADMIN",
            )
            self.assertEqual(lab_ml["provenance_class"], "CONTROLLED_LAB_VERIFIED")
            self.assertEqual(lab_ml["operational_eligible"], 0)
            self.assertEqual(len(get_qualified_ml_feedback(conn)), 0)

    def test_shared_principal_cannot_fabricate_reviewer_independence(self):
        cfg = load_adaptive_trust_config()
        cfg["min_unique_observations"] = 3
        cfg["min_decayed_feedback_mass"] = 2.0
        cfg["min_distinct_analysts"] = 2

        with database.get_db_connection() as conn:
            dkey = None
            for idx in range(4):
                inc_id = f"inc-sp-{idx}"
                ev_id = f"ev-sp-{idx}"
                self._seed_event_and_incident(inc_id, ev_id)
                res = record_detector_feedback(
                    conn,
                    incident_id=inc_id,
                    detection_event_id=ev_id,
                    outcome="TRUE_POSITIVE",
                    analyst_id=f"spoofed_analyst_{idx}",
                    authorized_principal="SOC_OPERATOR",
                    justification="shared token test",
                    now_dt=self.t0,
                    config=cfg,
                )
                dkey = res["detector_key"]
                self.assertEqual(res["principal_assurance"], "SHARED_TOKEN_PRINCIPAL")

            rel = compute_detector_reliability(conn, dkey, eval_dt=self.t0, config=cfg)
            self.assertEqual(rel["distinct_analyst_count"], 4)
            self.assertEqual(rel["distinct_independent_reviewers"], 1)
            self.assertTrue(rel["shared_principal_only"])
            self.assertIsNotNone(rel["identity_assurance_limitation"])
            # Fails min_distinct_analysts=2 because all 4 came from shared SOC_OPERATOR
            self.assertEqual(rel["status"], "INSUFFICIENT_FEEDBACK")

    def test_ml_feedback_correction_revocation_linkage_and_legacy_rows(self):
        self._seed_event_and_incident("inc-ml-1", "ev-ml-1")
        self._seed_event_and_incident("inc-ml-legacy", "ev-ml-legacy")

        # Insert legacy row lacking provenance
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO ml_analyst_feedback (
                    feedback_id, detection_event_id, incident_id, os,
                    confirmed_label, analyst_id, source_ref, created_at
                ) VALUES ('fb-legacy-1', 'ev-ml-legacy', 'inc-ml-legacy', 'windows', 1, 'old_user', 'old_ref', ?)
                """,
                (self.t0.isoformat(),),
            )
            conn.commit()
            self.assertEqual(len(get_qualified_ml_feedback(conn)), 0)

        # Create active operational ML feedback + idempotency
        r1 = self.client.post(
            "/api/v1/ml/feedback",
            headers=self.admin_headers,
            json={
                "detection_event_id": "ev-ml-1",
                "incident_id": "inc-ml-1",
                "confirmed_label": 1,
                "analyst_id": "sec_lead",
                "source_ref": "case-101",
                "idempotency_key": "idem-ml-1",
            },
        )
        self.assertEqual(r1.status_code, 201, msg=r1.text)
        fb1 = r1.json()
        self.assertEqual(fb1["operational_eligible"], 1)
        self.assertEqual(fb1["provenance_class"], "OPERATIONAL_VERIFIED")

        # Conflict without supersedes_feedback_id -> 409
        r_conflict = self.client.post(
            "/api/v1/ml/feedback",
            headers=self.admin_headers,
            json={
                "detection_event_id": "ev-ml-1",
                "incident_id": "inc-ml-1",
                "confirmed_label": 0,
                "analyst_id": "sec_lead",
                "source_ref": "case-101",
            },
        )
        self.assertEqual(r_conflict.status_code, 409)

        # Link detector_feedback -> ml_analyst_feedback
        r_det = self.client.post(
            "/api/v1/governance/detector-feedback",
            headers=self.op_headers,
            json={
                "incident_id": "inc-ml-1",
                "detection_event_id": "ev-ml-1",
                "outcome": "TRUE_POSITIVE",
                "analyst_id": "sec_lead",
                "justification": "linked to ML label",
                "related_feedback_id": fb1["feedback_id"],
            },
        )
        self.assertEqual(r_det.status_code, 201, msg=r_det.text)
        self.assertEqual(r_det.json()["related_feedback_id"], fb1["feedback_id"])

        # Correction via supersedes_feedback_id
        r_corr = self.client.post(
            "/api/v1/ml/feedback",
            headers=self.admin_headers,
            json={
                "detection_event_id": "ev-ml-1",
                "incident_id": "inc-ml-1",
                "confirmed_label": 0,
                "analyst_id": "sec_lead",
                "source_ref": "case-101-recheck",
                "supersedes_feedback_id": fb1["feedback_id"],
            },
        )
        self.assertEqual(r_corr.status_code, 201, msg=r_corr.text)
        fb2 = r_corr.json()
        with database.get_db_connection() as conn:
            qual = get_qualified_ml_feedback(conn)
            self.assertEqual(len(qual), 1)
            self.assertEqual(qual[0]["feedback_id"], fb2["feedback_id"])
            self.assertEqual(qual[0]["confirmed_label"], 0)

        # Revocation removes active label while preserving immutable history
        r_rev = self.client.post(
            "/api/v1/ml/feedback",
            headers=self.admin_headers,
            json={
                "detection_event_id": "ev-ml-1",
                "incident_id": "inc-ml-1",
                "confirmed_label": 0,
                "analyst_id": "sec_lead",
                "source_ref": "case-101-revoke",
                "supersedes_feedback_id": fb2["feedback_id"],
                "revoke": True,
            },
        )
        self.assertEqual(r_rev.status_code, 201, msg=r_rev.text)
        with database.get_db_connection() as conn:
            self.assertEqual(len(get_qualified_ml_feedback(conn)), 0)
            total_rows = conn.execute(
                "SELECT COUNT(*) FROM ml_analyst_feedback WHERE detection_event_id = 'ev-ml-1'"
            ).fetchone()[0]
            self.assertEqual(total_rows, 3)

    def test_dns_failure_burst_correlation_contract_enforces_five_distinct_queries(self):
        rel_ids = ["src-dns-1", "src-dns-2", "src-dns-3", "src-dns-4", "src-dns-5"]
        corr_id = compute_payload_hash(
            {
                "anchor_event_id": "src-dns-1",
                "correlation_schema_version": "w5_correlation_v1",
                "detector_name": "windows_dns_failure_burst_rule",
                "entity_key": "dns_fail|agent-w6|WIN-W6|{GUID-DNS}",
                "related_source_event_ids": sorted(rel_ids),
                "window_end_utc": "2026-12-17T12:02:00Z",
                "window_start_utc": "2026-12-17T12:00:00Z",
            }
        )
        base_payload = {
            "detection_type": "windows_dns_failure_burst",
            "detector_name": "windows_dns_failure_burst_rule",
            "agent_id": "agent-w6",
            "source_event_id": "src-dns-1",
            "evidence": {
                "correlation_schema_version": "w5_correlation_v1",
                "correlation_id": corr_id,
                "detector_revision": "rev-dns-w6",
                "anchor_event_id": "src-dns-1",
                "related_source_event_ids": rel_ids,
                "supporting_observation_count": 5,
                "distinct_entity_count": 5,
                "correlation_entity": "dns_fail|agent-w6|WIN-W6|{GUID-DNS}",
                "window_start_utc": "2026-12-17T12:00:00Z",
                "window_end_utc": "2026-12-17T12:02:00Z",
                "channel_epochs": {"Microsoft-Windows-Sysmon/Operational": 1},
                "coverage_status": "COMPLETE_WINDOW",
                "distinct_queries": ["a.bad", "b.bad", "c.bad", "d.bad", "e.bad"],
            },
        }
        self.assertIsNone(
            validate_correlation_evidence_contract(
                base_payload,
                resolved_channel="Microsoft-Windows-Sysmon/Operational",
                resolved_epoch=1,
            )
        )

        # distinct_entity_count=1 (old weak threshold) must now be rejected
        bad_count = json.loads(json.dumps(base_payload))
        bad_count["evidence"]["distinct_entity_count"] = 1
        err_cnt = validate_correlation_evidence_contract(
            bad_count,
            resolved_channel="Microsoft-Windows-Sysmon/Operational",
            resolved_epoch=1,
        )
        self.assertIsNotNone(err_cnt)
        self.assertIn("distinct_entity_count>=5", err_cnt)

        # distinct_queries < 5 must be rejected
        bad_q = json.loads(json.dumps(base_payload))
        bad_q["evidence"]["distinct_queries"] = ["a.bad", "b.bad"]
        err_q = validate_correlation_evidence_contract(
            bad_q,
            resolved_channel="Microsoft-Windows-Sysmon/Operational",
            resolved_epoch=1,
        )
        self.assertIsNotNone(err_q)
        self.assertIn("5 distinct failed DNS queries", err_q)


if __name__ == "__main__":
    unittest.main()
