import json
import math
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.assessment import AssessmentEngine
from app.canonical import compute_payload_hash
from app.database import get_db_connection
import app.database as app_db
from app.epoch_governance import ingest_event_transactional
from app.fusion import EvidenceFusionEngine
from app.governance_binding import compute_incident_evidence_revision
from app.mitre import MitreEngine
from app.reasoning.context_budget import compact_event_record
from app.reasoning.validation_guards import validate_proposed_mitre_context
from app.response_bridge import check_incident_evidence_eligibility


class TestW5DMitreAndFusion(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.environ["SOC_DB_PATH"] = self.db_path
        app_db.DB_PATH = self.db_path
        app_db.init_db()
        os.close(self.db_fd)
        self.mitre = MitreEngine()
        self.assessment = AssessmentEngine()

    def tearDown(self):
        try:
            os.unlink(self.db_path)
        except OSError:
            pass

    def _insert_event_and_fuse(
        self,
        conn,
        *,
        det_id: str,
        src_id: str,
        det_type: str,
        confidence: float = 0.85,
        severity: str = "MEDIUM",
        evidence: dict = None,
        agent_id: str = "win-ep-1",
        hostname: str = "HOST-1",
        channel: str = "Security",
        epoch: int = 1,
        q_status: str = "ACTIVE_VERIFIED",
        ts: str = "2026-12-17T10:00:00Z",
    ):
        ev_dict = {
            "detection_event_id": det_id,
            "timestamp": ts,
            "agent_id": agent_id,
            "hostname": hostname,
            "os": "Windows",
            "source_event_id": src_id,
            "detection_type": det_type,
            "confidence": confidence,
            "severity": severity,
            "detector_name": f"det_{det_type}",
            "detector_version": "1.1.0",
            "evidence": evidence or {},
        }
        conn.execute(
            """
            INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (det_id, agent_id, channel, epoch, q_status, json.dumps(ev_dict)),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at)
            VALUES (?, ?, ?, 'ACTIVE', ?)
            """,
            (agent_id, channel, epoch, ts),
        )
        EvidenceFusionEngine(conn).process_event(det_id)
        conn.commit()

    def test_w5_mitre_mappings_and_unmapped_boundaries(self):
        with get_db_connection() as conn:
            # 1. windows_log_cleared -> T1070.001 when affected_channel present; UNMAPPED when missing
            self._insert_event_and_fuse(
                conn,
                det_id="d-log-ok",
                src_id="s-log-ok",
                det_type="windows_log_cleared",
                evidence={"affected_channel": "Security", "windows_event_id": 1102},
            )
            self.assertEqual(self.mitre.process_event(conn, "d-log-ok"), "MAPPED")

            self._insert_event_and_fuse(
                conn,
                det_id="d-log-missing",
                src_id="s-log-missing",
                det_type="windows_log_cleared",
                evidence={"windows_event_id": 104, "affected_channel": "unknown"},
                hostname="HOST-LOG-MISS",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-log-missing"), "UNMAPPED")

            # 2. windows_account_privilege_change -> 4720 (T1136.001), 4732 (T1098), 4672 (UNMAPPED)
            self._insert_event_and_fuse(
                conn,
                det_id="d-acct-4720",
                src_id="s-acct-4720",
                det_type="windows_account_privilege_change",
                evidence={"windows_event_id": 4720, "target_user": "tempuser", "target_sid": "S-1-5-21-1001"},
                hostname="HOST-ACCT-1",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-acct-4720"), "MAPPED")

            self._insert_event_and_fuse(
                conn,
                det_id="d-acct-4732",
                src_id="s-acct-4732",
                det_type="windows_account_privilege_change",
                evidence={"windows_event_id": 4732, "member_sid": "S-1-5-21-1001", "target_sid": "S-1-5-32-544"},
                hostname="HOST-ACCT-2",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-acct-4732"), "MAPPED")

            self._insert_event_and_fuse(
                conn,
                det_id="d-acct-4672",
                src_id="s-acct-4672",
                det_type="windows_account_privilege_change",
                evidence={"windows_event_id": 4672, "change_category": "privileged_logon_context", "mitre_technique_id": "T1098"},
                hostname="HOST-ACCT-3",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-acct-4672"), "UNMAPPED")

            # 3. windows_persistence_execution -> T1053.005 when mechanism+proc+cmd present; UNMAPPED if ambiguous
            self._insert_event_and_fuse(
                conn,
                det_id="d-pers-ok",
                src_id="s-pers-ok",
                det_type="windows_persistence_execution",
                evidence={"persistence_mechanism": "scheduled_task", "process_name": "schtasks.exe", "command_line": "schtasks /create /tn Test /tr calc.exe /sc onlogon"},
                hostname="HOST-PERS-1",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-pers-ok"), "MAPPED")

            self._insert_event_and_fuse(
                conn,
                det_id="d-pers-ambig",
                src_id="s-pers-ambig",
                det_type="windows_persistence_execution",
                evidence={"process_name": "schtasks.exe", "command_line": "schtasks /query"},
                hostname="HOST-PERS-2",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-pers-ambig"), "UNMAPPED")

            # 4. windows_password_spray -> T1110.003
            self._insert_event_and_fuse(
                conn,
                det_id="d-spray-ok",
                src_id="s-spray-ok",
                det_type="windows_password_spray",
                evidence={"source_ip": "10.0.0.50", "distinct_entity_count": 3, "supporting_observation_count": 3},
                hostname="HOST-SPRAY",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-spray-ok"), "MAPPED")

            # 5. windows_discovery_burst -> exact observed categories (T1082 + T1087)
            self._insert_event_and_fuse(
                conn,
                det_id="d-disc-burst",
                src_id="s-disc-burst",
                det_type="windows_discovery_burst",
                evidence={"distinct_discovery_categories": ["system_info", "account_discovery"]},
                hostname="HOST-DISC",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-disc-burst"), "MAPPED")
            disc_tids = {
                r["technique_id"]
                for r in conn.execute(
                    """
                    SELECT tc.technique_id FROM threat_context tc
                    JOIN threat_context_evidence tce ON tc.context_id = tce.context_id
                    WHERE tce.detection_event_id = 'd-disc-burst'
                    """
                ).fetchall()
            }
            self.assertEqual(disc_tids, {"T1082", "T1087"})

            # 6. Five intentionally UNMAPPED types (even with override attempts)
            for idx, unmapped_type in enumerate(
                [
                    "windows_dns_anomaly",
                    "windows_auth_failure_success",
                    "windows_process_network_correlation",
                    "windows_dns_failure_burst",
                    "windows_suspicious_process_relationship",
                ]
            ):
                did = f"d-unmapped-{idx}"
                self._insert_event_and_fuse(
                    conn,
                    det_id=did,
                    src_id=f"s-unmapped-{idx}",
                    det_type=unmapped_type,
                    evidence={"mitre_technique_id": "T1071.004"},
                    hostname=f"HOST-UNMAP-{idx}",
                )
                self.assertEqual(self.mitre.process_event(conn, did), "UNMAPPED")

    def test_w5_correlation_validation_and_epoch_eligibility(self):
        canonical_corr_id = compute_payload_hash(
            {
                "anchor_event_id": "src-anchor-1",
                "correlation_schema_version": "w5_correlation_v1",
                "detector_name": "windows_process_network_correlation_rule",
                "entity_key": "proc_net|win-ep-1|HOST-1|{GUID-1}",
                "related_source_event_ids": sorted(["src-anchor-1", "src-net-2"]),
                "window_end_utc": "2026-12-17T10:05:00Z",
                "window_start_utc": "2026-12-17T10:04:00Z",
            }
        )
        valid_payload = {
            "detection_event_id": "corr-det-1",
            "timestamp": "2026-12-17T10:05:00Z",
            "agent_id": "win-ep-1",
            "hostname": "HOST-1",
            "os": "Windows",
            "source_event_id": "src-anchor-1",
            "detection_type": "windows_process_network_correlation",
            "confidence": 0.85,
            "severity": "MEDIUM",
            "detector_name": "windows_process_network_correlation_rule",
            "detector_version": "1.1.0",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "channel_epoch": 1,
            "evidence": {
                "schema_version": "2.0",
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "channel_epoch": 1,
                "detector_revision": "rev-123",
                "correlation_schema_version": "w5_correlation_v1",
                "correlation_id": canonical_corr_id,
                "anchor_event_id": "src-anchor-1",
                "related_source_event_ids": ["src-anchor-1", "src-net-2"],
                "supporting_observation_count": 2,
                "distinct_entity_count": 1,
                "correlation_entity": "proc_net|win-ep-1|HOST-1|{GUID-1}",
                "window_start_utc": "2026-12-17T10:04:00Z",
                "window_end_utc": "2026-12-17T10:05:00Z",
                "channel_epochs": {"Microsoft-Windows-Sysmon/Operational": 1, "Security": 1},
                "coverage_status": "COMPLETE_WINDOW",
            },
        }
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('win-ep-1', 'Microsoft-Windows-Sysmon/Operational', 1, 'ACTIVE', '2026-12-17T10:00:00Z')"
            )
            conn.execute(
                "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('win-ep-1', 'Security', 1, 'ACTIVE', '2026-12-17T10:00:00Z')"
            )
            conn.commit()

            # Cross-agent mismatch -> 403
            code, _ = ingest_event_transactional(conn, json.dumps(valid_payload).encode("utf-8"), expected_agent_id="other-agent")
            self.assertEqual(code, 403)

            # Duplicate related_source_event_ids -> 422
            bad_dup = json.loads(json.dumps(valid_payload))
            bad_dup["detection_event_id"] = "corr-det-bad-dup"
            bad_dup["evidence"]["related_source_event_ids"] = ["src-anchor-1", "src-anchor-1"]
            code, resp = ingest_event_transactional(conn, json.dumps(bad_dup).encode("utf-8"), expected_agent_id="win-ep-1")
            self.assertEqual(code, 422)
            self.assertIn("unique", resp["detail"])

            # Bad coverage_status -> 422
            bad_cov = json.loads(json.dumps(valid_payload))
            bad_cov["detection_event_id"] = "corr-det-bad-cov"
            bad_cov["evidence"]["coverage_status"] = "UNKNOWN_COV"
            code, _ = ingest_event_transactional(conn, json.dumps(bad_cov).encode("utf-8"), expected_agent_id="win-ep-1")
            self.assertEqual(code, 422)

            # Valid ingest -> 201
            code, _ = ingest_event_transactional(conn, json.dumps(valid_payload).encode("utf-8"), expected_agent_id="win-ep-1")
            self.assertEqual(code, 201)
            EvidenceFusionEngine(conn).process_event("corr-det-1")
            conn.commit()

            inc_id = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'corr-det-1'").fetchone()["incident_id"]
            ok, reason = check_incident_evidence_eligibility(conn, inc_id)
            self.assertTrue(ok, reason)

            # Advance Security epoch to 2 -> mixed supporting epochs -> ineligible
            conn.execute("UPDATE agent_channel_epochs SET current_epoch = 2 WHERE agent_id = 'win-ep-1' AND channel = 'Security'")
            conn.commit()
            ok2, reason2 = check_incident_evidence_eligibility(conn, inc_id)
            self.assertFalse(ok2)
            self.assertIn("Security", reason2)

    def test_fusion_lineage_and_trust_overlap_dedup_and_governance_revision(self):
        with get_db_connection() as conn:
            # 1. Single-event detection on src-1
            self._insert_event_and_fuse(
                conn,
                det_id="det-single-1",
                src_id="src-1",
                det_type="windows_powershell_execution",
                confidence=0.80,
                severity="MEDIUM",
            )
            inc_id = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'det-single-1'").fetchone()["incident_id"]

            # Assess with 1 detection
            self.assessment.process_incident(conn, inc_id)
            row1 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc_id,)).fetchone()
            expected_t1 = 0.5 * (1.0 - math.exp(-0.1 * 1)) + 0.5 * 0.80
            self.assertAlmostEqual(row1["trust_score"], expected_t1, places=6)

            # 2. Overlapping correlation event referencing src-1 -> fuses into SAME incident & does NOT inflate n!
            self._insert_event_and_fuse(
                conn,
                det_id="det-corr-overlap",
                src_id="src-anchor-99",
                det_type="windows_process_network_correlation",
                confidence=0.80,
                severity="MEDIUM",
                evidence={
                    "correlation_schema_version": "w5_correlation_v1",
                    "related_source_event_ids": ["src-anchor-99", "src-1"],
                    "supporting_observation_count": 2,
                },
            )
            inc_id_2 = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'det-corr-overlap'").fetchone()["incident_id"]
            self.assertEqual(inc_id, inc_id_2)

            self.assessment.process_incident(conn, inc_id)
            row2 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc_id,)).fetchone()
            snap2 = json.loads(row2["input_snapshot"])
            self.assertEqual(snap2["raw_detection_count"], 2)
            self.assertEqual(snap2["deduplicated_evidence_count"], 1)
            self.assertEqual(snap2["input_policy_revision"], "evidence_overlap_dedup_v1")
            self.assertAlmostEqual(row2["trust_score"], expected_t1, places=6)

            # 3. Independent detection on src-indep-2 -> DOES contribute to n=2
            self._insert_event_and_fuse(
                conn,
                det_id="det-indep-2",
                src_id="src-indep-2",
                det_type="windows_log_cleared",
                confidence=0.90,
                severity="HIGH",
                evidence={"affected_channel": "Security"},
            )
            self.assessment.process_incident(conn, inc_id)
            row3 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc_id,)).fetchone()
            snap3 = json.loads(row3["input_snapshot"])
            self.assertEqual(snap3["raw_detection_count"], 3)
            self.assertEqual(snap3["deduplicated_evidence_count"], 2)
            expected_t2 = 0.5 * (1.0 - math.exp(-0.1 * 2)) + 0.5 * ((0.80 + 0.90) / 2.0)
            self.assertAlmostEqual(row3["trust_score"], expected_t2, places=6)

            # 4. Governance revision changes when authoritative MITRE context changes
            rev_before = compute_incident_evidence_revision(conn, inc_id)
            self.mitre.process_event(conn, "det-indep-2")
            conn.commit()
            rev_after = compute_incident_evidence_revision(conn, inc_id)
            self.assertNotEqual(rev_before, rev_after)

    def test_llm_advisory_isolation_and_context_compaction(self):
        accepted, rejected = validate_proposed_mitre_context(
            [{"technique_id": "T1071.004", "supporting_evidence": ["ev-1"], "claim_id": "c-1"}],
            allowed_evidence_ids={"ev-1"},
            eligible_claim_ids={"c-1"},
        )
        self.assertEqual(len(accepted), 1)
        self.assertTrue(accepted[0]["advisory"])
        self.assertFalse(accepted[0]["authoritative"])
        self.assertEqual(rejected, [])

        compact = compact_event_record(
            {
                "detection_event_id": "d-1",
                "detection_type": "windows_password_spray",
                "evidence": {
                    "correlation_schema_version": "w5_correlation_v1",
                    "correlation_id": "c" * 64,
                    "coverage_status": "COMPLETE_WINDOW",
                    "related_source_event_ids": ["s1", "s2", "s3"],
                    "observation_note": "Indicator only",
                },
            }
        )
        self.assertEqual(compact["evidence"]["correlation_schema_version"], "w5_correlation_v1")
        self.assertEqual(compact["evidence"]["coverage_status"], "COMPLETE_WINDOW")
        self.assertEqual(compact["evidence"]["observation_note"], "Indicator only")

    def test_w5e_stage1_pre_evaluation_closures(self):
        with get_db_connection() as conn:
            # 1. Winlogon persistence must NOT map to T1547.001 (Run Keys)
            self._insert_event_and_fuse(
                conn,
                det_id="d-winlogon",
                src_id="s-winlogon",
                det_type="windows_persistence_execution",
                evidence={
                    "persistence_mechanism": "registry_run_key",
                    "process_name": "reg.exe",
                    "command_line": "reg add HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon /v Shell /d bad.exe",
                },
                hostname="HOST-WL",
            )
            self.assertEqual(self.mitre.process_event(conn, "d-winlogon"), "UNMAPPED")

            # 2. Correlation distinct_entity_count > supporting_observation_count rejected (422)
            bad_ent = {
                "detection_event_id": "d-bad-ent",
                "timestamp": "2026-12-17T10:05:00Z",
                "agent_id": "win-ep-1",
                "hostname": "HOST-1",
                "os": "Windows",
                "source_event_id": "s-1",
                "detection_type": "windows_password_spray",
                "confidence": 0.85,
                "severity": "HIGH",
                "detector_name": "windows_password_spray_rule",
                "detector_version": "1.1.0",
                "evidence": {
                    "correlation_schema_version": "w5_correlation_v1",
                    "correlation_id": "b" * 64,
                    "detector_revision": "rev-1",
                    "anchor_event_id": "s-1",
                    "related_source_event_ids": ["s-1", "s-2", "s-3"],
                    "supporting_observation_count": 3,
                    "distinct_entity_count": 4,
                    "correlation_entity": "spray|win-ep-1|HOST-1|10.0.0.1",
                    "window_start_utc": "2026-12-17T10:00:00Z",
                    "window_end_utc": "2026-12-17T10:05:00Z",
                    "channel_epochs": {"Security": 1},
                    "coverage_status": "COMPLETE_WINDOW",
                },
            }
            code, _ = ingest_event_transactional(conn, json.dumps(bad_ent).encode("utf-8"), expected_agent_id="win-ep-1")
            self.assertEqual(code, 422)

            # 3. Transitive overlap across two correlation episodes & cross-agent isolation
            self._insert_event_and_fuse(
                conn,
                det_id="d-tr-1",
                src_id="s-a",
                det_type="windows_discovery_burst",
                confidence=0.78,
                agent_id="agent-x",
                hostname="HOST-TR",
                evidence={"related_source_event_ids": ["s-a", "s-b"]},
            )
            self._insert_event_and_fuse(
                conn,
                det_id="d-tr-2",
                src_id="s-c",
                det_type="windows_process_network_correlation",
                confidence=0.85,
                agent_id="agent-x",
                hostname="HOST-TR",
                evidence={"related_source_event_ids": ["s-b", "s-c"]},
            )
            inc_tr = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'd-tr-1'").fetchone()["incident_id"]
            self.assessment.process_incident(conn, inc_tr)
            snap_tr = json.loads(
                conn.execute("SELECT input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc_tr,)).fetchone()["input_snapshot"]
            )
            self.assertEqual(snap_tr["raw_detection_count"], 2)
            self.assertEqual(snap_tr["deduplicated_evidence_count"], 1)

    def test_w5f_overlap_trust_matrix_and_threshold_parity(self):
        with get_db_connection() as conn:
            # Case 1: Single detection conf=0.80 -> T = 0.44758
            self._insert_event_and_fuse(conn, det_id="m-1", src_id="ms-1", det_type="windows_powershell_execution", confidence=0.80, hostname="H-MAT-1")
            inc1 = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'm-1'").fetchone()["incident_id"]
            self.assessment.process_incident(conn, inc1)
            r1 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc1,)).fetchone()
            self.assertAlmostEqual(r1["trust_score"], 0.44758, places=5)

            # Case 2: Two PRIMARY detections overlapping on ms-1 via related_source_event_ids, conf=0.80 -> raw=2, dedup=1, T = 0.44758
            self._insert_event_and_fuse(conn, det_id="m-2", src_id="ms-2-corr", det_type="windows_process_network_correlation", confidence=0.80, hostname="H-MAT-1", evidence={"related_source_event_ids": ["ms-2-corr", "ms-1"]})
            self.assessment.process_incident(conn, inc1)
            r2 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc1,)).fetchone()
            s2 = json.loads(r2["input_snapshot"])
            self.assertEqual((s2["raw_detection_count"], s2["deduplicated_evidence_count"]), (2, 1))
            self.assertAlmostEqual(r2["trust_score"], 0.44758, places=5)

            # Case 3: Overlapping detections with different confidences (0.70 and 0.90) -> max=0.90, dedup=1
            self._insert_event_and_fuse(conn, det_id="m-3a", src_id="ms-diff", det_type="windows_powershell_execution", confidence=0.70, hostname="H-MAT-3")
            self._insert_event_and_fuse(conn, det_id="m-3b", src_id="ms-diff-corr", det_type="windows_process_network_correlation", confidence=0.90, hostname="H-MAT-3", evidence={"related_source_event_ids": ["ms-diff-corr", "ms-diff"]})
            inc3 = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'm-3a'").fetchone()["incident_id"]
            self.assessment.process_incident(conn, inc3)
            r3 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc3,)).fetchone()
            s3 = json.loads(r3["input_snapshot"])
            self.assertEqual((s3["raw_detection_count"], s3["deduplicated_evidence_count"]), (2, 1))
            self.assertAlmostEqual(r3["trust_score"], 0.5 * (1.0 - math.exp(-0.1 * 1)) + 0.5 * 0.90, places=5)

            # Case 4: Independent additional evidence conf=0.90 on inc1 -> raw=3, dedup=2, mean=(0.80+0.90)/2=0.85
            self._insert_event_and_fuse(conn, det_id="m-4", src_id="ms-indep", det_type="windows_log_cleared", confidence=0.90, hostname="H-MAT-1", evidence={"affected_channel": "Security"})
            self.assessment.process_incident(conn, inc1)
            r4 = conn.execute("SELECT trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc1,)).fetchone()
            s4 = json.loads(r4["input_snapshot"])
            self.assertEqual((s4["raw_detection_count"], s4["deduplicated_evidence_count"]), (3, 2))
            self.assertAlmostEqual(r4["trust_score"], 0.5 * (1.0 - math.exp(-0.1 * 2)) + 0.5 * 0.85, places=5)

            # Case 6: Unverified related_source_event_ids not in central events -> still raw=1, dedup=1
            self._insert_event_and_fuse(
                conn, det_id="m-6", src_id="ms-unv-1", det_type="windows_dns_failure_burst", confidence=0.70, hostname="H-MAT-6",
                evidence={"related_source_event_ids": ["ms-unv-1", "ms-unv-2", "ms-unv-3", "ms-unv-4", "ms-unv-5"]},
            )
            inc6 = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'm-6'").fetchone()["incident_id"]
            self.assessment.process_incident(conn, inc6)
            s6 = json.loads(conn.execute("SELECT input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc6,)).fetchone()["input_snapshot"])
            self.assertEqual((s6["raw_detection_count"], s6["deduplicated_evidence_count"]), (1, 1))

            # Case 7: Cross-agent same source_event_id in one incident -> raw=2, dedup=2 (NOT merged across agents)
            self._insert_event_and_fuse(conn, det_id="m-7a", src_id="shared-src", det_type="windows_powershell_execution", confidence=0.80, agent_id="ag-1", hostname="H-MAT-7", evidence={"domain_status": "EXPLICIT_DOMAIN", "target_account_id": "CORP\\alice"})
            self._insert_event_and_fuse(conn, det_id="m-7b", src_id="shared-src", det_type="windows_powershell_execution", confidence=0.80, agent_id="ag-2", hostname="H-MAT-7", evidence={"domain_status": "EXPLICIT_DOMAIN", "target_account_id": "CORP\\alice"})
            inc7 = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'm-7a'").fetchone()["incident_id"]
            self.assessment.process_incident(conn, inc7)
            s7 = json.loads(conn.execute("SELECT input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", (inc7,)).fetchone()["input_snapshot"])
            self.assertEqual((s7["raw_detection_count"], s7["deduplicated_evidence_count"]), (2, 2))

            # Threshold parity check: windows_auth_failure_success with < 4 observations rejected (422)
            bad_afs = {
                "detection_event_id": "d-bad-afs",
                "timestamp": "2026-12-17T10:05:00Z",
                "agent_id": "win-ep-1",
                "hostname": "HOST-1",
                "os": "Windows",
                "source_event_id": "s-1",
                "detection_type": "windows_auth_failure_success",
                "confidence": 0.75,
                "severity": "MEDIUM",
                "detector_name": "windows_auth_failure_success_rule",
                "detector_version": "1.1.0",
                "evidence": {
                    "correlation_schema_version": "w5_correlation_v1",
                    "correlation_id": "c" * 64,
                    "detector_revision": "rev-1",
                    "anchor_event_id": "s-1",
                    "related_source_event_ids": ["s-1", "s-2"],
                    "supporting_observation_count": 2,
                    "distinct_entity_count": 1,
                    "correlation_entity": "fail_succ|win-ep-1|HOST-1|alice|local|3",
                    "window_start_utc": "2026-12-17T10:00:00Z",
                    "window_end_utc": "2026-12-17T10:05:00Z",
                    "channel_epochs": {"Security": 1},
                    "coverage_status": "COMPLETE_WINDOW",
                },
            }
            code_afs, _ = ingest_event_transactional(conn, json.dumps(bad_afs).encode("utf-8"), expected_agent_id="win-ep-1")
            self.assertEqual(code_afs, 422)


if __name__ == "__main__":
    unittest.main()
