import unittest
import os
import tempfile
import sqlite3
import json
import time
from datetime import datetime, timezone
from unittest.mock import patch, MagicMock

os.environ["FUSION_POLL_INTERVAL_SECONDS"] = "0"
os.environ["FUSION_TIME_WINDOW_SECONDS"] = "3600"

# Database setup will be handled per-test in setUp

from app.database import init_db, get_db_connection
from app.fusion import EvidenceFusionEngine
from app.worker import FusionWorker

class TestFusionEngine(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.environ["SOC_DB_PATH"] = self.db_path
        import app.database
        app.database.DB_PATH = self.db_path
        app.database.init_db()
        os.close(self.db_fd)

    def tearDown(self):
        try:
            os.unlink(self.db_path)
        except:
            pass

    def _insert_event(self, event_id: str, timestamp: str, hostname: str, severity: str, source_ip: str = None, username: str = None, quarantine_status: str = 'ACTIVE_VERIFIED', source_event_id: str = None, detector_version: str = "1.0.0"):
        with get_db_connection() as conn:
            data = {
                "detection_event_id": event_id,
                "timestamp": timestamp,
                "agent_id": "agent-1",
                "hostname": hostname,
                "os": "Windows",
                "source_event_id": source_event_id or f"src-{event_id}",
                "detection_type": "test_rule",
                "confidence": 1.0,
                "severity": severity,
                "detector_name": "test_detector",
                "detector_version": detector_version,
                "evidence": {}
            }
            if source_ip:
                data["evidence"]["source_ip"] = source_ip
            if username:
                data["evidence"]["username"] = username

            conn.execute("INSERT INTO events (detection_event_id, data, quarantine_status) VALUES (?, ?, ?)", (event_id, json.dumps(data), quarantine_status))
            conn.execute("INSERT INTO fusion_event_state (detection_event_id, status, updated_at) VALUES (?, 'PENDING', CURRENT_TIMESTAMP)", (event_id,))
            conn.commit()

    def test_single_event_creates_incident(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            conn.commit()

            # Verify incident
            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["max_severity"], "LOW")
            self.assertEqual(incidents[0]["status"], "OPEN")

            # Verify evidence
            cursor = conn.execute("SELECT * FROM incident_evidence")
            evidence = cursor.fetchall()
            self.assertEqual(len(evidence), 1)
            self.assertEqual(evidence[0]["detection_event_id"], "e1")

            # Verify entities
            cursor = conn.execute("SELECT entity_type, entity_value FROM incident_entities")
            entities = {(row["entity_type"], row["entity_value"]) for row in cursor.fetchall()}
            self.assertIn(("hostname", "host1"), entities)
            self.assertIn(("source_ip", "10.0.0.1"), entities)

    def test_historical_revision_preserves_current_assessment(self):
        from app.assessment import AssessmentEngine
        from app.mitre import MitreEngine
        self._insert_event("primary", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1",
                           source_event_id="common", detector_version="1.0.0")
        self._insert_event("revision", "2026-10-03T10:00:00Z", "host1", "CRITICAL", "10.0.0.1",
                           source_event_id="common", detector_version="1.1.0")
        with get_db_connection() as conn:
            fusion = EvidenceFusionEngine(conn)
            fusion.process_event("primary")
            incident = conn.execute("SELECT incident_id FROM incidents").fetchone()[0]
            assess = AssessmentEngine()
            def scores():
                assess.process_incident(conn, incident)
                return tuple(conn.execute("SELECT trust_score,risk_score FROM assessments JOIN incidents ON assessment_id=latest_assessment_id").fetchone())
            before = scores()
            fusion.process_event("primary")
            fusion.process_event("revision")
            conn.execute("UPDATE events SET data=json_set(data,'$.detection_type','brute_force') WHERE detection_event_id='revision'")
            MitreEngine().process_event(conn, "revision")
            self.assertEqual(before, scores())
            self.assertEqual(conn.execute("SELECT max_severity FROM incidents").fetchone()[0], "LOW")
            self.assertEqual(dict(conn.execute("SELECT detection_event_id,classification FROM incident_evidence")),
                             {"primary": "PRIMARY_DETECTION", "revision": "HISTORICAL_RE_EVALUATION"})

    def test_phase5_incident_anchors_and_reevaluation(self):
        """
        WP-1E Phase 5: Verify that when two detection events originate from the same source_event_id
        (e.g., from different detector_versions during re-evaluation), they map to the same incident_anchor
        and attach as evidence to the existing incident rather than creating duplicate incidents.
        """
        # Event 1: generated by detector version 1.0.0
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1", source_event_id="src-common-100", detector_version="1.0.0")
        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)
            incident_id = incidents[0]["incident_id"]

            # Verify anchor was recorded
            cursor = conn.execute("SELECT * FROM incident_anchors WHERE agent_id = 'agent-1' AND source_event_id = 'src-common-100'")
            anchors = cursor.fetchall()
            self.assertEqual(len(anchors), 1)
            self.assertEqual(anchors[0]["incident_id"], incident_id)

        # Event 2: re-evaluated with detector version 2.0.0 (different detection_event_id, same source_event_id, higher severity)
        self._insert_event("e2", "2026-10-03T10:00:00Z", "host1", "CRITICAL", "10.0.0.1", source_event_id="src-common-100", detector_version="2.0.0")
        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e2")
            conn.commit()

            # Must still have exactly 1 incident (no duplicate created)
            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["incident_id"], incident_id)
            self.assertEqual(incidents[0]["max_severity"], "LOW")
            historical = conn.execute("SELECT data FROM events WHERE detection_event_id='e2'").fetchone()
            self.assertEqual(json.loads(historical[0])["severity"].upper(), "CRITICAL")

            # Both detection events should be attached as evidence to the same incident
            cursor = conn.execute("SELECT detection_event_id, classification FROM incident_evidence WHERE incident_id = ?", (incident_id,))
            ev_map = {row["detection_event_id"]: row["classification"] for row in cursor.fetchall()}
            self.assertEqual(set(ev_map.keys()), {"e1", "e2"})
            self.assertEqual(ev_map["e1"], "PRIMARY_DETECTION")
            self.assertEqual(ev_map["e2"], "HISTORICAL_RE_EVALUATION")

            # Check events table classification as well
            cur_ev = conn.execute("SELECT detection_event_id, classification FROM events WHERE detection_event_id IN ('e1', 'e2')")
            event_classes = {row["detection_event_id"]: row["classification"] for row in cur_ev.fetchall()}
            self.assertEqual(event_classes.get("e2"), "HISTORICAL_RE_EVALUATION")

    def test_phase5_concurrent_anchor_creation_eliminates_duplicate_incidents(self):
        """
        WP-1E Phase 5: Verify that when two concurrent workers ingest detections for the same
        (agent_id, source_event_id), SQLite transactions/savepoints prevent duplicate incident rows.
        """
        import threading
        self._insert_event("c1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1", source_event_id="src-race-999", detector_version="1.0.0")
        self._insert_event("c2", "2026-10-03T10:00:00Z", "host1", "HIGH", "10.0.0.1", source_event_id="src-race-999", detector_version="2.0.0")

        errors = []
        def worker_task(ev_id):
            try:
                with get_db_connection() as conn:
                    engine = EvidenceFusionEngine(conn)
                    engine.process_event(ev_id)
                    conn.commit()
            except Exception as ex:
                errors.append(ex)

        t1 = threading.Thread(target=worker_task, args=("c1",))
        t2 = threading.Thread(target=worker_task, args=("c2",))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(len(errors), 0, f"Concurrent workers raised errors: {errors}")

        with get_db_connection() as conn:
            # Must have exactly 1 incident (zero duplicate incident rows)
            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)

            # Exactly 1 anchor row
            cursor = conn.execute("SELECT * FROM incident_anchors WHERE agent_id = 'agent-1' AND source_event_id = 'src-race-999'")
            anchors = cursor.fetchall()
            self.assertEqual(len(anchors), 1)

            # Both events linked to the same single incident
            cursor = conn.execute("SELECT detection_event_id FROM incident_evidence WHERE incident_id = ?", (incidents[0]["incident_id"],))
            linked_ids = {row["detection_event_id"] for row in cursor.fetchall()}
            self.assertEqual(linked_ids, {"c1", "c2"})

    def test_phase5_missing_source_event_id_fallback(self):
        """
        WP-1E Phase 5: When source_event_id is None or empty, incident fusion proceeds
        normally using hostname/IP correlation without touching incident_anchors.
        """
        self._insert_event("m1", "2026-10-03T10:00:00Z", "host_missing", "LOW", "10.10.10.1", source_event_id=None)
        with get_db_connection() as conn:
            # Overwrite source_event_id to None in the event payload
            cur = conn.execute("SELECT data FROM events WHERE detection_event_id = 'm1'")
            d = json.loads(cur.fetchone()["data"])
            d["source_event_id"] = None
            conn.execute("UPDATE events SET data = ? WHERE detection_event_id = 'm1'", (json.dumps(d),))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("m1")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)

            # incident_anchors must be empty
            cursor = conn.execute("SELECT * FROM incident_anchors")
            self.assertEqual(len(cursor.fetchall()), 0)

    def test_correlate_within_window_attaches(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host1", "HIGH", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["max_severity"], "HIGH")

            cursor = conn.execute("SELECT detection_event_id FROM incident_evidence")
            events = {row["detection_event_id"] for row in cursor.fetchall()}
            self.assertEqual(events, {"e1", "e2"})

    def test_correlate_outside_window_creates_new(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        # 2 hours later, outside 3600s window
        self._insert_event("e2", "2026-10-03T12:00:00Z", "host1", "HIGH", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 2)

    def test_different_hostname_creates_new(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host2", "LOW", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 2)

    def test_missing_source_ip_fallback(self):
        # e2 has no IP, should correlate via hostname
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host1", "LOW", None)

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)

    def test_different_source_ip_does_not_correlate(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host1", "LOW", "10.0.0.2")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            conn.commit()

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 2)

    def test_severity_escalation(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:10:00Z", "host1", "MEDIUM", "10.0.0.1")
        self._insert_event("e3", "2026-10-03T10:20:00Z", "host1", "HIGH", "10.0.0.1")
        self._insert_event("e4", "2026-10-03T10:30:00Z", "host1", "CRITICAL", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            cursor = conn.execute("SELECT max_severity FROM incidents")
            self.assertEqual(cursor.fetchone()["max_severity"], "MEDIUM")

            engine.process_event("e3")
            cursor = conn.execute("SELECT max_severity FROM incidents")
            self.assertEqual(cursor.fetchone()["max_severity"], "HIGH")

            engine.process_event("e4")
            cursor = conn.execute("SELECT max_severity FROM incidents")
            self.assertEqual(cursor.fetchone()["max_severity"], "CRITICAL")

    def test_invalid_severity(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "UNKNOWN_SEV", "10.0.0.1")
        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            cursor = conn.execute("SELECT max_severity FROM incidents")
            self.assertEqual(cursor.fetchone()["max_severity"], "UNKNOWN_SEV")

    def test_invalid_timestamp(self):
        self._insert_event("e1", "invalid-time", "host1", "LOW", "10.0.0.1")
        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            with self.assertRaises(ValueError):
                engine.process_event("e1")

    def test_late_event_correlates_historically(self):
        # Process e2 first (10:30), then late event e1 (10:00).
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host1", "HIGH", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e2")
            engine.process_event("e1")
            conn.commit()

            cursor = conn.execute("SELECT first_seen, last_seen FROM incidents")
            row = cursor.fetchone()
            self.assertTrue(row["first_seen"].startswith("2026-10-03T10:00:00"))
            self.assertTrue(row["last_seen"].startswith("2026-10-03T10:30:00"))

    def test_idempotency_duplicate_evidence_prevented(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e1") # IDEMPOTENT ATTEMPT
            conn.commit()

            cursor = conn.execute("SELECT COUNT(*) as c FROM incidents")
            self.assertEqual(cursor.fetchone()["c"], 1)

            cursor = conn.execute("SELECT COUNT(*) as c FROM incident_evidence")
            self.assertEqual(cursor.fetchone()["c"], 1)

    def test_worker_processing(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW")
        worker = FusionWorker()
        worker.process_batch()

        with get_db_connection() as conn:
            cursor = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'e1'")
            self.assertEqual(cursor.fetchone()["status"], "PROCESSED")

            cursor = conn.execute("SELECT COUNT(*) as c FROM incidents")
            self.assertEqual(cursor.fetchone()["c"], 1)

    def test_worker_failure_handling(self):
        self._insert_event("e1", "invalid-time", "host1", "LOW")

        worker = FusionWorker()
        worker.process_batch()

        with get_db_connection() as conn:
            cursor = conn.execute("SELECT status, attempts, last_error FROM fusion_event_state WHERE detection_event_id = 'e1'")
            row = cursor.fetchone()
            self.assertEqual(row["status"], "FAILED")
            self.assertEqual(row["attempts"], 1)
            self.assertTrue("Invalid timestamp" in row["last_error"])

    def test_case_d_different_hostname_same_ip(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW", "10.0.0.1")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host2", "LOW", "10.0.0.1")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            cursor = conn.execute("SELECT * FROM incidents")
            self.assertEqual(len(cursor.fetchall()), 2)

    def test_stale_processing_recovery(self):
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW")
        with get_db_connection() as conn:
            # Manually set to stale PROCESSING
            conn.execute("UPDATE fusion_event_state SET status = 'PROCESSING', updated_at = datetime('now', '-2 hour') WHERE detection_event_id = 'e1'")
            conn.commit()

        worker = FusionWorker()
        worker.process_batch()

        with get_db_connection() as conn:
            cursor = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'e1'")
            self.assertEqual(cursor.fetchone()["status"], "PROCESSED")

    def test_temporal_internal_bound(self):
        # first_seen = 10:00, last_seen = 10:30. Event = 10:50.
        self._insert_event("e1", "2026-10-03T10:00:00Z", "host1", "LOW")
        self._insert_event("e2", "2026-10-03T10:30:00Z", "host1", "LOW")
        self._insert_event("e3", "2026-10-03T10:50:00Z", "host1", "LOW")

        with get_db_connection() as conn:
            engine = EvidenceFusionEngine(conn)
            engine.process_event("e1")
            engine.process_event("e2")
            engine.process_event("e3")

            cursor = conn.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)

    # WP-1C Acceptance Cases A - D
    def test_case_a_same_local_sam_two_agents_does_not_merge(self):
        with get_db_connection() as conn:
            d1 = {
                "detection_event_id": "ev-a1",
                "timestamp": "2026-10-03T10:00:00Z",
                "agent_id": "agent-1",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "test_detector",
                "evidence": {
                    "target_user": "admin",
                    "target_account_id": "LOCAL_SAM\\admin",
                    "domain_status": "LOCAL_SAM",
                    "domain_namespace": "LOCAL_SAM"
                }
            }
            d2 = {
                "detection_event_id": "ev-a2",
                "timestamp": "2026-10-03T10:05:00Z",
                "agent_id": "agent-2",
                "hostname": "host-2",
                "os": "Windows",
                "source_event_id": "src-2",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "test_detector",
                "evidence": {
                    "target_user": "admin",
                    "target_account_id": "LOCAL_SAM\\admin",
                    "domain_status": "LOCAL_SAM",
                    "domain_namespace": "LOCAL_SAM"
                }
            }
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-a1", json.dumps(d1)))
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-a2", json.dumps(d2)))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("ev-a1")
            engine.process_event("ev-a2")
            conn.commit()

            cursor = conn.execute("SELECT incident_id FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 2)

    def test_case_b_same_local_sam_same_agent_correlates(self):
        with get_db_connection() as conn:
            d1 = {
                "detection_event_id": "ev-b1",
                "timestamp": "2026-10-03T10:00:00Z",
                "agent_id": "agent-1",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 1.0,
                "severity": "MEDIUM",
                "detector_name": "test_detector",
                "evidence": {
                    "target_user": "admin",
                    "target_account_id": "LOCAL_SAM\\admin",
                    "domain_status": "LOCAL_SAM",
                    "domain_namespace": "LOCAL_SAM"
                }
            }
            d2 = {
                "detection_event_id": "ev-b2",
                "timestamp": "2026-10-03T10:15:00Z",
                "agent_id": "agent-1",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-2",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "test_detector",
                "evidence": {
                    "target_user": "admin",
                    "target_account_id": "LOCAL_SAM\\admin",
                    "domain_status": "LOCAL_SAM",
                    "domain_namespace": "LOCAL_SAM"
                }
            }
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-b1", json.dumps(d1)))
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-b2", json.dumps(d2)))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("ev-b1")
            engine.process_event("ev-b2")
            conn.commit()

            cursor = conn.execute("SELECT incident_id, max_severity FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["max_severity"], "HIGH")

    def test_case_c_same_domain_account_across_two_agents_correlates(self):
        with get_db_connection() as conn:
            d1 = {
                "detection_event_id": "ev-c1",
                "timestamp": "2026-10-03T10:00:00Z",
                "agent_id": "agent-1",
                "hostname": "workstation-1",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 1.0,
                "severity": "MEDIUM",
                "detector_name": "test_detector",
                "evidence": {
                    "target_user": "alice",
                    "target_domain": "CORP",
                    "target_account_id": "DOMAIN:CORP\\alice",
                    "domain_status": "OBSERVED_DOMAIN",
                    "domain_namespace": "DOMAIN:CORP"
                }
            }
            d2 = {
                "detection_event_id": "ev-c2",
                "timestamp": "2026-10-03T10:10:00Z",
                "agent_id": "agent-2",
                "hostname": "workstation-2",
                "os": "Windows",
                "source_event_id": "src-2",
                "detection_type": "windows_bruteforce_rule",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "test_detector",
                "evidence": {
                    "target_user": "alice",
                    "target_domain": "CORP",
                    "target_account_id": "DOMAIN:CORP\\alice",
                    "domain_status": "OBSERVED_DOMAIN",
                    "domain_namespace": "DOMAIN:CORP"
                }
            }
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-c1", json.dumps(d1)))
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-c2", json.dumps(d2)))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("ev-c1")
            engine.process_event("ev-c2")
            conn.commit()

            cursor = conn.execute("SELECT incident_id, max_severity FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["max_severity"], "HIGH")

            cursor = conn.execute("SELECT entity_type, entity_value FROM incident_entities WHERE incident_id = ?", (incidents[0]["incident_id"],))
            entities = {(r["entity_type"], r["entity_value"]) for r in cursor.fetchall()}
            self.assertIn(("domain_account", "DOMAIN:CORP\\alice"), entities)

    def test_case_d_legacy_bare_username_endpoint_scoped(self):
        with get_db_connection() as conn:
            d1 = {
                "detection_event_id": "ev-d1",
                "timestamp": "2026-10-03T10:00:00Z",
                "agent_id": "agent-1",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "legacy_rule",
                "confidence": 1.0,
                "severity": "LOW",
                "detector_name": "test_detector",
                "evidence": {"username": "admin"}
            }
            d2 = {
                "detection_event_id": "ev-d2",
                "timestamp": "2026-10-03T10:05:00Z",
                "agent_id": "agent-2",
                "hostname": "host-2",
                "os": "Windows",
                "source_event_id": "src-2",
                "detection_type": "legacy_rule",
                "confidence": 1.0,
                "severity": "LOW",
                "detector_name": "test_detector",
                "evidence": {"username": "admin"}
            }
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-d1", json.dumps(d1)))
            conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", ("ev-d2", json.dumps(d2)))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("ev-d1")
            engine.process_event("ev-d2")
            conn.commit()

            cursor = conn.execute("SELECT incident_id FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 2)

    def test_incident_agent_matching_and_mismatch_isolation(self):
        """
        Task 1: Incident agent matching and mismatch isolation:
        - Matching agent_id correlates into existing incident.
        - Mismatching agent_id creates a separate incident.
        """
        with get_db_connection() as conn:
            d1 = {
                "detection_event_id": "ev-agent-1a",
                "timestamp": "2026-10-03T10:00:00Z",
                "agent_id": "agent-1",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "rule-1",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "det",
                "evidence": {}
            }
            d2 = {
                "detection_event_id": "ev-agent-1b",
                "timestamp": "2026-10-03T10:05:00Z",
                "agent_id": "agent-1",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-2",
                "detection_type": "rule-1",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "det",
                "evidence": {}
            }
            d3 = {
                "detection_event_id": "ev-agent-2a",
                "timestamp": "2026-10-03T10:10:00Z",
                "agent_id": "agent-2",
                "hostname": "host-1",
                "os": "Windows",
                "source_event_id": "src-3",
                "detection_type": "rule-1",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "det",
                "evidence": {}
            }
            for d in (d1, d2, d3):
                conn.execute("INSERT INTO events (detection_event_id, data, quarantine_status) VALUES (?, ?, 'ACTIVE_VERIFIED')",
                             (d["detection_event_id"], json.dumps(d)))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("ev-agent-1a")
            engine.process_event("ev-agent-1b")
            engine.process_event("ev-agent-2a")
            conn.commit()

            # ev-agent-1a and ev-agent-1b share one incident; ev-agent-2a creates a separate incident
            cursor = conn.execute("SELECT incident_id FROM incidents")
            incidents = cursor.fetchall()
            self.assertEqual(len(incidents), 2)

            # Verify incident 1 contains ev-agent-1a and ev-agent-1b
            ev_rows_1 = conn.execute("""
                SELECT detection_event_id FROM incident_evidence
                WHERE incident_id IN (
                    SELECT incident_id FROM incident_entities WHERE entity_type = 'agent_id' AND entity_value = 'agent-1'
                )
            """).fetchall()
            ev_ids_1 = {r["detection_event_id"] for r in ev_rows_1}
            self.assertEqual(ev_ids_1, {"ev-agent-1a", "ev-agent-1b"})

            # Verify incident 2 contains only ev-agent-2a
            ev_rows_2 = conn.execute("""
                SELECT detection_event_id FROM incident_evidence
                WHERE incident_id IN (
                    SELECT incident_id FROM incident_entities WHERE entity_type = 'agent_id' AND entity_value = 'agent-2'
                )
            """).fetchall()
            ev_ids_2 = {r["detection_event_id"] for r in ev_rows_2}
            self.assertEqual(ev_ids_2, {"ev-agent-2a"})

    def test_legacy_incident_without_agent_id_not_matched_to_endpoint(self):
        """
        Task 1: Existing legacy incident without agent_id entity:
        - Must NOT be automatically matched to an incoming event with an agent_id.
        - Must match an incoming event without an agent_id.
        """
        with get_db_connection() as conn:
            # Seed legacy incident with hostname entity only
            legacy_inc_id = "inc-legacy-no-agent"
            now = datetime.now(timezone.utc).isoformat()
            conn.execute("""
                INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, status, max_severity)
                VALUES (?, ?, ?, ?, ?, 'OPEN', 'LOW')
            """, (legacy_inc_id, now, now, now, now))
            conn.execute("""
                INSERT INTO incident_entities (incident_id, entity_type, entity_value)
                VALUES (?, 'hostname', 'host-legacy')
            """, (legacy_inc_id,))
            conn.commit()

            # Event WITH agent_id arrives for host-legacy
            ev_with_agent = {
                "detection_event_id": "ev-with-agent",
                "timestamp": now,
                "agent_id": "AGT-WIN-01",
                "hostname": "host-legacy",
                "os": "Windows",
                "source_event_id": "src-1",
                "detection_type": "rule-1",
                "confidence": 1.0,
                "severity": "HIGH",
                "detector_name": "det",
                "evidence": {}
            }
            conn.execute("INSERT INTO events (detection_event_id, data, quarantine_status) VALUES (?, ?, 'ACTIVE_VERIFIED')",
                         ("ev-with-agent", json.dumps(ev_with_agent)))
            conn.commit()

            engine = EvidenceFusionEngine(conn)
            engine.process_event("ev-with-agent")
            conn.commit()

            # Must NOT attach to legacy_inc_id; must create a new incident
            cursor = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = 'ev-with-agent'")
            assigned_inc = cursor.fetchone()["incident_id"]
            self.assertNotEqual(assigned_inc, legacy_inc_id)

    def test_fusion_batch_query_enforces_quarantine_eligibility(self):
        """
        Task 2: Batch query must join with events and process ONLY ACTIVE_VERIFIED or RELEASED events.
        Pre-populated GAP_QUARANTINED, LEGACY_UNVERIFIED, NULL-status, and missing events must NOT be processed.
        """
        now = datetime.now(timezone.utc).isoformat()
        events_data = {
            "ev-active": ("ACTIVE_VERIFIED", {"detection_event_id": "ev-active", "timestamp": now, "agent_id": "a1", "hostname": "h1", "os": "Windows", "source_event_id": "s1", "detection_type": "r", "confidence": 1.0, "severity": "L", "detector_name": "d", "evidence": {}}),
            "ev-released": ("RELEASED", {"detection_event_id": "ev-released", "timestamp": now, "agent_id": "a1", "hostname": "h1", "os": "Windows", "source_event_id": "s2", "detection_type": "r", "confidence": 1.0, "severity": "L", "detector_name": "d", "evidence": {}}),
            "ev-gap": ("GAP_QUARANTINED", {"detection_event_id": "ev-gap", "timestamp": now, "agent_id": "a1", "hostname": "h1", "os": "Windows", "source_event_id": "s3", "detection_type": "r", "confidence": 1.0, "severity": "L", "detector_name": "d", "evidence": {}}),
            "ev-legacy": ("LEGACY_UNVERIFIED", {"detection_event_id": "ev-legacy", "timestamp": now, "agent_id": "a1", "hostname": "h1", "os": "Windows", "source_event_id": "s4", "detection_type": "r", "confidence": 1.0, "severity": "L", "detector_name": "d", "evidence": {}}),
            "ev-null": (None, {"detection_event_id": "ev-null", "timestamp": now, "agent_id": "a1", "hostname": "h1", "os": "Windows", "source_event_id": "s5", "detection_type": "r", "confidence": 1.0, "severity": "L", "detector_name": "d", "evidence": {}}),
        }

        with get_db_connection() as conn:
            for ev_id, (q_status, data) in events_data.items():
                conn.execute(
                    "INSERT INTO events (detection_event_id, data, quarantine_status) VALUES (?, ?, ?)",
                    (ev_id, json.dumps(data), q_status)
                )
                conn.execute(
                    "INSERT INTO fusion_event_state (detection_event_id, status, updated_at) VALUES (?, 'PENDING', ?)",
                    (ev_id, now)
                )

            conn.commit()

        worker = FusionWorker()
        worker.process_batch()

        with get_db_connection() as conn:
            # Active and Released MUST be processed
            row_act = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'ev-active'").fetchone()
            self.assertEqual(row_act["status"], "PROCESSED")

            row_rel = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'ev-released'").fetchone()
            self.assertEqual(row_rel["status"], "PROCESSED")

            # Ineligible events MUST remain PENDING and NOT processed
            row_gap = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'ev-gap'").fetchone()
            self.assertEqual(row_gap["status"], "PENDING")

            row_leg = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'ev-legacy'").fetchone()
            self.assertEqual(row_leg["status"], "PENDING")

            row_null = conn.execute("SELECT status FROM fusion_event_state WHERE detection_event_id = 'ev-null'").fetchone()
            self.assertEqual(row_null["status"], "PENDING")

if __name__ == '__main__':
    unittest.main()
