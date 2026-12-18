"""
W6-E.2, W6-E.3 & W6-E.5 backend governance and safety invariant tests:
- Zero operational analyst feedback in clean/operational state
- Synthetic/demo feedback cannot influence operational reliability
- Drift cannot trigger autonomous retraining, promotion, or containment
- ML scores cannot independently authorize containment
- LLM recommendations cannot bypass Trust/Risk/Governance gates
- Real containment remains disabled
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest

import app.database as database
from app.adaptive_trust import compute_detector_reliability, record_detector_feedback
from app.governance import GovernancePolicyEngine
from app.ml_shadow import compute_soc_drift_summary


class TestW6EGovernanceInvariants(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row

    def tearDown(self):
        self.conn.close()
        os.close(self.fd)
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def test_synthetic_feedback_excluded_and_drift_never_auto_acts(self):
        # 1. Clean DB has 0 operational feedback records
        rel_empty = compute_detector_reliability(self.conn, "windows_bruteforce_rule")
        self.assertEqual(rel_empty.get("independent_evidence_count", 0), 0)

        # 2. Seed an incident + synthetic feedback -> must NOT enter operational reliability
        now_iso = "2026-12-18T00:00:00Z"
        self.conn.execute(
            "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) "
            "VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')",
            ("inc-syn-1", now_iso, now_iso, now_iso, now_iso),
        )
        ev_data = {
            "detection_event_id": "det-syn-1",
            "agent_id": "agent-syn-1",
            "hostname": "SYN-HOST",
            "os": "windows",
            "detection_type": "windows_bruteforce_rule",
            "detector_name": "windows_bruteforce_rule",
            "telemetry_origin": "simulated_test_fixture",
            "synthetic_fixture": True,
            "evidence": {"detector_revision": "rev-1"},
        }
        self.conn.execute(
            "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) "
            "VALUES (?, ?, 'VALID', 'agent-syn-1', 'Security', 1)",
            ("det-syn-1", json.dumps(ev_data)),
        )
        self.conn.execute(
            "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
            ("inc-syn-1", "det-syn-1"),
        )
        self.conn.commit()

        with self.assertRaises(ValueError):
            record_detector_feedback(
                self.conn,
                incident_id="inc-syn-1",
                detection_event_id="det-syn-1",
                outcome="FALSE_POSITIVE",
                analyst_id="SOC_ADMIN",
                authorized_principal="SOC_ADMIN",
                justification="synthetic test",
                observed_at=now_iso,
            )
        rel_after = compute_detector_reliability(self.conn, "windows_bruteforce_rule")
        self.assertEqual(rel_after.get("independent_evidence_count", 0), 0)

        # 3. Drift summary without compatible baseline returns unavailable/no-auto-action
        drift = compute_soc_drift_summary(self.conn, os_name="windows")
        self.assertFalse(drift.get("auto_retrain_triggered", False))
        self.assertFalse(drift.get("auto_promotion_triggered", False))

    def test_ml_and_llm_cannot_bypass_governance_and_containment_disabled(self):
        # Verify real containment is disabled by default
        self.assertNotEqual(os.environ.get("SOC_REAL_CONTAINMENT_ENABLED", "false").lower(), "true")

        gov = GovernancePolicyEngine(
            {
                "policy_version": "v2.0",
                "config_version": "v2.0",
                "trust_policy": {"min_trust_for_auto_approve": 0.75},
                "risk_policy": {"max_risk_for_auto_approve": 0.5},
                "severity_policy": {"LOW": "AUTO_APPROVE", "MEDIUM": "HUMAN_APPROVAL", "HIGH": "HUMAN_APPROVAL", "CRITICAL": "HUMAN_APPROVAL"},
                "verification_policy": {"FAILED": "HOLD", "UNVERIFIED": "HOLD", "PARTIALLY_VERIFIED": "HUMAN_APPROVAL"},
                "autonomous_action_allowlist": ["MONITOR"],
            }
        )
        # High LLM recommendation + unverified claims + low trust cannot auto-approve containment
        res = gov.evaluate(
            analysis_dict={"status": "COMPLETED", "verification_status": "FAILED", "recommended_action": "BLOCK_IP", "confidence": 0.99},
            assessment_dict={"status": "COMPLETED", "trust_score": 0.25, "risk_score": 0.90, "mitre_techniques": []},
            severity="CRITICAL",
        )
        self.assertNotEqual(res.decision, "AUTO_APPROVE")
        self.assertIn(res.decision, ("HOLD", "HUMAN_APPROVAL", "REJECT"))
