import json
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

import app.database as database
from app.assessment import AssessmentEngine
from app.governance import GovernancePolicyEngine
from app.governance_worker import GovernanceWorker
from app.mitre import MitreEngine, _resolve_w5_evidence_rules
from app.ml_shadow import fuse_rule_and_ml_detection


def _new_db(tmp_path: Path) -> sqlite3.Connection:
    db_path = tmp_path / "w36_soc.db"
    orig = database.DB_PATH
    database.DB_PATH = str(db_path)
    try:
        database.init_db()
    finally:
        database.DB_PATH = orig
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def test_w36_fuse_reads_endpoint_ml_provenance_without_central_vectors():
    rule_with_corr = {
        "detection_event_id": "det-1",
        "detection_type": "windows_bruteforce",
        "os": "Windows",
        "evidence": {
            "ml_corroboration": {
                "combined_mode": "HYBRID_AUTHORITATIVE",
                "authoritative": True,
                "predicted_anomaly": True,
                "double_counting_prevented": True,
                "models": [{"model_id": "win_iforest", "model_version": "1.0.0"}],
            }
        },
    }
    fused = fuse_rule_and_ml_detection(rule_with_corr, None)
    assert fused["combined_mode"] == "HYBRID_ADVISORY"
    assert fused["primary_source"] == "rule_engine"
    assert fused["ml_corroboration"]["advisory_only"] is False
    assert fused["double_counting_prevented"] is True

    exp_event = {
        "detection_event_id": "det-2",
        "detection_type": "windows_experimental_ml_anomaly",
        "os": "Windows",
        "evidence": {
            "ml_detection": True,
            "experimental_ml_only": True,
            "authoritative": False,
            "model_id": "windows_xgb_lmd2023_public",
            "model_version": "3.0.0",
            "score": 0.81,
            "threshold_value": 0.50,
            "validation_status": "NOT_QUALIFIED",
            "lifecycle_state": "EXPERIMENTAL",
            "feature_schema": "windows_native_features_v1",
        },
    }
    fused_exp = fuse_rule_and_ml_detection(exp_event, None)
    assert fused_exp["combined_mode"] == "EXPERIMENTAL_DEMO_ONLY"
    assert fused_exp["ml_corroboration"]["experimental_ml_only"] is True
    assert fused_exp["ml_corroboration"]["advisory_only"] is True


def test_w36_ml_anomalies_are_intentionally_unmapped_in_mitre():
    mitre = MitreEngine()
    for det_type in (
        "windows_ml_anomaly",
        "ubuntu_ml_anomaly",
        "windows_experimental_ml_anomaly",
        "ubuntu_experimental_ml_anomaly",
    ):
        handled, rules = _resolve_w5_evidence_rules(det_type, {}, mitre.rules_by_tech)
        assert handled is True
        assert rules == []


def test_w36_experimental_ml_excluded_from_trust_and_blocked_from_containment(tmp_path):
    conn = _new_db(tmp_path)
    now = datetime.now(timezone.utc).isoformat()
    inc_id = str(uuid.uuid4())
    det_id = "exp-det-" + uuid.uuid4().hex[:12]
    ass_id = str(uuid.uuid4())
    an_id = str(uuid.uuid4())

    payload = {
        "detection_event_id": det_id,
        "timestamp": now,
        "agent_id": "agent-win-1",
        "hostname": "WIN-TEST",
        "os": "Windows",
        "source_event_id": "src-exp-1",
        "detection_type": "windows_experimental_ml_anomaly",
        "confidence": 0.35,
        "severity": "LOW",
        "detector_name": "windows_local_ml_experimental_demo",
        "evidence": {
            "ml_detection": True,
            "experimental_ml_only": True,
            "authoritative": False,
            "source_ip": "203.0.113.55",
        },
    }
    conn.execute(
        "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES (?, 'Security', 1, 'ACTIVE', ?)",
        ("agent-win-1", now),
    )
    conn.execute(
        "INSERT INTO events (detection_event_id, agent_id, channel, channel_epoch, quarantine_status, data, ingested_at) VALUES (?, ?, 'Security', 1, 'ACTIVE_VERIFIED', ?, ?)",
        (det_id, "agent-win-1", json.dumps(payload), now),
    )
    conn.execute(
        "INSERT INTO incidents (incident_id, status, max_severity, first_seen, last_seen, created_at, updated_at, latest_assessment_id, latest_analysis_id) "
        "VALUES (?, 'OPEN', 'LOW', ?, ?, ?, ?, ?, ?)",
        (inc_id, now, now, now, now, ass_id, an_id),
    )
    conn.execute(
        "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
        (inc_id, det_id),
    )
    conn.commit()

    # 1. Assessment must exclude experimental_ml_only from trust/evidence volume
    ass_engine = AssessmentEngine()
    ass_engine.process_incident(conn, inc_id)
    ass_row = conn.execute(
        "SELECT status, trust_score, input_snapshot FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
        (inc_id,),
    ).fetchone()
    assert ass_row["status"] == "INSUFFICIENT_DATA"
    assert ass_row["trust_score"] is None
    assert "EXPERIMENTAL_ML_NON_AUTHORITATIVE_ONLY" in json.loads(ass_row["input_snapshot"])["missingness_reasons"]

    # 2. Even if an upstream analysis had a recommendation, GovernanceWorker must force HOLD & clear authorized_actions
    conn.execute(
        "INSERT INTO assessments (assessment_id, incident_id, status, trust_score, risk_score, formula_version, config_version, input_snapshot, created_at) "
        "VALUES (?, ?, 'COMPLETED', 0.85, 0.25, 'severity_anchored_v2', 'v2.0', ?, ?)",
        (ass_id, inc_id, json.dumps({"confidence_coverage_complete": True, "confidence_coverage": 1.0}), now),
    )
    analysis_out = {
        "status": "COMPLETED",
        "claims": [{"claim_id": "c1"}],
        "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
        "recommendations": [{"type": "BLOCK_SOURCE", "supporting_claims": ["c1"], "target": "203.0.113.55"}],
        "uncertainty": {"overall_confidence": 0.9},
    }
    conn.execute(
        "INSERT INTO analyses (analysis_id, incident_id, assessment_id, assessment_snapshot, status, model_provenance, prompt_versions, analysis_output, created_at) "
        "VALUES (?, ?, ?, '{}', 'COMPLETED', '{}', '{}', ?, ?)",
        (an_id, inc_id, ass_id, json.dumps(analysis_out), now),
    )
    conn.commit()

    gov_worker = GovernanceWorker.__new__(GovernanceWorker)
    gov_worker.config = {
        "policy_version": "v2.0",
        "config_version": "v2.0",
        "trust_policy": {"global_reject_max_trust_threshold": 0.2, "auto_approve_min_trust": 0.8},
        "risk_policy": {"auto_approve_max_risk": 0.5},
        "severity_policy": {"LOW": "HUMAN_APPROVAL"},
        "verification_policy": {"VERIFIED": "HUMAN_APPROVAL"},
        "autonomous_action_allowlist": ["BLOCK_SOURCE"],
        "mitre_restrictions": {},
        "confidence_threshold": {"auto_approve_min_confidence": 0.8},
    }
    gov_worker.engine = GovernancePolicyEngine(gov_worker.config)
    gov_worker.adaptive_trust_config = {"governance_mode": "disabled"}
    gov_worker.approval_timeout_seconds = 900
    gov_worker._clock_fn = lambda: datetime.now(timezone.utc)

    gov_worker._process_incident(conn, inc_id, ass_id, an_id)
    dec_row = conn.execute("SELECT decision, reason, input_snapshot FROM governance_decisions WHERE incident_id = ?", (inc_id,)).fetchone()
    assert dec_row["decision"] == "HOLD"
    assert "Experimental non-authoritative ML" in dec_row["reason"]
    snap = json.loads(dec_row["input_snapshot"])
    assert snap["authorized_actions"] == []
