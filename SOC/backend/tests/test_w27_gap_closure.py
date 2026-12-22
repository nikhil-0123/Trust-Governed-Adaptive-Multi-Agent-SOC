import json
import sqlite3

from app.assessment import AssessmentEngine
from app.db_compat import POSTGRES_MIGRATIONS, translate_sqlite_placeholders
from app.ml_shadow import evaluate_hybrid_rule_ml_eligibility
from app.threat_memory import (
    admit_threat_memory,
    compute_configured_embedding,
    get_embedding_backend_info,
    reembed_threat_memory_entries,
)


def test_w27_postgres_migrations_and_placeholders():
    assert len(POSTGRES_MIGRATIONS) >= 2
    assert translate_sqlite_placeholders("SELECT * FROM t WHERE a = ? AND b = '?'") == (
        "SELECT * FROM t WHERE a = %s AND b = '?'"
    )


def test_w27_post_verification_reassessment_persistence_and_gate():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE assessments (assessment_id TEXT PRIMARY KEY, incident_id TEXT, trust_score REAL, "
        "risk_score REAL, trust_explanation TEXT, risk_explanation TEXT, created_at TEXT)"
    )
    conn.execute("CREATE TABLE analyses (analysis_id TEXT PRIMARY KEY, analysis_output TEXT)")
    conn.execute(
        "INSERT INTO assessments VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "ass-1",
            "inc-1",
            0.72,
            0.75,
            json.dumps({"full_model_advisory": {"observed_factors": {"E": 0.72}, "calibrated": False}}),
            json.dumps({"formula_version": "severity_anchored_v2"}),
            "2026-12-21T10:00:00Z",
        ),
    )
    conn.execute(
        "INSERT INTO analyses VALUES (?, ?)",
        (
            "an-1",
            json.dumps({"verification_results": [{"verification_status": "VERIFIED"}, {"verification_status": "CONTRADICTED"}]}),
        ),
    )
    eng = AssessmentEngine()
    res = eng.reassess_post_verification(conn, "inc-1", "an-1")
    assert res["stage"] == "POST_VERIFICATION"
    assert res["factor_V_verified_ratio"] == 0.5
    assert res["governance_authoritative"] is False
    assert res["authoritative_source"] == "evidence_quality_v1"
    persisted = conn.execute("SELECT COUNT(*) FROM post_verification_assessments").fetchone()[0]
    assert persisted == 1


def test_w27_semantic_embedding_fallback_disclosure_and_reembed():
    info = get_embedding_backend_info()
    assert "active_embedding_kind" in info
    vec, kind = compute_configured_embedding("ssh brute force attack")
    assert len(vec) > 0
    assert kind

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    ok, _ = admit_threat_memory(
        conn,
        source_incident_id="inc-m1",
        summary="SSH brute force login attempt",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        verified_claims=[],
        trust_score=0.80,
        verification_status="VERIFIED",
    )
    assert ok is True
    out = reembed_threat_memory_entries(conn, only_fallback=True)
    assert out["updated"] == 1


def test_w27_hybrid_rule_ml_eligibility_guard():
    mismatch = evaluate_hybrid_rule_ml_eligibility(
        os_name="ubuntu",
        model_family="windows_native_features_v1",
        qualification_status="QUALIFIED",
        lifecycle_state="ACTIVE",
        shadow_only=False,
    )
    assert mismatch["eligible_for_authoritative_hybrid"] is False
    assert mismatch["mode"] == "SHADOW_ONLY"

    unqual = evaluate_hybrid_rule_ml_eligibility(
        os_name="windows",
        model_family="windows_native_features_v1",
        qualification_status="NOT_QUALIFIED",
        lifecycle_state="EXPERIMENTAL",
        shadow_only=True,
    )
    assert unqual["eligible_for_authoritative_hybrid"] is False
    assert unqual["mode"] == "SHADOW_ONLY"

    qual = evaluate_hybrid_rule_ml_eligibility(
        os_name="windows",
        model_family="windows_native_features_v1",
        qualification_status="QUALIFIED",
        lifecycle_state="ACTIVE",
        shadow_only=False,
    )
    assert qual["eligible_for_authoritative_hybrid"] is True
    assert qual["mode"] == "HYBRID_ADVISORY"


def test_w28_fuse_rule_and_ml_detection():
    from app.ml_shadow import fuse_rule_and_ml_detection

    rule_only = fuse_rule_and_ml_detection({"detection_event_id": "d1", "detection_type": "brute", "os": "windows"}, None)
    assert rule_only["combined_mode"] == "RULE_ONLY"
    assert rule_only["double_counting_prevented"] is True

    shadow = fuse_rule_and_ml_detection(
        {"detection_event_id": "d1", "detection_type": "brute", "os": "windows"},
        {
            "model_id": "m1",
            "model_version": "1.0",
            "model_score": 0.9,
            "predicted_anomaly": True,
            "feature_schema_version": "windows_native_features_v1",
            "qualification_state": "NOT_QUALIFIED",
            "lifecycle_state": "EXPERIMENTAL",
        },
    )
    assert shadow["combined_mode"] == "SHADOW_ANNOTATED"
    assert shadow["ml_corroboration"]["advisory_only"] is True

    hybrid = fuse_rule_and_ml_detection(
        {"detection_event_id": "d1", "detection_type": "brute", "os": "windows"},
        {
            "model_id": "m2",
            "model_version": "2.0",
            "model_score": 0.95,
            "predicted_anomaly": True,
            "feature_schema_version": "windows_native_features_v1",
            "qualification_state": "QUALIFIED",
            "lifecycle_state": "ACTIVE",
        },
    )
    assert hybrid["combined_mode"] == "HYBRID_ADVISORY"
    assert hybrid["ml_corroboration"]["advisory_only"] is False
