import importlib.util
import json
from pathlib import Path
import sqlite3

from app.db_compat import POSTGRES_PGVECTOR_DDL, get_storage_backend_info
from app.threat_graph import build_incident_threat_graph
from app.threat_intel import (
    ensure_threat_intel_schema,
    get_persisted_incident_ioc_matches,
    record_incident_ioc_matches,
    upsert_ioc,
)
from app.threat_memory import (
    admit_threat_memory,
    compute_local_embedding,
    cosine_similarity,
    invalidate_memory_entry,
    retrieve_similar_memories,
)


def _setup_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE events (
            detection_event_id TEXT PRIMARY KEY,
            agent_id TEXT,
            hostname TEXT,
            detection_type TEXT,
            severity TEXT,
            timestamp TEXT,
            data TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE incident_evidence (
            incident_id TEXT,
            detection_event_id TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE threat_context (
            incident_id TEXT,
            technique_id TEXT,
            technique_name TEXT,
            tactic TEXT
        )
        """
    )
    ensure_threat_intel_schema(conn)
    return conn


def test_w16_record_and_deduplicate_incident_ioc_matches():
    conn = _setup_conn()
    upsert_ioc(
        conn,
        ioc_type="ip",
        ioc_value="203.0.113.55",
        source="local_test_feed",
        confidence=0.85,
        description="Test bad IP",
    )
    ev = {"source_ip": "203.0.113.55", "evidence": {"process_name": "powershell.exe"}}
    m1 = record_incident_ioc_matches(conn, "inc-1", "ev-1", ev)
    m2 = record_incident_ioc_matches(conn, "inc-1", "ev-1", ev)
    assert len(m1) == 1
    assert len(m2) == 1
    persisted = get_persisted_incident_ioc_matches(conn, "inc-1")
    assert len(persisted) == 1
    assert persisted[0]["advisory_only"] is True
    assert persisted[0]["overrides_governance"] is False


def test_w18_threat_memory_trust_gate_versioning_retrieval_and_invalidation():
    conn = _setup_conn()
    # Reject contradicted / unverified / low trust
    ok, res = admit_threat_memory(
        conn,
        source_incident_id="inc-bad",
        summary="Unsupported claim",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        verified_claims=[],
        trust_score=0.90,
        verification_status="CONTRADICTED",
    )
    assert ok is False
    assert "verification_status_not_admissible" in res["reason"]

    ok, res = admit_threat_memory(
        conn,
        source_incident_id="inc-low",
        summary="Low trust claim",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        verified_claims=[],
        trust_score=0.20,
        verification_status="VERIFIED",
    )
    assert ok is False
    assert "trust_below_threshold" in res["reason"]

    # Admit valid verified memory
    ok, v1 = admit_threat_memory(
        conn,
        source_incident_id="inc-good-1",
        summary="Repeated SSH password failures from external host",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        verified_claims=[{"claim_id": "c1", "statement": "5 failures observed"}],
        trust_score=0.80,
        verification_status="VERIFIED",
    )
    assert ok is True
    assert v1["version"] == 1
    assert v1["advisory_only"] is True
    assert v1["authorizes_response"] is False

    # Same incident deduplicates
    ok, dup = admit_threat_memory(
        conn,
        source_incident_id="inc-good-1",
        summary="Repeated SSH password failures from external host",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        verified_claims=[],
        trust_score=0.80,
        verification_status="VERIFIED",
    )
    assert ok is True and dup["deduplicated"] is True

    # New incident with same fingerprint creates version 2
    ok, v2 = admit_threat_memory(
        conn,
        source_incident_id="inc-good-2",
        summary="Repeated SSH password failures from external host",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        verified_claims=[],
        trust_score=0.85,
        verification_status="VERIFIED",
    )
    assert ok is True and v2["version"] == 2

    # Similarity retrieval excludes own incident
    hits = retrieve_similar_memories(
        conn,
        query_text="SSH password failures external host",
        detection_types=["ssh_bruteforce"],
        mitre_techniques=["T1110"],
        exclude_incident_id="inc-other",
    )
    assert len(hits) == 1
    assert hits[0]["memory_id"] == v2["memory_id"]
    assert cosine_similarity(compute_local_embedding("ssh brute"), compute_local_embedding("ssh brute")) > 0.99

    # Invalidation removes from active search
    assert invalidate_memory_entry(conn, v2["memory_id"], "superseded_by_review") is True
    assert retrieve_similar_memories(conn, query_text="SSH password failures") == []


def test_w19_threat_graph_observed_vs_inferred():
    conn = _setup_conn()
    conn.execute(
        "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "ev-10",
            "agent-1",
            "win-pc1",
            "windows_bruteforce_rule",
            "HIGH",
            "2026-12-21T10:00:00Z",
            json.dumps({"username": "alice", "source_ip": "198.51.100.7", "evidence": {"process_name": "lsass.exe", "parent_process_name": "wininit.exe"}}),
        ),
    )
    conn.execute("INSERT INTO incident_evidence VALUES (?, ?)", ("inc-g1", "ev-10"))
    conn.execute("INSERT INTO threat_context VALUES (?, ?, ?, ?)", ("inc-g1", "T1110", "Brute Force", "Credential Access"))
    upsert_ioc(conn, ioc_type="ip", ioc_value="198.51.100.7", source="local", confidence=0.9)
    record_incident_ioc_matches(conn, "inc-g1", "ev-10", {"source_ip": "198.51.100.7"})

    g = build_incident_threat_graph(conn, "inc-g1")
    assert g["stats"]["node_count"] >= 7
    assert g["stats"]["observed_edges"] >= 5
    assert g["stats"]["inferred_edges"] >= 2
    assert g["advisory_only"] is True


def test_w22_db_compat_and_soc_manager_lifecycle():
    info = get_storage_backend_info()
    assert info["active_runtime_backend"] == "sqlite"
    assert info["pgvector_ddl_available"] is True
    assert "CREATE EXTENSION IF NOT EXISTS vector" in POSTGRES_PGVECTOR_DDL

    orch_path = Path(__file__).resolve().parents[2] / "manager" / "orchestrator.py"
    spec = importlib.util.spec_from_file_location("test_soc_mgr_orch", str(orch_path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _DummyWorker:
        def __init__(self):
            self.running = False
        def start(self):
            self.running = True
        def stop(self):
            self.running = False
        def is_alive(self):
            return self.running

    mgr = mod.SOCManagerOrchestrator(workers=[("fusion", _DummyWorker()), ("mitre", _DummyWorker())])
    assert mgr.start_all() == ["fusion", "mitre"]
    assert mgr.get_health_summary()["status"] == "HEALTHY"
    assert mgr.stop_all() == ["mitre", "fusion"]
    assert mgr.get_health_summary()["status"] == "STOPPED"
