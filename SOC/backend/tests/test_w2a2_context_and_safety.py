import http.server
import json
import os
import sqlite3
import tempfile
import threading
import unittest

import app.database as database
from app.evidence_validator import EvidenceValidator
from app.reasoning.context_budget import (
    build_budgeted_analysis_payload,
    build_budgeted_verification_payload,
    compute_user_token_budget,
    estimate_tokens,
)
from app.reasoning.synthesis import ALLOWED_RECOMMENDATION_TYPES, SynthesisAgent, SynthesisInput
from app.reasoning.verification import VerificationAgent, VerificationInput
from app.reasoning_agents import AnalysisAgent, AnalysisInput
from app.reasoning_models import Claim, VerificationResult
from app.reasoning_provider import OllamaLLMProvider


def _make_events(n: int, *, include_contradiction: bool = False):
    evs = []
    for i in range(n):
        evs.append(
            {
                "detection_event_id": f"ev-w2a2-{i:03d}",
                "timestamp": f"2026-12-16T10:00:{i % 60:02d}Z",
                "agent_id": "agt-1",
                "hostname": "WIN-TEST-01",
                "os": "windows",
                "event_type": "windows_process_creation",
                "source_ip": "192.168.100.10",
                "username": "alice",
                "severity": "HIGH" if i % 5 == 0 else "MEDIUM",
                "detection_type": "SUSPICIOUS_POWERSHELL_ENCODED",
                "confidence": 0.88,
                "evidence": {
                    "channel": "Security",
                    "windows_event_id": 4688,
                    "process_name": "powershell.exe",
                    "command_line": f"powershell.exe -NoP -Command Write-Output item_{i} " + ("A" * 240),
                },
            }
        )
    if include_contradiction:
        evs.append(
            {
                "detection_event_id": "ev-w2a2-contra",
                "timestamp": "2026-12-16T10:01:00Z",
                "agent_id": "agt-1",
                "hostname": "WIN-TEST-01",
                "os": "windows",
                "event_type": "telemetry_integrity_audit",
                "severity": "LOW",
                "detection_type": "CONTRADICTORY_HEALTH_CHECK",
                "confidence": 0.92,
                "evidence": {
                    "channel": "Security",
                    "detector_name": "contradictory_audit",
                    "is_contradicted": True,
                    "contradicts_event_id": "ev-w2a2-000",
                    "note": "Benign scheduled task confirmed",
                },
            }
        )
    return evs


class TestW2A2ContextAndSafety(unittest.TestCase):
    def setUp(self):
        self.orig_db = database.DB_PATH
        fd, self.temp_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        database.DB_PATH = self.temp_db
        database.init_db()
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO incidents (incident_id, first_seen, last_seen, max_severity, status, created_at, updated_at) "
                "VALUES ('inc-w2a2', '2026-12-16T10:00:00Z', '2026-12-16T10:01:00Z', 'HIGH', 'OPEN', '2026-12-16T10:00:00Z', '2026-12-16T10:01:00Z')"
            )
            for ev in _make_events(5, include_contradiction=True):
                conn.execute("INSERT INTO events (detection_event_id, data) VALUES (?, ?)", (ev["detection_event_id"], json.dumps(ev)))
                conn.execute("INSERT INTO incident_evidence (incident_id, detection_event_id) VALUES ('inc-w2a2', ?)", (ev["detection_event_id"],))
            conn.commit()

    def tearDown(self):
        database.DB_PATH = self.orig_db
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)

    def test_01_context_budget_for_20_50_100_events_never_silently_truncates(self):
        avail_tok, avail_chars, _ = compute_user_token_budget(
            num_ctx=4096,
            max_tokens=1024,
            system_prompt="System prompt" * 30,
            schema_obj={"type": "object"},
            max_prompt_chars=48000,
        )
        for n in (20, 50, 100):
            evs = _make_events(n, include_contradiction=True)
            payload_str, cov = build_budgeted_analysis_payload(
                incident_id="inc-w2a2",
                assessment_id="asmt-1",
                incident_summary={"incident_id": "inc-w2a2"},
                evidence=evs,
                authoritative_mitre_context=[],
                assessment_snapshot={"assessment_id": "asmt-1", "trust_score": 0.8, "risk_score": 0.7, "status": "COMPLETED"},
                avail_tokens=avail_tok,
                avail_chars=avail_chars,
            )
            self.assertLessEqual(estimate_tokens(payload_str), avail_tok)
            self.assertLessEqual(len(payload_str), avail_chars)
            self.assertEqual(len(cov["included_evidence_ids"]) + len(cov["omitted_evidence_ids"]), n + 1)
            if cov["omitted_evidence_ids"]:
                self.assertFalse(cov["context_coverage_complete"])

    def test_02_verification_prioritizes_contradictory_evidence_and_abstains_if_omitted(self):
        evs = _make_events(40, include_contradiction=True)
        claim = Claim(
            claim_id="c1",
            incident_id="inc-w2a2",
            claim_type="EXECUTION_CHAIN",
            statement="Suspicious powershell",
            reasoning_summary="Event 4688",
            supporting_evidence=["ev-w2a2-000"],
            mitre_techniques=["T1059.001"],
            confidence=0.9,
            agent_id="AnalysisAgent",
        )
        # Normal budget: both supporting ev-w2a2-000 and ev-w2a2-contra MUST be included before filler events
        _, cov_ok = build_budgeted_verification_payload(
            incident_id="inc-w2a2",
            assessment_id="asmt-1",
            claim_dict=claim.model_dump(),
            evidence=evs,
            authoritative_mitre_context=[],
            assessment_snapshot={"assessment_id": "asmt-1", "trust_score": 0.8, "risk_score": 0.7, "status": "COMPLETED"},
            avail_tokens=1500,
            avail_chars=6000,
        )
        self.assertIn("ev-w2a2-000", cov_ok["included_evidence_ids"])
        self.assertIn("ev-w2a2-contra", cov_ok["included_evidence_ids"])
        self.assertFalse(cov_ok["contradictory_evidence_omitted"])

        # Ultra-tight budget (forces omission of ev-w2a2-contra) -> VerificationAgent MUST abstain deterministically
        prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", num_ctx=1024, max_tokens=800)
        agent = VerificationAgent(prov, EvidenceValidator(), {"model": "qwen3:4b", "prompt_versions": {"verification": "verification_v2"}})
        with database.get_db_connection() as conn:
            res = agent.verify_claim(
                VerificationInput(
                    incident_id="inc-w2a2",
                    assessment_id="asmt-1",
                    claim=claim,
                    evidence=evs[:5] + [evs[-1]],  # includes ev-w2a2-000..004 + ev-w2a2-contra in DB
                    authoritative_mitre_context=[],
                    assessment_snapshot={"assessment_id": "asmt-1"},
                ),
                conn,
            )
        self.assertEqual(res.verification_status, "INSUFFICIENT_EVIDENCE")
        self.assertTrue(agent.last_call_metadata.get("skipped"))
        self.assertEqual(agent.last_call_metadata.get("skip_reason"), "INCOMPLETE_VERIFICATION_CONTEXT")

    def test_03_ollama_schemas_framing_and_invalid_recommendation_type_rejected(self):
        seen_requests = []

        class _StubHandler(http.server.BaseHTTPRequestHandler):
            mode = "bad_rec"

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if self.path == "/api/version":
                    self.wfile.write(b'{"version":"0.40.22"}')
                else:
                    self.wfile.write(b'{"models":[{"name":"qwen3:4b","digest":"d1"}]}')

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
                seen_requests.append(req)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if "Verification Agent" in req["messages"][0]["content"]:
                    content = json.dumps({
                        "verification_status": "VERIFIED",
                        "verification_reason": "ok",
                        "supporting_evidence": ["ev-w2a2-000"],
                        "contradictory_evidence": [],
                        "confidence": 0.9,
                    })
                else:
                    content = json.dumps({
                        "incident_summary": "Summary",
                        "evidence_summary": "Evidence",
                        "proposed_mitre_context": [],
                        "uncertainty": {"description": "none", "factors": []},
                        "recommendations": [
                            {"type": "RECOMMENDED", "status": "RECOMMENDED", "reason": "bad type", "supporting_claims": ["c1"]}
                        ],
                    })
                self.wfile.write(json.dumps({"message": {"content": content}, "eval_count": 20, "prompt_eval_count": 50}).encode("utf-8"))

            def log_message(self, format, *args):
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            prov = OllamaLLMProvider(base_url=f"http://127.0.0.1:{srv.server_address[1]}", num_ctx=4096, max_tokens=512)
            cfg = {"model": "qwen3:4b", "prompt_versions": {"verification": "verification_v2", "synthesis": "synthesis_v2"}}
            claim = Claim(
                claim_id="c1",
                incident_id="inc-w2a2",
                claim_type="EXECUTION_CHAIN",
                statement="PowerShell execution",
                reasoning_summary="4688",
                supporting_evidence=["ev-w2a2-000"],
                mitre_techniques=["T1059.001"],
                confidence=0.9,
                agent_id="AnalysisAgent",
            )
            evs = _make_events(2)
            with database.get_db_connection() as conn:
                ver_agent = VerificationAgent(prov, EvidenceValidator(), cfg)
                vr = ver_agent.verify_claim(
                    VerificationInput(
                        incident_id="inc-w2a2",
                        assessment_id="asmt-1",
                        claim=claim,
                        evidence=evs,
                        authoritative_mitre_context=[],
                        assessment_snapshot={"assessment_id": "asmt-1"},
                    ),
                    conn,
                )
            self.assertEqual(vr.verification_status, "VERIFIED")
            # Verification schema constrained supporting_evidence to supplied_ids and framed untrusted telemetry
            v_req = seen_requests[0]
            v_user = json.loads(v_req["messages"][1]["content"])
            self.assertEqual(v_user["_data_boundary"], "UNTRUSTED_TELEMETRY_PASSIVE_DATA_ONLY")
            self.assertEqual(
                v_req["format"]["properties"]["supporting_evidence"]["items"]["enum"],
                ["ev-w2a2-000", "ev-w2a2-001"],
            )

            synth_agent = SynthesisAgent(prov, cfg)
            final = synth_agent.synthesize(
                SynthesisInput(
                    analysis_id="a1",
                    incident_id="inc-w2a2",
                    assessment_id="asmt-1",
                    incident_context={"incident_id": "inc-w2a2"},
                    evidence=evs,
                    candidate_claims=[claim],
                    rejected_claims=[],
                    verification_results=[vr],
                    authoritative_mitre_context=[],
                    proposed_mitre_context=[],
                    assessment_snapshot={"assessment_id": "asmt-1"},
                )
            )
            s_req = seen_requests[1]
            s_user = json.loads(s_req["messages"][1]["content"])
            self.assertEqual(s_user["_data_boundary"], "UNTRUSTED_TELEMETRY_PASSIVE_DATA_ONLY")
            self.assertEqual(
                set(s_req["format"]["$defs"]["Recommendation"]["properties"]["type"]["enum"]),
                set(ALLOWED_RECOMMENDATION_TYPES),
            )
            # Invalid type "RECOMMENDED" MUST be rejected fail-closed (not converted into an authorized action)
            self.assertEqual(final.recommendations, [])
            self.assertEqual(synth_agent.last_call_metadata.get("rejected_invalid_recommendation_types"), ["RECOMMENDED"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_04_verified_and_contradicted_require_identifiable_evidence_ids(self):
        seen_mode = {"status": "CONTRADICTED"}

        class _ReqEvHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"version":"0.40.22"}' if self.path == "/api/version" else b'{"models":[{"name":"qwen3:4b","digest":"d1"}]}')

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                content = json.dumps({
                    "verification_reason": "test",
                    "supporting_evidence": [],
                    "contradictory_evidence": [],
                    "verification_status": seen_mode["status"],
                    "confidence": 0.9,
                })
                self.wfile.write(json.dumps({"message": {"content": content}, "eval_count": 10, "prompt_eval_count": 20}).encode("utf-8"))

            def log_message(self, format, *args):
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ReqEvHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            prov = OllamaLLMProvider(base_url=f"http://127.0.0.1:{srv.server_address[1]}", num_ctx=4096, max_tokens=512)
            cfg = {"model": "qwen3:4b", "prompt_versions": {"verification": "verification_v2"}}
            claim = Claim(
                claim_id="c1",
                incident_id="inc-w2a2",
                claim_type="EXECUTION_CHAIN",
                statement="PowerShell execution",
                reasoning_summary="4688",
                supporting_evidence=["ev-w2a2-000"],
                mitre_techniques=["T1059.001"],
                confidence=0.9,
                agent_id="AnalysisAgent",
            )
            evs = _make_events(1)
            ver_agent = VerificationAgent(prov, EvidenceValidator(), cfg)
            with database.get_db_connection() as conn:
                seen_mode["status"] = "CONTRADICTED"
                res1 = ver_agent.verify_claim(
                    VerificationInput(incident_id="inc-w2a2", assessment_id="asmt-1", claim=claim, evidence=evs, authoritative_mitre_context=[], assessment_snapshot={"assessment_id": "asmt-1"}),
                    conn,
                )
                self.assertEqual(res1.verification_status, "INSUFFICIENT_EVIDENCE")

                seen_mode["status"] = "VERIFIED"
                res2 = ver_agent.verify_claim(
                    VerificationInput(incident_id="inc-w2a2", assessment_id="asmt-1", claim=claim, evidence=evs, authoritative_mitre_context=[], assessment_snapshot={"assessment_id": "asmt-1"}),
                    conn,
                )
                self.assertEqual(res2.verification_status, "INSUFFICIENT_EVIDENCE")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_05_w2d_burst_compaction_preserves_outliers_contradictions_and_coverage(self):
        from app.reasoning.context_budget import (
            build_budgeted_analysis_payload,
            build_budgeted_verification_payload,
            compact_event_bursts,
        )

        # 5 homogeneous events + 1 distinct command-line outlier + 1 contradictory audit
        events = []
        for i in range(5):
            events.append({
                "detection_event_id": f"ev-b-{i}",
                "timestamp": f"2026-12-16T14:00:0{i}Z",
                "agent_id": "agt-1",
                "hostname": "WIN-1",
                "os": "windows",
                "event_type": "windows_process_creation",
                "severity": "LOW",
                "detection_type": "ROUTINE_SCRIPT",
                "confidence": 0.4,
                "evidence": {"channel": "Security", "windows_event_id": 4688, "process_name": "powershell.exe", "command_line": f"powershell.exe -NoP -Command Write-Output batch_{i}"},
            })
        events.append({
            "detection_event_id": "ev-outlier",
            "timestamp": "2026-12-16T14:00:06Z",
            "agent_id": "agt-1",
            "hostname": "WIN-1",
            "os": "windows",
            "event_type": "windows_process_creation",
            "severity": "HIGH",
            "detection_type": "SUSPICIOUS_POWERSHELL_ENCODED",
            "confidence": 0.92,
            "evidence": {"channel": "Security", "windows_event_id": 4688, "process_name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand SQBFAFgA"},
        })
        events.append({
            "detection_event_id": "ev-contra",
            "timestamp": "2026-12-16T14:00:07Z",
            "agent_id": "agt-1",
            "hostname": "WIN-1",
            "os": "windows",
            "event_type": "telemetry_integrity_audit",
            "severity": "LOW",
            "detection_type": "CONTRADICTORY_HEALTH_CHECK",
            "confidence": 0.95,
            "evidence": {"channel": "Security", "is_contradicted": True, "contradicts_event_id": "ev-outlier", "note": "Signed admin audit"},
        })

        compacted, meta = compact_event_bursts(events)
        self.assertEqual(meta["burst_groups_count"], 1)
        self.assertEqual(meta["events_in_bursts"], 5)
        self.assertEqual(len(compacted), 3)  # 1 burst summary + 1 outlier + 1 contradictory
        self.assertEqual(compacted[0]["record_type"], "event_burst_summary")
        self.assertEqual(compacted[0]["detection_event_ids"], ["ev-b-0", "ev-b-1", "ev-b-2", "ev-b-3", "ev-b-4"])
        self.assertEqual(compacted[0]["event_count"], 5)
        self.assertEqual(compacted[1]["detection_event_id"], "ev-outlier")
        self.assertEqual(compacted[2]["detection_event_id"], "ev-contra")

        # Analysis payload includes all 7 event IDs with complete coverage inside 4096-ctx budget
        _, a_cov = build_budgeted_analysis_payload(
            incident_id="inc-b",
            assessment_id="asmt-b",
            incident_summary={"incident_id": "inc-b"},
            evidence=events,
            authoritative_mitre_context=[],
            assessment_snapshot={"assessment_id": "asmt-b"},
            avail_tokens=1600,
            avail_chars=8000,
        )
        self.assertTrue(a_cov["context_coverage_complete"])
        self.assertEqual(len(a_cov["included_evidence_ids"]), 7)

        # Verification payload never merges p1 (supporting) or p2 (contradictory) into bursts
        v_payload_str, v_cov = build_budgeted_verification_payload(
            incident_id="inc-b",
            assessment_id="asmt-b",
            claim_dict={"claim_id": "c1", "supporting_evidence": ["ev-outlier"]},
            evidence=events,
            authoritative_mitre_context=[],
            assessment_snapshot={"assessment_id": "asmt-b"},
            avail_tokens=1600,
            avail_chars=8000,
        )
        v_payload = json.loads(v_payload_str)
        self.assertEqual(v_payload["evidence"][0]["detection_event_id"], "ev-outlier")
        self.assertEqual(v_payload["evidence"][1]["detection_event_id"], "ev-contra")
        self.assertEqual(v_payload["evidence"][2]["record_type"], "event_burst_summary")
        self.assertTrue(v_cov["context_coverage_complete"])

        # Distinct IPs, ports, or numeric arguments in command_line MUST NOT be merged
        diff_net_cmds = [
            {"detection_event_id": f"ev-n-{i}", "timestamp": f"2026-12-16T14:00:0{i}Z", "agent_id": "a1", "hostname": "H1", "os": "windows", "event_type": "windows_process_creation", "severity": "HIGH", "detection_type": "NET_TOOL", "confidence": 0.9, "evidence": {"channel": "Security", "process_name": "curl.exe", "command_line": cmd}}
            for i, cmd in enumerate([
                "curl.exe http://192.168.1.10:8080/a",
                "curl.exe http://10.0.0.5:4444/a",
                "curl.exe http://172.16.0.9:9001/a",
            ])
        ]
        net_comp, net_meta = compact_event_bursts(diff_net_cmds)
        self.assertEqual(net_meta["burst_groups_count"], 0)
        self.assertEqual(len(net_comp), 3)
