import json
import sqlite3
import unittest

from app.evidence_validator import EvidenceValidator
from app.reasoning.synthesis import SynthesisAgent, SynthesisInput
from app.reasoning.verification import VerificationAgent, VerificationInput
from app.reasoning_models import Claim, VerificationResult
from app.reasoning_provider import MockLLMProvider


def _make_in_memory_db(incident_id: str, events: list) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE incidents (
            incident_id TEXT PRIMARY KEY
        );
        CREATE TABLE events (
            detection_event_id TEXT PRIMARY KEY,
            data TEXT
        );
        CREATE TABLE incident_evidence (
            incident_id TEXT,
            detection_event_id TEXT,
            classification TEXT
        );
        """
    )
    conn.execute("INSERT INTO incidents (incident_id) VALUES (?)", (incident_id,))
    for ev in events:
        det_id = ev["detection_event_id"]
        conn.execute(
            "INSERT INTO events (detection_event_id, data) VALUES (?, ?)",
            (det_id, json.dumps(ev)),
        )
        conn.execute(
            "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
            (incident_id, det_id),
        )
    conn.commit()
    return conn


def _listen_socket_event(det_id: str = "det-listen-9001", **evidence_overrides) -> dict:
    inner = {
        "source": "net_proc",
        "channel": "net_proc",
        "protocol": "tcp",
        "local_ip": "127.0.0.1",
        "local_port": 9001,
        "remote_ip": "0.0.0.0",
        "remote_port": 0,
        "state": "LISTEN",
        "pid": None,
        "process_name": None,
        "process_visibility": "unavailable_permission_denied",
        "visibility": "socket_snapshot",
    }
    inner.update(evidence_overrides)
    return {
        "detection_event_id": det_id,
        "source_event_id": f"src-{det_id}",
        "agent_id": "ubuntu-agent-1",
        "hostname": "ubuntu-vm",
        "os": "Linux",
        "event_type": "suspicious_network_connection",
        "detection_type": "suspicious_network_connection",
        "severity": "HIGH",
        "confidence": 0.85,
        "timestamp": "2026-12-19T12:00:00Z",
        "evidence": inner,
    }


def _ssh_bf_event(det_id: str = "det-ssh-1", failure_count: int = 5) -> dict:
    return {
        "detection_event_id": det_id,
        "source_event_id": f"src-{det_id}",
        "agent_id": "ubuntu-agent-1",
        "hostname": "ubuntu-vm",
        "os": "Linux",
        "event_type": "brute_force",
        "detection_type": "brute_force",
        "source_ip": "198.51.100.10",
        "username": "admin",
        "severity": "HIGH",
        "confidence": 1.0,
        "timestamp": "2026-12-19T12:00:00Z",
        "evidence": {
            "source": "auth.log",
            "process": "sshd",
            "failure_count": failure_count,
            "threshold": 5,
            "window_seconds": 60,
            "source_ip": "198.51.100.10",
            "username": "admin",
        },
    }


def _make_claim(incident_id: str, det_ids, statement: str, reasoning: str = "", claim_id: str = "c-1") -> Claim:
    return Claim(
        claim_id=claim_id,
        incident_id=incident_id,
        claim_type="NETWORK_ACTIVITY",
        statement=statement,
        reasoning_summary=reasoning,
        supporting_evidence=list(det_ids),
        mitre_techniques=[],
        confidence=0.85,
        status="CANDIDATE",
        agent_id="analysis-agent",
    )


def _llm_verified_json(det_ids: list) -> str:
    return json.dumps({
        "verification_reason": "Event ID exists and detection_type matches.",
        "supporting_evidence": det_ids,
        "contradictory_evidence": [],
        "verification_status": "VERIFIED",
        "confidence": 0.90,
    })


class TestSemanticEvidenceVerification(unittest.TestCase):
    def setUp(self):
        self.validator = EvidenceValidator()
        self.config = {
            "model": "qwen3:4b",
            "timeout_seconds": 30,
            "prompt_versions": {
                "verification": "verification_v2",
                "synthesis": "synthesis_v2",
            },
            "strict_verification_invariants": True,
            "strict_recommendation_types": True,
        }

    def _run_verify(self, inc_id: str, events: list, claim: Claim, llm_json: str):
        conn = _make_in_memory_db(inc_id, events)
        agent = VerificationAgent(MockLLMProvider(llm_json), self.validator, self.config)
        v_in = VerificationInput(
            incident_id=inc_id,
            assessment_id="assess-1",
            claim=claim,
            evidence=events,
            authoritative_mitre_context=[],
            assessment_snapshot={},
        )
        return agent.verify_claim(v_in, conn), agent.last_call_metadata

    def test_external_connection_on_listen_loopback_socket_contradicted(self):
        ev = _listen_socket_event("det-listen-9001")
        claim = _make_claim(
            "inc-1",
            ["det-listen-9001"],
            "An external connection was established to port 9001 on ubuntu-vm.",
            "Detected suspicious_network_connection indicates outbound external traffic.",
        )
        res, meta = self._run_verify("inc-1", [ev], claim, _llm_verified_json(["det-listen-9001"]))
        self.assertEqual(res.verification_status, "CONTRADICTED")
        self.assertEqual(res.supporting_evidence, [])
        self.assertEqual(res.contradictory_evidence, ["det-listen-9001"])
        self.assertEqual(res.confidence, 0.0)
        self.assertTrue(meta.get("semantic_validation_override"))
        self.assertEqual(meta.get("llm_original_status"), "VERIFIED")

    def test_valid_listen_socket_claim_with_negation_stays_verified(self):
        ev = _listen_socket_event("det-listen-9001")
        claim = _make_claim(
            "inc-2",
            ["det-listen-9001"],
            "A TCP LISTEN socket was observed on loopback port 9001 with no external connection and unavailable process attribution.",
            "Remote peer is unspecified (0.0.0.0:0); socket snapshot cannot confirm intent.",
        )
        res, meta = self._run_verify("inc-2", [ev], claim, _llm_verified_json(["det-listen-9001"]))
        self.assertEqual(res.verification_status, "VERIFIED")
        self.assertEqual(res.supporting_evidence, ["det-listen-9001"])
        self.assertFalse(meta.get("semantic_validation_override", False))

    def test_valid_established_external_connection_stays_verified(self):
        ev = _listen_socket_event(
            "det-est-1",
            local_ip="10.0.2.15",
            local_port=51000,
            remote_ip="203.0.113.44",
            remote_port=4444,
            state="ESTABLISHED",
            pid=555,
            process_name="nc",
            process_visibility="resolved",
        )
        claim = _make_claim(
            "inc-3",
            ["det-est-1"],
            "An established outbound external connection was observed to port 4444 by nc PID 555.",
        )
        res, meta = self._run_verify("inc-3", [ev], claim, _llm_verified_json(["det-est-1"]))
        self.assertEqual(res.verification_status, "VERIFIED")
        self.assertFalse(meta.get("semantic_validation_override", False))

    def test_unsupported_process_and_pid_attribution_contradicted(self):
        ev = _listen_socket_event("det-listen-9001")
        claim_pid = _make_claim("inc-4", ["det-listen-9001"], "PID 7073 opened a listener on port 9001.")
        res_pid, meta_pid = self._run_verify("inc-4", [ev], claim_pid, _llm_verified_json(["det-listen-9001"]))
        self.assertEqual(res_pid.verification_status, "CONTRADICTED")
        self.assertEqual(meta_pid.get("semantic_validation_reason_code"), "UNSUPPORTED_PROCESS_ATTRIBUTION")

        claim_proc = _make_claim("inc-4b", ["det-listen-9001"], "python3 is listening on port 9001.")
        res_proc, meta_proc = self._run_verify("inc-4b", [ev], claim_proc, _llm_verified_json(["det-listen-9001"]))
        self.assertEqual(res_proc.verification_status, "CONTRADICTED")
        self.assertEqual(meta_proc.get("semantic_validation_reason_code"), "UNSUPPORTED_PROCESS_ATTRIBUTION")

    def test_failure_count_mismatch_and_match(self):
        ev = _ssh_bf_event("det-ssh-1", failure_count=5)
        bad_claim = _make_claim("inc-5", ["det-ssh-1"], "Detected 12 failed attempts against admin from 198.51.100.10.")
        res_bad, meta_bad = self._run_verify("inc-5", [ev], bad_claim, _llm_verified_json(["det-ssh-1"]))
        self.assertEqual(res_bad.verification_status, "CONTRADICTED")
        self.assertEqual(meta_bad.get("semantic_validation_reason_code"), "CONTRADICTED_EVENT_COUNT")

        good_claim = _make_claim("inc-5b", ["det-ssh-1"], "Detected 5 failed attempts against admin from 198.51.100.10.")
        res_good, meta_good = self._run_verify("inc-5b", [ev], good_claim, _llm_verified_json(["det-ssh-1"]))
        self.assertEqual(res_good.verification_status, "VERIFIED")
        self.assertFalse(meta_good.get("semantic_validation_override", False))

    def test_port_number_mismatch_contradicted(self):
        ev = _listen_socket_event("det-listen-9001", local_port=9001)
        claim = _make_claim("inc-6", ["det-listen-9001"], "Suspicious listener bound to port 4444.")
        res, meta = self._run_verify("inc-6", [ev], claim, _llm_verified_json(["det-listen-9001"]))
        self.assertEqual(res.verification_status, "CONTRADICTED")
        self.assertEqual(meta.get("semantic_validation_reason_code"), "CONTRADICTED_PORT_NUMBER")

    def test_missing_evidence_id_rejected_before_llm(self):
        ev = _listen_socket_event("det-listen-9001")
        claim = _make_claim("inc-7", ["det-does-not-exist"], "A socket was observed on port 9001.")
        res, meta = self._run_verify("inc-7", [ev], claim, _llm_verified_json(["det-does-not-exist"]))
        self.assertEqual(res.verification_status, "INSUFFICIENT_EVIDENCE")
        self.assertTrue(meta.get("skipped"))
        self.assertEqual(meta.get("skip_reason"), "DETERMINISTIC_VALIDATION_FAILED")

    def test_synthesis_blocks_contradicted_and_rejected_claims_from_recommendations(self):
        ev = _listen_socket_event("det-listen-9001")
        bad_claim = _make_claim("inc-8", ["det-listen-9001"], "External connection established.", claim_id="c-bad")
        rej_claim = _make_claim("inc-8", ["det-listen-9001"], "Rejected claim.", claim_id="c-rej")
        vr_bad = VerificationResult(
            claim_id="c-bad",
            verification_status="CONTRADICTED",
            verification_reason="LISTEN-only socket",
            supporting_evidence=[],
            contradictory_evidence=["det-listen-9001"],
            confidence=0.0,
            verifier_agent_id="verification-agent",
        )
        synth_llm = json.dumps({
            "incident_summary": "Summary",
            "evidence_summary": "Evidence",
            "verified_claims": [bad_claim.model_dump(), rej_claim.model_dump()],
            "rejected_claims": [rej_claim.model_dump()],
            "unsupported_claims": [],
            "verification_results": [vr_bad.model_dump()],
            "authoritative_mitre_context": [],
            "proposed_mitre_context": [],
            "uncertainty": {"description": "Uncertain", "factors": []},
            "recommendations": [
                {
                    "type": "ISOLATE_HOST",
                    "status": "RECOMMENDED",
                    "reason": "Isolate host based on external connection.",
                    "supporting_claims": ["c-bad"],
                }
            ],
        })
        agent = SynthesisAgent(MockLLMProvider(synth_llm), self.config)
        out = agent.synthesize(
            SynthesisInput(
                analysis_id="a-1",
                incident_id="inc-8",
                assessment_id="assess-1",
                incident_context={},
                evidence=[ev],
                candidate_claims=[bad_claim],
                rejected_claims=[rej_claim],
                verification_results=[vr_bad],
                authoritative_mitre_context=[],
                proposed_mitre_context=[],
                assessment_snapshot={},
            )
        )
        self.assertEqual(out.verified_claims, [])
        self.assertEqual(out.recommendations, [])
        self.assertEqual(len(out.unsupported_claims), 1)
        self.assertEqual(out.unsupported_claims[0].claim_id, "c-bad")


if __name__ == "__main__":
    unittest.main()
