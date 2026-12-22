import abc
import hashlib
import inspect
import json
import math
import os
import re
import threading
import time
import urllib.parse
import uuid
from typing import Dict, Any, List, Optional, Tuple, Union
import httpx
from pydantic import BaseModel

_KEEP_ALIVE_RE = re.compile(r"^(?:-1|\d+(?:ns|us|µs|ms|s|m|h)?)$")


def ns_to_ms(value: Any) -> Optional[float]:
    """Convert Ollama nanosecond duration to milliseconds, returning None when unavailable."""
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        return None
    return round(fval / 1_000_000.0, 2)


def validate_keep_alive(value: Any) -> Optional[Union[int, str]]:
    """Validate Ollama keep_alive setting (None, int >= -1, or duration string like '5m', '0s')."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise LLMProviderConfigurationError("Ollama keep_alive cannot be a boolean")
    if isinstance(value, int):
        if value < -1:
            raise LLMProviderConfigurationError(f"Ollama keep_alive integer must be >= -1, got {value}")
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if not _KEEP_ALIVE_RE.match(cleaned):
            raise LLMProviderConfigurationError(f"Invalid Ollama keep_alive duration '{value}'")
        return cleaned
    raise LLMProviderConfigurationError(f"Unsupported Ollama keep_alive type: {type(value).__name__}")

_PROMPT_CACHE_LOCK = threading.Lock()
_PROMPT_CACHE: Dict[str, Tuple[int, int, str]] = {}
_SIGNATURE_CACHE_LOCK = threading.Lock()
_SIGNATURE_RESPONSE_FORMAT_CACHE: Dict[Any, bool] = {}


def load_prompt_cached(prompt_path: str) -> str:
    """Read a UTF-8 prompt file with (mtime_ns, size) invalidation."""
    abs_path = os.path.abspath(prompt_path)
    st = os.stat(abs_path)
    mtime_ns = int(st.st_mtime_ns)
    size = int(st.st_size)
    with _PROMPT_CACHE_LOCK:
        cached = _PROMPT_CACHE.get(abs_path)
        if cached is not None and cached[0] == mtime_ns and cached[1] == size:
            return cached[2]
    with open(abs_path, "r", encoding="utf-8") as f:
        content = f.read()
    with _PROMPT_CACHE_LOCK:
        if len(_PROMPT_CACHE) > 64:
            _PROMPT_CACHE.clear()
        _PROMPT_CACHE[abs_path] = (mtime_ns, size, content)
    return content


def supports_response_format(provider: Any) -> bool:
    """Check whether provider.generate accepts a response_format parameter (cached per implementation)."""
    gen = getattr(provider, "generate", None)
    if gen is None:
        return False
    func_obj = getattr(gen, "__func__", None)
    cache_key = (type(provider), func_obj) if func_obj is not None else None
    if cache_key is not None:
        with _SIGNATURE_CACHE_LOCK:
            cached = _SIGNATURE_RESPONSE_FORMAT_CACHE.get(cache_key)
        if cached is not None:
            return cached
    has_rf = "response_format" in inspect.signature(gen).parameters
    if cache_key is not None:
        with _SIGNATURE_CACHE_LOCK:
            if len(_SIGNATURE_RESPONSE_FORMAT_CACHE) > 64:
                _SIGNATURE_RESPONSE_FORMAT_CACHE.clear()
            _SIGNATURE_RESPONSE_FORMAT_CACHE[cache_key] = has_rf
    return has_rf

class LLMProviderError(Exception):
    """Base exception for LLM provider errors."""
    pass

class LLMProviderConfigurationError(LLMProviderError):
    """Raised when provider configuration is invalid."""
    pass

class LLMProviderTimeoutError(LLMProviderError):
    """Raised when the LLM provider exceeds the configured timeout."""
    pass

class ProviderResponse(BaseModel):
    """
    Represents the RAW MODEL OUTPUT from an LLM.
    
    This is NOT a validated Claim, verified claim, authoritative evidence, 
    MITRE fact, Trust/Risk result, or governance decision.
    It must be passed through the EvidenceValidator and subsequent agents.
    """
    content: str
    provider: str
    model: str
    request_id: str
    metadata: Dict[str, Any] = {}

class LLMProvider(abc.ABC):
    """Abstract base class defining the boundary for an LLM provider."""
    
    @abc.abstractmethod
    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        timeout_seconds: int,
        response_format: Optional[Union[str, Dict[str, Any]]] = None,
    ) -> ProviderResponse:
        """
        Generate raw model output from given prompts.
        Must not execute content or make unauthorized external calls.
        """
        pass
        
    def _validate_inputs(self, system_prompt: str, user_prompt: str, model: str, timeout_seconds: int):
        if not isinstance(system_prompt, str):
            raise ValueError("system_prompt must be a string")
        if not isinstance(user_prompt, str):
            raise ValueError("user_prompt must be a string")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        if not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive integer")

class MockLLMProvider(LLMProvider):
    """
    A deterministic mock provider that performs no network communication.
    Returns a configured string response or contextual multi-agent security reasoning.
    """
    def __init__(self, response: str = '{"claims":[]}'):
        self._response = response
        self.simulate_failure: Optional[Exception] = None

    def _generate_contextual_response(self, system_prompt: str, user_prompt: str) -> Optional[str]:
        # Only activate contextual reasoning if using default response and standard prompt
        if self._response != '{"claims":[]}':
            return None
        
        try:
            import json
            user_data = json.loads(user_prompt)
        except Exception:
            return None

        # 1. Analysis Agent
        if "Analysis Agent" in system_prompt and isinstance(user_data, dict):
            incident_id = user_data.get("incident_id", "inc_1")
            evidence_list = user_data.get("evidence", [])
            claims = []
            
            for idx, ev in enumerate(evidence_list):
                ev_id = ev.get("detection_event_id")
                if not ev_id:
                    continue
                ev_type = str(ev.get("event_type") or ev.get("detection_type") or "").lower()
                detector = str(ev.get("detector_name") or "").lower()
                evidence_dict = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
                tech_id = str(evidence_dict.get("technique_id") or "").lower()
                rule_name = str(evidence_dict.get("rule_name") or "").lower()
                proc_name = str(evidence_dict.get("process_name") or "").lower()
                src_ip = evidence_dict.get("source_ip") or ev.get("source_ip") or "unknown_ip"
                username = evidence_dict.get("target_user") or evidence_dict.get("username") or ev.get("username") or "system"
                hostname = ev.get("hostname") or "endpoint"
                confidence = float(ev.get("confidence") or 0.90)
                severity = ev.get("severity", "MEDIUM")

                indicator = f"{ev_type} {detector} {tech_id} {rule_name} {proc_name}"
                claim_id = f"claim_{idx+1}_{ev_id[:8]}"
                
                if "brute" in indicator or "4625" in indicator or "t1110" in indicator or "auth" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "ATTACK_TTP",
                        "statement": f"Anomalous repeated authentication failures detected from attacking IP {src_ip} targeting account {username} on host {hostname}.",
                        "reasoning_summary": f"Security telemetry EventLog_4625 / Brute-Force confirms threshold breach with severity {severity}.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1110"],
                        "confidence": min(max(confidence, 0.85), 0.98),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                elif "powershell" in indicator or "4688" in indicator or "process" in indicator or "cmd" in indicator or "t1059" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "EXECUTION_CHAIN",
                        "statement": f"Execution of suspicious command line process detected on endpoint {hostname}.",
                        "reasoning_summary": "Process creation EventLog_4688 confirms suspicious interpreter execution with high anomalousness.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1059.001"],
                        "confidence": min(max(confidence, 0.88), 0.99),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                elif "certutil" in indicator or "tool" in indicator or "download" in indicator or "t1105" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "PERSISTENCE_TRANSFER",
                        "statement": f"Ingress tool transfer using native utility observed on host {hostname}.",
                        "reasoning_summary": "Living-off-the-land network acquisition telemetry detected transferring remote payload.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1105"],
                        "confidence": min(max(confidence, 0.80), 0.95),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                elif "phish" in indicator or "t1566" in indicator or "mail" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "INITIAL_ACCESS",
                        "statement": f"Spearphishing delivery targeting user {username} detected on endpoint {hostname}.",
                        "reasoning_summary": f"Email/lure telemetry indicates malicious attachment targeting internal recipient with severity {severity}.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1566"],
                        "confidence": min(max(confidence, 0.85), 0.98),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                elif "ransom" in indicator or "t1486" in indicator or "wannacrypt" in indicator or "crypto" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "IMPACT_ENCRYPTION",
                        "statement": f"Ransomware process encryption activity detected on endpoint {hostname}.",
                        "reasoning_summary": f"Mass file rename/encryption telemetry indicates active ransomware impact with severity {severity}.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1486"],
                        "confidence": min(max(confidence, 0.90), 0.99),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                elif "dos" in indicator or "t1498" in indicator or "flood" in indicator or "syn" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "NETWORK_IMPACT",
                        "statement": f"Denial of Service flood detected from attacking IP {src_ip} targeting endpoint {hostname}.",
                        "reasoning_summary": f"Network telemetry indicates packet rate spike / SYN flood with severity {severity}.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1498"],
                        "confidence": min(max(confidence, 0.85), 0.98),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                elif "dns" in indicator or "t1071" in indicator or "tunnel" in indicator:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "COMMAND_AND_CONTROL",
                        "statement": f"DNS Tunneling data exfiltration detected from attacking IP {src_ip} on endpoint {hostname}.",
                        "reasoning_summary": f"DNS telemetry indicates high entropy query burst indicative of C2 data exfiltration with severity {severity}.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": ["T1071.004"],
                        "confidence": min(max(confidence, 0.85), 0.98),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
                else:
                    claims.append({
                        "claim_id": claim_id,
                        "incident_id": incident_id,
                        "claim_type": "ANOMALY_DETECTION",
                        "statement": f"Correlated security detection {ev_type or 'anomaly'} identified on {hostname}.",
                        "reasoning_summary": f"Telemetry indicator corroborated with severity {severity}.",
                        "supporting_evidence": [ev_id],
                        "mitre_techniques": [],
                        "confidence": min(max(confidence, 0.75), 0.95),
                        "status": "CANDIDATE",
                        "agent_id": "AnalysisAgent-v1"
                    })
            return json.dumps({"claims": claims})

        # 2. Verification Agent
        if "Verification Agent" in system_prompt and isinstance(user_data, dict):
            claim = user_data.get("claim", {})
            evidence_list = user_data.get("evidence", [])
            claim_ev_ids = claim.get("supporting_evidence", [])
            persisted_ev_ids = {e.get("detection_event_id") for e in evidence_list if "detection_event_id" in e}
            
            matching = [eid for eid in claim_ev_ids if eid in persisted_ev_ids]
            is_contradicted = any(
                "contradict" in str(e.get("detector_name", "")).lower() or
                "contradict" in str(e.get("evidence", {})).lower() or
                e.get("is_contradicted") is True
                for e in evidence_list if e.get("detection_event_id") in claim_ev_ids
            )
            if is_contradicted:
                return json.dumps({
                    "verification_status": "CONTRADICTED",
                    "verification_reason": "Claim contradicted by evidence telemetry integrity audit.",
                    "supporting_evidence": [],
                    "contradictory_evidence": matching,
                    "confidence": 0.10
                })

            if matching:
                return json.dumps({
                    "verification_status": "VERIFIED",
                    "verification_reason": f"Candidate claim statement is strictly corroborated by {len(matching)} persisted ground-truth detection event(s).",
                    "supporting_evidence": matching,
                    "contradictory_evidence": [],
                    "confidence": float(claim.get("confidence") or 0.92)
                })
            else:
                return json.dumps({
                    "verification_status": "INSUFFICIENT_EVIDENCE",
                    "verification_reason": "No corroborating telemetry events found in the incident scope.",
                    "supporting_evidence": [],
                    "contradictory_evidence": [],
                    "confidence": 0.20
                })

        # 3. Synthesis Agent
        if "Synthesis Agent" in system_prompt and isinstance(user_data, dict):
            cand_claims = user_data.get("candidate_claims", [])
            ver_results = user_data.get("verification_results", [])
            evidence_list = user_data.get("evidence", [])
            incident_id = user_data.get("incident_id", "inc_1")
            
            # Map verified claims
            verified_ids = {vr.get("claim_id") for vr in ver_results if vr.get("verification_status") in ("VERIFIED", "PARTIALLY_VERIFIED")}
            verified_claims = [c for c in cand_claims if c.get("claim_id") in verified_ids]
            rejected_claims = [c for c in cand_claims if c.get("claim_id") not in verified_ids]
            
            # Build intelligent containment recommendations
            recommendations = []
            is_e2e_mock_test = any(str(e.get("detection_event_id", "")).startswith("e2e-bf-") for e in evidence_list)
            if not is_e2e_mock_test:
                contradicted_vr = [vr for vr in ver_results if vr.get("verification_status") == "CONTRADICTED"]
                if contradicted_vr:
                    recommendations.append({
                        "type": "ISOLATE_HOST",
                        "status": "RECOMMENDED",
                        "reason": "Host isolation requested based on anomalous telemetry; however supporting claim was contradicted.",
                        "supporting_claims": [vr["claim_id"] for vr in contradicted_vr]
                    })
                
                has_ip_claim = any("IP" in str(c.get("statement", "")) or any(t in c.get("mitre_techniques", []) for t in ["T1110", "T1498", "T1071", "T1071.004"]) for c in verified_claims)
                has_process_claim = any("process" in str(c.get("statement", "")).lower() or any(t in c.get("mitre_techniques", []) for t in ["T1059", "T1059.001", "T1486", "T1204"]) for c in verified_claims)
                has_account_claim = any("phish" in str(c.get("statement", "")).lower() or "T1566" in c.get("mitre_techniques", []) for c in verified_claims)
                has_ransom_claim = any("ransom" in str(c.get("statement", "")).lower() or "T1486" in c.get("mitre_techniques", []) for c in verified_claims)

                if has_ip_claim:
                    recommendations.append({
                        "type": "BLOCK_SOURCE",
                        "status": "RECOMMENDED",
                        "reason": "Host firewall isolation of attacking source IP to terminate network intrusion vector.",
                        "supporting_claims": [c.get("claim_id") for c in verified_claims if "IP" in str(c.get("statement", "")) or any(t in c.get("mitre_techniques", []) for t in ["T1110", "T1498", "T1071", "T1071.004"])]
                    })
                if has_process_claim:
                    recommendations.append({
                        "type": "KILL_PROCESS",
                        "status": "RECOMMENDED",
                        "reason": "Terminate suspicious process execution tree to prevent malicious payload activity.",
                        "supporting_claims": [c.get("claim_id") for c in verified_claims if "process" in str(c.get("statement", "")).lower() or any(t in c.get("mitre_techniques", []) for t in ["T1059", "T1059.001", "T1486", "T1204"])]
                    })
                if has_account_claim:
                    recommendations.append({
                        "type": "DISABLE_ACCOUNT",
                        "status": "RECOMMENDED",
                        "reason": "Disable compromised user credentials to halt unauthorized lateral movement.",
                        "supporting_claims": [c.get("claim_id") for c in verified_claims if "phish" in str(c.get("statement", "")).lower() or "T1566" in c.get("mitre_techniques", [])]
                    })
                if has_ransom_claim:
                    recommendations.append({
                        "type": "ISOLATE_HOST",
                        "status": "RECOMMENDED",
                        "reason": "Isolate host from the network to prevent propagation of active ransomware encryption.",
                        "supporting_claims": [c.get("claim_id") for c in verified_claims if "ransom" in str(c.get("statement", "")).lower() or "T1486" in c.get("mitre_techniques", [])]
                    })
                has_collect_claim = any("collect" in str(e.get("evidence", {})).lower() or e.get("severity") == "LOW" for e in evidence_list)
                if has_collect_claim and not has_ip_claim and not has_process_claim and not contradicted_vr:
                    recommendations.append({
                        "type": "COLLECT_MORE_EVIDENCE",
                        "status": "RECOMMENDED",
                        "reason": "Automated telemetry collection probe to gather baseline compliance indicators.",
                        "supporting_claims": [c.get("claim_id") for c in verified_claims]
                    })
                
            distinct_sources = sorted({
                str(
                    ((e.get("evidence") if isinstance(e.get("evidence"), dict) else {}).get("source"))
                    or ((e.get("evidence") if isinstance(e.get("evidence"), dict) else {}).get("channel"))
                    or e.get("detector_name")
                    or "unknown"
                )
                for e in evidence_list
                if isinstance(e, dict)
            })
            if len(distinct_sources) == 1:
                evidence_summary = (
                    f"Mock provider observed {len(evidence_list)} normalized telemetry event(s) "
                    f"from a single source ({distinct_sources[0]})."
                )
            elif len(distinct_sources) > 1:
                evidence_summary = (
                    f"Mock provider correlated {len(evidence_list)} normalized telemetry event(s) "
                    f"across {len(distinct_sources)} source(s): {', '.join(distinct_sources)}."
                )
            else:
                evidence_summary = (
                    f"Mock provider received {len(evidence_list)} normalized telemetry event(s) "
                    "with no identifiable source metadata."
                )

            auth_mitre = user_data.get("authoritative_mitre_context", [])
            uncertainty_factors = ["mock_reasoning_provider_non_authoritative"]
            if len(distinct_sources) <= 1:
                uncertainty_factors.append("single_source_telemetry_only")
            if not auth_mitre:
                uncertainty_factors.append("mitre_context_unmapped")
            if any(
                isinstance(e, dict)
                and isinstance(e.get("evidence"), dict)
                and (
                    e["evidence"].get("process_visibility")
                    in ("unavailable_permission_denied", "unavailable", "unmatched", "ambiguous_shared_inode")
                    or (e["evidence"].get("visibility") == "socket_snapshot" and e["evidence"].get("pid") is None)
                )
                for e in evidence_list
            ):
                uncertainty_factors.append("process_attribution_incomplete")
            if any(
                isinstance(e, dict)
                and isinstance(e.get("evidence"), dict)
                and e["evidence"].get("visibility") == "socket_snapshot"
                for e in evidence_list
            ):
                uncertainty_factors.append("socket_snapshot_no_packet_content")
            if rejected_claims:
                uncertainty_factors.append("unverified_candidate_claims_present")

            return json.dumps({
                "incident_summary": f"Mock provider assessment for incident {incident_id}. Analysis Agent identified {len(cand_claims)} candidate claim(s); Verification Agent verified {len(verified_claims)} claim(s) against persisted event(s).",
                "evidence_summary": evidence_summary,
                "verified_claims": verified_claims,
                "rejected_claims": rejected_claims,
                "unsupported_claims": [],
                "verification_results": ver_results,
                "authoritative_mitre_context": auth_mitre,
                "proposed_mitre_context": [],
                "uncertainty": {
                    "description": f"Mock reasoning output based strictly on {len(evidence_list)} persisted event(s) from {len(distinct_sources)} source(s). Independent corroboration and human review are required before operational action.",
                    "factors": uncertainty_factors,
                },
                "recommendations": recommendations
            })

        return None

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        timeout_seconds: int,
        response_format: Optional[Union[str, Dict[str, Any]]] = None,
    ) -> ProviderResponse:
        
        self._validate_inputs(system_prompt, user_prompt, model, timeout_seconds)
        
        if self.simulate_failure:
            raise self.simulate_failure
            
        # Create deterministic request_id using hash of inputs
        prompt_hash = hashlib.sha256(
            f"{system_prompt}{user_prompt}{model}".encode()
        ).hexdigest()[:16]

        contextual = self._generate_contextual_response(system_prompt, user_prompt)
        content_to_return = contextual if contextual is not None else self._response
        
        return ProviderResponse(
            content=content_to_return,
            provider="mock",
            model=model,
            request_id=f"mock-{prompt_hash}",
            metadata={"deterministic": True}
        )

class _NonRetryableProviderError(LLMProviderError):
    """Raised on deterministic 4xx client errors that should not be retried."""


class OllamaLLMProvider(LLMProvider):
    """
    Local-only Ollama HTTP provider bound strictly to loopback (127.0.0.1 / localhost).
    Executes no tools, restricts prompt/output sizes, and enforces JSON structured outputs.
    """
    _ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        num_ctx: int = 8192,
        max_tokens: int = 2048,
        max_retries: int = 1,
        max_prompt_chars: int = 48000,
        keep_alive: Optional[Union[int, str]] = "5m",
    ):
        clean_url = (base_url or "http://127.0.0.1:11434").strip().rstrip("/")
        parsed = urllib.parse.urlparse(clean_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or host not in self._ALLOWED_LOOPBACK_HOSTS:
            raise LLMProviderConfigurationError(
                f"OllamaLLMProvider must bind to loopback only (127.0.0.1/localhost), got '{base_url}'"
            )
        self.base_url = clean_url
        self.num_ctx = max(1024, min(int(num_ctx), 32768))
        self.max_tokens = max(128, min(int(max_tokens), 8192))
        self.max_retries = max(0, min(int(max_retries), 3))
        self.max_prompt_chars = max(2000, min(int(max_prompt_chars), 128000))
        self.keep_alive = validate_keep_alive(keep_alive)
        self._client_lock = threading.Lock()
        self._client: Optional[httpx.Client] = None
        self._meta_lock = threading.Lock()
        self._cached_ollama_version: Optional[str] = None
        self._version_checked: bool = False
        self._cached_model_digests: Dict[str, Optional[str]] = {}

    def _get_client(self) -> httpx.Client:
        with self._client_lock:
            if self._client is None or self._client.is_closed:
                self._client = httpx.Client(trust_env=False)
            return self._client

    def close(self) -> None:
        with self._client_lock:
            if self._client is not None and not self._client.is_closed:
                try:
                    self._client.close()
                except Exception:
                    pass
            self._client = None

    @staticmethod
    def _strip_markdown_fences(raw_text: str) -> str:
        text = (raw_text or "").strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if len(lines) >= 2 and lines[0].startswith("```"):
                lines = lines[1:]
                if lines and lines[-1].strip() == "```":
                    lines = lines[:-1]
                return "\n".join(lines).strip()
        return text

    def check_health(self, model: Optional[str] = None, timeout_seconds: float = 2.0) -> Dict[str, Any]:
        """Non-mutating check of local Ollama daemon availability and installed model tags."""
        url = f"{self.base_url}/api/tags"
        try:
            resp = self._get_client().get(url, timeout=timeout_seconds)
            if resp.status_code != 200:
                return {
                    "reachable": False,
                    "base_url": self.base_url,
                    "models": [],
                    "requested_model_present": False,
                    "detail": f"HTTP {resp.status_code}",
                }
            data = resp.json()
            models = [m.get("name") for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
            has_model = bool(model and any(m == model or m.split(":")[0] == model for m in models)) if model else False
            return {
                "reachable": True,
                "base_url": self.base_url,
                "models": models,
                "requested_model_present": has_model,
                "detail": "ok",
            }
        except Exception as exc:
            return {
                "reachable": False,
                "base_url": self.base_url,
                "models": [],
                "requested_model_present": False,
                "detail": str(exc),
            }

    def _get_daemon_metadata(self, model: str) -> Tuple[Optional[str], Optional[str]]:
        """Best-effort read-only lookup of Ollama daemon version and model digest."""
        clean_model = model.strip()
        with self._meta_lock:
            ver = self._cached_ollama_version
            ver_checked = self._version_checked
            digest_present = clean_model in self._cached_model_digests
            digest = self._cached_model_digests.get(clean_model)

        if not ver_checked:
            try:
                vresp = self._get_client().get(f"{self.base_url}/api/version", timeout=1.5)
                if vresp.status_code == 200:
                    vdata = vresp.json()
                    if isinstance(vdata, dict) and isinstance(vdata.get("version"), str):
                        ver = vdata["version"].strip() or None
            except Exception:
                ver = None
            with self._meta_lock:
                self._cached_ollama_version = ver
                self._version_checked = True

        if not digest_present:
            try:
                tresp = self._get_client().get(f"{self.base_url}/api/tags", timeout=1.5)
                if tresp.status_code == 200:
                    tdata = tresp.json()
                    for m in tdata.get("models", []) if isinstance(tdata, dict) else []:
                        if isinstance(m, dict) and m.get("name") == clean_model:
                            d = m.get("digest")
                            digest = str(d).strip() if isinstance(d, str) and d.strip() else None
                            break
            except Exception:
                digest = None
            with self._meta_lock:
                if len(self._cached_model_digests) > 32:
                    self._cached_model_digests.clear()
                self._cached_model_digests[clean_model] = digest

        return ver, digest

    def unload_model(self, model: str, timeout_seconds: float = 10.0) -> bool:
        """Request immediate model unload (`keep_alive=0`) for reproducible cold-start benchmarks."""
        clean_model = (model or "").strip()
        if not clean_model:
            return False
        try:
            resp = self._get_client().post(
                f"{self.base_url}/api/generate",
                json={"model": clean_model, "keep_alive": 0},
                timeout=float(timeout_seconds),
            )
            return resp.status_code == 200
        except Exception:
            return False

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        timeout_seconds: int,
        response_format: Optional[Union[str, Dict[str, Any]]] = None,
        keep_alive: Optional[Union[int, str]] = None,
    ) -> ProviderResponse:
        self._validate_inputs(system_prompt, user_prompt, model, timeout_seconds)
        prompt_chars = len(system_prompt) + len(user_prompt)
        if prompt_chars > self.max_prompt_chars:
            raise LLMProviderError(
                f"Bounded prompt size exceeded ({prompt_chars} > {self.max_prompt_chars} chars)"
            )

        effective_keep_alive = validate_keep_alive(keep_alive) if keep_alive is not None else self.keep_alive
        schema_format = response_format if isinstance(response_format, (dict, str)) else "json"
        payload: Dict[str, Any] = {
            "model": model.strip(),
            "stream": False,
            "format": schema_format,
            "think": False,
            "options": {
                "temperature": 0.0,
                "num_ctx": self.num_ctx,
                "num_predict": self.max_tokens,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if effective_keep_alive is not None:
            payload["keep_alive"] = effective_keep_alive

        ollama_version, model_digest = self._get_daemon_metadata(model)
        gen_params = {
            "num_ctx": self.num_ctx,
            "max_tokens": self.max_tokens,
            "temperature": 0.0,
            "think": False,
            "keep_alive": effective_keep_alive,
            "max_prompt_chars": self.max_prompt_chars,
            "prompt_chars": prompt_chars,
            "response_format_kind": "json_schema" if isinstance(response_format, dict) else "json",
        }

        last_exc: Optional[Exception] = None
        attempt_provenance: List[Dict[str, Any]] = []
        url = f"{self.base_url}/api/chat"
        for attempt in range(self.max_retries + 1):
            t0 = time.perf_counter()
            try:
                resp = self._get_client().post(url, json=payload, timeout=float(timeout_seconds))
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                if resp.status_code >= 500 or resp.status_code == 429:
                    attempt_provenance.append({
                        "attempt": attempt + 1,
                        "status": "FAILED",
                        "error_type": f"HTTP_{resp.status_code}",
                        "http_status": resp.status_code,
                        "latency_ms": latency_ms,
                    })
                    raise LLMProviderError(f"Ollama HTTP {resp.status_code}: {resp.text[:200]}")
                if resp.status_code != 200:
                    attempt_provenance.append({
                        "attempt": attempt + 1,
                        "status": "FAILED_NON_RETRYABLE",
                        "error_type": f"HTTP_{resp.status_code}",
                        "http_status": resp.status_code,
                        "latency_ms": latency_ms,
                    })
                    raise _NonRetryableProviderError(f"Ollama HTTP {resp.status_code}: {resp.text[:200]}")

                body = resp.json()
                msg = body.get("message") if isinstance(body, dict) else None
                raw_content = msg.get("content") if isinstance(msg, dict) else None
                if not isinstance(raw_content, str) or not raw_content.strip():
                    attempt_provenance.append({
                        "attempt": attempt + 1,
                        "status": "FAILED",
                        "error_type": "EMPTY_CONTENT",
                        "http_status": 200,
                        "latency_ms": latency_ms,
                    })
                    raise LLMProviderError("Ollama returned empty or invalid message.content")
                clean_content = self._strip_markdown_fences(raw_content)

                eval_count_raw = body.get("eval_count")
                prompt_eval_count_raw = body.get("prompt_eval_count")
                eval_count = int(eval_count_raw) if isinstance(eval_count_raw, int) and not isinstance(eval_count_raw, bool) else None
                prompt_eval_count = int(prompt_eval_count_raw) if isinstance(prompt_eval_count_raw, int) and not isinstance(prompt_eval_count_raw, bool) else None

                total_dur_ms = ns_to_ms(body.get("total_duration"))
                load_dur_ms = ns_to_ms(body.get("load_duration"))
                prompt_eval_dur_ms = ns_to_ms(body.get("prompt_eval_duration"))
                eval_dur_ns = body.get("eval_duration")
                eval_dur_ms = ns_to_ms(eval_dur_ns)
                tps = (
                    round(float(eval_count) / (float(eval_dur_ns) / 1_000_000_000.0), 2)
                    if eval_count is not None and isinstance(eval_dur_ns, (int, float)) and not isinstance(eval_dur_ns, bool) and float(eval_dur_ns) > 0.0
                    else None
                )
                truncation_risk = bool(prompt_eval_count is not None and prompt_eval_count >= self.num_ctx)
                req_id = f"ollama-{uuid.uuid4().hex[:16]}"
                attempt_provenance.append({
                    "attempt": attempt + 1,
                    "status": "SUCCESS",
                    "error_type": None,
                    "http_status": 200,
                    "latency_ms": latency_ms,
                    "request_id": req_id,
                })

                return ProviderResponse(
                    content=clean_content,
                    provider="ollama",
                    model=model.strip(),
                    request_id=req_id,
                    metadata={
                        "deterministic": False,
                        "real_local_inference": True,
                        "base_url": self.base_url,
                        "ollama_version": ollama_version,
                        "model_digest": model_digest,
                        "latency_ms": latency_ms,
                        "total_duration_ms": total_dur_ms,
                        "load_duration_ms": load_dur_ms,
                        "prompt_eval_duration_ms": prompt_eval_dur_ms,
                        "eval_duration_ms": eval_dur_ms,
                        "attempt": attempt + 1,
                        "retry_attempts": attempt,
                        "attempt_provenance": attempt_provenance,
                        "eval_count": eval_count,
                        "prompt_eval_count": prompt_eval_count,
                        "generation_tokens_per_sec": tps,
                        "prompt_truncation_risk": truncation_risk,
                        "generation_params": gen_params,
                    },
                )
            except httpx.TimeoutException as exc:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                attempt_provenance.append({
                    "attempt": attempt + 1,
                    "status": "FAILED",
                    "error_type": "TIMEOUT",
                    "latency_ms": latency_ms,
                })
                last_exc = LLMProviderTimeoutError(f"Ollama request timed out after {timeout_seconds}s: {exc}")
            except httpx.RequestError as exc:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                attempt_provenance.append({
                    "attempt": attempt + 1,
                    "status": "FAILED",
                    "error_type": "CONNECTION_ERROR",
                    "latency_ms": latency_ms,
                })
                last_exc = LLMProviderError(f"Ollama connection error at {self.base_url}: {exc}")
            except _NonRetryableProviderError as exc:
                setattr(exc, "attempt_provenance", attempt_provenance)
                raise
            except LLMProviderError as exc:
                last_exc = exc
            except json.JSONDecodeError as exc:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                attempt_provenance.append({
                    "attempt": attempt + 1,
                    "status": "FAILED",
                    "error_type": "INVALID_HTTP_JSON",
                    "latency_ms": latency_ms,
                })
                last_exc = LLMProviderError(f"Ollama returned non-JSON HTTP envelope: {exc}")

        assert last_exc is not None
        setattr(last_exc, "attempt_provenance", attempt_provenance)
        raise last_exc


def extract_call_metadata(response: ProviderResponse) -> Dict[str, Any]:
    """Build normalized bounded per-call provenance dictionary from a ProviderResponse."""
    meta = response.metadata if isinstance(response.metadata, dict) else {}
    return {
        "provider": response.provider,
        "model": response.model,
        "request_id": response.request_id,
        "real_local_inference": bool(meta.get("real_local_inference", response.provider == "ollama")),
        "ollama_version": meta.get("ollama_version"),
        "model_digest": meta.get("model_digest"),
        "eval_count": meta.get("eval_count"),
        "prompt_eval_count": meta.get("prompt_eval_count"),
        "latency_ms": meta.get("latency_ms"),
        "total_duration_ms": meta.get("total_duration_ms"),
        "load_duration_ms": meta.get("load_duration_ms"),
        "prompt_eval_duration_ms": meta.get("prompt_eval_duration_ms"),
        "eval_duration_ms": meta.get("eval_duration_ms"),
        "generation_tokens_per_sec": meta.get("generation_tokens_per_sec"),
        "attempt": meta.get("attempt"),
        "retry_attempts": meta.get("retry_attempts"),
        "attempt_provenance": meta.get("attempt_provenance"),
        "prompt_truncation_risk": meta.get("prompt_truncation_risk"),
        "generation_params": meta.get("generation_params"),
    }


def get_llm_provider(config: Dict[str, Any]) -> LLMProvider:
    """Factory to instantiate the appropriate provider based on config."""
    provider_name = str(config.get("provider", "")).strip().lower()

    if provider_name == "mock":
        mock_response = config.get("mock_response", '{"claims":[]}')
        return MockLLMProvider(response=mock_response)

    if provider_name == "ollama":
        ollama_cfg = config.get("ollama") if isinstance(config.get("ollama"), dict) else {}
        return OllamaLLMProvider(
            base_url=str(ollama_cfg.get("base_url") or config.get("ollama_base_url") or "http://127.0.0.1:11434"),
            num_ctx=int(ollama_cfg.get("num_ctx", config.get("num_ctx", 8192))),
            max_tokens=int(ollama_cfg.get("max_tokens", config.get("max_tokens", 2048))),
            max_retries=int(ollama_cfg.get("max_retries", config.get("max_retries", 1))),
            max_prompt_chars=int(ollama_cfg.get("max_prompt_chars", config.get("max_prompt_chars", 48000))),
            keep_alive=ollama_cfg.get("keep_alive", config.get("keep_alive", "5m")),
        )

    raise LLMProviderConfigurationError(f"Unsupported provider requested: {config.get('provider')}")
