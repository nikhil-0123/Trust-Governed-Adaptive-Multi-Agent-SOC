import json
import os
import sqlite3
from typing import List, Dict, Any

from pydantic import BaseModel

from app.reasoning_models import Claim, VerificationOutputSchema, VerificationResult
from app.reasoning_provider import (
    LLMProvider,
    LLMProviderError,
    OllamaLLMProvider,
    extract_call_metadata,
    load_prompt_cached,
    supports_response_format,
)
from app.evidence_validator import EvidenceValidator
from app.reasoning.context_budget import (
    build_budgeted_verification_payload,
    compute_user_token_budget,
    estimate_tokens,
    wrap_untrusted_telemetry,
)
from app.reasoning.validation_guards import dedup_preserve_order, validate_claim_semantics

class VerificationInput(BaseModel):
    """
    Strongly typed input bounding the data available to the VerificationAgent.
    """
    incident_id: str
    assessment_id: str
    claim: Claim
    evidence: List[Dict[str, Any]]
    authoritative_mitre_context: List[Dict[str, Any]]
    assessment_snapshot: Dict[str, Any]


class VerificationAgentParsingError(Exception):
    """Raised when the LLM output cannot be parsed as the required JSON structure."""
    pass


class VerificationAgentConfigurationError(Exception):
    """Raised for agent misconfigurations."""
    pass


class VerificationAgent:
    """
    Step 10D: Verification Agent.
    Independently evaluates candidate claims using only supplied persisted SOC evidence.
    Does NOT execute actions, modify databases, or perform synthesis.
    """
    def __init__(self, provider: LLMProvider, validator: EvidenceValidator, config: Dict[str, Any]):
        self.provider = provider
        self.validator = validator
        self.config = config
        self.last_call_metadata: Dict[str, Any] = {}

    def verify_claim(self, input_data: VerificationInput, conn: sqlite3.Connection) -> VerificationResult:
        # Pre-validation check 1: Incident scoping
        if input_data.claim.incident_id != input_data.incident_id:
            self.last_call_metadata = {
                "provider": None,
                "model": None,
                "request_id": "deterministic-scope-reject",
                "real_local_inference": False,
                "skipped": True,
                "skip_reason": "CLAIM_INCIDENT_MISMATCH",
            }
            return self._build_deterministic_result(
                input_data.claim.claim_id,
                "UNVERIFIED",
                "CLAIM_INCIDENT_MISMATCH",
                []
            )

        # Pre-validation check 2: Deterministic Evidence validation
        val_res = self.validator.validate_claim(input_data.claim, input_data.incident_id, conn)
        if not val_res.valid:
            # If the deterministic validator rejects structural evidence references, 
            # do not even ask the LLM to verify. Safe downgrade.
            self.last_call_metadata = {
                "provider": None,
                "model": None,
                "request_id": "deterministic-evidence-reject",
                "real_local_inference": False,
                "skipped": True,
                "skip_reason": "DETERMINISTIC_VALIDATION_FAILED",
            }
            return self._build_deterministic_result(
                input_data.claim.claim_id,
                "INSUFFICIENT_EVIDENCE",
                f"Deterministic evidence validation failed: {', '.join(val_res.validation_errors)}",
                val_res.valid_evidence_ids
            )

        # Prompt resolution
        prompt_versions_map = self.config.get("prompt_versions", {})
        prompt_version = prompt_versions_map.get("verification", "verification_v1")
        
        safe_version = os.path.basename(prompt_version)
        prompt_path = os.path.join(os.path.dirname(__file__), "prompts", f"{safe_version}.md")
        try:
            system_prompt = load_prompt_cached(prompt_path)
        except FileNotFoundError:
            raise VerificationAgentConfigurationError(f"Configured prompt version '{safe_version}' not found at {prompt_path}.")

        is_ollama = isinstance(self.provider, OllamaLLMProvider)
        supplied_ids = {ev.get("detection_event_id") for ev in input_data.evidence if isinstance(ev.get("detection_event_id"), str) and ev.get("detection_event_id").strip()}
        supplied_ids.update(eid for eid in input_data.claim.supporting_evidence if isinstance(eid, str) and eid.strip())

        schema_for_budget = None
        if supports_response_format(self.provider):
            schema_for_budget = VerificationOutputSchema.model_json_schema()
            if is_ollama:
                v_props = schema_for_budget.get("properties", {})
                if supplied_ids:
                    sorted_ids = sorted(supplied_ids)
                    v_props["supporting_evidence"]["items"]["enum"] = sorted_ids
                    v_props["contradictory_evidence"]["items"]["enum"] = sorted_ids
                else:
                    v_props["supporting_evidence"]["maxItems"] = 0
                    v_props["contradictory_evidence"]["maxItems"] = 0

        if is_ollama:
            avail_tok, avail_chars, budget_meta = compute_user_token_budget(
                num_ctx=self.provider.num_ctx,
                max_tokens=self.provider.max_tokens,
                system_prompt=system_prompt,
                schema_obj=schema_for_budget,
                max_prompt_chars=self.provider.max_prompt_chars,
            )
            payload_json, context_coverage = build_budgeted_verification_payload(
                incident_id=input_data.incident_id,
                assessment_id=input_data.assessment_id,
                claim_dict=input_data.claim.model_dump(),
                evidence=input_data.evidence,
                authoritative_mitre_context=input_data.authoritative_mitre_context,
                assessment_snapshot=input_data.assessment_snapshot,
                avail_tokens=avail_tok,
                avail_chars=avail_chars,
            )
            context_coverage["budget_breakdown"] = budget_meta
            if context_coverage.get("supporting_evidence_omitted") or context_coverage.get("contradictory_evidence_omitted"):
                self.last_call_metadata = {
                    "provider": None,
                    "model": None,
                    "request_id": "budget-incomplete-abstain",
                    "real_local_inference": False,
                    "skipped": True,
                    "skip_reason": "INCOMPLETE_VERIFICATION_CONTEXT",
                    "context_coverage": context_coverage,
                }
                return self._build_deterministic_result(
                    input_data.claim.claim_id,
                    "INSUFFICIENT_EVIDENCE",
                    "Incomplete verification context: supporting or contradictory evidence omitted by context budget.",
                    [],
                )
            user_prompt = wrap_untrusted_telemetry(payload_json)
        else:
            user_prompt = input_data.model_dump_json()
            context_coverage = {
                "included_evidence_ids": sorted(supplied_ids),
                "omitted_evidence_ids": [],
                "context_coverage_complete": True,
                "supporting_evidence_omitted": False,
                "contradictory_evidence_omitted": False,
                "estimated_user_tokens": estimate_tokens(user_prompt),
                "user_chars": len(user_prompt),
            }

        model_name = self.config.get("model", "mock-model")
        timeout = self.config.get("timeout_seconds", 30)

        # Provider interaction (pass JSON schema when provider supports response_format)
        try:
            gen_kwargs = {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "model": model_name,
                "timeout_seconds": timeout,
            }
            if schema_for_budget is not None:
                gen_kwargs["response_format"] = schema_for_budget
            response = self.provider.generate(**gen_kwargs)
        except LLMProviderError as e:
            # Wrap or propagate provider error without fabricating claims
            raise e

        self.last_call_metadata = extract_call_metadata(response)
        self.last_call_metadata["context_coverage"] = context_coverage

        # JSON Parsing
        try:
            parsed = json.loads(response.content)
        except json.JSONDecodeError as e:
            raise VerificationAgentParsingError(f"Malformed JSON output from provider: {e}")

        if not isinstance(parsed, dict):
            raise VerificationAgentParsingError("Top-level JSON must be an object.")
            
        allowed_statuses = {"VERIFIED", "PARTIALLY_VERIFIED", "UNVERIFIED", "CONTRADICTED", "INSUFFICIENT_EVIDENCE"}
        status = parsed.get("verification_status")
        
        if status not in allowed_statuses:
            raise VerificationAgentParsingError(f"Invalid verification_status: {status}")

        try:
            conf = float(parsed.get("confidence", -1.0))
            if not (0.0 <= conf <= 1.0):
                raise VerificationAgentParsingError("Confidence must be a float between 0.0 and 1.0.")
        except (ValueError, TypeError):
            raise VerificationAgentParsingError("Confidence must be a valid float.")

        supporting = parsed.get("supporting_evidence", [])
        contradictory = parsed.get("contradictory_evidence", [])
        
        if not isinstance(supporting, list) or not isinstance(contradictory, list):
            raise VerificationAgentParsingError("Evidence fields must be lists of strings.")

        # Post-validation checks: Ensure model didn't invent evidence IDs not present in supplied evidence
        supplied_ids = {ev.get("detection_event_id") for ev in input_data.evidence if "detection_event_id" in ev}
        # Include original claim validated IDs too
        supplied_ids.update(input_data.claim.supporting_evidence)

        invented = []
        for ev in supporting + contradictory:
            if not isinstance(ev, str):
                raise VerificationAgentParsingError("Evidence IDs must be strings.")
            if ev not in supplied_ids:
                invented.append(ev)
                
        if invented:
            # Downgrade to INSUFFICIENT_EVIDENCE deterministically due to hallucinated IDs
            return self._build_deterministic_result(
                input_data.claim.claim_id,
                "INSUFFICIENT_EVIDENCE",
                f"Model referenced unsupplied evidence IDs: {', '.join(invented)}",
                list(set(input_data.claim.supporting_evidence) & supplied_ids)
            )

        supporting = dedup_preserve_order([ev for ev in supporting])
        contradictory = dedup_preserve_order([ev for ev in contradictory])

        overlap = set(supporting) & set(contradictory)
        if overlap:
            return self._build_deterministic_result(
                input_data.claim.claim_id,
                "INSUFFICIENT_EVIDENCE",
                f"Conflicting supporting and contradictory evidence IDs: {', '.join(sorted(overlap))}",
                [],
            )

        if is_ollama or self.config.get("strict_verification_invariants", False):
            if status in ("VERIFIED", "PARTIALLY_VERIFIED") and not supporting:
                return self._build_deterministic_result(
                    input_data.claim.claim_id,
                    "INSUFFICIENT_EVIDENCE",
                    f"{status} status requires identifiable supporting_evidence.",
                    [],
                )
            if status == "CONTRADICTED" and not contradictory:
                return self._build_deterministic_result(
                    input_data.claim.claim_id,
                    "INSUFFICIENT_EVIDENCE",
                    "CONTRADICTED status requires identifiable contradictory_evidence.",
                    list(set(input_data.claim.supporting_evidence) & supplied_ids),
                )

        # Deterministic semantic evidence validation (W9-H.3):
        # Prevent LLM from marking claims VERIFIED/PARTIALLY_VERIFIED when factual assertions
        # (external/established connection, direction, process/PID, counts, ports) contradict
        # the actual supporting evidence fields.
        if status in ("VERIFIED", "PARTIALLY_VERIFIED"):
            sem_ok, sem_code, sem_contra_ids, sem_reason = validate_claim_semantics(
                input_data.claim,
                input_data.evidence,
            )
            if not sem_ok:
                self.last_call_metadata["semantic_validation_override"] = True
                self.last_call_metadata["semantic_validation_reason_code"] = sem_code
                self.last_call_metadata["llm_original_status"] = status
                return VerificationResult(
                    claim_id=input_data.claim.claim_id,
                    verification_status="CONTRADICTED",
                    verification_reason=f"Deterministic semantic check rejected {status} ({sem_code}): {sem_reason}",
                    supporting_evidence=[],
                    contradictory_evidence=dedup_preserve_order(sem_contra_ids),
                    confidence=0.0,
                    verifier_agent_id="verification-agent",
                )

        # Build valid final result using reasoning_models
        return VerificationResult(
            claim_id=input_data.claim.claim_id,
            verification_status=status,
            verification_reason=parsed.get("verification_reason", ""),
            supporting_evidence=supporting,
            contradictory_evidence=contradictory,
            confidence=conf,
            verifier_agent_id="verification-agent"
        )

    def _build_deterministic_result(self, claim_id: str, status: str, reason: str, supporting: List[str]) -> VerificationResult:
        # We must use typing.Literal types supported natively
        return VerificationResult(
            claim_id=claim_id,
            verification_status=status,
            verification_reason=reason,
            supporting_evidence=supporting,
            contradictory_evidence=[],
            confidence=0.0,
            verifier_agent_id="verification-agent"
        )
