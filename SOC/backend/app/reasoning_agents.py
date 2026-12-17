import json
import os
import sqlite3
from typing import List, Dict, Any

from pydantic import BaseModel, ValidationError

from app.reasoning_models import AnalysisOutputSchema, Claim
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
    build_budgeted_analysis_payload,
    compute_user_token_budget,
    estimate_tokens,
    wrap_untrusted_telemetry,
)
from app.reasoning.validation_guards import filter_valid_technique_ids

class AnalysisInput(BaseModel):
    """
    Strongly typed input bounding the data available to the AnalysisAgent.
    """
    incident_id: str
    assessment_id: str
    incident_summary: Dict[str, Any]
    evidence: List[Dict[str, Any]]
    entities: List[Dict[str, Any]]
    authoritative_mitre_context: List[Dict[str, Any]]
    assessment_snapshot: Dict[str, Any]

class RejectedClaim(BaseModel):
    """Represents a claim that failed structural or evidence validation."""
    raw_claim: Dict[str, Any]
    reasons: List[str]

class AnalysisResult(BaseModel):
    """Result of the AnalysisAgent candidate generation."""
    accepted_claims: List[Claim]
    rejected_claims: List[RejectedClaim]
    provider: str
    model: str
    request_id: str
    prompt_version: str

class AnalysisAgentParsingError(Exception):
    """Raised when the LLM output cannot be parsed as the required JSON structure."""
    pass

class AnalysisAgentConfigurationError(Exception):
    """Raised for agent misconfigurations."""
    pass

class AnalysisAgent:
    """
    Step 10C: Analysis Agent.
    Generates candidate factual claims based on bounded analysis input.
    Does NOT execute actions, modify databases, or perform synthesis.
    """
    def __init__(self, provider: LLMProvider, validator: EvidenceValidator, config: Dict[str, Any]):
        self.provider = provider
        self.validator = validator
        self.config = config
        self.last_call_metadata: Dict[str, Any] = {}

    def generate_candidate_claims(self, input_data: AnalysisInput, conn: sqlite3.Connection) -> AnalysisResult:
        # Enforce max evidence limit strictly
        max_ev = self.config.get("max_evidence_events", 100)
        if len(input_data.evidence) > max_ev:
            raise ValueError(f"Supplied evidence count ({len(input_data.evidence)}) exceeds configured limit ({max_ev})")
        
        # Determine prompt version
        prompt_versions_map = self.config.get("prompt_versions", {})
        prompt_version = prompt_versions_map.get("analysis", "analysis_v1")
        
        # Safely load prompt (preventing directory traversal)
        safe_version = os.path.basename(prompt_version)
        prompt_path = os.path.join(os.path.dirname(__file__), "reasoning", "prompts", f"{safe_version}.md")
        try:
            system_prompt = load_prompt_cached(prompt_path)
        except FileNotFoundError:
            raise AnalysisAgentConfigurationError(f"Configured prompt version '{safe_version}' not found at {prompt_path}.")

        is_ollama = isinstance(self.provider, OllamaLLMProvider)
        allowed_evidence_ids = {
            ev["detection_event_id"]
            for ev in input_data.evidence
            if isinstance(ev.get("detection_event_id"), str)
            and ev["detection_event_id"].strip()
        }

        if is_ollama:
            system_prompt += (
                "\nExact incident ID: " + input_data.incident_id
                + "\nAllowed evidence IDs: "
                + json.dumps(sorted(allowed_evidence_ids))
                + "\nDo not copy schema placeholders."
            )

        schema_for_budget = None
        if supports_response_format(self.provider):
            schema_for_budget = AnalysisOutputSchema.model_json_schema()
            if is_ollama:
                props = schema_for_budget["$defs"]["Claim"]["properties"]
                props["incident_id"]["enum"] = [input_data.incident_id]
                if allowed_evidence_ids:
                    props["supporting_evidence"]["items"]["enum"] = sorted(allowed_evidence_ids)
                    props["supporting_evidence"]["minItems"] = 1
                else:
                    schema_for_budget["properties"]["claims"]["maxItems"] = 0

        context_coverage: Dict[str, Any]
        if is_ollama:
            avail_tok, avail_chars, budget_meta = compute_user_token_budget(
                num_ctx=self.provider.num_ctx,
                max_tokens=self.provider.max_tokens,
                system_prompt=system_prompt,
                schema_obj=schema_for_budget,
                max_prompt_chars=self.provider.max_prompt_chars,
            )
            payload_json, context_coverage = build_budgeted_analysis_payload(
                incident_id=input_data.incident_id,
                assessment_id=input_data.assessment_id,
                incident_summary=input_data.incident_summary,
                evidence=input_data.evidence,
                authoritative_mitre_context=input_data.authoritative_mitre_context,
                assessment_snapshot=input_data.assessment_snapshot,
                avail_tokens=avail_tok,
                avail_chars=avail_chars,
            )
            context_coverage["budget_breakdown"] = budget_meta
            user_prompt = wrap_untrusted_telemetry(payload_json)
        else:
            user_prompt = input_data.model_dump_json()
            context_coverage = {
                "included_evidence_ids": sorted(allowed_evidence_ids),
                "omitted_evidence_ids": [],
                "context_coverage_complete": True,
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
            raise AnalysisAgentParsingError(f"Malformed JSON output from provider: {e}")

        if not isinstance(parsed, dict) or "claims" not in parsed:
            raise AnalysisAgentParsingError("Top-level JSON must be an object containing a 'claims' array.")
            
        raw_claims = parsed["claims"]
        if not isinstance(raw_claims, list):
            raise AnalysisAgentParsingError("The 'claims' field must be a JSON array.")

        accepted = []
        rejected = []
        seen_claim_ids = set()

        # Claim Validation
        for raw in raw_claims:
            if not isinstance(raw, dict):
                rejected.append(RejectedClaim(raw_claim={"_malformed": str(raw)}, reasons=["Claim is not a JSON object"]))
                continue
                
            try:
                claim = Claim.model_validate(raw)
            except ValidationError as e:
                reasons = [err.get("msg", "Validation error") for err in e.errors()]
                rejected.append(RejectedClaim(raw_claim=raw, reasons=reasons))
                continue

            if claim.claim_id in seen_claim_ids:
                raw["status"] = "UNSUPPORTED"
                rejected.append(RejectedClaim(raw_claim=raw, reasons=["DUPLICATE_CLAIM_ID"]))
                continue
            seen_claim_ids.add(claim.claim_id)

            valid_tids, _ = filter_valid_technique_ids(claim.mitre_techniques)
            claim.mitre_techniques = valid_tids

            # Check Incident Scope
            if claim.incident_id != input_data.incident_id:
                raw["status"] = "UNSUPPORTED"
                rejected.append(RejectedClaim(raw_claim=raw, reasons=["CLAIM_INCIDENT_MISMATCH"]))
                continue

            # Reject schema placeholders before evidence validation.
            claim_fields = (
                claim.claim_id,
                claim.claim_type,
                claim.statement,
                claim.reasoning_summary,
                claim.agent_id,
            )
            if any(
                not value.strip() or value.strip().lower() == "string"
                for value in claim_fields
            ):
                raw["status"] = "UNSUPPORTED"
                rejected.append(RejectedClaim(
                    raw_claim=raw,
                    reasons=["PLACEHOLDER_CLAIM"]
                ))
                continue

            # Deterministic Evidence Validation
            val_res = self.validator.validate_claim(claim, input_data.incident_id, conn)
            
            if not val_res.valid:
                # Force status to unsupported based on validator decision
                claim.status = "UNSUPPORTED"
                raw["status"] = "UNSUPPORTED"
                rejected.append(RejectedClaim(raw_claim=raw, reasons=val_res.validation_errors))
            else:
                if not set(claim.supporting_evidence).issubset(
                    allowed_evidence_ids
                ):
                    raw["status"] = "UNSUPPORTED"
                    rejected.append(RejectedClaim(
                        raw_claim=raw,
                        reasons=["EVIDENCE_OUTSIDE_SUPPLIED_CONTEXT"]
                    ))
                    continue

                accepted.append(claim)

        return AnalysisResult(
            accepted_claims=accepted,
            rejected_claims=rejected,
            provider=response.provider,
            model=response.model,
            request_id=response.request_id,
            prompt_version=prompt_version
        )
