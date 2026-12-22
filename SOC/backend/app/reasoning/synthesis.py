import json
import os
from datetime import datetime, timezone
from typing import List, Dict, Any

from pydantic import BaseModel, ValidationError

from app.reasoning_models import Claim, VerificationResult, Recommendation, FinalAnalysis, SynthesisCompactOutputSchema, SynthesisOutputSchema
from app.reasoning_provider import (
    LLMProvider,
    LLMProviderError,
    OllamaLLMProvider,
    extract_call_metadata,
    load_prompt_cached,
    supports_response_format,
)
from app.reasoning.context_budget import (
    build_budgeted_synthesis_payload,
    compute_user_token_budget,
    estimate_tokens,
    wrap_untrusted_telemetry,
)
from app.reasoning.validation_guards import (
    ALLOWED_RECOMMENDATION_TYPES,
    validate_proposed_mitre_context,
    validate_recommendation_action_suitability,
)


class SynthesisInput(BaseModel):
    """
    Strongly typed input bounding the data available to the SynthesisAgent.
    """
    analysis_id: str
    incident_id: str
    assessment_id: str
    incident_context: Dict[str, Any]
    evidence: List[Dict[str, Any]]
    candidate_claims: List[Claim]
    rejected_claims: List[Claim]
    verification_results: List[VerificationResult]
    authoritative_mitre_context: List[Dict[str, Any]]
    proposed_mitre_context: List[Dict[str, Any]]
    assessment_snapshot: Dict[str, Any]


class SynthesisAgentParsingError(Exception):
    """Raised when the LLM output cannot be parsed as the required JSON structure."""
    pass


class SynthesisAgentConfigurationError(Exception):
    """Raised for agent misconfigurations."""
    pass


def restrict_supporting_claim_ids(
    schema: Dict[str, Any],
    allowed_ids: List[str],
) -> Dict[str, Any]:
    """Constrain recommendation references to existing claim IDs."""

    allowed_ids = sorted(set(allowed_ids))
    matched = 0

    def visit(node):
        nonlocal matched

        if isinstance(node, dict):
            properties = node.get("properties", {})
            field = properties.get("supporting_claims")

            if isinstance(field, dict):
                items = field.get("items")

                if not isinstance(items, dict):
                    raise SynthesisAgentConfigurationError(
                        "Unexpected supporting_claims schema"
                    )

                if items.get("type") != "string":
                    raise SynthesisAgentConfigurationError(
                        "Expected string claim IDs"
                    )

                if allowed_ids:
                    items["enum"] = allowed_ids
                else:
                    field["maxItems"] = 0

                matched += 1

            for value in node.values():
                visit(value)

        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(schema)

    if matched == 0:
        raise SynthesisAgentConfigurationError(
            "supporting_claims field not found in schema"
        )

    return schema


class SynthesisAgent:
    """
    Step 10E: Synthesis Agent.
    Combines verified facts and explicit uncertainties into the FinalAnalysis.
    Does NOT execute recommendations, alter verification states, or perform database operations.
    """
    def __init__(self, provider: LLMProvider, config: Dict[str, Any]):
        self.provider = provider
        self.config = config
        self.last_call_metadata: Dict[str, Any] = {}

    def synthesize(self, input_data: SynthesisInput) -> FinalAnalysis:
        prompt_versions_map = self.config.get("prompt_versions", {})
        prompt_version = prompt_versions_map.get("synthesis", "synthesis_v1")
        
        safe_version = os.path.basename(prompt_version)
        prompt_path = os.path.join(os.path.dirname(__file__), "prompts", f"{safe_version}.md")
        try:
            system_prompt = load_prompt_cached(prompt_path)
        except FileNotFoundError:
            raise SynthesisAgentConfigurationError(f"Configured prompt version '{safe_version}' not found at {prompt_path}.")

        is_ollama = isinstance(self.provider, OllamaLLMProvider)
        rejected_ids = {
            c.claim_id for c in input_data.rejected_claims
        }

        accepted_ids = {
            c.claim_id for c in input_data.candidate_claims
        }

        verified_ids = {
            vr.claim_id
            for vr in input_data.verification_results
            if vr.verification_status in (
                "VERIFIED", "PARTIALLY_VERIFIED"
            )
        }

        eligible_claim_ids = (
            accepted_ids & verified_ids
        ) - rejected_ids

        allowed_ids = sorted(eligible_claim_ids)

        if is_ollama:
            system_prompt += (
                "\n\nSTRICT RECOMMENDATION REFERENCE RULES:\n"
                "supporting_claims must contain exact claim IDs, "
                "never claim statements or descriptive text.\n"
                "Allowed verified supporting claim IDs: "
                + json.dumps(allowed_ids)
                + "\n"
                "Allowed recommendation types: "
                + json.dumps(sorted(ALLOWED_RECOMMENDATION_TYPES))
                + "\n"
                "Every recommendation requires at least one allowed claim ID.\n"
                "Rejected and unverified claims cannot support recommendations.\n"
                "Do not confuse suspected behaviour with a confirmed attack.\n"
                "Use exact event channels from supplied telemetry.\n"
                "Use verified evidence to justify recommendations.\n"
                "Do not invent IDs or force unsupported actions.\n"
                "Return no recommendation when evidence is insufficient.\n"
            )

        schema_for_budget = None
        if supports_response_format(self.provider):
            schema_cls = (
                SynthesisCompactOutputSchema
                if is_ollama
                else SynthesisOutputSchema
            )
            schema_for_budget = schema_cls.model_json_schema()
            if is_ollama:
                schema_for_budget = restrict_supporting_claim_ids(
                    schema_for_budget,
                    allowed_ids,
                )
                rec_defs = schema_for_budget.get("$defs", {}).get("Recommendation", {}).get("properties", {})
                if isinstance(rec_defs.get("type"), dict):
                    rec_defs["type"]["enum"] = sorted(ALLOWED_RECOMMENDATION_TYPES)
                if not allowed_ids:
                    schema_for_budget["properties"]["recommendations"]["maxItems"] = 0

        if is_ollama:
            avail_tok, avail_chars, budget_meta = compute_user_token_budget(
                num_ctx=self.provider.num_ctx,
                max_tokens=self.provider.max_tokens,
                system_prompt=system_prompt,
                schema_obj=schema_for_budget,
                max_prompt_chars=self.provider.max_prompt_chars,
            )
            payload_json, context_coverage = build_budgeted_synthesis_payload(
                analysis_id=input_data.analysis_id,
                incident_id=input_data.incident_id,
                assessment_id=input_data.assessment_id,
                incident_context=input_data.incident_context,
                evidence=input_data.evidence,
                candidate_claims=[c.model_dump() for c in input_data.candidate_claims],
                rejected_claims=[c.model_dump() for c in input_data.rejected_claims],
                verification_results=[v.model_dump() for v in input_data.verification_results],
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
                "included_evidence_ids": [
                    str(ev.get("detection_event_id") or "")
                    for ev in input_data.evidence
                    if ev.get("detection_event_id")
                ],
                "omitted_evidence_ids": [],
                "context_coverage_complete": True,
                "contradictory_evidence_omitted": False,
                "estimated_user_tokens": estimate_tokens(user_prompt),
                "user_chars": len(user_prompt),
            }

        model_name = self.config.get("model", "mock-model")
        timeout = self.config.get("timeout_seconds", 30)

        # Provider interaction (use compact schema for local Ollama so immutable arrays are not redundantly generated)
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
            # Wrap or propagate provider error
            raise e

        self.last_call_metadata = extract_call_metadata(response)
        self.last_call_metadata["context_coverage"] = context_coverage

        # JSON Parsing
        try:
            parsed = json.loads(response.content)
        except json.JSONDecodeError as e:
            raise SynthesisAgentParsingError(f"Malformed JSON output from provider: {e}")

        if not isinstance(parsed, dict):
            raise SynthesisAgentParsingError("Top-level JSON must be an object.")

        # Re-enforce input constraints
        # 1. Verification results are immutable
        # 2. Authoritative MITRE is immutable
        # 3. Assessment snapshot is immutable
        # 4. Do not invent evidence or claim IDs
        
        allowed_evidence_ids = {ev.get("detection_event_id") for ev in input_data.evidence if "detection_event_id" in ev}
        allowed_claim_ids = {c.claim_id for c in input_data.candidate_claims} | {c.claim_id for c in input_data.rejected_claims}
        
        # We enforce exactly the authoritative snapshot and MITRE context, regardless of LLM output
        final_snapshot = input_data.assessment_snapshot
        final_auth_mitre = input_data.authoritative_mitre_context
        final_verification = input_data.verification_results
        
        # Validations for Claims
        def parse_claims(raw_list):
            if not isinstance(raw_list, list):
                return []
            claims = []
            for item in raw_list:
                try:
                    c = Claim.model_validate(item)
                    # Check invented evidence
                    for ev in c.supporting_evidence:
                        if ev not in allowed_evidence_ids:
                            raise SynthesisAgentParsingError(f"Model invented evidence ID: {ev}")
                    claims.append(c)
                except ValidationError:
                    pass
            return claims

        status_by_claim_id = {vr.claim_id: vr.verification_status for vr in final_verification}
        uses_compact_claims = (
            "verified_claims" not in parsed
            and "rejected_claims" not in parsed
            and "unsupported_claims" not in parsed
            and isinstance(self.provider, OllamaLLMProvider)
        )
        if uses_compact_claims:
            verified_claims = []
            unsupported_claims = []
            for c in input_data.candidate_claims:
                c_copy = c.model_copy(deep=True)
                st = status_by_claim_id.get(c.claim_id)
                if st in ("VERIFIED", "PARTIALLY_VERIFIED"):
                    c_copy.status = st
                    verified_claims.append(c_copy)
                else:
                    c_copy.status = st or "UNSUPPORTED"
                    unsupported_claims.append(c_copy)
            rejected_claims = [c.model_copy(deep=True) for c in input_data.rejected_claims]
        else:
            verified_claims = parse_claims(parsed.get("verified_claims", []))
            rejected_claims = parse_claims(parsed.get("rejected_claims", []))
            unsupported_claims = parse_claims(parsed.get("unsupported_claims", []))

            # Enforce verification state alignment: never let Synthesis upgrade rejected/UNVERIFIED/CONTRADICTED/INSUFFICIENT claims
            if status_by_claim_id or rejected_ids:
                aligned_verified = []
                unsupported_ids = {c.claim_id for c in unsupported_claims}
                for c in verified_claims:
                    st = status_by_claim_id.get(c.claim_id)
                    if c.claim_id not in rejected_ids and st in ("VERIFIED", "PARTIALLY_VERIFIED"):
                        aligned_verified.append(c)
                    else:
                        c.status = st or ("REJECTED" if c.claim_id in rejected_ids else "UNSUPPORTED")
                        if c.claim_id not in rejected_ids and c.claim_id not in unsupported_ids:
                            unsupported_claims.append(c)
                            unsupported_ids.add(c.claim_id)
                verified_claims = aligned_verified

        # Check invented claim IDs in claims themselves
        all_parsed_claims = verified_claims + rejected_claims + unsupported_claims
        for c in all_parsed_claims:
            if c.claim_id not in allowed_claim_ids:
                raise SynthesisAgentParsingError(f"Model invented claim ID: {c.claim_id}")

        # Check recommendations
        recommendations = []
        invalid_support_found = False
        rejected_invalid_rec_types: List[str] = []
        rejected_unsuitable_recs: List[Dict[str, str]] = []
        claims_by_id = {c.claim_id: c for c in input_data.candidate_claims}
        evidence_by_id = {
            str(ev.get("detection_event_id")): ev
            for ev in input_data.evidence
            if ev.get("detection_event_id")
        }
        raw_recs = parsed.get("recommendations", [])
        if isinstance(raw_recs, list):
            for raw_rec in raw_recs:
                try:
                    if raw_rec.get("status") and raw_rec.get("status") != "RECOMMENDED":
                        raise SynthesisAgentParsingError(f"Model attempted to change recommendation status to {raw_rec.get('status')}")
                    r = Recommendation.model_validate(raw_rec)
                    if (is_ollama or self.config.get("strict_recommendation_types")) and r.type not in ALLOWED_RECOMMENDATION_TYPES:
                        rejected_invalid_rec_types.append(str(r.type))
                        invalid_support_found = True
                        continue

                    for c_id in r.supporting_claims:
                        if c_id not in allowed_claim_ids:
                            raise SynthesisAgentParsingError(f"Model invented claim ID in recommendation: {c_id}")
                    if (
                        not r.supporting_claims
                        or not set(r.supporting_claims).issubset(
                            eligible_claim_ids
                        )
                    ):
                        invalid_support_found = True
                        continue

                    if is_ollama or self.config.get("strict_recommendation_types"):
                        suitable, suit_reason = validate_recommendation_action_suitability(
                            r.type,
                            r.supporting_claims,
                            claims_by_id,
                            evidence_by_id,
                        )
                        if not suitable:
                            rejected_unsuitable_recs.append({"type": r.type, "reason": suit_reason})
                            continue

                    recommendations.append(r)
                except ValidationError:
                    pass

        # Fail closed for the entire recommendation batch.
        if invalid_support_found:
            recommendations = []
        if rejected_invalid_rec_types:
            self.last_call_metadata["rejected_invalid_recommendation_types"] = rejected_invalid_rec_types
        if rejected_unsuitable_recs:
            self.last_call_metadata["rejected_unsuitable_recommendations"] = rejected_unsuitable_recs

        # Validate proposed_mitre_context against local ATT&CK catalog & verified support (advisory-only)
        accepted_proposed_mitre, rejected_proposed_mitre = validate_proposed_mitre_context(
            parsed.get("proposed_mitre_context", []),
            allowed_evidence_ids=allowed_evidence_ids,
            eligible_claim_ids=eligible_claim_ids,
        )
        if rejected_proposed_mitre:
            self.last_call_metadata["rejected_proposed_mitre"] = rejected_proposed_mitre

        # Uncertainty handling
        uncertainty = parsed.get("uncertainty", {})
        if not isinstance(uncertainty, dict):
            uncertainty = {"description": "Format error", "factors": []}

        # Build final analysis
        now_str = datetime.now(timezone.utc).isoformat()
        
        return FinalAnalysis(
            analysis_id=input_data.analysis_id,
            incident_id=input_data.incident_id,
            assessment_id=input_data.assessment_id,
            assessment_snapshot=final_snapshot,
            incident_summary=str(parsed.get("incident_summary", "")),
            evidence_summary=str(parsed.get("evidence_summary", "")),
            verified_claims=verified_claims,
            rejected_claims=rejected_claims,
            unsupported_claims=unsupported_claims,
            verification_results=final_verification,
            authoritative_mitre_context=final_auth_mitre,
            proposed_mitre_context=accepted_proposed_mitre,
            uncertainty=uncertainty,
            recommendations=recommendations,
            model_provenance=f"{response.provider}/{response.model}",
            prompt_versions={"synthesis": prompt_version},
            created_at=now_str
        )
