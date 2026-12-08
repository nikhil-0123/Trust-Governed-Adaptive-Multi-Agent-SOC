import contextvars
import logging
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple, TypedDict

from langgraph.graph import END, START, StateGraph

from app.evidence_validator import EvidenceValidator
from app.reasoning.synthesis import (
    SynthesisAgent,
    SynthesisAgentParsingError,
    SynthesisInput,
)
from app.reasoning.verification import (
    VerificationAgent,
    VerificationAgentParsingError,
    VerificationInput,
)
from app.reasoning_agents import (
    AnalysisAgent,
    AnalysisAgentParsingError,
    AnalysisInput,
)
from app.reasoning_models import Claim, FinalAnalysis, VerificationResult
from app.reasoning_provider import LLMProviderError, MockLLMProvider

logger = logging.getLogger(__name__)

_GRAPH_RUNTIME_CTX: contextvars.ContextVar[Optional[Tuple[sqlite3.Connection, AnalysisAgent, VerificationAgent, SynthesisAgent]]] = contextvars.ContextVar(
    "_tgam_langgraph_runtime_ctx", default=None
)


class ReasoningGraphState(TypedDict, total=False):
    """Typed state passed sequentially across the three LangGraph reasoning nodes."""
    incident_id: str
    assessment_id: str
    analysis_id: str
    incident_context: Dict[str, Any]
    evidence: List[Dict[str, Any]]
    authoritative_mitre_context: List[Dict[str, Any]]
    assessment_snapshot: Dict[str, Any]
    accepted_claims: List[Dict[str, Any]]
    rejected_claims: List[Dict[str, Any]]
    verification_results: List[Dict[str, Any]]
    final_analysis: Optional[Dict[str, Any]]
    node_timings_ms: Dict[str, float]
    node_provenance: Dict[str, Dict[str, Any]]
    retries_used: int
    prompt_versions: Dict[str, Any]


class ReasoningWorkflowRunner:
    """
    Bounded 3-node LangGraph StateGraph orchestrating AnalysisAgent, VerificationAgent,
    and SynthesisAgent over persisted incident evidence with explicit fallback and provenance.
    """

    def __init__(
        self,
        analysis_agent: AnalysisAgent,
        verification_agent: VerificationAgent,
        synthesis_agent: SynthesisAgent,
        evidence_validator: EvidenceValidator,
        config: Dict[str, Any],
    ):
        self.analysis_agent = analysis_agent
        self.verification_agent = verification_agent
        self.synthesis_agent = synthesis_agent
        self.evidence_validator = evidence_validator
        self.config = dict(config or {})

        lg_cfg = self.config.get("langgraph") if isinstance(self.config.get("langgraph"), dict) else {}
        self.graph_version = str(lg_cfg.get("graph_version") or "langgraph_v1")
        self.recursion_limit = max(5, min(int(lg_cfg.get("recursion_limit", 10)), 20))
        self.max_node_retries = max(0, min(int(lg_cfg.get("max_node_retries", 1)), 2))
        self.max_claims_to_verify = max(1, min(int(lg_cfg.get("max_claims_to_verify", 25)), 50))
        self._compiled_graph = self._compile_graph()

    def _compile_graph(self):
        max_node_retries = self.max_node_retries
        max_claims = self.max_claims_to_verify

        def analysis_node(state: ReasoningGraphState) -> Dict[str, Any]:
            ctx = _GRAPH_RUNTIME_CTX.get()
            assert ctx is not None
            conn, analysis_agent, _, _ = ctx
            t0 = time.perf_counter()
            retries = int(state.get("retries_used", 0))
            last_exc: Optional[Exception] = None
            result = None
            for attempt in range(max_node_retries + 1):
                try:
                    a_input = AnalysisInput(
                        incident_id=state["incident_id"],
                        assessment_id=state["assessment_id"],
                        incident_summary=state["incident_context"],
                        evidence=state["evidence"],
                        entities=[],
                        authoritative_mitre_context=state["authoritative_mitre_context"],
                        assessment_snapshot=state["assessment_snapshot"],
                    )
                    result = analysis_agent.generate_candidate_claims(a_input, conn)
                    break
                except (AnalysisAgentParsingError, LLMProviderError) as exc:
                    last_exc = exc
                    if attempt < max_node_retries:
                        retries += 1
                    else:
                        raise
            if result is None and last_exc is not None:
                raise last_exc

            timings = dict(state.get("node_timings_ms") or {})
            timings["analysis_node"] = round((time.perf_counter() - t0) * 1000.0, 2)
            node_prov = dict(state.get("node_provenance") or {})
            node_prov["analysis_node"] = dict(getattr(analysis_agent, "last_call_metadata", None) or {
                "provider": result.provider,
                "model": result.model,
                "request_id": result.request_id,
                "real_local_inference": result.provider == "ollama",
            })
            pv = dict(state.get("prompt_versions") or {})
            pv["analysis"] = result.prompt_version
            return {
                "accepted_claims": [c.model_dump() for c in result.accepted_claims[:max_claims]],
                "rejected_claims": [r.model_dump() for r in result.rejected_claims],
                "node_timings_ms": timings,
                "node_provenance": node_prov,
                "retries_used": retries,
                "prompt_versions": pv,
            }

        def verification_node(state: ReasoningGraphState) -> Dict[str, Any]:
            ctx = _GRAPH_RUNTIME_CTX.get()
            assert ctx is not None
            conn, _, verification_agent, _ = ctx
            t0 = time.perf_counter()
            accepted_models = [Claim.model_validate(c) for c in (state.get("accepted_claims") or [])]
            v_results: List[Dict[str, Any]] = []
            for claim in accepted_models:
                try:
                    v_input = VerificationInput(
                        incident_id=state["incident_id"],
                        assessment_id=state["assessment_id"],
                        claim=claim,
                        evidence=state["evidence"],
                        authoritative_mitre_context=state["authoritative_mitre_context"],
                        assessment_snapshot=state["assessment_snapshot"],
                    )
                    res = verification_agent.verify_claim(v_input, conn)
                    v_results.append(res.model_dump())
                except VerificationAgentParsingError:
                    fallback_vr = VerificationResult(
                        claim_id=claim.claim_id,
                        verification_status="UNVERIFIED",
                        verification_reason="VALIDATION_ERROR: Claim verification output was malformed.",
                        supporting_evidence=[],
                        contradictory_evidence=[],
                        confidence=0.0,
                        verifier_agent_id="VerificationAgent",
                    )
                    v_results.append(fallback_vr.model_dump())

            timings = dict(state.get("node_timings_ms") or {})
            timings["verification_node"] = round((time.perf_counter() - t0) * 1000.0, 2)
            node_prov = dict(state.get("node_provenance") or {})
            if not accepted_models:
                v_meta = {
                    "provider": None,
                    "model": None,
                    "request_id": "no-claims-skipped",
                    "real_local_inference": False,
                    "skipped": True,
                    "skip_reason": "NO_ACCEPTED_CLAIMS",
                }
            else:
                v_meta = dict(
                    getattr(verification_agent, "last_call_metadata", None)
                    or {}
                )
            node_prov["verification_node"] = v_meta
            pv = dict(state.get("prompt_versions") or {})
            pv["verification"] = (verification_agent.config.get("prompt_versions") or {}).get("verification", "verification_v1")
            return {
                "verification_results": v_results,
                "node_timings_ms": timings,
                "node_provenance": node_prov,
                "prompt_versions": pv,
            }

        def synthesis_node(state: ReasoningGraphState) -> Dict[str, Any]:
            ctx = _GRAPH_RUNTIME_CTX.get()
            assert ctx is not None
            _, _, _, synthesis_agent = ctx
            t0 = time.perf_counter()
            retries = int(state.get("retries_used", 0))
            accepted_models = [Claim.model_validate(c) for c in (state.get("accepted_claims") or [])]
            rejected_models: List[Claim] = []
            for rej in (state.get("rejected_claims") or []):
                try:
                    raw_c = rej.get("raw_claim") if isinstance(rej, dict) and "raw_claim" in rej else rej
                    if isinstance(raw_c, dict):
                        rejected_models.append(Claim.model_validate(raw_c))
                except Exception:
                    pass
            ver_models = [VerificationResult.model_validate(v) for v in (state.get("verification_results") or [])]

            last_exc: Optional[Exception] = None
            final_obj: Optional[FinalAnalysis] = None
            for attempt in range(max_node_retries + 1):
                try:
                    s_input = SynthesisInput(
                        analysis_id=state["analysis_id"],
                        incident_id=state["incident_id"],
                        assessment_id=state["assessment_id"],
                        incident_context=state["incident_context"],
                        evidence=state["evidence"],
                        candidate_claims=accepted_models,
                        rejected_claims=rejected_models,
                        verification_results=ver_models,
                        authoritative_mitre_context=state["authoritative_mitre_context"],
                        proposed_mitre_context=[],
                        assessment_snapshot=state["assessment_snapshot"],
                    )
                    final_obj = synthesis_agent.synthesize(s_input)
                    break
                except (SynthesisAgentParsingError, LLMProviderError) as exc:
                    last_exc = exc
                    if attempt < max_node_retries:
                        retries += 1
                    else:
                        raise
            if final_obj is None and last_exc is not None:
                raise last_exc

            timings = dict(state.get("node_timings_ms") or {})
            timings["synthesis_node"] = round((time.perf_counter() - t0) * 1000.0, 2)
            node_prov = dict(state.get("node_provenance") or {})
            node_prov["synthesis_node"] = dict(getattr(synthesis_agent, "last_call_metadata", None) or {
                "provider": (synthesis_agent.config or {}).get("provider"),
                "model": (synthesis_agent.config or {}).get("model"),
                "request_id": "unknown",
                "real_local_inference": False,
            })
            pv = dict(state.get("prompt_versions") or {})
            pv["synthesis"] = (synthesis_agent.config.get("prompt_versions") or {}).get("synthesis", "synthesis_v1")
            pv["graph_version"] = self.graph_version
            return {
                "final_analysis": final_obj.model_dump(),
                "node_timings_ms": timings,
                "node_provenance": node_prov,
                "retries_used": retries,
                "prompt_versions": pv,
            }

        builder = StateGraph(ReasoningGraphState)
        builder.add_node("analysis_node", analysis_node)
        builder.add_node("verification_node", verification_node)
        builder.add_node("synthesis_node", synthesis_node)
        builder.add_edge(START, "analysis_node")
        builder.add_edge("analysis_node", "verification_node")
        builder.add_edge("verification_node", "synthesis_node")
        builder.add_edge("synthesis_node", END)
        return builder.compile()

    def _invoke_with_agents(
        self,
        conn: sqlite3.Connection,
        initial_state: ReasoningGraphState,
        analysis_agent: AnalysisAgent,
        verification_agent: VerificationAgent,
        synthesis_agent: SynthesisAgent,
    ) -> ReasoningGraphState:
        token = _GRAPH_RUNTIME_CTX.set((conn, analysis_agent, verification_agent, synthesis_agent))
        try:
            return self._compiled_graph.invoke(initial_state, config={"recursion_limit": self.recursion_limit})
        finally:
            _GRAPH_RUNTIME_CTX.reset(token)

    def run(
        self,
        conn: sqlite3.Connection,
        incident_id: str,
        assessment_id: str,
        incident_context: Dict[str, Any],
        evidence_list: List[Dict[str, Any]],
        auth_mitre: List[Dict[str, Any]],
        assessment_snapshot: Dict[str, Any],
        analysis_id: Optional[str] = None,
    ) -> FinalAnalysis:
        requested_provider = str(self.config.get("provider", "mock")).strip().lower()
        requested_model = str(self.config.get("model", "mock-model")).strip()
        ollama_cfg = self.config.get("ollama") if isinstance(self.config.get("ollama"), dict) else {}
        fallback_to_mock = bool(ollama_cfg.get("fallback_to_mock", self.config.get("fallback_to_mock", True)))

        aid = analysis_id or str(uuid.uuid4())
        initial_state: ReasoningGraphState = {
            "incident_id": incident_id,
            "assessment_id": assessment_id,
            "analysis_id": aid,
            "incident_context": incident_context,
            "evidence": evidence_list,
            "authoritative_mitre_context": auth_mitre,
            "assessment_snapshot": assessment_snapshot,
            "accepted_claims": [],
            "rejected_claims": [],
            "verification_results": [],
            "final_analysis": None,
            "node_timings_ms": {},
            "node_provenance": {},
            "retries_used": 0,
            "prompt_versions": {},
        }

        fallback_used = False
        fallback_reason: Optional[str] = None
        active_provider_type = requested_provider
        active_model = requested_model
        real_local_inference = False

        t_start = time.perf_counter()
        try:
            out_state = self._invoke_with_agents(
                conn,
                initial_state,
                self.analysis_agent,
                self.verification_agent,
                self.synthesis_agent,
            )
            real_local_inference = requested_provider == "ollama"
        except (LLMProviderError, AnalysisAgentParsingError, SynthesisAgentParsingError) as exc:
            if requested_provider == "ollama" and fallback_to_mock:
                fallback_used = True
                fallback_reason = str(exc)
                active_provider_type = "mock_fallback"
                active_model = "mock-fallback"
                real_local_inference = False
                logger.warning(
                    f"Ollama reasoning failed for incident {incident_id}; falling back explicitly to MockLLMProvider: {exc}"
                )
                fallback_cfg = {
                    **self.config,
                    "provider": "mock",
                    "model": active_model,
                }
                mock_provider = MockLLMProvider()
                fb_analysis = AnalysisAgent(mock_provider, self.evidence_validator, fallback_cfg)
                fb_verify = VerificationAgent(mock_provider, self.evidence_validator, fallback_cfg)
                fb_synth = SynthesisAgent(mock_provider, fallback_cfg)
                out_state = self._invoke_with_agents(conn, initial_state, fb_analysis, fb_verify, fb_synth)
            else:
                if isinstance(exc, LLMProviderError):
                    raise Exception(f"PROVIDER_ERROR: {exc}") from exc
                raise Exception(f"PARSING_ERROR: {exc}") from exc

        total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        final_dict = out_state.get("final_analysis")
        if not final_dict:
            raise Exception("UNEXPECTED_ERROR: LangGraph workflow finished without FinalAnalysis output.")

        accepted_claims = out_state.get("accepted_claims") or []
        rejected_claims = out_state.get("rejected_claims") or []
        ver_results = out_state.get("verification_results") or []
        verified_count = sum(1 for v in ver_results if v.get("verification_status") in ("VERIFIED", "PARTIALLY_VERIFIED"))
        validation_outcome = {
            "accepted_claims": len(accepted_claims),
            "rejected_claims": len(rejected_claims),
            "verified_claims": verified_count,
            "unverified_or_contradicted_claims": len(ver_results) - verified_count,
        }
        node_provenance = out_state.get("node_provenance") or {}
        inference_nodes = [
            n for n in ("analysis_node", "verification_node", "synthesis_node")
            if not (
                n == "verification_node"
                and node_provenance.get(n, {}).get("skipped") is True
                and node_provenance.get(n, {}).get("request_id") == "no-claims-skipped"
            )
        ]
        node_real_flags = [
            bool(node_provenance.get(n, {}).get("real_local_inference"))
            for n in inference_nodes
        ]
        all_nodes_real = bool(node_real_flags) and all(node_real_flags)
        any_node_real = any(node_real_flags)
        if fallback_used:
            real_local_inference = False
        elif all_nodes_real and requested_provider == "ollama":
            real_local_inference = True
        elif any_node_real:
            real_local_inference = False
            active_provider_type = "mixed_fallback"
        else:
            real_local_inference = False

        provenance_meta = {
            "graph_version": self.graph_version,
            "engine": "langgraph.StateGraph",
            "nodes_executed": ["analysis_node", "verification_node", "synthesis_node"],
            "requested_provider": requested_provider,
            "requested_model": requested_model,
            "provider_type": active_provider_type,
            "model": active_model,
            "real_local_inference": real_local_inference,
            "fallback_used": fallback_used,
            "fallback_reason": fallback_reason,
            "node_provenance": node_provenance,
            "evidence_validation_outcome": validation_outcome,
            "execution_time_ms": total_ms,
            "node_timings_ms": out_state.get("node_timings_ms") or {},
            "retries_used": int(out_state.get("retries_used", 0)),
            "recursion_limit": self.recursion_limit,
        }

        final_analysis = FinalAnalysis.model_validate(final_dict)
        if fallback_used:
            final_analysis.model_provenance = (
                f"{self.graph_version}|mock_fallback/{active_model}(requested:{requested_model})|real_inference=false"
            )
        elif real_local_inference:
            final_analysis.model_provenance = (
                f"{self.graph_version}|ollama/{active_model}|real_inference=true"
            )
        else:
            final_analysis.model_provenance = (
                f"{self.graph_version}|{active_provider_type}/{active_model}|real_inference=false"
            )

        final_analysis.prompt_versions = out_state.get("prompt_versions") or final_analysis.prompt_versions
        final_analysis.reasoning_provenance = provenance_meta
        return final_analysis
