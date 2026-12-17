import logging
import math
import os
from typing import Any, Dict, Optional

from app.reasoning.validation_guards import CONTAINMENT_RECOMMENDATION_TYPES

logger = logging.getLogger(__name__)

VALID_DECISIONS = {"AUTO_APPROVE", "HUMAN_APPROVAL", "HOLD", "REJECT"}
DECISION_RANK = {"AUTO_APPROVE": 1, "HUMAN_APPROVAL": 2, "HOLD": 3, "REJECT": 4}
CANONICAL_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
MANDATORY_VERIFICATION_FLOOR = {
    "CONTRADICTED": {"REJECT"},
    "UNVERIFIED": {"HOLD", "REJECT"},
    "INSUFFICIENT_EVIDENCE": {"HOLD", "REJECT"},
    "PARTIALLY_VERIFIED": {"HUMAN_APPROVAL", "HOLD", "REJECT"},
    "VERIFIED": VALID_DECISIONS,
}


def _is_valid_unit_float(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    fval = float(val)
    return math.isfinite(fval) and (0.0 <= fval <= 1.0)


def _more_restrictive(d1: str, d2: str) -> str:
    return d1 if DECISION_RANK.get(d1, 4) >= DECISION_RANK.get(d2, 4) else d2


class GovernanceDecision:
    def __init__(self, decision: str, reason: str, policy_version: str, config_version: str):
        self.decision = decision
        self.reason = reason
        self.policy_version = policy_version
        self.config_version = config_version


class GovernancePolicyEngine:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.policy_version = config.get("policy_version", "v2.0")
        self.config_version = config.get("config_version", "v2.0")
        self.trust_policy = config.get("trust_policy", {})
        self.risk_policy = config.get("risk_policy", {})
        self.severity_policy = {
            str(k).strip().upper(): str(v).strip().upper()
            for k, v in (config.get("severity_policy") or {}).items()
            if isinstance(k, str) and isinstance(v, str)
        }
        self.verification_policy = {
            str(k).strip().upper(): str(v).strip().upper()
            for k, v in (config.get("verification_policy") or {}).items()
            if isinstance(k, str) and isinstance(v, str)
        }
        self.allowed_actions = set(config.get("autonomous_action_allowlist", []))
        self.mitre_restrictions = config.get("mitre_restrictions", {})
        self.confidence_threshold = config.get("confidence_threshold", {})

        self._validate_policy_invariants()

        # Severity ordering for comparison
        self.severity_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    def _validate_policy_invariants(self) -> None:
        for status_name, allowed_outcomes in MANDATORY_VERIFICATION_FLOOR.items():
            if status_name in self.verification_policy:
                configured = self.verification_policy[status_name]
                if configured not in allowed_outcomes:
                    raise ValueError(
                        f"verification_policy['{status_name}']={configured!r} weakens mandatory security invariant; "
                        f"allowed={sorted(allowed_outcomes)}"
                    )
        for sev_name, outcome in self.severity_policy.items():
            if outcome not in VALID_DECISIONS:
                raise ValueError(f"Invalid severity_policy decision for {sev_name!r}: {outcome!r}")
        for sev_hi in ("HIGH", "CRITICAL"):
            if sev_hi in self.severity_policy and self.severity_policy[sev_hi] == "AUTO_APPROVE":
                raise ValueError(f"severity_policy['{sev_hi}'] cannot allow AUTO_APPROVE")

    def evaluate(
        self,
        analysis_dict: Dict[str, Any],
        assessment_dict: Dict[str, Any],
        severity: str,
        *,
        adaptive_reliability: Optional[Dict[str, Any]] = None,
    ) -> GovernanceDecision:
        # Precedence 1: Invalid/missing required input
        if not analysis_dict or not assessment_dict or not isinstance(severity, str) or not severity.strip():
            return GovernanceDecision("HOLD", "Missing required input data.", self.policy_version, self.config_version)

        sev_key = severity.strip().upper()
        if sev_key not in CANONICAL_SEVERITIES:
            return GovernanceDecision("HOLD", f"Unknown severity '{severity}'.", self.policy_version, self.config_version)

        assessment_status = assessment_dict.get("status")
        if assessment_status == "INSUFFICIENT_DATA":
            return GovernanceDecision("HOLD", "Step 9 assessment was INSUFFICIENT_DATA.", self.policy_version, self.config_version)

        if assessment_status == "FAILED" or analysis_dict.get("status") == "FAILED":
            return GovernanceDecision("HOLD", "Upstream state is FAILED.", self.policy_version, self.config_version)

        if assessment_status != "COMPLETED":
            return GovernanceDecision(
                "HOLD",
                f"Assessment status '{assessment_status}' is not COMPLETED.",
                self.policy_version,
                self.config_version,
            )

        raw_trust = assessment_dict.get("trust_score")
        raw_risk = assessment_dict.get("risk_score")
        if not _is_valid_unit_float(raw_trust) or not _is_valid_unit_float(raw_risk):
            return GovernanceDecision(
                "HOLD",
                "Assessment trust_score or risk_score is missing, non-finite, or out of [0.0, 1.0].",
                self.policy_version,
                self.config_version,
            )

        recommendations = analysis_dict.get("recommendations", [])
        if not recommendations:
            return GovernanceDecision("HOLD", "No recommendations provided in analysis.", self.policy_version, self.config_version)

        prov = analysis_dict.get("reasoning_provenance")
        exec_mode = (os.getenv("EXECUTION_MODE") or os.getenv("SOC_EXECUTION_MODE") or "").strip().upper()
        is_auto_fallback = False
        is_explicit_mock = False
        contradictory_omitted = False
        incomplete_ver_claims: set[str] = set()
        if isinstance(prov, dict):
            is_auto_fallback = (
                bool(prov.get("fallback_used"))
                or prov.get("provider_type") in ("mock_fallback", "mixed_fallback")
                or (
                    prov.get("requested_provider") == "ollama"
                    and prov.get("real_local_inference") is False
                )
            )
            is_explicit_mock = (
                prov.get("provider_type") == "mock"
                or prov.get("requested_provider") == "mock"
                or prov.get("real_local_inference") is False
            )
            ctx_summary = prov.get("context_budget_summary")
            if isinstance(ctx_summary, dict):
                contradictory_omitted = bool(ctx_summary.get("contradictory_evidence_omitted"))
            ver_prov = (prov.get("node_provenance") or {}).get("verification_node")
            if isinstance(ver_prov, dict):
                claim_calls = ver_prov.get("claim_calls")
                if isinstance(claim_calls, list) and claim_calls:
                    for cc in claim_calls:
                        if isinstance(cc, dict):
                            cov = cc.get("context_coverage") or {}
                            if (
                                cov.get("context_coverage_complete") is False
                                or cov.get("supporting_evidence_omitted") is True
                                or cov.get("contradictory_evidence_omitted") is True
                            ):
                                cid = str(cc.get("claim_id") or "")
                                if cid:
                                    incomplete_ver_claims.add(cid)
                else:
                    cov = ver_prov.get("context_coverage") or {}
                    if (
                        cov.get("context_coverage_complete") is False
                        or cov.get("supporting_evidence_omitted") is True
                        or cov.get("contradictory_evidence_omitted") is True
                    ):
                        for vr in analysis_dict.get("verification_results", []):
                            if isinstance(vr, dict) and vr.get("claim_id"):
                                incomplete_ver_claims.add(str(vr["claim_id"]))

        # Aggregate across recommendations by strict restrictiveness: REJECT > HOLD > HUMAN_APPROVAL > AUTO_APPROVE
        overall_decision = "AUTO_APPROVE"
        overall_reason = "All recommendations satisfied auto-approve criteria."

        for rec in recommendations:
            dec, reason = self._evaluate_single_recommendation(
                rec,
                analysis_dict,
                float(raw_trust),
                float(raw_risk),
                sev_key,
                incomplete_ver_claims=incomplete_ver_claims,
                contradictory_omitted=contradictory_omitted,
                assessment_input_snapshot=assessment_dict.get("input_snapshot"),
            )

            if dec == "REJECT":
                return GovernanceDecision("REJECT", reason, self.policy_version, self.config_version)
            elif dec == "HOLD" and overall_decision not in ("REJECT",):
                overall_decision = "HOLD"
                overall_reason = reason
            elif dec == "HUMAN_APPROVAL" and overall_decision not in ("REJECT", "HOLD"):
                overall_decision = "HUMAN_APPROVAL"
                overall_reason = reason

        if is_auto_fallback and overall_decision in ("AUTO_APPROVE", "HUMAN_APPROVAL"):
            return GovernanceDecision(
                "HOLD",
                "Automatic fallback reasoning output is degraded/simulated and not eligible for operational containment.",
                self.policy_version,
                self.config_version,
            )

        if exec_mode == "PRODUCTION" and is_explicit_mock and overall_decision in ("AUTO_APPROVE", "HUMAN_APPROVAL"):
            return GovernanceDecision(
                "HOLD",
                "Mock reasoning output is not eligible for operational authorization in PRODUCTION mode.",
                self.policy_version,
                self.config_version,
            )

        # W3-C: Demotion-only adaptive detector reliability gate (advisory by default; never promotes)
        if (
            overall_decision == "AUTO_APPROVE"
            and isinstance(adaptive_reliability, dict)
            and adaptive_reliability.get("governance_mode") == "demotion_only"
        ):
            min_rel = adaptive_reliability.get("min_qualified_reliability")
            demote_thr = adaptive_reliability.get("demotion_min_reliability")
            if (
                _is_valid_unit_float(min_rel)
                and _is_valid_unit_float(demote_thr)
                and float(min_rel) < float(demote_thr)
            ):
                return GovernanceDecision(
                    "HUMAN_APPROVAL",
                    f"Qualified detector reliability {float(min_rel):.4f} is below demotion threshold {float(demote_thr):.4f}.",
                    self.policy_version,
                    self.config_version,
                )

        return GovernanceDecision(overall_decision, overall_reason, self.policy_version, self.config_version)

    def _evaluate_single_recommendation(
        self,
        rec: Dict[str, Any],
        analysis_dict: Dict[str, Any],
        trust: float,
        risk: float,
        severity: str,
        *,
        incomplete_ver_claims: Optional[set[str]] = None,
        contradictory_omitted: bool = False,
        assessment_input_snapshot: Optional[Any] = None,
    ) -> tuple[str, str]:
        rec_type = rec.get("type")

        # Unknown action
        if not rec_type or rec_type not in self.allowed_actions:
            return "HOLD", f"Action type '{rec_type}' is unknown or not in allowlist."

        # Check supporting claims
        supporting_claim_ids = rec.get("supporting_claims", [])
        if not supporting_claim_ids:
            return "HOLD", "Recommendation has no supporting claims."

        # Collect verification results for these claims
        verifications = {v["claim_id"]: v for v in analysis_dict.get("verification_results", [])}

        worst_verification_rank = 5  # 5=VERIFIED, 4=PARTIALLY, 3=UNVERIFIED, 2=INSUFFICIENT, 1=CONTRADICTED
        verification_status_map = {
            "VERIFIED": 5,
            "PARTIALLY_VERIFIED": 4,
            "UNVERIFIED": 3,
            "INSUFFICIENT_EVIDENCE": 2,
            "CONTRADICTED": 1,
        }

        lowest_status_name = "VERIFIED"

        for cid in supporting_claim_ids:
            v_res = verifications.get(cid)
            if not v_res:
                return "HOLD", f"Supporting claim {cid} lacks a verification result."

            v_status = v_res.get("verification_status")
            if v_status not in verification_status_map:
                return "HOLD", f"Unknown verification status '{v_status}'."

            rank = verification_status_map[v_status]
            if rank < worst_verification_rank:
                worst_verification_rank = rank
                lowest_status_name = v_status

        # Mandatory floor: CONTRADICTED -> REJECT
        if lowest_status_name == "CONTRADICTED":
            return "REJECT", "Recommendation is supported by CONTRADICTED claims."

        # Low trust -> REJECT (high risk never causes REJECT; it restricts autonomous approval below)
        if trust < float(self.trust_policy.get("global_reject_max_trust_threshold", 0.0)):
            return "REJECT", f"Trust score {trust} is below global reject threshold."

        # Mandatory floor: UNVERIFIED / INSUFFICIENT_EVIDENCE -> HOLD (or policy-configured stricter REJECT)
        configured_ver_decision = self.verification_policy.get(lowest_status_name)
        if lowest_status_name in ("UNVERIFIED", "INSUFFICIENT_EVIDENCE"):
            floor_dec = _more_restrictive("HOLD", configured_ver_decision or "HOLD")
            return floor_dec, f"Recommendation supporting claims are {lowest_status_name}."

        if rec_type in CONTAINMENT_RECOMMENDATION_TYPES and (
            contradictory_omitted or (incomplete_ver_claims and (set(supporting_claim_ids) & incomplete_ver_claims))
        ):
            return (
                "HOLD",
                "Containment recommendation depends on claims with incomplete verification coverage or omitted contradictory evidence.",
            )

        # MITRE tactic restriction -> HUMAN_APPROVAL
        auth_mitre = analysis_dict.get("authoritative_mitre_context", [])
        for mitre_entry in auth_mitre:
            tactic = mitre_entry.get("tactic")
            restricted_actions = self.mitre_restrictions.get(tactic, [])
            if rec_type in restricted_actions:
                return "HUMAN_APPROVAL", f"Action {rec_type} is restricted for MITRE tactic {tactic}."

        # Verification policy / PARTIALLY_VERIFIED downgrade
        if lowest_status_name == "PARTIALLY_VERIFIED":
            floor_dec = _more_restrictive("HUMAN_APPROVAL", configured_ver_decision or "HUMAN_APPROVAL")
            return floor_dec, "Supporting claims are only PARTIALLY_VERIFIED."

        if configured_ver_decision and configured_ver_decision != "AUTO_APPROVE":
            return configured_ver_decision, f"Verification policy mandates {configured_ver_decision} for {lowest_status_name}."

        # Severity cap downgrade
        sev_policy = self.severity_policy.get(severity, "HUMAN_APPROVAL")
        if sev_policy == "HUMAN_APPROVAL":
            return "HUMAN_APPROVAL", f"Severity {severity} caps capability at HUMAN_APPROVAL."
        elif sev_policy in ("REJECT", "HOLD"):
            return sev_policy, f"Severity {severity} mandates {sev_policy}."

        # Strict AUTO_APPROVE thresholds (no permissive defaults)
        min_trust = float(self.trust_policy.get("auto_approve_min_trust", 1.0))
        max_risk = float(self.risk_policy.get("auto_approve_max_risk", 0.0))
        min_conf = float(self.confidence_threshold.get("auto_approve_min_confidence", 1.0))

        if trust < min_trust:
            return "HUMAN_APPROVAL", f"Trust score {trust} does not meet AUTO_APPROVE minimum {min_trust}."

        if risk > max_risk:
            return "HUMAN_APPROVAL", f"Risk score {risk} exceeds AUTO_APPROVE maximum {max_risk}."

        # Conservative W3-B.1 safety closure: require explicit, complete detector confidence coverage for AUTO_APPROVE
        raw_snap = assessment_input_snapshot
        if isinstance(raw_snap, str):
            try:
                import json as _json
                raw_snap = _json.loads(raw_snap)
            except Exception:
                raw_snap = None
        if not isinstance(raw_snap, dict):
            return (
                "HUMAN_APPROVAL",
                "Missing confidence-coverage metadata blocks autonomous authorization.",
            )

        cov_complete = raw_snap.get("confidence_coverage_complete")
        cov_ratio = raw_snap.get("confidence_coverage")
        inv_cnt = raw_snap.get("invalid_confidence_count", 0)
        miss_cnt = raw_snap.get("missing_confidence_count", 0)
        if (
            cov_complete is not True
            or not _is_valid_unit_float(cov_ratio)
            or float(cov_ratio) < 1.0
            or (isinstance(inv_cnt, int) and inv_cnt > 0)
            or (isinstance(miss_cnt, int) and miss_cnt > 0)
        ):
            return (
                "HUMAN_APPROVAL",
                "Incomplete, missing, or malformed detector confidence coverage blocks autonomous authorization.",
            )

        # W3-C: Never trust LLM-generated uncertainty.calibrated=True; require server-controlled calibration attestation
        uncertainty = analysis_dict.get("uncertainty")
        raw_conf = uncertainty.get("overall_confidence") if isinstance(uncertainty, dict) else None
        server_cal = analysis_dict.get("_server_confidence_calibration")
        is_server_calibrated = (
            isinstance(server_cal, dict)
            and server_cal.get("is_calibrated") is True
            and isinstance(server_cal.get("calibrator_version"), str)
            and bool(server_cal.get("calibrator_version").strip())
        )
        if not _is_valid_unit_float(raw_conf) or not is_server_calibrated:
            return (
                "HUMAN_APPROVAL",
                "Server-verified calibrated reasoning confidence is unavailable; autonomous approval blocked.",
            )

        if float(raw_conf) < min_conf:
            return "HUMAN_APPROVAL", f"Overall confidence {float(raw_conf)} does not meet AUTO_APPROVE minimum {min_conf}."

        return "AUTO_APPROVE", "All strict AUTO_APPROVE thresholds and policies passed."
