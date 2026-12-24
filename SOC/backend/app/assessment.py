import json
import math
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


SUPPORTED_FORMULA_VERSIONS = {"severity_anchored_v2", "linear_weighted_v1"}
CANONICAL_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class AssessmentConfigError(Exception):
    pass


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def _require_unit_float(val: Any, name: str) -> float:
    if not _is_finite_number(val):
        raise AssessmentConfigError(f"Configuration '{name}' must be a finite number, got {val!r}")
    fval = float(val)
    if not (0.0 <= fval <= 1.0):
        raise AssessmentConfigError(f"Configuration '{name}' must be within [0.0, 1.0], got {fval}")
    return fval


def _require_positive_float(val: Any, name: str, *, max_val: Optional[float] = None) -> float:
    if not _is_finite_number(val):
        raise AssessmentConfigError(f"Configuration '{name}' must be a finite number, got {val!r}")
    fval = float(val)
    if fval <= 0.0:
        raise AssessmentConfigError(f"Configuration '{name}' must be > 0.0, got {fval}")
    if max_val is not None and fval > max_val:
        raise AssessmentConfigError(f"Configuration '{name}' must be <= {max_val}, got {fval}")
    return fval


def validate_assessment_config(config: Dict[str, Any]) -> None:
    if not isinstance(config, dict):
        raise AssessmentConfigError("Assessment config must be a JSON object.")

    required_keys = [
        "config_version",
        "formula_version",
        "factors",
        "evidence_quality",
        "categorical_normalization",
        "feature_normalization",
    ]
    for k in required_keys:
        if k not in config:
            raise AssessmentConfigError(f"Missing required config key: {k}")

    formula_version = config.get("formula_version")
    if not isinstance(formula_version, str) or formula_version not in SUPPORTED_FORMULA_VERSIONS:
        raise AssessmentConfigError(
            f"Unsupported formula_version {formula_version!r}; expected one of {sorted(SUPPORTED_FORMULA_VERSIONS)}"
        )

    factors = config.get("factors")
    if not isinstance(factors, dict):
        raise AssessmentConfigError("'factors' must be a dictionary.")
    for section in ("trust", "risk"):
        sec_map = factors.get(section)
        if not isinstance(sec_map, dict) or not sec_map:
            raise AssessmentConfigError(f"'factors.{section}' must be a non-empty dictionary.")
        for fname, weight in sec_map.items():
            if not _is_finite_number(weight) or float(weight) < 0.0:
                raise AssessmentConfigError(f"Invalid weight for factors.{section}.{fname}: {weight!r}")

    eq = config.get("evidence_quality")
    if not isinstance(eq, dict):
        raise AssessmentConfigError("'evidence_quality' must be a dictionary.")
    vol_w = _require_unit_float(eq.get("volume_weight"), "evidence_quality.volume_weight")
    conf_w = _require_unit_float(eq.get("confidence_weight"), "evidence_quality.confidence_weight")
    if abs((vol_w + conf_w) - 1.0) > 1e-6:
        raise AssessmentConfigError(
            f"evidence_quality weights must sum to 1.0, got {vol_w} + {conf_w} = {vol_w + conf_w}"
        )
    if eq.get("confidence_aggregation") != "mean":
        raise AssessmentConfigError(
            f"Unsupported confidence_aggregation {eq.get('confidence_aggregation')!r}; expected 'mean'"
        )

    cat_norm = config.get("categorical_normalization")
    if not isinstance(cat_norm, dict) or not isinstance(cat_norm.get("severity"), dict):
        raise AssessmentConfigError("'categorical_normalization.severity' must be a dictionary.")
    sev_map = cat_norm["severity"]
    normalized_sevs: List[float] = []
    for sev_name in CANONICAL_SEVERITIES:
        if sev_name not in sev_map:
            raise AssessmentConfigError(f"Missing severity mapping for '{sev_name}'")
        normalized_sevs.append(_require_unit_float(sev_map[sev_name], f"categorical_normalization.severity.{sev_name}"))
    if any(normalized_sevs[i] > normalized_sevs[i + 1] for i in range(len(normalized_sevs) - 1)):
        raise AssessmentConfigError("Severity normalization values must be monotonically non-decreasing.")

    fn = config.get("feature_normalization")
    if not isinstance(fn, dict):
        raise AssessmentConfigError("'feature_normalization' must be a dictionary.")
    _require_positive_float(fn.get("evidence_volume_k_factor"), "feature_normalization.evidence_volume_k_factor")
    _require_positive_float(
        fn.get("mitre_technique_base_weight"),
        "feature_normalization.mitre_technique_base_weight",
        max_val=1.0,
    )
    if formula_version == "severity_anchored_v2" or "mitre_context_uplift_beta" in fn:
        _require_unit_float(fn.get("mitre_context_uplift_beta"), "feature_normalization.mitre_context_uplift_beta")


class AssessmentEngine:
    def __init__(self, config_path: str = None):
        if not config_path:
            config_path = os.path.join(os.path.dirname(__file__), "assessment_config.json")
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                self.config = json.load(f)
        except Exception as e:
            raise AssessmentConfigError(f"Failed to load config: {e}")

        validate_assessment_config(self.config)

    def process_incident(self, conn, incident_id: str) -> str:
        # 1. Fetch & validate incident severity
        cursor = conn.execute("SELECT max_severity FROM incidents WHERE incident_id = ?", (incident_id,))
        inc_row = cursor.fetchone()
        if not inc_row:
            raise ValueError(f"Incident {incident_id} not found.")
        max_severity = inc_row["max_severity"]
        if not isinstance(max_severity, str) or not max_severity.strip():
            raise ValueError(f"Invalid severity '{max_severity}' cannot be normalized.")
        sev_key = max_severity.strip().upper()
        severity_map = self.config["categorical_normalization"]["severity"]
        s_val_raw = severity_map.get(sev_key)
        if s_val_raw is None:
            raise ValueError(f"Invalid severity '{max_severity}' cannot be normalized.")
        s_val = float(s_val_raw)

        # 2. Fetch distinct primary evidence rows (exclude historical re-evaluations and duplicate links)
        cursor = conn.execute(
            """
            SELECT DISTINCT e.detection_event_id, e.data
            FROM events e
            JOIN incident_evidence ie ON e.detection_event_id = ie.detection_event_id
            WHERE ie.incident_id = ? AND (ie.classification IS NULL OR ie.classification = 'PRIMARY_DETECTION')
            ORDER BY e.detection_event_id ASC
            """,
            (incident_id,),
        )
        event_rows = cursor.fetchall()
        raw_detection_count = len(event_rows)

        raw_confidence_values: List[float] = []
        missing_confidence_event_ids: List[str] = []
        invalid_confidence_events: List[Dict[str, Any]] = []
        parsed_events_meta: List[Dict[str, Any]] = []
        experimental_ml_excluded_count = 0

        for row in event_rows:
            ev_id = str(row["detection_event_id"])
            try:
                data = json.loads(row["data"])
            except Exception:
                invalid_confidence_events.append({"detection_event_id": ev_id, "reason": "malformed_event_json"})
                parsed_events_meta.append({"detection_event_id": ev_id, "source_ids": set(), "confidence": None})
                continue
            if not isinstance(data, dict):
                invalid_confidence_events.append({"detection_event_id": ev_id, "reason": "non_object_event_data"})
                parsed_events_meta.append({"detection_event_id": ev_id, "source_ids": set(), "confidence": None})
                continue

            ev_inner = data.get("evidence")
            if isinstance(ev_inner, dict) and (
                ev_inner.get("experimental_ml_only") is True or ev_inner.get("authoritative") is False
            ):
                experimental_ml_excluded_count += 1
                raw_detection_count = max(0, raw_detection_count - 1)
                continue

            source_ids = set()
            src_id = data.get("source_event_id")
            if isinstance(src_id, str) and src_id.strip():
                source_ids.add(src_id.strip())
            if isinstance(ev_inner, dict):
                anc_id = ev_inner.get("anchor_event_id")
                if isinstance(anc_id, str) and anc_id.strip():
                    source_ids.add(anc_id.strip())
                rel_ids = ev_inner.get("related_source_event_ids")
                if isinstance(rel_ids, list):
                    for rid in rel_ids:
                        if isinstance(rid, str) and rid.strip():
                            source_ids.add(rid.strip())

            valid_conf: Optional[float] = None
            if "confidence" not in data or data["confidence"] is None:
                missing_confidence_event_ids.append(ev_id)
            else:
                raw_conf = data["confidence"]
                if not _is_finite_number(raw_conf):
                    invalid_confidence_events.append(
                        {"detection_event_id": ev_id, "reason": "non_finite_or_non_numeric_confidence", "value": repr(raw_conf)}
                    )
                else:
                    f_conf = float(raw_conf)
                    if not (0.0 <= f_conf <= 1.0):
                        invalid_confidence_events.append(
                            {"detection_event_id": ev_id, "reason": "confidence_out_of_range", "value": f_conf}
                        )
                    else:
                        valid_conf = f_conf
                        raw_confidence_values.append(f_conf)

            parsed_events_meta.append(
                {
                    "detection_event_id": ev_id,
                    "agent_id": str(data.get("agent_id") or "").strip(),
                    "source_ids": source_ids,
                    "confidence": valid_conf,
                }
            )

        # Deterministic overlap-group aggregation (Union-Find over (agent_id, source_event_id) & related_source_event_ids)
        parent = list(range(len(parsed_events_meta)))

        def _uf_find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def _uf_union(a: int, b: int) -> None:
            ra, rb = _uf_find(a), _uf_find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)

        src_to_first_idx: Dict[Tuple[str, str], int] = {}
        for idx, meta in enumerate(parsed_events_meta):
            aid = meta["agent_id"]
            for sid in sorted(meta["source_ids"]):
                skey = (aid, sid)
                if skey in src_to_first_idx:
                    _uf_union(src_to_first_idx[skey], idx)
                else:
                    src_to_first_idx[skey] = idx

        groups_by_root: Dict[int, List[Dict[str, Any]]] = {}
        for idx, meta in enumerate(parsed_events_meta):
            root = _uf_find(idx)
            groups_by_root.setdefault(root, []).append(meta)

        overlap_groups: List[Dict[str, Any]] = []
        confidence_values: List[float] = []
        for g_idx, root in enumerate(sorted(groups_by_root.keys()), start=1):
            members = groups_by_root[root]
            confs = [m["confidence"] for m in members if m["confidence"] is not None]
            rep_conf = max(confs) if confs else None
            if rep_conf is not None:
                confidence_values.append(rep_conf)
            all_sids = sorted({sid for m in members for sid in m["source_ids"]})
            overlap_groups.append(
                {
                    "group_id": f"grp-{g_idx}",
                    "detection_event_ids": [m["detection_event_id"] for m in members],
                    "source_event_ids": all_sids[:64],
                    "representative_confidence": rep_conf,
                }
            )

        event_count = len(overlap_groups)
        input_policy_revision = "evidence_overlap_dedup_v1"
        aggregation_rationale = (
            "Detections sharing source_event_id or related_source_event_ids are grouped into one "
            "independent evidence unit using max group confidence to prevent overlap inflation."
        )

        # 3. Fetch eligible authoritative MITRE context for Risk (never advisory LLM proposals)
        cursor = conn.execute(
            """
            SELECT DISTINCT tc.technique_id
            FROM threat_context tc
            WHERE tc.incident_id = ? AND (
                NOT EXISTS (SELECT 1 FROM threat_context_evidence WHERE context_id = tc.context_id)
                OR EXISTS (
                    SELECT 1 FROM threat_context_evidence tce
                    JOIN incident_evidence ie ON ie.detection_event_id = tce.detection_event_id
                    WHERE tce.context_id = tc.context_id AND ie.incident_id = tc.incident_id
                      AND COALESCE(ie.classification, 'PRIMARY_DETECTION') = 'PRIMARY_DETECTION'
                )
            )
            ORDER BY tc.technique_id ASC
            """,
            (incident_id,),
        )
        mitre_rows = cursor.fetchall()
        mapped_techniques = [r["technique_id"] for r in mitre_rows]
        distinct_c_count = len(mapped_techniques)

        # --- TRUST & RISK CONTRACTS ---
        formula_version = self.config["formula_version"]
        trust_formula_version = self.config.get("trust_formula_version", "evidence_quality_v1")
        eq_config = self.config["evidence_quality"]
        fn_config = self.config["feature_normalization"]
        k_factor = float(fn_config["evidence_volume_k_factor"])
        vol_weight = float(eq_config["volume_weight"])
        conf_weight = float(eq_config["confidence_weight"])

        missingness_reasons: List[str] = []
        if event_count == 0:
            missingness_reasons.append(
                "EXPERIMENTAL_ML_NON_AUTHORITATIVE_ONLY"
                if experimental_ml_excluded_count > 0
                else "NO_ELIGIBLE_PRIMARY_EVIDENCE"
            )
        if missing_confidence_event_ids:
            missingness_reasons.append("MISSING_DETECTOR_CONFIDENCE")
        if invalid_confidence_events:
            missingness_reasons.append("INVALID_DETECTOR_CONFIDENCE")

        trust_factors_config = self.config["factors"]["trust"]
        risk_factors_config = self.config["factors"]["risk"]

        confidence_coverage = (len(raw_confidence_values) / raw_detection_count) if raw_detection_count > 0 else 0.0
        confidence_coverage_complete = (
            raw_detection_count > 0
            and len(raw_confidence_values) == raw_detection_count
            and len(invalid_confidence_events) == 0
        )

        # Fail closed to INSUFFICIENT_DATA when no eligible primary evidence exists or no valid confidence exists
        if event_count == 0 or len(confidence_values) == 0:
            status = "INSUFFICIENT_DATA"
            e_vol = 0.0 if event_count == 0 else min(1.0, 1.0 - math.exp(-k_factor * event_count))
            e_conf = None
            e_val = None
            trust_score = None
            available_trust_factors: Dict[str, float] = {}
            effective_trust_weights: Dict[str, float] = {}
            trust_num = None
            trust_den = 0.0

            c_base = float(fn_config["mitre_technique_base_weight"])
            c_val = min(1.0, distinct_c_count * c_base) if distinct_c_count > 0 else None
            beta_c = float(fn_config["mitre_context_uplift_beta"]) if "mitre_context_uplift_beta" in fn_config else None
            risk_score = None
            available_risk_factors: Dict[str, float] = {}
            fallback_risk_factors: Dict[str, float] = {}
            effective_risk_weights: Dict[str, float] = {}
            risk_num = None
            risk_den = 0.0
        else:
            status = "COMPLETED"
            e_vol = min(1.0, 1.0 - math.exp(-k_factor * event_count))
            e_conf = sum(confidence_values) / len(confidence_values)
            e_raw = (e_vol * vol_weight) + (e_conf * conf_weight)
            e_val = max(0.0, min(1.0, e_raw))

            available_trust_factors = {"E": e_val}
            trust_num = 0.0
            trust_den = 0.0
            effective_trust_weights = {}
            for f_name, f_val in available_trust_factors.items():
                w = float(trust_factors_config.get(f_name, 0.0))
                trust_num += f_val * w
                trust_den += w
                effective_trust_weights[f_name] = w

            trust_score = (trust_num / trust_den) if trust_den > 0 else None

            c_base = float(fn_config["mitre_technique_base_weight"])
            c_raw = min(1.0, distinct_c_count * c_base) if distinct_c_count > 0 else 0.0
            c_val = c_raw if distinct_c_count > 0 else None

            if formula_version == "severity_anchored_v2":
                beta_c = float(fn_config["mitre_context_uplift_beta"])
                available_risk_factors = {"S": s_val}
                fallback_risk_factors: Dict[str, float] = {}
                if c_val is not None:
                    available_risk_factors["C"] = c_val
                else:
                    fallback_risk_factors["C"] = 0.0
                effective_risk_weights = {
                    "S": 1.0,
                    "beta_C": beta_c,
                }
                risk_raw = s_val + beta_c * (1.0 - s_val) * c_raw
                risk_score = max(0.0, min(1.0, risk_raw))
                risk_num = risk_score
                risk_den = 1.0
            else:
                # Historical linear_weighted_v1 compatibility path
                beta_c = None
                fallback_risk_factors = {}
                available_risk_factors = {"S": s_val}
                if c_val is not None:
                    available_risk_factors["C"] = c_val
                risk_num = 0.0
                risk_den = 0.0
                effective_risk_weights = {}
                for f_name, f_val in available_risk_factors.items():
                    w = float(risk_factors_config.get(f_name, 0.0))
                    risk_num += f_val * w
                    risk_den += w
                    effective_risk_weights[f_name] = w
                risk_score = (risk_num / risk_den) if risk_den > 0 else None

        # --- EXPLANATIONS & SNAPSHOTS ---
        input_snapshot = {
            "incident_id": incident_id,
            "formula_version": formula_version,
            "trust_formula_version": trust_formula_version,
            "input_policy_revision": input_policy_revision,
            "max_severity": sev_key,
            "raw_detection_count": raw_detection_count,
            "deduplicated_evidence_count": event_count,
            "detection_event_count": event_count,
            "overlap_groups": overlap_groups,
            "aggregation_rationale": aggregation_rationale,
            "valid_confidence_count": len(raw_confidence_values),
            "missing_confidence_count": len(missing_confidence_event_ids),
            "invalid_confidence_count": len(invalid_confidence_events),
            "confidence_coverage": confidence_coverage,
            "confidence_coverage_complete": confidence_coverage_complete,
            "invalid_confidence_events": invalid_confidence_events,
            "detection_confidence_values": confidence_values,
            "mapped_technique_ids": mapped_techniques,
            "mitre_availability": "AVAILABLE" if distinct_c_count > 0 else "UNAVAILABLE",
            "missingness_reasons": missingness_reasons,
            "available_trust_factors": list(available_trust_factors.keys()),
            "available_risk_factors": list(available_risk_factors.keys()),
            "raw_factor_inputs": {
                "E_vol": e_vol,
                "E_conf": e_conf,
                "S": sev_key,
                "S_normalized": s_val,
                "Distinct_C_Count": distinct_c_count,
                "C_effective": c_val if c_val is not None else 0.0,
            },
            "calculation_parameters": {
                "evidence_volume_k_factor": k_factor,
                "volume_weight": vol_weight,
                "confidence_weight": conf_weight,
                "confidence_aggregation": eq_config["confidence_aggregation"],
                "mitre_technique_base_weight": c_base,
                "mitre_context_uplift_beta": beta_c,
                "severity_normalization": severity_map,
            },
        }

        # Attach advisory adaptive detector reliability provenance (W11) without mutating
        # evidence_quality_v1 scores while governance_mode is 'advisory' or samples are cold-start.
        try:
            from app.adaptive_trust import evaluate_incident_detector_reliability

            adaptive_reliability: Dict[str, Any] = evaluate_incident_detector_reliability(conn, incident_id)
        except Exception as rel_err:
            adaptive_reliability = {
                "status": "UNAVAILABLE",
                "reason": str(rel_err),
                "governance_mode": "advisory",
            }

        # W16/W17: Attach advisory Threat Intelligence context & full T=f(E,V,R,H) / Risk=f(S,A,I,C)
        # shadow-model breakdown without mutating authoritative evidence_quality_v1 / severity_anchored_v2 scores.
        ti_matches: List[Dict[str, Any]] = []
        try:
            from app.threat_intel import get_persisted_incident_ioc_matches
            ti_matches = get_persisted_incident_ioc_matches(conn, incident_id)
        except Exception:
            ti_matches = []

        # Factor V (Evidence Verification) from latest persisted analysis (non-circular read)
        v_val: Optional[float] = None
        try:
            an_row = conn.execute(
                "SELECT verification_results, verified_claims, rejected_claims FROM analyses WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
            if an_row is not None:
                v_list = json.loads(an_row["verification_results"]) if isinstance(an_row["verification_results"], str) else []
                if isinstance(v_list, list) and v_list:
                    verified_n = sum(1 for item in v_list if isinstance(item, dict) and item.get("verification_status") == "VERIFIED")
                    v_val = verified_n / float(len(v_list))
        except Exception:
            v_val = None

        # Factor R (Detector Reliability) from adaptive reliability when non-cold-start
        r_val: Optional[float] = None
        if isinstance(adaptive_reliability, dict):
            raw_r = adaptive_reliability.get("effective_reliability")
            if isinstance(raw_r, (int, float)) and adaptive_reliability.get("status") not in ("COLD_START", "UNAVAILABLE"):
                r_val = max(0.0, min(1.0, float(raw_r)))

        # Factor H (Historical Consistency) from validated Threat Memory (W18)
        h_val: Optional[float] = None
        try:
            from app.threat_memory import compute_historical_consistency_score
            h_val = compute_historical_consistency_score(conn, incident_id)
        except Exception:
            h_val = None

        # Factor A (Asset Criticality) — only populated when explicitly configured on endpoint
        a_val: Optional[float] = None
        # Factor I (Potential Impact) — derived deterministically from highest matched advisory IOC confidence when present
        i_val: Optional[float] = None
        if ti_matches:
            i_val = max(0.0, min(1.0, max(float(m.get("confidence", 0.0)) for m in ti_matches)))

        def _renorm_advisory(factors_map: Dict[str, Optional[float]], weights_map: Dict[str, float]) -> Dict[str, Any]:
            obs = {k: float(v) for k, v in factors_map.items() if v is not None}
            miss = [k for k, v in factors_map.items() if v is None]
            w_sum = sum(float(weights_map.get(k, 0.0)) for k in obs)
            score_val = (sum(float(weights_map.get(k, 0.0)) * val for k, val in obs.items()) / w_sum) if w_sum > 0 else None
            return {
                "formula_version": "full_evrh_saic_advisory_v1",
                "advisory_only": True,
                "calibrated": False,
                "observed_factors": obs,
                "missing_factors": miss,
                "configured_weights": weights_map,
                "renormalized_score": round(score_val, 6) if score_val is not None else None,
            }

        full_trust_advisory = _renorm_advisory(
            {"E": e_val, "V": v_val, "R": r_val, "H": h_val},
            {"E": 0.30, "V": 0.30, "R": 0.20, "H": 0.20},
        )
        full_risk_advisory = _renorm_advisory(
            {"S": s_val, "A": a_val, "I": i_val, "C": c_val},
            {"S": 0.30, "A": 0.25, "I": 0.25, "C": 0.20},
        )

        trust_explanation = {
            "trust_formula_version": trust_formula_version,
            "input_policy_revision": input_policy_revision,
            "raw_detection_count": raw_detection_count,
            "deduplicated_evidence_count": event_count,
            "overlap_groups_count": len(overlap_groups),
            "aggregation_rationale": aggregation_rationale,
            "normalized_E": e_val,
            "E_vol": e_vol,
            "E_conf": e_conf,
            "valid_confidence_count": len(confidence_values),
            "missing_confidence_count": len(missing_confidence_event_ids),
            "invalid_confidence_count": len(invalid_confidence_events),
            "confidence_coverage": confidence_coverage,
            "confidence_coverage_complete": confidence_coverage_complete,
            "available_factors": list(available_trust_factors.keys()),
            "excluded_factors": ["V", "R", "H"] + (["E"] if e_val is None else []),
            "configured_weights": trust_factors_config,
            "effective_weights": effective_trust_weights,
            "numerator": trust_num,
            "denominator": trust_den,
            "final_trust_score": trust_score,
            "adaptive_reliability": adaptive_reliability,
            "full_model_advisory": full_trust_advisory,
            "limitations": [
                "evidence_volume_does_not_imply_independent_corroboration",
                "probabilities_not_empirically_calibrated",
            ],
        }

        # W29-B: Automatic non-double-counting hybrid rule+ML detection summary
        hybrid_summary: Dict[str, Any] = {"fused_count": 0, "modes": {}, "advisory_only": True}
        try:
            from app.ml_shadow import fuse_rule_and_ml_detection
            ev_h_rows = conn.execute(
                """
                SELECT e.detection_event_id, e.data
                FROM incident_evidence ie
                JOIN events e ON ie.detection_event_id = e.detection_event_id
                WHERE ie.incident_id = ?
                """,
                (incident_id,),
            ).fetchall()
            modes_count: Dict[str, int] = {}
            any_promoted = False
            for ehr in ev_h_rows:
                eid = str(ehr["detection_event_id"])
                ml_r = conn.execute(
                    "SELECT model_id, model_version, model_score, predicted_anomaly, "
                    "feature_schema_version, qualification_state, lifecycle_state "
                    "FROM ml_shadow_scores WHERE detection_event_id = ? ORDER BY created_at DESC LIMIT 1",
                    (eid,),
                ).fetchone()
                ev_data: Dict[str, Any] = {}
                try:
                    ev_data = json.loads(ehr["data"]) if ehr["data"] else {}
                except Exception:
                    ev_data = {}
                ev_payload = ev_data.get("evidence") if isinstance(ev_data.get("evidence"), dict) else {}
                fused = fuse_rule_and_ml_detection(
                    {
                        "detection_event_id": eid,
                        "detection_type": ev_data.get("detection_type"),
                        "os": ev_data.get("os"),
                        "evidence": ev_payload,
                    },
                    dict(ml_r) if ml_r else None,
                )
                m = str(fused["combined_mode"])
                modes_count[m] = modes_count.get(m, 0) + 1
                if m == "HYBRID_ADVISORY":
                    any_promoted = True
            hybrid_summary = {
                "fused_count": len(ev_h_rows),
                "modes": modes_count,
                "advisory_only": not any_promoted,
                "double_counting_prevented": True,
            }
        except Exception:
            pass

        risk_explanation = {
            "formula_version": formula_version,
            "normalized_S": s_val,
            "normalized_C": c_val,
            "C_effective": 0.0 if c_val is None else c_val,
            "mitre_availability": "AVAILABLE" if distinct_c_count > 0 else "UNAVAILABLE",
            "mitre_context_uplift_beta": beta_c,
            "configured_factors": list(risk_factors_config.keys()),
            "observed_factors": list(available_risk_factors.keys()),
            "available_factors": list(available_risk_factors.keys()),
            "excluded_factors": ["A", "I"] + (["C"] if c_val is None else []),
            "fallback_factors": fallback_risk_factors,
            "configured_weights": risk_factors_config,
            "effective_weights": effective_risk_weights,
            "numerator": risk_num,
            "denominator": risk_den,
            "final_risk_score": risk_score,
            "threat_intel_context": {
                "advisory_only": True,
                "overrides_governance": False,
                "match_count": len(ti_matches),
                "sources": sorted({str(m.get("source") or "") for m in ti_matches if m.get("source")}),
            },
            "hybrid_detection_summary": hybrid_summary,
            "full_model_advisory": full_risk_advisory,
        }

        # --- PERSISTENCE ---
        assessment_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()

        conn.execute(
            """
            INSERT INTO assessments (
                assessment_id, incident_id, trust_score, risk_score, status,
                formula_version, config_version, input_snapshot,
                trust_explanation, risk_explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assessment_id,
                incident_id,
                trust_score,
                risk_score,
                status,
                formula_version,
                self.config["config_version"],
                json.dumps(input_snapshot),
                json.dumps(trust_explanation),
                json.dumps(risk_explanation),
                now,
            ),
        )

        conn.execute(
            "UPDATE incidents SET latest_assessment_id = ? WHERE incident_id = ?",
            (assessment_id, incident_id),
        )

        return status

    def reassess_post_verification(
        self,
        conn: Any,
        incident_id: str,
        analysis_id: str,
    ) -> Dict[str, Any]:
        """
        W26-A: Post-verification reassessment lifecycle.
        Computes a versioned POST_VERIFICATION advisory snapshot incorporating
        Factor V (verified claim ratio), R (detector reliability), and H (Threat Memory).
        Only promotes the full model to authoritative governance input when
        `TGAM_FULL_ASSESSMENT_MODEL_ENABLED=true` AND calibration evidence exists.
        """
        import os

        promote_flag = os.getenv("TGAM_FULL_ASSESSMENT_MODEL_ENABLED", "false").strip().lower() in ("1", "true", "yes")
        row = conn.execute(
            "SELECT assessment_id, trust_score, risk_score, trust_explanation, risk_explanation "
            "FROM assessments WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
            (incident_id,),
        ).fetchone()
        if not row:
            return {"status": "NO_PRELIMINARY_ASSESSMENT", "incident_id": incident_id, "governance_authoritative": False}

        trust_exp = json.loads(row["trust_explanation"]) if isinstance(row["trust_explanation"], str) else {}
        risk_exp = json.loads(row["risk_explanation"]) if isinstance(row["risk_explanation"], str) else {}
        an_row = conn.execute(
            "SELECT analysis_output FROM analyses WHERE analysis_id = ?",
            (analysis_id,),
        ).fetchone()
        v_score = None
        if an_row and an_row["analysis_output"]:
            try:
                ao = json.loads(an_row["analysis_output"])
                vr = ao.get("verification_results") or []
                if isinstance(vr, list) and vr:
                    verified_n = sum(1 for item in vr if isinstance(item, dict) and item.get("verification_status") == "VERIFIED")
                    v_score = round(verified_n / float(len(vr)), 6)
            except Exception:
                v_score = None

        adv = dict(trust_exp.get("full_model_advisory") or {})
        obs = dict(adv.get("observed_factors") or {})
        if v_score is not None:
            obs["V"] = v_score
        weights = dict(adv.get("configured_weights") or {"E": 0.30, "V": 0.30, "R": 0.20, "H": 0.20})
        w_sum = sum(float(weights.get(k, 0.0)) for k in obs)
        full_trust = round(sum(float(weights.get(k, 0.0)) * float(v) for k, v in obs.items()) / w_sum, 6) if w_sum > 0 else None
        calibrated = bool(adv.get("calibrated", False))
        gov_authoritative = bool(promote_flag and calibrated and full_trust is not None)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS post_verification_assessments (
                pv_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                preliminary_assessment_id TEXT NOT NULL,
                analysis_id TEXT NOT NULL,
                preliminary_trust_score REAL,
                preliminary_risk_score REAL,
                factor_v_verified_ratio REAL,
                full_model_trust_score REAL,
                observed_factors_json TEXT NOT NULL,
                calibrated INTEGER NOT NULL DEFAULT 0,
                governance_authoritative INTEGER NOT NULL DEFAULT 0,
                authoritative_source TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        pv_id = str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO post_verification_assessments (
                pv_id, incident_id, preliminary_assessment_id, analysis_id,
                preliminary_trust_score, preliminary_risk_score, factor_v_verified_ratio,
                full_model_trust_score, observed_factors_json, calibrated,
                governance_authoritative, authoritative_source, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pv_id,
                incident_id,
                row["assessment_id"],
                analysis_id,
                float(row["trust_score"]) if row["trust_score"] is not None else None,
                float(row["risk_score"]) if row["risk_score"] is not None else None,
                v_score,
                full_trust,
                json.dumps(obs),
                1 if calibrated else 0,
                1 if gov_authoritative else 0,
                "full_evrh_saic_v1" if gov_authoritative else "evidence_quality_v1",
                now_iso,
            ),
        )

        return {
            "pv_id": pv_id,
            "stage": "POST_VERIFICATION",
            "incident_id": incident_id,
            "preliminary_assessment_id": row["assessment_id"],
            "analysis_id": analysis_id,
            "preliminary_trust_score": float(row["trust_score"]) if row["trust_score"] is not None else None,
            "preliminary_risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "factor_V_verified_ratio": v_score,
            "full_model_trust_score": full_trust,
            "observed_factors": obs,
            "calibrated": calibrated,
            "promotion_flag_enabled": promote_flag,
            "governance_authoritative": gov_authoritative,
            "authoritative_source": "full_evrh_saic_v1" if gov_authoritative else "evidence_quality_v1",
            "risk_formula_version": risk_exp.get("formula_version"),
            "created_at": now_iso,
        }
