import json
import math
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.canonical import compute_payload_hash
from app.governance_binding import compute_incident_evidence_revision, parse_utc_iso

VALID_FEEDBACK_OUTCOMES = {"TRUE_POSITIVE", "FALSE_POSITIVE", "INCONCLUSIVE"}
FORBIDDEN_FEEDBACK_SOURCES = ("llm", "autonomous_ai", "model_auto", "self_learning", "mock", "synthetic_auto")
VALID_GOVERNANCE_MODES = {"disabled", "advisory", "demotion_only"}
SHARED_OPERATOR_PRINCIPALS = frozenset({"SOC_OPERATOR", "SOC_ADMIN"})
OPERATIONAL_PROVENANCE_CLASSES = frozenset({"OPERATIONAL_VERIFIED"})
INELIGIBLE_PROVENANCE_CLASSES = frozenset(
    {"SYNTHETIC_FIXTURE", "DEMONSTRATION_ONLY", "INELIGIBLE_EVIDENCE", "MIXED_UNRESOLVED_ORIGIN"}
)
SYNTHETIC_TELEMETRY_ORIGINS = frozenset({"simulated_test_fixture", "synthetic_fixture", "mock", "synthetic"})
LAB_TELEMETRY_ORIGINS = frozenset({"authorized_controlled_test"})


def classify_principal_assurance(authorized_principal: str) -> Tuple[str, bool]:
    """
    Classify server-authenticated principal assurance.
    Shared bearer tokens (SOC_OPERATOR / SOC_ADMIN) cannot prove distinct human reviewers.
    """
    clean = (authorized_principal or "").strip()
    if clean in SHARED_OPERATOR_PRINCIPALS:
        return "SHARED_TOKEN_PRINCIPAL", True
    return "INDIVIDUAL_PRINCIPAL", False


def _is_synthetic_event_payload(ev_data: Dict[str, Any]) -> bool:
    if not isinstance(ev_data, dict):
        return False
    if ev_data.get("synthetic_fixture") is True or ev_data.get("is_synthetic") is True:
        return True
    origin = str(ev_data.get("telemetry_origin") or "").strip().lower()
    if origin in SYNTHETIC_TELEMETRY_ORIGINS:
        return True
    ev_inner = ev_data.get("evidence")
    if isinstance(ev_inner, dict):
        if ev_inner.get("synthetic_fixture") is True or ev_inner.get("is_synthetic") is True:
            return True
        inner_origin = str(ev_inner.get("telemetry_origin") or ev_inner.get("evidence_origin") or "").strip().lower()
        if inner_origin in SYNTHETIC_TELEMETRY_ORIGINS:
            return True
    return False


def _is_persisted_demonstration_payload(ev_data: Dict[str, Any]) -> bool:
    if not isinstance(ev_data, dict):
        return False
    exec_mode = str(ev_data.get("execution_mode") or "").strip().upper()
    origin = str(ev_data.get("telemetry_origin") or "").strip().lower()
    if exec_mode == "DEMONSTRATION" or origin == "demonstration":
        return True
    ev_inner = ev_data.get("evidence")
    if isinstance(ev_inner, dict):
        inner_mode = str(ev_inner.get("execution_mode") or "").strip().upper()
        inner_origin = str(ev_inner.get("telemetry_origin") or "").strip().lower()
        if inner_mode == "DEMONSTRATION" or inner_origin == "demonstration":
            return True
    return False


def _has_contradictory_or_unknown_provenance(ev_data: Dict[str, Any], *, require_explicit_genuine: bool = False) -> Optional[str]:
    if not isinstance(ev_data, dict):
        return "non-object event payload"
    ev_inner = ev_data.get("evidence") if isinstance(ev_data.get("evidence"), dict) else {}
    top_origin = str(ev_data.get("telemetry_origin") or "").strip().lower()
    inner_origin = str(ev_inner.get("telemetry_origin") or "").strip().lower()
    known_origins = {"genuine_windows", "genuine_ubuntu"} | SYNTHETIC_TELEMETRY_ORIGINS | LAB_TELEMETRY_ORIGINS | {"demonstration"}

    if top_origin and top_origin not in known_origins:
        return f"unrecognized telemetry_origin '{top_origin}'"
    if inner_origin and inner_origin not in known_origins:
        return f"unrecognized evidence.telemetry_origin '{inner_origin}'"
    if top_origin and inner_origin and top_origin != inner_origin:
        return f"contradictory telemetry_origin ('{top_origin}' vs '{inner_origin}')"
    if (ev_data.get("synthetic_fixture") is False or ev_inner.get("synthetic_fixture") is False) and (
        top_origin in SYNTHETIC_TELEMETRY_ORIGINS or inner_origin in SYNTHETIC_TELEMETRY_ORIGINS
    ):
        return "contradictory synthetic_fixture=False with simulated/synthetic telemetry_origin"
    if require_explicit_genuine and not (top_origin in ("genuine_windows", "genuine_ubuntu") or inner_origin in ("genuine_windows", "genuine_ubuntu")):
        return "PRODUCTION mode requires explicit genuine telemetry_origin"
    return None


def _is_controlled_lab_payload(ev_data: Dict[str, Any]) -> bool:
    if not isinstance(ev_data, dict):
        return False
    origin = str(ev_data.get("telemetry_origin") or "").strip().lower()
    if origin in LAB_TELEMETRY_ORIGINS:
        return True
    ev_inner = ev_data.get("evidence")
    if isinstance(ev_inner, dict):
        inner_origin = str(ev_inner.get("telemetry_origin") or "").strip().lower()
        if inner_origin in LAB_TELEMETRY_ORIGINS:
            return True
    return bool(ev_data.get("lab_session"))


def classify_feedback_provenance(
    conn,
    *,
    detection_event_id: str,
    incident_id: Optional[str] = None,
    ev_data: Optional[Dict[str, Any]] = None,
    quarantine_status: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Derive server-side feedback provenance from persisted evidence, eligibility,
    telemetry origin, and execution mode. Never trusts client-supplied provenance claims.
    """
    exec_mode = os.environ.get("EXECUTION_MODE", "DEVELOPMENT").strip().upper()
    if exec_mode == "DEMONSTRATION":
        return {
            "provenance_class": "DEMONSTRATION_ONLY",
            "operational_eligible": False,
            "evidence_eligible": False,
            "reason": "DEMONSTRATION mode feedback is isolated from operational reliability and ML training",
        }

    # Check single event eligibility when incident_id is absent, or full incident eligibility when present
    if incident_id:
        from app.response_bridge import check_incident_evidence_eligibility

        is_eligible, ineligible_reason = check_incident_evidence_eligibility(conn, incident_id)
        if not is_eligible:
            return {
                "provenance_class": "INELIGIBLE_EVIDENCE",
                "operational_eligible": False,
                "evidence_eligible": False,
                "reason": ineligible_reason or "ineligible incident evidence",
            }
        # Detect mixed synthetic + non-synthetic or mixed lab/operational origins within incident
        inc_rows = conn.execute(
            """
            SELECT e.data, e.quarantine_status
            FROM incident_evidence ie
            JOIN events e ON ie.detection_event_id = e.detection_event_id
            WHERE ie.incident_id = ?
            """,
            (incident_id,),
        ).fetchall()
        syn_flags = set()
        lab_flags = set()
        demo_flags = set()
        for ir in inc_rows:
            try:
                parsed = json.loads(ir["data"]) if isinstance(ir["data"], str) else (ir["data"] or {})
            except Exception:
                return {
                    "provenance_class": "INELIGIBLE_EVIDENCE",
                    "operational_eligible": False,
                    "evidence_eligible": False,
                    "reason": "malformed event JSON in incident",
                }
            prov_err = _has_contradictory_or_unknown_provenance(
                parsed, require_explicit_genuine=(exec_mode == "PRODUCTION")
            )
            if prov_err:
                return {
                    "provenance_class": "INELIGIBLE_EVIDENCE",
                    "operational_eligible": False,
                    "evidence_eligible": False,
                    "reason": prov_err,
                }
            syn_flags.add(_is_synthetic_event_payload(parsed))
            lab_flags.add(_is_controlled_lab_payload(parsed))
            demo_flags.add(_is_persisted_demonstration_payload(parsed))
        if True in demo_flags:
            return {
                "provenance_class": "DEMONSTRATION_ONLY",
                "operational_eligible": False,
                "evidence_eligible": False,
                "reason": "persisted demonstration evidence cannot be reclassified as operational",
            }
        if len(syn_flags) > 1 or len(lab_flags) > 1:
            return {
                "provenance_class": "MIXED_UNRESOLVED_ORIGIN",
                "operational_eligible": False,
                "evidence_eligible": False,
                "reason": "incident contains mixed synthetic/lab/operational evidence origins",
            }
        if True in syn_flags:
            return {
                "provenance_class": "SYNTHETIC_FIXTURE",
                "operational_eligible": False,
                "evidence_eligible": False,
                "reason": "synthetic or simulated fixture evidence cannot produce operational feedback",
            }
        if True in lab_flags:
            return {
                "provenance_class": "CONTROLLED_LAB_VERIFIED",
                "operational_eligible": False,
                "evidence_eligible": True,
                "reason": "controlled-lab evidence is retained separately from operational reliability",
            }
        return {
            "provenance_class": "OPERATIONAL_VERIFIED",
            "operational_eligible": True,
            "evidence_eligible": True,
            "reason": None,
        }

    # Event-only path (used by ML feedback when incident_id is omitted)
    if quarantine_status not in ("ACTIVE_VERIFIED", "RELEASED"):
        return {
            "provenance_class": "INELIGIBLE_EVIDENCE",
            "operational_eligible": False,
            "evidence_eligible": False,
            "reason": f"event '{detection_event_id}' has ineligible quarantine_status '{quarantine_status}'",
        }
    parsed_ev = ev_data if isinstance(ev_data, dict) else {}
    prov_err = _has_contradictory_or_unknown_provenance(
        parsed_ev, require_explicit_genuine=(exec_mode == "PRODUCTION")
    )
    if prov_err:
        return {
            "provenance_class": "INELIGIBLE_EVIDENCE",
            "operational_eligible": False,
            "evidence_eligible": False,
            "reason": prov_err,
        }
    if _is_persisted_demonstration_payload(parsed_ev):
        return {
            "provenance_class": "DEMONSTRATION_ONLY",
            "operational_eligible": False,
            "evidence_eligible": False,
            "reason": "persisted demonstration evidence cannot be reclassified as operational",
        }
    if _is_synthetic_event_payload(parsed_ev):
        return {
            "provenance_class": "SYNTHETIC_FIXTURE",
            "operational_eligible": False,
            "evidence_eligible": False,
            "reason": "synthetic or simulated fixture evidence cannot produce operational ML labels",
        }
    if _is_controlled_lab_payload(parsed_ev):
        return {
            "provenance_class": "CONTROLLED_LAB_VERIFIED",
            "operational_eligible": False,
            "evidence_eligible": True,
            "reason": "controlled-lab evidence is retained separately from operational ML labels",
        }
    return {
        "provenance_class": "OPERATIONAL_VERIFIED",
        "operational_eligible": True,
        "evidence_eligible": True,
        "reason": None,
    }


class AdaptiveTrustConfigError(Exception):
    pass


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def load_adaptive_trust_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    path = config_path or os.path.join(os.path.dirname(__file__), "adaptive_trust_config.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as exc:
        raise AdaptiveTrustConfigError(f"Failed to load adaptive_trust_config: {exc}") from exc

    required = (
        "config_version",
        "formula_version",
        "prior_alpha",
        "prior_beta",
        "half_life_days",
        "min_unique_observations",
        "min_decayed_feedback_mass",
        "governance_mode",
        "demotion_min_reliability",
    )
    for k in required:
        if k not in cfg:
            raise AdaptiveTrustConfigError(f"Missing required config key: {k}")

    for pos_key in ("prior_alpha", "prior_beta", "half_life_days", "min_decayed_feedback_mass"):
        if not _is_finite_number(cfg[pos_key]) or float(cfg[pos_key]) <= 0.0:
            raise AdaptiveTrustConfigError(f"{pos_key} must be a positive finite number, got {cfg[pos_key]!r}")

    if isinstance(cfg["min_unique_observations"], bool) or not isinstance(cfg["min_unique_observations"], int) or cfg["min_unique_observations"] < 1:
        raise AdaptiveTrustConfigError("min_unique_observations must be an integer >= 1")

    if cfg["governance_mode"] not in VALID_GOVERNANCE_MODES:
        raise AdaptiveTrustConfigError(f"Invalid governance_mode: {cfg['governance_mode']!r}")

    if not _is_finite_number(cfg["demotion_min_reliability"]) or not (0.0 <= float(cfg["demotion_min_reliability"]) <= 1.0):
        raise AdaptiveTrustConfigError("demotion_min_reliability must be in [0.0, 1.0]")

    return cfg


def extract_detector_identity_from_event_data(ev_data: Dict[str, Any]) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """
    Derive versioned detector reliability identity strictly from stored event data.
    Returns (identity_dict, error_reason). Historical events lacking revision/manifest
    remain explicitly unqualified.
    """
    if not isinstance(ev_data, dict):
        return None, "non_object_event_data"

    os_raw = ev_data.get("os")
    det_name = ev_data.get("detector_name")
    det_type = ev_data.get("detection_type")
    if not all(isinstance(x, str) and x.strip() for x in (os_raw, det_name, det_type)):
        return None, "missing_core_detector_fields"

    evidence = ev_data.get("evidence") if isinstance(ev_data.get("evidence"), dict) else {}
    manifest = evidence.get("detector_manifest") if isinstance(evidence.get("detector_manifest"), dict) else None

    det_rev = evidence.get("detector_revision") or ev_data.get("detector_revision")
    if (not isinstance(det_rev, str) or not det_rev.strip()) and manifest is not None:
        det_rev = compute_payload_hash(manifest)
    if not isinstance(det_rev, str) or not det_rev.strip():
        return None, "missing_detector_revision"

    model_id = "rule_only"
    if manifest and isinstance(manifest.get("model_artifact_digest"), str) and manifest["model_artifact_digest"].strip():
        model_id = manifest["model_artifact_digest"].strip()
    elif isinstance(evidence.get("model_version"), str) and evidence["model_version"].strip():
        model_id = evidence["model_version"].strip()

    ident = {
        "os": os_raw.strip().lower(),
        "detector_id": det_name.strip(),
        "detector_revision": det_rev.strip(),
        "model_identity": model_id,
        "detection_source": det_type.strip(),
    }
    ident["detector_key"] = compute_payload_hash(
        {
            "schema": "detector_reliability_identity_v1",
            "os": ident["os"],
            "detector_id": ident["detector_id"],
            "detector_revision": ident["detector_revision"],
            "model_identity": ident["model_identity"],
            "detection_source": ident["detection_source"],
        }
    )
    return ident, None


def record_detector_feedback(
    conn,
    *,
    incident_id: str,
    detection_event_id: str,
    outcome: str,
    analyst_id: str,
    authorized_principal: str,
    justification: str,
    observed_at: Optional[str] = None,
    supersedes_feedback_id: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    related_feedback_id: Optional[str] = None,
    allow_experimental: bool = False,
    now_dt: Optional[datetime] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Append-only, transactional, deduplicated detector ground-truth feedback ingestion.
    """
    cfg = config or load_adaptive_trust_config()
    norm_outcome = str(outcome or "").strip().upper()
    if norm_outcome not in VALID_FEEDBACK_OUTCOMES and norm_outcome != "REVOKED":
        raise ValueError(f"Unsupported feedback outcome '{outcome}'")
    if norm_outcome == "REVOKED" and not supersedes_feedback_id:
        raise ValueError("REVOKED outcome requires supersedes_feedback_id")

    if not isinstance(analyst_id, str) or not analyst_id.strip():
        raise ValueError("analyst_id is required")
    if not isinstance(authorized_principal, str) or not authorized_principal.strip():
        raise ValueError("authorized_principal is required")
    if not isinstance(justification, str) or not justification.strip():
        raise ValueError("justification is required")

    low_src = f"{analyst_id} {justification} {authorized_principal}".lower()
    if any(tok in low_src for tok in FORBIDDEN_FEEDBACK_SOURCES):
        raise ValueError("Automated, LLM, or mock feedback sources are prohibited")

    ref_now = now_dt or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ref_now = ref_now.astimezone(timezone.utc)
    now_iso = ref_now.isoformat()

    if observed_at is not None:
        obs_dt = parse_utc_iso(observed_at)
        if obs_dt is None:
            raise ValueError(f"Invalid observed_at timestamp '{observed_at}'")
        if (obs_dt - ref_now).total_seconds() > 60.0:
            raise ValueError("observed_at cannot be in the future")
        obs_iso = obs_dt.isoformat()
    else:
        obs_iso = now_iso

    # Acquire write lock before read-check-insert to serialize concurrent feedback submissions
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    # Idempotency check
    if idempotency_key:
        existing_idem = conn.execute(
            "SELECT * FROM detector_feedback WHERE idempotency_key = ?",
            (idempotency_key.strip(),),
        ).fetchone()
        if existing_idem:
            conn.rollback()
            return dict(existing_idem)

    # Verify incident & evidence linkage + eligibility
    link = conn.execute(
        """
        SELECT e.detection_event_id, e.data, e.quarantine_status
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ? AND ie.detection_event_id = ?
        """,
        (incident_id, detection_event_id),
    ).fetchone()
    if not link:
        raise ValueError(f"Event '{detection_event_id}' is not linked to incident '{incident_id}'")

    try:
        ev_data = json.loads(link["data"])
    except Exception as exc:
        raise ValueError("Malformed event JSON payload") from exc

    prov = classify_feedback_provenance(
        conn,
        detection_event_id=detection_event_id,
        incident_id=incident_id,
        ev_data=ev_data,
        quarantine_status=link["quarantine_status"],
    )
    if prov["provenance_class"] in INELIGIBLE_PROVENANCE_CLASSES and not allow_experimental:
        raise ValueError(f"Ineligible feedback provenance ({prov['provenance_class']}): {prov['reason']}")

    principal_assurance, _ = classify_principal_assurance(authorized_principal)

    if related_feedback_id:
        rel_row = conn.execute(
            "SELECT feedback_id, detection_event_id, incident_id FROM ml_analyst_feedback WHERE feedback_id = ?",
            (related_feedback_id.strip(),),
        ).fetchone()
        if not rel_row:
            raise ValueError(f"related_feedback_id '{related_feedback_id}' not found in ml_analyst_feedback")
        if rel_row["detection_event_id"] != detection_event_id and (
            rel_row["incident_id"] is None or rel_row["incident_id"] != incident_id
        ):
            raise ValueError("related_feedback_id does not match detection_event_id or incident_id")

    ident, ident_err = extract_detector_identity_from_event_data(ev_data)
    if ident is None:
        raise ValueError(f"Unqualified detector identity: {ident_err}")

    ev_rev = compute_incident_evidence_revision(conn, incident_id)
    det_key = ident["detector_key"]

    # Rate-limit check per analyst AND per authenticated principal per hour
    max_per_hr = int(cfg.get("rate_limit_max_per_analyst_hour", 60))
    recent_cnt = conn.execute(
        """
        SELECT COUNT(*) FROM detector_feedback
        WHERE analyst_id = ? AND datetime(created_at) >= datetime(?, '-1 hour')
        """,
        (analyst_id.strip(), now_iso),
    ).fetchone()[0]
    if recent_cnt >= max_per_hr:
        conn.rollback()
        raise ValueError("Feedback rate limit exceeded for analyst")

    max_per_principal_hr = int(cfg.get("rate_limit_max_per_principal_hour", max(120, max_per_hr * 2)))
    principal_cnt = conn.execute(
        """
        SELECT COUNT(*) FROM detector_feedback
        WHERE authorized_principal = ? AND datetime(created_at) >= datetime(?, '-1 hour')
        """,
        (authorized_principal.strip(), now_iso),
    ).fetchone()[0]
    if principal_cnt >= max_per_principal_hr:
        conn.rollback()
        raise ValueError("Feedback rate limit exceeded for authenticated principal")

    # Check active (non-superseded) feedback for (incident_id, detector_key)
    active_rows = conn.execute(
        """
        SELECT df.* FROM detector_feedback df
        WHERE df.incident_id = ? AND df.detector_key = ?
          AND NOT EXISTS (
              SELECT 1 FROM detector_feedback sup WHERE sup.supersedes_feedback_id = df.feedback_id
          )
        ORDER BY df.created_at ASC
        """,
        (incident_id, det_key),
    ).fetchall()

    if supersedes_feedback_id:
        target_sup = conn.execute(
            "SELECT feedback_id, incident_id, detector_key, outcome, authorized_principal FROM detector_feedback WHERE feedback_id = ?",
            (supersedes_feedback_id,),
        ).fetchone()
        if not target_sup or target_sup["incident_id"] != incident_id or target_sup["detector_key"] != det_key:
            raise ValueError("supersedes_feedback_id does not match incident_id and detector_key")
        if target_sup["outcome"] == "REVOKED":
            raise ValueError("Revoked feedback cannot be superseded or reactivated")
        already_sup = conn.execute(
            "SELECT 1 FROM detector_feedback WHERE supersedes_feedback_id = ?",
            (supersedes_feedback_id,),
        ).fetchone()
        if already_sup:
            raise ValueError("Conflicting supersession branch: supersedes_feedback_id has already been superseded")
        orig_prin = str(target_sup["authorized_principal"] or "").strip()
        if (
            authorized_principal.strip() != "SOC_ADMIN"
            and orig_prin not in SHARED_OPERATOR_PRINCIPALS
            and orig_prin != authorized_principal.strip()
        ):
            raise ValueError("Unauthorized correction: principal does not match original feedback")
    elif active_rows:
        existing = active_rows[0]
        if existing["outcome"] == norm_outcome:
            # Correlated/duplicate submission for same (incident_id, detector_key, outcome) is idempotent
            conn.rollback()
            return dict(existing)
        raise ValueError(
            f"Conflicting feedback for incident '{incident_id}' and detector '{det_key}': "
            f"existing='{existing['outcome']}', new='{norm_outcome}'. Use supersedes_feedback_id for audited correction."
        )

    fid = f"dfb-{uuid.uuid4()}"
    conn.execute(
        """
        INSERT INTO detector_feedback (
            feedback_id, incident_id, detection_event_id, detector_key,
            os, detector_id, detector_revision, model_identity, detection_source,
            evidence_fingerprint, outcome, supersedes_feedback_id, idempotency_key,
            analyst_id, authorized_principal, justification, verification_status,
            provenance, observed_at, created_at,
            provenance_class, operational_eligible, principal_assurance, related_feedback_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            fid,
            incident_id,
            detection_event_id,
            det_key,
            ident["os"],
            ident["detector_id"],
            ident["detector_revision"],
            ident["model_identity"],
            ident["detection_source"],
            ev_rev,
            norm_outcome,
            supersedes_feedback_id,
            idempotency_key.strip() if idempotency_key else None,
            analyst_id.strip(),
            authorized_principal.strip(),
            justification.strip(),
            "VERIFIED_ANALYST_ADJUDICATION",
            "manual_operator_feedback",
            obs_iso,
            now_iso,
            prov["provenance_class"],
            1 if prov["operational_eligible"] else 0,
            principal_assurance,
            related_feedback_id.strip() if related_feedback_id else None,
        ),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM detector_feedback WHERE feedback_id = ?", (fid,)).fetchone())


RELIABILITY_AGGREGATION_POLICY_VERSION = "evidence_overlap_reliability_v1"
DEFAULT_CALIBRATION_MIN_SAMPLES = 20


def _compute_beta_uncertainty(alpha_post: float, beta_post: float) -> Dict[str, Any]:
    """Compute Beta pseudo-posterior variance, std_dev, and 95% quantile interval."""
    total = alpha_post + beta_post
    if not (_is_finite_number(alpha_post) and _is_finite_number(beta_post)) or total <= 0.0:
        return {
            "posterior_variance": None,
            "posterior_std_dev": None,
            "credible_interval_95": None,
            "uncertainty_status": "UNAVAILABLE",
            "uncertainty_method": "none",
        }
    variance = (alpha_post * beta_post) / ((total * total) * (total + 1.0))
    std_dev = math.sqrt(max(0.0, variance))
    try:
        from scipy.stats import beta as scipy_beta

        q_low = float(scipy_beta.ppf(0.025, alpha_post, beta_post))
        q_high = float(scipy_beta.ppf(0.975, alpha_post, beta_post))
        if math.isfinite(q_low) and math.isfinite(q_high):
            return {
                "posterior_variance": variance,
                "posterior_std_dev": std_dev,
                "credible_interval_95": [max(0.0, min(1.0, q_low)), max(0.0, min(1.0, q_high))],
                "uncertainty_status": "PSEUDO_POSTERIOR_BETA_QUANTILES",
                "uncertainty_method": "exact_scipy_beta_ppf_on_decayed_pseudo_posterior",
            }
    except Exception:
        pass
    return {
        "posterior_variance": variance,
        "posterior_std_dev": std_dev,
        "credible_interval_95": None,
        "uncertainty_status": "UNAVAILABLE_SCIPY_MISSING",
        "uncertainty_method": "variance_only",
    }


def _extract_event_lineage_and_confidence(conn, detection_event_id: str) -> Tuple[str, List[str], Optional[float]]:
    """
    Extract authenticated/persisted agent_id, source-event lineage tokens, and
    immutable original emitted confidence from events.data.
    """
    ev_row = conn.execute(
        "SELECT agent_id, data FROM events WHERE detection_event_id = ?",
        (detection_event_id,),
    ).fetchone()
    if not ev_row:
        return "", [], None
    try:
        ev_data = json.loads(ev_row["data"]) if isinstance(ev_row["data"], str) else (ev_row["data"] or {})
    except Exception:
        ev_data = {}
    if not isinstance(ev_data, dict):
        ev_data = {}

    agent_id = str(ev_row["agent_id"] or ev_data.get("agent_id") or "").strip()
    ev_inner = ev_data.get("evidence") if isinstance(ev_data.get("evidence"), dict) else {}

    src_tokens: List[str] = []
    primary_src = ev_data.get("source_event_id") or ev_inner.get("anchor_event_id")
    if isinstance(primary_src, str) and primary_src.strip():
        src_tokens.append(primary_src.strip())
    rel_list = ev_inner.get("related_source_event_ids")
    if isinstance(rel_list, list):
        for r_item in rel_list:
            if isinstance(r_item, str) and r_item.strip() and r_item.strip() not in src_tokens:
                src_tokens.append(r_item.strip())

    raw_conf = ev_data.get("confidence")
    orig_conf: Optional[float] = None
    if _is_finite_number(raw_conf) and 0.0 <= float(raw_conf) <= 1.0:
        orig_conf = float(raw_conf)
    return agent_id, src_tokens, orig_conf


def _aggregate_overlap_aware_feedback(
    conn,
    detector_key: str,
    *,
    eval_iso: str,
    ref_dt: datetime,
    lam: float,
    allow_experimental_for_testing: bool = False,
) -> Dict[str, Any]:
    """
    Resolve supersession/revocation chains at eval_iso, filter by provenance,
    group overlapping evidence via Union-Find scoped by (agent_id, detector_key),
    and exclude conflicting TP/FP overlap groups.
    """
    all_rows = conn.execute(
        """
        SELECT df.*
        FROM detector_feedback df
        WHERE df.detector_key = ?
          AND df.created_at <= ?
        ORDER BY df.observed_at ASC, df.created_at ASC, df.feedback_id ASC
        """,
        (detector_key, eval_iso),
    ).fetchall()

    superseded_ids = {
        str(r["supersedes_feedback_id"])
        for r in all_rows
        if r["supersedes_feedback_id"] is not None
    }
    active_rows = [r for r in all_rows if str(r["feedback_id"]) not in superseded_ids]

    raw_feedback_count = 0
    raw_inconclusive = 0
    raw_revoked = 0
    excluded_non_operational = 0
    eligible_rows: List[Dict[str, Any]] = []

    for r in active_rows:
        r_keys = r.keys() if hasattr(r, "keys") else ()
        out = r["outcome"]
        if out == "REVOKED":
            raw_revoked += 1
            continue

        op_elig = r["operational_eligible"] if "operational_eligible" in r_keys else 1
        prov_cls = r["provenance_class"] if "provenance_class" in r_keys else "OPERATIONAL_VERIFIED"
        if not allow_experimental_for_testing and (not op_elig or prov_cls not in OPERATIONAL_PROVENANCE_CLASSES):
            excluded_non_operational += 1
            continue

        raw_feedback_count += 1
        if out == "INCONCLUSIVE":
            raw_inconclusive += 1
            continue
        if out not in ("TRUE_POSITIVE", "FALSE_POSITIVE"):
            continue

        obs_dt = parse_utc_iso(r["observed_at"]) or parse_utc_iso(r["created_at"])
        if obs_dt is None or obs_dt > ref_dt:
            continue
        elapsed_sec = max(0.0, (ref_dt - obs_dt).total_seconds())
        w_i = math.exp(-lam * elapsed_sec)
        if not math.isfinite(w_i) or w_i < 0.0:
            continue

        agent_id, src_tokens, orig_conf = _extract_event_lineage_and_confidence(conn, str(r["detection_event_id"]))
        eligible_rows.append(
            {
                "row": r,
                "r_keys": r_keys,
                "outcome": out,
                "obs_dt": obs_dt,
                "weight": w_i,
                "agent_id": agent_id,
                "src_tokens": src_tokens,
                "orig_confidence": orig_conf,
                "incident_id": str(r["incident_id"]),
            }
        )

    # Union-Find across eligible rows scoped by (agent_id, detector_key)
    n_elig = len(eligible_rows)
    parent = list(range(n_elig))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    token_owner: Dict[Tuple[str, ...], int] = {}
    for idx, item in enumerate(eligible_rows):
        inc_tok = ("incident", item["incident_id"])
        if inc_tok in token_owner:
            union(idx, token_owner[inc_tok])
        else:
            token_owner[inc_tok] = idx

        # Scope source-event lineage strictly by (agent_id, detector_key)
        ag_scope = item["agent_id"] or f"unscoped:{item['incident_id']}"
        for src in item["src_tokens"]:
            stok = ("src", ag_scope, detector_key, src)
            if stok in token_owner:
                union(idx, token_owner[stok])
            else:
                token_owner[stok] = idx

    groups: Dict[int, List[Dict[str, Any]]] = {}
    for idx, item in enumerate(eligible_rows):
        groups.setdefault(find(idx), []).append(item)

    independent_items: List[Dict[str, Any]] = []
    overlap_excluded_count = 0
    conflicting_overlap_count = 0

    for g_items in groups.values():
        outcomes = {it["outcome"] for it in g_items}
        if len(outcomes) > 1:
            conflicting_overlap_count += 1
            continue
        # Deterministic earliest-observation representative for unanimous group
        g_items_sorted = sorted(
            g_items,
            key=lambda it: (it["obs_dt"], str(it["row"]["created_at"]), str(it["row"]["feedback_id"])),
        )
        independent_items.append(g_items_sorted[0])
        if len(g_items) > 1:
            overlap_excluded_count += len(g_items) - 1

    return {
        "raw_feedback_count": raw_feedback_count,
        "eligible_feedback_count": n_elig,
        "raw_inconclusive_count": raw_inconclusive,
        "raw_revoked_count": raw_revoked,
        "excluded_non_operational_count": excluded_non_operational,
        "overlap_excluded_count": overlap_excluded_count,
        "conflicting_overlap_count": conflicting_overlap_count,
        "independent_items": independent_items,
    }


def compute_detector_reliability(
    conn,
    detector_key: str,
    *,
    eval_dt: Optional[datetime] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Compute deterministic, time-decayed, overlap-aware Beta-Bernoulli reliability
    for one detector_key as of eval_dt, preserving reproducibility.
    """
    cfg = config or load_adaptive_trust_config()
    ref_dt = eval_dt or datetime.now(timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    ref_dt = ref_dt.astimezone(timezone.utc)
    eval_iso = ref_dt.isoformat()

    alpha_0 = float(cfg["prior_alpha"])
    beta_0 = float(cfg["prior_beta"])
    half_life_sec = float(cfg["half_life_days"]) * 86400.0
    lam = math.log(2.0) / half_life_sec
    min_obs = int(cfg["min_unique_observations"])
    min_mass = float(cfg["min_decayed_feedback_mass"])
    min_analysts = int(cfg.get("min_distinct_analysts", 1))

    agg = _aggregate_overlap_aware_feedback(
        conn,
        detector_key,
        eval_iso=eval_iso,
        ref_dt=ref_dt,
        lam=lam,
    )

    raw_tp = 0
    raw_fp = 0
    decayed_tp = 0.0
    decayed_fp = 0.0
    weights: List[float] = []
    analysts: set[str] = set()
    independent_reviewers: set[str] = set()
    has_shared_principal = False
    has_individual_principal = False

    for item in agg["independent_items"]:
        r = item["row"]
        r_keys = item["r_keys"]
        w_i = item["weight"]
        weights.append(w_i)
        analysts.add(str(r["analyst_id"]))

        p_assure = r["principal_assurance"] if "principal_assurance" in r_keys else ""
        auth_prin = str(r["authorized_principal"] or "").strip()
        if p_assure == "SHARED_TOKEN_PRINCIPAL" or auth_prin in SHARED_OPERATOR_PRINCIPALS:
            has_shared_principal = True
            independent_reviewers.add(f"shared:{auth_prin}")
        else:
            has_individual_principal = True
            independent_reviewers.add(f"principal:{auth_prin or r['analyst_id']}")

        if item["outcome"] == "TRUE_POSITIVE":
            raw_tp += 1
            decayed_tp += w_i
        else:
            raw_fp += 1
            decayed_fp += w_i

    unique_adjudicated = raw_tp + raw_fp
    total_mass = decayed_tp + decayed_fp
    sum_w_sq = sum(w * w for w in weights)
    ess = (total_mass * total_mass / sum_w_sq) if (total_mass > 0.0 and sum_w_sq > 0.0) else 0.0

    alpha_post = alpha_0 + decayed_tp
    beta_post = beta_0 + decayed_fp
    reliability = alpha_post / (alpha_post + beta_post)
    unc = _compute_beta_uncertainty(alpha_post, beta_post)

    distinct_independent = len(independent_reviewers)
    shared_principal_only = bool(unique_adjudicated > 0 and has_shared_principal and not has_individual_principal)
    if unique_adjudicated == 0:
        status = "COLD_START"
    elif unique_adjudicated < min_obs or total_mass < min_mass or distinct_independent < min_analysts:
        status = "INSUFFICIENT_FEEDBACK"
    else:
        status = "QUALIFIED_EXPERIMENTAL"

    return {
        "detector_key": detector_key,
        "status": status,
        "formula_version": cfg["formula_version"],
        "config_version": cfg["config_version"],
        "aggregation_policy_version": RELIABILITY_AGGREGATION_POLICY_VERSION,
        "aggregation_rationale": (
            f"Scoped by (agent_id, detector_key) source-event lineage and incident_id; "
            f"collapsed {agg['overlap_excluded_count']} overlap(s), excluded {agg['conflicting_overlap_count']} conflict(s)."
        ),
        "evaluation_timestamp": eval_iso,
        "prior_alpha": alpha_0,
        "prior_beta": beta_0,
        "half_life_days": float(cfg["half_life_days"]),
        "raw_feedback_count": agg["raw_feedback_count"],
        "eligible_feedback_count": agg["eligible_feedback_count"],
        "raw_tp_count": raw_tp,
        "raw_fp_count": raw_fp,
        "raw_inconclusive_count": agg["raw_inconclusive_count"],
        "raw_revoked_count": agg["raw_revoked_count"],
        "excluded_non_operational_count": agg["excluded_non_operational_count"],
        "overlap_excluded_count": agg["overlap_excluded_count"],
        "conflicting_overlap_count": agg["conflicting_overlap_count"],
        "independent_evidence_count": unique_adjudicated,
        "unique_adjudicated_count": unique_adjudicated,
        "distinct_analyst_count": len(analysts),
        "distinct_independent_reviewers": distinct_independent,
        "shared_principal_only": shared_principal_only,
        "identity_assurance_limitation": (
            "Feedback authenticated via shared operator/admin token; self-asserted analyst_id cannot prove independent human reviewers."
            if has_shared_principal
            else None
        ),
        "single_source_warning": unique_adjudicated > 0 and distinct_independent == 1,
        "decayed_tp_contribution": decayed_tp,
        "decayed_fp_contribution": decayed_fp,
        "total_decayed_feedback_mass": total_mass,
        "effective_sample_size": ess,
        "ess_limitation": "ESS measures weight concentration under time decay only; it does not establish statistical independence or population representativeness.",
        "posterior_alpha": alpha_post,
        "posterior_beta": beta_post,
        "posterior_variance": unc["posterior_variance"],
        "posterior_std_dev": unc["posterior_std_dev"],
        "reliability_estimate": reliability,
        "credible_interval_95": unc["credible_interval_95"],
        "uncertainty_status": unc["uncertainty_status"],
        "uncertainty_method": unc["uncertainty_method"],
        "uncertainty_assumptions": (
            "Equal-tailed 95% quantiles of Beta(alpha_post, beta_post) using time-decayed fractional weights "
            "and selective analyst adjudication; not an exact stationary Bernoulli posterior and cannot authorize automated actions."
        ),
    }


def compute_detector_calibration(
    conn,
    detector_key: str,
    *,
    eval_dt: Optional[datetime] = None,
    num_bins: int = 10,
    min_samples: int = DEFAULT_CALIBRATION_MIN_SAMPLES,
    config: Optional[Dict[str, Any]] = None,
    allow_experimental_for_testing: bool = False,
) -> Dict[str, Any]:
    """
    Compute advisory calibration diagnostics (Brier Score, ECE, reliability bins)
    using immutable original emitted detector confidences on overlap-deduplicated
    adjudicated TP/FP outcomes.
    """
    if num_bins < 2 or num_bins > 20:
        raise ValueError("num_bins must be between 2 and 20")
    cfg = config or load_adaptive_trust_config()
    ref_dt = eval_dt or datetime.now(timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    ref_dt = ref_dt.astimezone(timezone.utc)
    eval_iso = ref_dt.isoformat()
    half_life_sec = float(cfg["half_life_days"]) * 86400.0
    lam = math.log(2.0) / half_life_sec

    agg = _aggregate_overlap_aware_feedback(
        conn,
        detector_key,
        eval_iso=eval_iso,
        ref_dt=ref_dt,
        lam=lam,
        allow_experimental_for_testing=allow_experimental_for_testing,
    )

    samples: List[Tuple[float, int]] = []
    missing_confidence_count = 0
    for item in agg["independent_items"]:
        conf = item["orig_confidence"]
        if conf is None:
            missing_confidence_count += 1
            continue
        y = 1 if item["outcome"] == "TRUE_POSITIVE" else 0
        samples.append((conf, y))

    n_samples = len(samples)
    base_resp: Dict[str, Any] = {
        "detector_key": detector_key,
        "evaluation_timestamp": eval_iso,
        "aggregation_policy_version": RELIABILITY_AGGREGATION_POLICY_VERSION,
        "num_bins": num_bins,
        "min_samples_required": int(min_samples),
        "sample_count": n_samples,
        "missing_confidence_count": missing_confidence_count,
        "overlap_excluded_count": agg["overlap_excluded_count"],
        "conflicting_overlap_count": agg["conflicting_overlap_count"],
        "excluded_non_operational_count": agg["excluded_non_operational_count"],
        "sample_selection_limitation": (
            "Conditional on analyst-adjudicated emitted alerts only; does not establish whole-stream recall, "
            "unalerted false-negative rates, or population-level calibration."
        ),
    }

    if n_samples == 0:
        base_resp.update(
            {
                "calibration_status": "CALIBRATION_UNAVAILABLE",
                "brier_score": None,
                "expected_calibration_error": None,
                "mean_predicted_confidence": None,
                "observed_tp_proportion": None,
                "reliability_bins": [],
            }
        )
        return base_resp

    if n_samples < int(min_samples):
        base_resp.update(
            {
                "calibration_status": "INSUFFICIENT_VERIFIED_FEEDBACK",
                "brier_score": None,
                "expected_calibration_error": None,
                "mean_predicted_confidence": sum(c for c, _ in samples) / n_samples,
                "observed_tp_proportion": sum(y for _, y in samples) / n_samples,
                "reliability_bins": [],
            }
        )
        return base_resp

    brier = sum((c - y) ** 2 for c, y in samples) / n_samples
    mean_conf = sum(c for c, _ in samples) / n_samples
    obs_tp = sum(y for _, y in samples) / n_samples

    bins: List[Dict[str, Any]] = []
    ece = 0.0
    for b in range(num_bins):
        low = b / num_bins
        high = (b + 1) / num_bins
        if b == num_bins - 1:
            in_bin = [(c, y) for c, y in samples if low <= c <= high]
        else:
            in_bin = [(c, y) for c, y in samples if low <= c < high]
        cnt = len(in_bin)
        if cnt == 0:
            bins.append(
                {
                    "bin_index": b,
                    "lower": low,
                    "upper": high,
                    "count": 0,
                    "mean_predicted_confidence": None,
                    "observed_tp_proportion": None,
                }
            )
        else:
            b_conf = sum(c for c, _ in in_bin) / cnt
            b_acc = sum(y for _, y in in_bin) / cnt
            ece += (cnt / n_samples) * abs(b_acc - b_conf)
            bins.append(
                {
                    "bin_index": b,
                    "lower": low,
                    "upper": high,
                    "count": cnt,
                    "mean_predicted_confidence": b_conf,
                    "observed_tp_proportion": b_acc,
                }
            )

    base_resp.update(
        {
            "calibration_status": "CALIBRATION_DIAGNOSTIC_READY",
            "brier_score": brier,
            "expected_calibration_error": ece,
            "mean_predicted_confidence": mean_conf,
            "observed_tp_proportion": obs_tp,
            "reliability_bins": bins,
        }
    )
    return base_resp


def evaluate_incident_detector_reliability(
    conn,
    incident_id: str,
    *,
    eval_dt: Optional[datetime] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluate adaptive detector reliability for all primary detections in an incident.
    Uses conservative min(H_d) across QUALIFIED_EXPERIMENTAL detectors.
    """
    cfg = config or load_adaptive_trust_config()
    rows = conn.execute(
        """
        SELECT DISTINCT e.detection_event_id, e.data
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ? AND (ie.classification IS NULL OR ie.classification = 'PRIMARY_DETECTION')
        ORDER BY e.detection_event_id ASC
        """,
        (incident_id,),
    ).fetchall()

    seen_keys: Dict[str, Dict[str, Any]] = {}
    unqualified_events: List[Dict[str, str]] = []
    for r in rows:
        try:
            ev_data = json.loads(r["data"])
        except Exception:
            unqualified_events.append({"detection_event_id": r["detection_event_id"], "reason": "malformed_json"})
            continue
        ident, err = extract_detector_identity_from_event_data(ev_data)
        if ident is None:
            unqualified_events.append({"detection_event_id": r["detection_event_id"], "reason": err or "unqualified"})
            continue
        dkey = ident["detector_key"]
        if dkey not in seen_keys:
            est = compute_detector_reliability(conn, dkey, eval_dt=eval_dt, config=cfg)
            est["identity"] = ident
            seen_keys[dkey] = est

    qualified = [v for v in seen_keys.values() if v["status"] == "QUALIFIED_EXPERIMENTAL"]
    min_qualified = min((q["reliability_estimate"] for q in qualified), default=None)

    return {
        "governance_mode": cfg["governance_mode"],
        "demotion_min_reliability": float(cfg["demotion_min_reliability"]),
        "formula_version": cfg["formula_version"],
        "config_version": cfg["config_version"],
        "detector_estimates": list(seen_keys.values()),
        "unqualified_events": unqualified_events,
        "qualified_detector_count": len(qualified),
        "min_qualified_reliability": min_qualified,
        "aggregation_rule": "conservative_min_across_qualified_detectors",
    }
