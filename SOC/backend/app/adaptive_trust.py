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

    from app.response_bridge import check_incident_evidence_eligibility
    is_eligible, ineligible_reason = check_incident_evidence_eligibility(conn, incident_id)
    if not is_eligible:
        raise ValueError(f"Ineligible incident evidence cannot produce qualified feedback: {ineligible_reason}")

    try:
        ev_data = json.loads(link["data"])
    except Exception as exc:
        raise ValueError("Malformed event JSON payload") from exc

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
            "SELECT feedback_id, incident_id, detector_key FROM detector_feedback WHERE feedback_id = ?",
            (supersedes_feedback_id,),
        ).fetchone()
        if not target_sup or target_sup["incident_id"] != incident_id or target_sup["detector_key"] != det_key:
            raise ValueError("supersedes_feedback_id does not match incident_id and detector_key")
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
            provenance, observed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        ),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM detector_feedback WHERE feedback_id = ?", (fid,)).fetchone())


def compute_detector_reliability(
    conn,
    detector_key: str,
    *,
    eval_dt: Optional[datetime] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Compute deterministic, time-decayed Beta-Bernoulli reliability for one detector_key
    as of eval_dt, preserving reproducibility.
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

    # Fetch active (non-superseded) adjudicated records as of eval_dt
    rows = conn.execute(
        """
        SELECT df.*
        FROM detector_feedback df
        WHERE df.detector_key = ?
          AND df.created_at <= ?
          AND NOT EXISTS (
              SELECT 1 FROM detector_feedback sup
              WHERE sup.supersedes_feedback_id = df.feedback_id
                AND sup.created_at <= ?
          )
        ORDER BY df.observed_at ASC, df.created_at ASC
        """,
        (detector_key, eval_iso, eval_iso),
    ).fetchall()

    raw_tp = 0
    raw_fp = 0
    raw_inconclusive = 0
    decayed_tp = 0.0
    decayed_fp = 0.0
    analysts: set[str] = set()
    seen_incidents: set[str] = set()

    for r in rows:
        out = r["outcome"]
        if out == "REVOKED":
            continue
        if out == "INCONCLUSIVE":
            raw_inconclusive += 1
            continue
        if out not in ("TRUE_POSITIVE", "FALSE_POSITIVE"):
            continue
        inc_id = r["incident_id"]
        if inc_id in seen_incidents:
            continue
        seen_incidents.add(inc_id)

        obs_dt = parse_utc_iso(r["observed_at"]) or parse_utc_iso(r["created_at"])
        if obs_dt is None or obs_dt > ref_dt:
            continue
        elapsed_sec = (ref_dt - obs_dt).total_seconds()
        w_i = math.exp(-lam * elapsed_sec)
        analysts.add(str(r["analyst_id"]))

        if out == "TRUE_POSITIVE":
            raw_tp += 1
            decayed_tp += w_i
        else:
            raw_fp += 1
            decayed_fp += w_i

    unique_adjudicated = raw_tp + raw_fp
    total_mass = decayed_tp + decayed_fp
    alpha_post = alpha_0 + decayed_tp
    beta_post = beta_0 + decayed_fp
    reliability = alpha_post / (alpha_post + beta_post)

    if unique_adjudicated == 0:
        status = "COLD_START"
    elif unique_adjudicated < min_obs or total_mass < min_mass or len(analysts) < min_analysts:
        status = "INSUFFICIENT_FEEDBACK"
    else:
        status = "QUALIFIED_EXPERIMENTAL"

    return {
        "detector_key": detector_key,
        "status": status,
        "formula_version": cfg["formula_version"],
        "config_version": cfg["config_version"],
        "evaluation_timestamp": eval_iso,
        "prior_alpha": alpha_0,
        "prior_beta": beta_0,
        "half_life_days": float(cfg["half_life_days"]),
        "raw_tp_count": raw_tp,
        "raw_fp_count": raw_fp,
        "raw_inconclusive_count": raw_inconclusive,
        "unique_adjudicated_count": unique_adjudicated,
        "distinct_analyst_count": len(analysts),
        "single_source_warning": unique_adjudicated > 0 and len(analysts) == 1,
        "decayed_tp_contribution": decayed_tp,
        "decayed_fp_contribution": decayed_fp,
        "total_decayed_feedback_mass": total_mass,
        "posterior_alpha": alpha_post,
        "posterior_beta": beta_post,
        "reliability_estimate": reliability,
        "credible_interval_95": None,
        "uncertainty_status": "UNAVAILABLE_STDLIB_ONLY",
        "uncertainty_assumptions": "Exponentially weighted Beta-Bernoulli evidence; not an exact stationary Bernoulli posterior.",
    }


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
