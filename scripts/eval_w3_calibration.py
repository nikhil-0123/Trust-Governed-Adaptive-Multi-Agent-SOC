"""
W3-D Reproducible Offline Score Sensitivity, Calibration Readiness, and Explainability Harness.

Read-only / isolated evaluation over actual captured SOC incident databases (B1, B2, W1D4, PC1_DEMO).
Does NOT invoke Ollama, modify source databases, enable autonomous authorization, or fabricate labels.
"""
import argparse
import copy
import csv
import json
import math
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_ROOT = REPO_ROOT / "SOC" / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import app.database as database
from app.adaptive_trust import (
    compute_detector_reliability,
    extract_detector_identity_from_event_data,
    load_adaptive_trust_config,
    record_detector_feedback,
)
from app.governance import GovernancePolicyEngine

DEFAULT_OUTPUT_DIR = Path(
    r"D:\TGAM-SOC-Datasets\native_windows_lab\evidence\w3d_calibration_sensitivity"
)

DEFAULT_CORPUS: Dict[str, Path] = {
    "B1": Path(r"D:\TGAM-SOC-Datasets\native_windows_lab\raw\lab_session_20261214_B1\soc_b1.db"),
    "B2": Path(r"D:\TGAM-SOC-Datasets\native_windows_lab\raw\lab_session_20261215_B2\soc_b2.db"),
    "W1D4": Path(r"D:\TGAM-SOC-Datasets\native_windows_lab\raw\lab_session_20261216_W1D4\soc_w1d4.db"),
    "PC1_DEMO": BACKEND_ROOT / "soc_demo_fresh.db",
}

SEVERITY_NORM = {"LOW": 0.25, "MEDIUM": 0.50, "HIGH": 0.75, "CRITICAL": 1.00}


def compute_trust_score(
    n_primary: int,
    valid_confidences: List[float],
    *,
    k: float,
    w_vol: float,
    w_conf: float,
) -> Dict[str, Any]:
    if k <= 0 or not math.isfinite(k):
        raise ValueError(f"k must be positive finite, got {k!r}")
    if not (0.0 <= w_vol <= 1.0 and 0.0 <= w_conf <= 1.0 and abs((w_vol + w_conf) - 1.0) <= 1e-6):
        raise ValueError(f"weights must be in [0,1] and sum to 1.0, got {w_vol}, {w_conf}")

    if n_primary <= 0 or len(valid_confidences) == 0:
        return {
            "status": "INSUFFICIENT_DATA",
            "e_vol": 0.0 if n_primary <= 0 else (1.0 - math.exp(-k * n_primary)),
            "e_conf": None,
            "trust_score": None,
            "confidence_coverage": (len(valid_confidences) / n_primary) if n_primary > 0 else 0.0,
        }

    e_vol = min(1.0, 1.0 - math.exp(-k * n_primary))
    e_conf = sum(valid_confidences) / len(valid_confidences)
    trust = max(0.0, min(1.0, w_vol * e_vol + w_conf * e_conf))
    return {
        "status": "COMPLETED",
        "e_vol": e_vol,
        "e_conf": e_conf,
        "trust_score": trust,
        "confidence_coverage": len(valid_confidences) / n_primary,
    }


def compute_risk_v2(severity: str, distinct_c_count: int, *, b: float, beta_c: float) -> Dict[str, Any]:
    sev_key = str(severity or "").strip().upper()
    if sev_key not in SEVERITY_NORM:
        raise ValueError(f"Invalid severity '{severity}'")
    if not (0.0 < b <= 1.0) or not (0.0 <= beta_c <= 1.0):
        raise ValueError(f"Invalid b={b} or beta_C={beta_c}")
    s_val = SEVERITY_NORM[sev_key]
    c_raw = min(1.0, distinct_c_count * b) if distinct_c_count > 0 else 0.0
    uplift = beta_c * (1.0 - s_val) * c_raw
    r_v2 = max(0.0, min(1.0, s_val + uplift))
    return {
        "s_val": s_val,
        "c_raw": c_raw,
        "mitre_availability": "AVAILABLE" if distinct_c_count > 0 else "UNAVAILABLE",
        "uplift": uplift,
        "risk_v2": r_v2,
    }


def compute_risk_v1(severity: str, distinct_c_count: int, *, b: float) -> float:
    s_val = SEVERITY_NORM[str(severity).strip().upper()]
    if distinct_c_count <= 0:
        return s_val
    c_val = min(1.0, distinct_c_count * b)
    return (s_val + c_val) / 2.0


def load_incidents_readonly(db_path: Path, source_name: str) -> List[Dict[str, Any]]:
    if not db_path.exists():
        return []
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        inc_rows = conn.execute(
            "SELECT incident_id, max_severity, status, latest_assessment_id, latest_analysis_id, created_at FROM incidents ORDER BY created_at ASC"
        ).fetchall()
        results: List[Dict[str, Any]] = []
        for inc in inc_rows:
            inc_id = inc["incident_id"]
            ev_rows = conn.execute(
                """
                SELECT DISTINCT e.detection_event_id, e.data, COALESCE(e.quarantine_status, '') AS quarantine_status
                FROM events e
                JOIN incident_evidence ie ON e.detection_event_id = ie.detection_event_id
                WHERE ie.incident_id = ? AND (ie.classification IS NULL OR ie.classification = 'PRIMARY_DETECTION')
                ORDER BY e.detection_event_id ASC
                """,
                (inc_id,),
            ).fetchall()

            valid_confs: List[float] = []
            missing_conf = 0
            invalid_conf = 0
            detector_idents: List[Dict[str, Any]] = []
            unqualified_detectors = 0
            ev_ids: List[str] = []

            for r in ev_rows:
                ev_ids.append(str(r["detection_event_id"]))
                try:
                    d = json.loads(r["data"])
                except Exception:
                    invalid_conf += 1
                    unqualified_detectors += 1
                    continue
                c = d.get("confidence") if isinstance(d, dict) else None
                if c is None:
                    missing_conf += 1
                elif isinstance(c, bool) or not isinstance(c, (int, float)) or not math.isfinite(float(c)) or not (0.0 <= float(c) <= 1.0):
                    invalid_conf += 1
                else:
                    valid_confs.append(float(c))

                ident, err = extract_detector_identity_from_event_data(d)
                if ident is not None:
                    detector_idents.append(ident)
                else:
                    unqualified_detectors += 1

            mitre_rows = conn.execute(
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
                (inc_id,),
            ).fetchall()
            techniques = [m["technique_id"] for m in mitre_rows]

            latest_ass = None
            if inc["latest_assessment_id"]:
                ar = conn.execute(
                    "SELECT assessment_id, trust_score, risk_score, status, formula_version, config_version FROM assessments WHERE assessment_id = ?",
                    (inc["latest_assessment_id"],),
                ).fetchone()
                if ar:
                    latest_ass = dict(ar)

            latest_ana = None
            if inc["latest_analysis_id"]:
                anr = conn.execute(
                    "SELECT analysis_id, status, model_provenance, analysis_output FROM analyses WHERE analysis_id = ?",
                    (inc["latest_analysis_id"],),
                ).fetchone()
                if anr:
                    latest_ana = dict(anr)

            latest_gov = None
            gr = conn.execute(
                """
                SELECT gs.approval_status, gd.decision_id, gd.decision, gd.reason, gd.policy_version, gd.config_version
                FROM governance_state gs
                LEFT JOIN governance_decisions gd ON gs.decision_id = gd.decision_id
                WHERE gs.incident_id = ?
                """,
                (inc_id,),
            ).fetchone()
            if gr:
                latest_gov = dict(gr)

            fb_count = 0
            try:
                fb_count = conn.execute(
                    "SELECT COUNT(*) FROM detector_feedback WHERE incident_id = ?",
                    (inc_id,),
                ).fetchone()[0]
            except sqlite3.OperationalError:
                fb_count = 0

            results.append(
                {
                    "source_db": source_name,
                    "db_path": str(db_path),
                    "incident_id": inc_id,
                    "max_severity": inc["max_severity"],
                    "incident_status": inc["status"],
                    "primary_event_ids": ev_ids,
                    "n_primary": len(ev_rows),
                    "valid_confidences": valid_confs,
                    "valid_conf_count": len(valid_confs),
                    "missing_conf_count": missing_conf,
                    "invalid_conf_count": invalid_conf,
                    "mapped_techniques": techniques,
                    "distinct_c_count": len(techniques),
                    "detector_identities": detector_idents,
                    "unqualified_detector_events": unqualified_detectors,
                    "detector_feedback_count": fb_count,
                    "persisted_assessment": latest_ass,
                    "persisted_analysis": latest_ana,
                    "persisted_governance": latest_gov,
                }
            )
        return results
    finally:
        conn.close()


def run_synthetic_adaptive_sensitivity() -> Dict[str, Any]:
    """
    Explicitly synthetic adaptive reliability sensitivity evaluation across
    Beta priors, half-lives, and adversarial/operational sequences.
    """
    base_cfg = load_adaptive_trust_config()
    priors = [(1.0, 1.0), (2.0, 2.0), (5.0, 5.0)]
    half_lives = [7.0, 14.0, 30.0, 60.0, 90.0]
    t0 = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)

    scenarios = {
        "consistent_tp_12": ([(i, "TRUE_POSITIVE", "a1") for i in range(12)], 12),
        "repeated_fp_12": ([(i, "FALSE_POSITIVE", "a1") for i in range(12)], 12),
        "sudden_degradation": ([(i, "TRUE_POSITIVE", "a1") for i in range(8)] + [(8 + j, "FALSE_POSITIVE", "a1") for j in range(6)], 14),
        "recovery_after_fp": ([(i, "FALSE_POSITIVE", "a1") for i in range(4)] + [(20 + j, "TRUE_POSITIVE", "a1") for j in range(10)], 30),
        "long_inactivity_120d": ([(i, "TRUE_POSITIVE", "a1") for i in range(12)], 132),
        "single_principal_concentration": ([(i, "TRUE_POSITIVE", "sole-analyst") for i in range(12)], 12),
    }

    fd, tmp_db = tempfile.mkstemp(suffix=".db")
    orig_db = database.DB_PATH
    database.DB_PATH = tmp_db
    results: List[Dict[str, Any]] = []
    try:
        database.init_db()
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('a-syn', 'Security', 1, 'ACTIVE', ?)",
                (t0.isoformat(),),
            )
            scen_keys: Dict[str, str] = {}
            for sname, (seq, _) in scenarios.items():
                dkey = None
                for idx, (day, outcome, analyst) in enumerate(seq):
                    inc_id = f"syn-{sname}-{idx}"
                    ev_id = f"ev-{sname}-{idx}"
                    ts = (t0 + timedelta(days=day)).isoformat()
                    ev_data = {
                        "detection_event_id": ev_id,
                        "agent_id": "a-syn",
                        "hostname": "WIN-SYN",
                        "os": "windows",
                        "detection_type": "windows_bruteforce_rule",
                        "detector_name": f"syn_{sname}",
                        "evidence": {"detector_revision": f"rev_{sname}"},
                    }
                    if dkey is None:
                        dkey = extract_detector_identity_from_event_data(ev_data)[0]["detector_key"]
                    conn.execute(
                        "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')",
                        (inc_id, ts, ts, ts, ts),
                    )
                    conn.execute(
                        "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES (?, ?, 'ACTIVE_VERIFIED', 'a-syn', 'Security', 1)",
                        (ev_id, json.dumps(ev_data)),
                    )
                    conn.execute(
                        "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                        (inc_id, ev_id),
                    )
                    conn.commit()
                    record_detector_feedback(
                        conn,
                        incident_id=inc_id,
                        detection_event_id=ev_id,
                        outcome=outcome,
                        analyst_id=analyst,
                        authorized_principal="operator",
                        justification=f"Synthetic {sname} step {idx}",
                        observed_at=ts,
                        now_dt=t0 + timedelta(days=day),
                        config=base_cfg,
                    )
                scen_keys[sname] = dkey

            for sname, (_, eval_day) in scenarios.items():
                eval_dt = t0 + timedelta(days=eval_day)
                for a0, b0 in priors:
                    for hl in half_lives:
                        cfg = copy.deepcopy(base_cfg)
                        cfg["prior_alpha"] = a0
                        cfg["prior_beta"] = b0
                        cfg["half_life_days"] = hl
                        est = compute_detector_reliability(conn, scen_keys[sname], eval_dt=eval_dt, config=cfg)
                        results.append(
                            {
                                "synthetic_label": True,
                                "scenario": sname,
                                "prior": f"Beta({int(a0)},{int(b0)})",
                                "half_life_days": hl,
                                "eval_day": eval_day,
                                "status": est["status"],
                                "raw_tp": est["raw_tp_count"],
                                "raw_fp": est["raw_fp_count"],
                                "decayed_mass": round(est["total_decayed_feedback_mass"], 4),
                                "reliability_estimate": round(est["reliability_estimate"], 4),
                                "single_source_warning": est["single_source_warning"],
                            }
                        )
    finally:
        database.DB_PATH = orig_db
        os.close(fd)
        if os.path.exists(tmp_db):
            try:
                os.unlink(tmp_db)
            except OSError:
                pass

    return {"synthetic_only": True, "trajectories": results}


def run_evaluation(
    corpus: Dict[str, Path],
    output_dir: Path,
    eval_dt: Optional[datetime] = None,
) -> Dict[str, Any]:
    ref_dt = (eval_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    output_dir.mkdir(parents=True, exist_ok=True)

    with open(BACKEND_ROOT / "app" / "assessment_config.json", "r", encoding="utf-8") as f:
        ass_cfg = json.load(f)
    with open(BACKEND_ROOT / "app" / "governance_config.json", "r", encoding="utf-8") as f:
        gov_cfg = json.load(f)
    gov_engine = GovernancePolicyEngine(gov_cfg)
    at_cfg = load_adaptive_trust_config()

    incidents: List[Dict[str, Any]] = []
    corpus_meta: List[Dict[str, Any]] = []
    for name, path in corpus.items():
        loaded = load_incidents_readonly(path, name)
        corpus_meta.append({"source_db": name, "path": str(path), "exists": path.exists(), "incident_count": len(loaded)})
        incidents.extend(loaded)

    # 1. Trust & Risk sensitivity grid
    k_grid = [0.05, 0.10, 0.20]
    weight_grid = [
        ("base_0.25_0.75", 0.25, 0.75),
        ("base_0.50_0.50", 0.50, 0.50),
        ("base_0.75_0.25", 0.75, 0.25),
        ("perturb_-10pct_vol", 0.45, 0.55),
        ("perturb_+10pct_vol", 0.55, 0.45),
        ("perturb_-25pct_vol", 0.375, 0.625),
        ("perturb_+25pct_vol", 0.625, 0.375),
    ]
    beta_grid = [0.0, 0.25, 0.50, 0.75, 1.0]
    b_grid = [0.15, 0.30, 0.45]

    sensitivity_rows: List[Dict[str, Any]] = []
    incident_comparisons: List[Dict[str, Any]] = []
    explainability_records: List[Dict[str, Any]] = []

    for inc in incidents:
        n = inc["n_primary"]
        confs = inc["valid_confidences"]
        d_c = inc["distinct_c_count"]
        sev = inc["max_severity"]

        base_t = compute_trust_score(n, confs, k=0.10, w_vol=0.50, w_conf=0.50)
        base_r_v2 = compute_risk_v2(sev, d_c, b=0.30, beta_c=0.50)
        base_r_v1 = compute_risk_v1(sev, d_c, b=0.30)

        risk_by_beta = {
            str(beta): round(compute_risk_v2(sev, d_c, b=0.30, beta_c=beta)["risk_v2"], 6)
            for beta in beta_grid
        }
        incident_comparisons.append(
            {
                "source_db": inc["source_db"],
                "incident_id": inc["incident_id"],
                "severity": sev,
                "n_primary": n,
                "valid_conf_count": inc["valid_conf_count"],
                "confidence_coverage": round(base_t["confidence_coverage"], 4),
                "distinct_mitre": d_c,
                "trust_v1": round(base_t["trust_score"], 6) if base_t["trust_score"] is not None else None,
                "risk_v1": round(base_r_v1, 6),
                "risk_v2_beta_0.0": risk_by_beta["0.0"],
                "risk_v2_beta_0.25": risk_by_beta["0.25"],
                "risk_v2_beta_0.5": risk_by_beta["0.5"],
                "risk_v2_beta_0.75": risk_by_beta["0.75"],
                "risk_v2_beta_1.0": risk_by_beta["1.0"],
            }
        )

        for k in k_grid:
            for w_label, wv, wc in weight_grid:
                t_res = compute_trust_score(n, confs, k=k, w_vol=wv, w_conf=wc)
                sensitivity_rows.append(
                    {
                        "source_db": inc["source_db"],
                        "incident_id": inc["incident_id"],
                        "dimension": "trust",
                        "param_label": f"k={k}|{w_label}",
                        "trust_score": round(t_res["trust_score"], 6) if t_res["trust_score"] is not None else None,
                        "risk_score": None,
                        "crosses_auto_approve_trust": (t_res["trust_score"] is not None and t_res["trust_score"] >= gov_cfg["trust_policy"]["auto_approve_min_trust"]),
                        "crosses_auto_approve_risk": None,
                    }
                )

        for b_val in b_grid:
            for beta in beta_grid:
                r_res = compute_risk_v2(sev, d_c, b=b_val, beta_c=beta)
                sensitivity_rows.append(
                    {
                        "source_db": inc["source_db"],
                        "incident_id": inc["incident_id"],
                        "dimension": "risk",
                        "param_label": f"b={b_val}|beta_C={beta}",
                        "trust_score": None,
                        "risk_score": round(r_res["risk_v2"], 6),
                        "crosses_auto_approve_trust": None,
                        "crosses_auto_approve_risk": r_res["risk_v2"] <= gov_cfg["risk_policy"]["auto_approve_max_risk"],
                    }
                )

        # Counterfactual governance evaluation (preserving mandatory gates; never fabricating calibrated=True)
        ana_dict = {}
        if inc["persisted_analysis"] and inc["persisted_analysis"].get("analysis_output"):
            try:
                ana_dict = json.loads(inc["persisted_analysis"]["analysis_output"])
            except Exception:
                ana_dict = {}
        cf_ass = {
            "status": base_t["status"],
            "trust_score": base_t["trust_score"],
            "risk_score": base_r_v2["risk_v2"],
            "input_snapshot": {
                "confidence_coverage": base_t["confidence_coverage"],
                "confidence_coverage_complete": (n > 0 and inc["valid_conf_count"] == n and inc["invalid_conf_count"] == 0),
                "invalid_confidence_count": inc["invalid_conf_count"],
                "missing_confidence_count": inc["missing_conf_count"],
            },
        }
        cf_gov = gov_engine.evaluate(ana_dict, cf_ass, sev)

        explainability_records.append(
            {
                "source_db": inc["source_db"],
                "incident_id": inc["incident_id"],
                "distinct_primary_evidence_count": n,
                "valid_confidence_count": inc["valid_conf_count"],
                "missing_confidence_count": inc["missing_conf_count"],
                "invalid_confidence_count": inc["invalid_conf_count"],
                "confidence_coverage": base_t["confidence_coverage"],
                "e_vol": base_t["e_vol"],
                "e_conf": base_t["e_conf"],
                "final_trust_score": base_t["trust_score"],
                "severity": sev,
                "severity_factor_S": base_r_v2["s_val"],
                "mapped_techniques": inc["mapped_techniques"],
                "mitre_context_factor_C": base_r_v2["c_raw"],
                "mitre_availability": base_r_v2["mitre_availability"],
                "risk_uplift": base_r_v2["uplift"],
                "final_risk_score_v2": base_r_v2["risk_v2"],
                "historical_risk_score_v1": base_r_v1,
                "detector_identities_count": len(inc["detector_identities"]),
                "unqualified_detector_events": inc["unqualified_detector_events"],
                "detector_reliability_status": "COLD_START",
                "available_feedback_mass": 0.0,
                "persisted_governance": inc["persisted_governance"],
                "counterfactual_governance_v2": {"decision": cf_gov.decision, "reason": cf_gov.reason},
                "formula_versions": {
                    "trust": ass_cfg.get("trust_formula_version", "evidence_quality_v1"),
                    "risk": ass_cfg["formula_version"],
                    "adaptive_reliability": at_cfg["formula_version"],
                    "governance_policy": gov_cfg["policy_version"],
                },
                "limitations": [
                    "CALIBRATION_BLOCKED_INSUFFICIENT_VERIFIED_FEEDBACK",
                    "no_server_calibrated_llm_confidence",
                    "single_host_lab_telemetry_only",
                ],
            }
        )

    synthetic_traj = run_synthetic_adaptive_sensitivity()
    total_feedback = sum(i["detector_feedback_count"] for i in incidents)

    calibration_readiness = {
        "status": "CALIBRATION_BLOCKED_INSUFFICIENT_VERIFIED_FEEDBACK",
        "distinct_incidents_available": len(incidents),
        "verified_tp_count": 0,
        "verified_fp_count": 0,
        "total_qualified_detector_feedback": total_feedback,
        "blockers": [
            "Zero independently adjudicated TRUE_POSITIVE/FALSE_POSITIVE detector_feedback labels",
            "Single-host PC1 lab corpus (no multi-host generalization)",
            "Shared operator token cannot verify independent reviewer identity",
            "Correlated burst events within single lab sessions",
        ],
    }

    summary = {
        "evaluation_timestamp_utc": ref_dt.isoformat(),
        "corpus": corpus_meta,
        "calibration_readiness": calibration_readiness,
        "explainability_records": explainability_records,
        "synthetic_adaptive_sensitivity": synthetic_traj,
    }

    # Write outputs
    (output_dir / "w3d_evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    with open(output_dir / "w3d_incident_scores.csv", "w", newline="", encoding="utf-8") as f:
        if incident_comparisons:
            writer = csv.DictWriter(f, fieldnames=list(incident_comparisons[0].keys()))
            writer.writeheader()
            writer.writerows(incident_comparisons)

    with open(output_dir / "w3d_parameter_sensitivity.csv", "w", newline="", encoding="utf-8") as f:
        if sensitivity_rows:
            writer = csv.DictWriter(f, fieldnames=list(sensitivity_rows[0].keys()))
            writer.writeheader()
            writer.writerows(sensitivity_rows)

    (output_dir / "w3d_synthetic_reliability_trajectories.json").write_text(
        json.dumps(synthetic_traj, indent=2), encoding="utf-8"
    )

    md_lines = [
        "# W3-D Structured Explainability & Calibration Readiness Report",
        "",
        f"- **Evaluation Timestamp (UTC):** {ref_dt.isoformat()}",
        f"- **Distinct Captured Incidents:** {len(incidents)}",
        f"- **Calibration Readiness:** `{calibration_readiness['status']}`",
        "",
        "## Per-Incident Structured Explanations",
        "",
    ]
    for rec in explainability_records:
        md_lines.extend([
            f"### {rec['source_db']} — `{rec['incident_id']}`",
            f"- Primary events: `{rec['distinct_primary_evidence_count']}`, valid confidences: `{rec['valid_confidence_count']}`, coverage: `{rec['confidence_coverage']}`",
            f"- Trust (`evidence_quality_v1`): `E_vol={rec['e_vol']:.4f}`, `E_conf={rec['e_conf']}`, `T={rec['final_trust_score']}`",
            f"- Risk (`severity_anchored_v2`, `beta_C=0.5`): `S={rec['severity_factor_S']}` (`{rec['severity']}`), `C={rec['mitre_context_factor_C']}` (`{rec['mapped_techniques']}`, `{rec['mitre_availability']}`), `uplift={rec['risk_uplift']:.4f}`, `R_v2={rec['final_risk_score_v2']:.4f}` (vs `R_v1={rec['historical_risk_score_v1']:.4f}`)",
            f"- Adaptive reliability: `{rec['detector_reliability_status']}` (`mass={rec['available_feedback_mass']}`, unqualified events: `{rec['unqualified_detector_events']}`)",
            f"- Governance counterfactual: `{rec['counterfactual_governance_v2']['decision']}` ({rec['counterfactual_governance_v2']['reason']})",
            "",
        ])
    (output_dir / "w3d_explainability_report.md").write_text("\n".join(md_lines), encoding="utf-8")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="W3-D Offline Calibration Readiness & Sensitivity Harness")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    summary = run_evaluation(DEFAULT_CORPUS, args.output_dir)
    print(
        json.dumps(
            {
                "status": "COMPLETED",
                "incidents": summary["calibration_readiness"]["distinct_incidents_available"],
                "calibration_readiness": summary["calibration_readiness"]["status"],
                "output_dir": str(args.output_dir),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
