"""
W3-E Mathematical, Statistical, and Security Evaluation Artifact Generator.

Produces reproducible validation evidence under:
D:\\TGAM-SOC-Datasets\\native_windows_lab\\evidence\\w3e_validation\\
Distinguishes mathematical correctness, synthetic evaluation, captured lab evidence, and empirical calibration.
"""
import argparse
import copy
import json
import math
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_ROOT = REPO_ROOT / "SOC" / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import app.database as database
from app.adaptive_trust import (
    compute_detector_reliability,
    extract_detector_identity_from_event_data,
    load_adaptive_trust_config,
    record_detector_feedback,
)
from app.governance import GovernancePolicyEngine
from scripts.eval_w3_calibration import compute_risk_v2, compute_trust_score

DEFAULT_OUTPUT_DIR = Path(r"D:\TGAM-SOC-Datasets\native_windows_lab\evidence\w3e_validation")


def run_w3e_validation(output_dir: Path) -> Dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    t0 = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)
    cfg = load_adaptive_trust_config()

    # 1. Analytical vs implementation check for Beta(1,1), Beta(2,2), Beta(5,5) on 12 TPs (days 0..11, eval day 12)
    half_life_sec = 30.0 * 86400.0
    lam = math.log(2.0) / half_life_sec
    expected_mass = sum(math.exp(-lam * ((12 - day) * 86400.0)) for day in range(12))
    prior_checks = []

    fd, tmp_db = tempfile.mkstemp(suffix=".db")
    orig_db = database.DB_PATH
    database.DB_PATH = tmp_db
    try:
        database.init_db()
        with database.get_db_connection() as conn:
            conn.execute(
                "INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, updated_at) VALUES ('a-e', 'Security', 1, 'ACTIVE', ?)",
                (t0.isoformat(),),
            )
            dkey = None
            for day in range(12):
                inc = f"inc-ref-{day}"
                ev = f"ev-ref-{day}"
                ts = (t0 + timedelta(days=day)).isoformat()
                ev_data = {
                    "detection_event_id": ev,
                    "agent_id": "a-e",
                    "hostname": "WIN-E",
                    "os": "windows",
                    "detection_type": "windows_bruteforce_rule",
                    "detector_name": "det_ref",
                    "evidence": {"detector_revision": "rev_ref"},
                }
                if dkey is None:
                    dkey = extract_detector_identity_from_event_data(ev_data)[0]["detector_key"]
                conn.execute(
                    "INSERT INTO incidents (incident_id, created_at, updated_at, first_seen, last_seen, max_severity, status) VALUES (?, ?, ?, ?, ?, 'HIGH', 'OPEN')",
                    (inc, ts, ts, ts, ts),
                )
                conn.execute(
                    "INSERT INTO events (detection_event_id, data, quarantine_status, agent_id, channel, channel_epoch) VALUES (?, ?, 'ACTIVE_VERIFIED', 'a-e', 'Security', 1)",
                    (ev, json.dumps(ev_data)),
                )
                conn.execute(
                    "INSERT INTO incident_evidence (incident_id, detection_event_id, classification) VALUES (?, ?, 'PRIMARY_DETECTION')",
                    (inc, ev),
                )
                conn.commit()
                record_detector_feedback(
                    conn,
                    incident_id=inc,
                    detection_event_id=ev,
                    outcome="TRUE_POSITIVE",
                    analyst_id="ref-analyst",
                    authorized_principal="operator",
                    justification=f"Synthetic reference TP day {day}",
                    observed_at=ts,
                    now_dt=t0 + timedelta(days=day),
                    config=cfg,
                )

            eval_dt = t0 + timedelta(days=12)
            for a0, b0 in ((1.0, 1.0), (2.0, 2.0), (5.0, 5.0)):
                c = copy.deepcopy(cfg)
                c["prior_alpha"] = a0
                c["prior_beta"] = b0
                est = compute_detector_reliability(conn, dkey, eval_dt=eval_dt, config=c)
                analytical_h = (a0 + expected_mass) / (a0 + b0 + expected_mass)
                prior_checks.append(
                    {
                        "synthetic_label": True,
                        "prior": f"Beta({int(a0)},{int(b0)})",
                        "analytical_mass": round(expected_mass, 6),
                        "computed_mass": round(est["total_decayed_feedback_mass"], 6),
                        "analytical_H": round(analytical_h, 6),
                        "computed_H": round(est["reliability_estimate"], 6),
                        "abs_diff": abs(analytical_h - est["reliability_estimate"]),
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

    # 2. Mathematical invariant grid
    inv_trust = [
        compute_trust_score(n, [c] * n, k=0.1, w_vol=0.5, w_conf=0.5)
        for n in (0, 1, 5, 20, 100)
        for c in (0.0, 0.5, 1.0)
    ]
    inv_risk = [
        compute_risk_v2(sev, d, b=0.3, beta_c=0.5)
        for sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        for d in (0, 1, 2, 3, 4, 10)
    ]

    # 3. Governance decision matrix (synthetic scenarios)
    with open(BACKEND_ROOT / "app" / "governance_config.json", "r", encoding="utf-8") as f:
        gov_cfg = json.load(f)
    engine = GovernancePolicyEngine(gov_cfg)

    matrix_cases = []
    base_an = {
        "status": "COMPLETED",
        "recommendations": [{"type": "BLOCK_SOURCE", "supporting_claims": ["c1"]}],
        "verification_results": [{"claim_id": "c1", "verification_status": "VERIFIED"}],
        "authoritative_mitre_context": [],
        "uncertainty": {"overall_confidence": 0.9},
        "_server_confidence_calibration": {"is_calibrated": True, "calibrator_version": "srv-v1"},
    }
    base_ass = {
        "status": "COMPLETED",
        "trust_score": 0.8,
        "risk_score": 0.25,
        "input_snapshot": {"confidence_coverage": 1.0, "confidence_coverage_complete": True},
    }

    for label, sev, ass_patch, an_patch, rel_patch in [
        ("low_eligible_auto_approve", "LOW", {}, {}, None),
        ("medium_risk_gt_0.4_human", "MEDIUM", {"risk_score": 0.5}, {}, None),
        ("high_severity_human", "HIGH", {}, {}, None),
        ("critical_severity_human", "CRITICAL", {}, {}, None),
        ("high_risk_high_trust_no_reject", "LOW", {"risk_score": 1.0, "trust_score": 0.95}, {}, None),
        ("high_risk_low_trust_reject", "CRITICAL", {"risk_score": 1.0, "trust_score": 0.1}, {}, None),
        ("incomplete_conf_cov_human", "LOW", {"input_snapshot": {"confidence_coverage": 0.5, "confidence_coverage_complete": False}}, {}, None),
        ("uncalibrated_llm_conf_human", "LOW", {}, {"_server_confidence_calibration": None}, None),
        ("contradicted_reject", "LOW", {}, {"verification_results": [{"claim_id": "c1", "verification_status": "CONTRADICTED"}]}, None),
        ("partially_verified_human", "LOW", {}, {"verification_results": [{"claim_id": "c1", "verification_status": "PARTIALLY_VERIFIED"}]}, None),
        ("unverified_hold", "LOW", {}, {"verification_results": [{"claim_id": "c1", "verification_status": "UNVERIFIED"}]}, None),
        ("mitre_execution_human", "LOW", {}, {"authoritative_mitre_context": [{"tactic": "Execution"}]}, None),
        ("auto_fallback_hold", "LOW", {}, {"reasoning_provenance": {"requested_provider": "ollama", "provider_type": "mock_fallback", "fallback_used": True, "real_local_inference": False}}, None),
        ("advisory_low_rel_keeps_auto", "LOW", {}, {}, {"governance_mode": "advisory", "min_qualified_reliability": 0.1, "demotion_min_reliability": 0.35}),
        ("demotion_low_rel_human", "LOW", {}, {}, {"governance_mode": "demotion_only", "min_qualified_reliability": 0.1, "demotion_min_reliability": 0.35}),
    ]:
        an = copy.deepcopy(base_an)
        an.update(an_patch)
        ass = copy.deepcopy(base_ass)
        ass.update(ass_patch)
        dec = engine.evaluate(an, ass, sev, adaptive_reliability=rel_patch)
        matrix_cases.append({"synthetic_label": True, "case": label, "severity": sev, "decision": dec.decision, "reason": dec.reason})

    summary = {
        "evaluation_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "calibration_readiness": "CALIBRATION_BLOCKED_INSUFFICIENT_VERIFIED_FEEDBACK",
        "real_qualified_feedback_count": 0,
        "adaptive_governance_mode": cfg["governance_mode"],
        "reference_prior_checks": prior_checks,
        "invariant_grid_counts": {"trust_cases": len(inv_trust), "risk_cases": len(inv_risk)},
        "governance_decision_matrix": matrix_cases,
    }

    (output_dir / "w3e_validation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md = [
        "# W3-E Mathematical, Statistical & Security Validation Summary",
        "",
        f"- **Timestamp (UTC):** {summary['evaluation_timestamp_utc']}",
        f"- **Empirical Calibration Status:** `{summary['calibration_readiness']}` (`0` qualified real-world feedback records)",
        f"- **Adaptive Governance Mode:** `{summary['adaptive_governance_mode']}`",
        "",
        "## 1. Synthetic Reference Calculations (`days 0..11` TP, `eval day 12`, `hl=30d`)",
        "",
        "| Prior | Analytical Mass | Computed Mass | Analytical H | Computed H | Abs Diff |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for p in prior_checks:
        md.append(f"| {p['prior']} | {p['analytical_mass']} | {p['computed_mass']} | {p['analytical_H']} | {p['computed_H']} | {p['abs_diff']:.2e} |")
    md.extend(["", "## 2. Synthetic Governance Decision Matrix", "", "| Case | Severity | Decision | Reason |", "|---|---|---|---|"])
    for m in matrix_cases:
        md.append(f"| `{m['case']}` | `{m['severity']}` | `{m['decision']}` | {m['reason']} |")
    (output_dir / "w3e_validation_report.md").write_text("\n".join(md), encoding="utf-8")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="W3-E Mathematical & Security Evaluation")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    res = run_w3e_validation(args.output_dir)
    print(json.dumps({"status": "COMPLETED", "prior_checks": len(res["reference_prior_checks"]), "matrix_cases": len(res["governance_decision_matrix"]), "output_dir": str(args.output_dir)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
