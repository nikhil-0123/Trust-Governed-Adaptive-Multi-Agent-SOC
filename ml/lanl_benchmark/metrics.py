"""
Evaluation Metrics, Matched Alert-Budget Analysis, Sub-Slice Audits, and Inference
Throughput Measurement for LANL Cyber1 Phase 3C (`lanl_auth_features_v1`).

All negative-class counts are explicitly labeled as unannotated enterprise background
(NEVER independently confirmed benign traffic).
"""

from __future__ import annotations

import math
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score


def wilson_ci_95(k: int, n: int) -> Tuple[float, float]:
    """Computes exact Wilson score 95% confidence interval for binomial proportion k/n."""
    if n <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def validate_finite_scores(scores: np.ndarray, expected_len: int) -> np.ndarray:
    arr = np.asarray(scores, dtype=np.float64)
    if arr.ndim != 1 or len(arr) != expected_len:
        raise ValueError(f"Expected 1D score array of length {expected_len}, got shape {arr.shape}")
    if not np.all(np.isfinite(arr)):
        raise ValueError("Model scores contain NaN or Inf values")
    return arr


def confusion_at_threshold(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> Dict[str, Any]:
    preds = scores >= threshold
    pos_mask = y_true == 1
    tp = int(np.sum(preds & pos_mask))
    unannotated_alerts = int(np.sum(preds & ~pos_mask))
    fn = int(np.sum(~preds & pos_mask))
    tn_unannotated = int(np.sum(~preds & ~pos_mask))
    total_alerts = tp + unannotated_alerts
    total_rows = len(y_true)
    total_pos = tp + fn

    recall = (tp / total_pos) if total_pos > 0 else 0.0
    precision = (tp / total_alerts) if total_alerts > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
    alerts_per_million = (total_alerts / total_rows * 1_000_000.0) if total_rows > 0 else 0.0

    return {
        "threshold": float(threshold),
        "tp_redteam_matched": tp,
        "unannotated_background_alerts": unannotated_alerts,
        "fn_missed_redteam": fn,
        "tn_unannotated_background": tn_unannotated,
        "total_alerts": total_alerts,
        "annotated_positive_recall": round(recall, 6),
        "annotation_relative_precision": round(precision, 6),
        "f1_score": round(f1, 6),
        "alerts_per_million": round(alerts_per_million, 4),
    }


def _optimal_f1_from_pr_curve(
    y_true: np.ndarray,
    scores: np.ndarray,
    precisions: np.ndarray,
    recalls: np.ndarray,
    thresholds: np.ndarray,
) -> Dict[str, Any]:
    if len(thresholds) == 0:
        return confusion_at_threshold(y_true, scores, float(np.max(scores)) if len(scores) else 0.0)

    p = precisions[:-1]
    r = recalls[:-1]
    denom = p + r
    f1s = np.divide(2.0 * p * r, denom, out=np.zeros_like(denom, dtype=np.float64), where=denom > 0.0)
    max_f1 = float(np.max(f1s)) if len(f1s) else 0.0
    best_indices = np.flatnonzero(np.isclose(f1s, max_f1, rtol=0.0, atol=1e-12))
    best_idx = int(best_indices[-1]) if len(best_indices) else 0
    return confusion_at_threshold(y_true, scores, float(thresholds[best_idx]))


def find_optimal_f1_threshold_tie_safe(y_true: np.ndarray, scores: np.ndarray) -> Dict[str, Any]:
    """
    Finds the F1-maximizing threshold using step-wise sorted unique descending score groups.
    Deterministic tie-breaking: maximizes F1, breaking F1 ties by lower alert volume
    (higher threshold) then higher score value.
    """
    precisions, recalls, thresholds = precision_recall_curve(y_true, scores)
    return _optimal_f1_from_pr_curve(y_true, scores, precisions, recalls, thresholds)


def _downsample_from_pr_curve(
    precision: np.ndarray,
    recall: np.ndarray,
    thresholds: np.ndarray,
    max_points: int = 200,
) -> Dict[str, List[float]]:
    n = len(precision)
    if n <= max_points:
        indices = np.arange(n)
    else:
        indices = np.unique(np.linspace(0, n - 1, num=max_points, dtype=int))
    thr_list = []
    for idx in indices:
        if idx < len(thresholds):
            thr_list.append(float(thresholds[idx]))
        else:
            thr_list.append(float("inf"))
    return {
        "precision": [round(float(precision[i]), 6) for i in indices],
        "recall": [round(float(recall[i]), 6) for i in indices],
        "thresholds": thr_list,
    }


def downsample_pr_curve(y_true: np.ndarray, scores: np.ndarray, max_points: int = 200) -> Dict[str, List[float]]:
    precision, recall, thresholds = precision_recall_curve(y_true, scores)
    return _downsample_from_pr_curve(precision, recall, thresholds, max_points=max_points)


def evaluate_matched_alert_budgets(
    y_true: np.ndarray,
    scores: np.ndarray,
    interval_hours: float = 5.0,
    alerts_per_hour_budgets: Sequence[float] = (10.0, 50.0, 100.0),
    alerts_per_million_budgets: Sequence[float] = (100.0, 500.0, 1000.0, 5000.0),
) -> List[Dict[str, Any]]:
    """
    Evaluates deterministic, tie-preserving threshold selection under target alert budgets.
    When an entire tied score group would exceed `budget_alerts`, selects the tightest threshold
    respecting `total_alerts <= budget_alerts` AND records the next tie-crossing step explicitly
    rather than breaking score ties arbitrarily.
    """
    n_rows = len(y_true)
    if n_rows == 0:
        return []

    # Sort unique scores descending and compute cumulative alert and TP counts per tie group
    order = np.argsort(-scores, kind="mergesort")
    sorted_scores = scores[order]
    sorted_y = y_true[order]

    change_idx = np.flatnonzero(np.diff(sorted_scores) != 0)
    group_ends = np.append(change_idx, n_rows - 1)
    unique_scores_desc = sorted_scores[group_ends]
    cum_alerts = group_ends + 1
    cum_tp = np.cumsum(sorted_y)[group_ends]
    total_pos = int(np.sum(y_true == 1))

    budget_specs: List[Tuple[str, str, float, int]] = []
    for rate_hr in alerts_per_hour_budgets:
        b = max(1, int(math.floor(rate_hr * interval_hours)))
        budget_specs.append((f"{int(rate_hr)}_per_hour", "global_interval_normalized_alert_cap", float(rate_hr), b))
    for rate_m in alerts_per_million_budgets:
        b = max(1, int(math.floor(rate_m * n_rows / 1_000_000.0)))
        budget_specs.append((f"{int(rate_m)}_per_million", "global_per_million_alert_cap", float(rate_m), b))

    results: List[Dict[str, Any]] = []
    for label, budget_type, target_rate, budget_alerts in budget_specs:
        fit_mask = cum_alerts <= budget_alerts
        if np.any(fit_mask):
            idx = int(np.flatnonzero(fit_mask)[-1])
            thr = float(unique_scores_desc[idx])
            alerts = int(cum_alerts[idx])
            tp = int(cum_tp[idx])
            rec = (tp / total_pos) if total_pos > 0 else 0.0
            prec = (tp / alerts) if alerts > 0 else 0.0
            tie_exceeded = alerts < budget_alerts and (idx + 1 < len(cum_alerts))
            next_tie_alerts = int(cum_alerts[idx + 1]) if (idx + 1 < len(cum_alerts)) else alerts
            next_tie_tp = int(cum_tp[idx + 1]) if (idx + 1 < len(cum_tp)) else tp
        else:
            # First tie group alone already exceeds budget -> zero alerts strictly under cap
            thr = float(unique_scores_desc[0]) + 1.0
            alerts = 0
            tp = 0
            rec = 0.0
            prec = 0.0
            tie_exceeded = True
            next_tie_alerts = int(cum_alerts[0])
            next_tie_tp = int(cum_tp[0])

        actual_hr = (alerts / interval_hours) if interval_hours > 0 else 0.0
        actual_per_m = (alerts / n_rows) * 1_000_000.0
        overrun = max(0, alerts - int(budget_alerts))
        comparison_valid = bool((0 < alerts <= int(budget_alerts)))
        results.append(
            {
                "budget_name": label,
                "budget_type": budget_type,
                "interval_hours": float(interval_hours),
                "target_rate": target_rate,
                "target_budget_alerts": int(budget_alerts),
                "selected_threshold": thr,
                "achieved_alerts": alerts,
                "budget_overrun": overrun,
                "comparison_valid": comparison_valid,
                "achieved_alerts_per_hour": round(actual_hr, 3),
                "achieved_alerts_per_million": round(actual_per_m, 3),
                "tp_redteam_matched": tp,
                "unannotated_background_alerts": alerts - tp,
                "annotated_positive_recall": round(rec, 6),
                "annotation_relative_precision": round(prec, 6),
                "tie_blocked_exact_budget": bool(tie_exceeded),
                "next_tie_group_alerts": next_tie_alerts,
                "next_tie_group_tp": next_tie_tp,
                "next_tie_group_recall": round((next_tie_tp / total_pos) if total_pos > 0 else 0.0, 6),
            }
        )
    return results


def evaluate_host_recall_breakdown(
    y_true: np.ndarray,
    scores: np.ndarray,
    source_computers: Optional[np.ndarray],
    threshold: float,
) -> List[Dict[str, Any]]:
    if source_computers is None:
        return []
    pos_idx = np.flatnonzero(y_true == 1)
    if len(pos_idx) == 0:
        return []
    pos_hosts = source_computers[pos_idx]
    preds_pos = scores[pos_idx] >= threshold
    unique_hosts = sorted({str(h) for h in pos_hosts if h is not None})
    out: List[Dict[str, Any]] = []
    for host in unique_hosts:
        mask = np.array([str(h) == host for h in pos_hosts])
        n_host = int(np.sum(mask))
        detected = int(np.sum(preds_pos[mask]))
        ci_lo, ci_hi = wilson_ci_95(detected, n_host)
        out.append(
            {
                "source_computer": host,
                "positive_support": n_host,
                "detected_at_threshold": detected,
                "recall": round(detected / n_host, 6) if n_host > 0 else 0.0,
                "wilson_95_ci": [ci_lo, ci_hi],
            }
        )
    return out


def compute_comprehensive_metrics(
    y_true: np.ndarray,
    scores: np.ndarray,
    split_role: str,
    interval_hours: float = 5.0,
    ntlm_network_logon_mask: Optional[np.ndarray] = None,
    source_computers: Optional[np.ndarray] = None,
    xgboost_aucpr_reported: Optional[float] = None,
    operating_threshold: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Computes complete validation/evaluation benchmark metrics strictly distinguishing
    scikit-learn step Average Precision (`average_precision_score`) from XGBoost `aucpr`,
    and framing unmatched predictions strictly as unannotated-background alerts.
    """
    scores_f = validate_finite_scores(scores, len(y_true))
    n_rows = int(len(y_true))
    n_pos = int(np.sum(y_true == 1))
    n_bg = n_rows - n_pos
    prevalence = (n_pos / n_rows) if n_rows > 0 else 0.0

    precisions_pr, recalls_pr, thresholds_pr = precision_recall_curve(y_true, scores_f)
    ap = float(-np.sum(np.diff(recalls_pr) * np.asarray(precisions_pr)[:-1])) if n_pos > 0 else 0.0
    roc = float(roc_auc_score(y_true, scores_f)) if (0 < n_pos < n_rows) else 0.0
    pr_lift = (ap / prevalence) if prevalence > 0.0 else 0.0

    f1_opt = _optimal_f1_from_pr_curve(y_true, scores_f, precisions_pr, recalls_pr, thresholds_pr)
    fixed_05 = confusion_at_threshold(y_true, scores_f, 0.5)
    selected_point = (
        confusion_at_threshold(y_true, scores_f, float(operating_threshold))
        if operating_threshold is not None
        else f1_opt
    )
    budgets = evaluate_matched_alert_budgets(y_true, scores_f, interval_hours=interval_hours)
    host_breakdown = evaluate_host_recall_breakdown(
        y_true, scores_f, source_computers, float(selected_point["threshold"])
    )

    slice_metrics: Optional[Dict[str, Any]] = None
    if ntlm_network_logon_mask is not None and np.any(ntlm_network_logon_mask):
        y_s = y_true[ntlm_network_logon_mask]
        s_s = scores_f[ntlm_network_logon_mask]
        s_rows = int(len(y_s))
        s_pos = int(np.sum(y_s == 1))
        s_prev = (s_pos / s_rows) if s_rows > 0 else 0.0
        s_ap = float(average_precision_score(y_s, s_s)) if s_pos > 0 else 0.0
        s_roc = float(roc_auc_score(y_s, s_s)) if (0 < s_pos < s_rows) else 0.0
        slice_metrics = {
            "slice_name": "NTLM_Network_LogOn",
            "rows": s_rows,
            "positives": s_pos,
            "unannotated_background_rows": s_rows - s_pos,
            "positive_prevalence": s_prev,
            "sklearn_average_precision": round(s_ap, 6),
            "ap_over_prevalence_lift": round(s_ap / s_prev, 2) if s_prev > 0 else 0.0,
            "roc_auc_supplementary": round(s_roc, 6),
        }

    metric_defs = {
        "sklearn_average_precision": (
            "sklearn.metrics.average_precision_score: step-function AP = sum((R_n - R_{n-1}) * P_n) "
            "at unique score thresholds without trapezoidal interpolation."
        ),
        "xgboost_aucpr_distinction": (
            "XGBoost eval_metric='aucpr' computes interpolated precision-recall AUC during histogram "
            "boosting rounds and may differ slightly from scikit-learn's uninterpolated step AP under score ties."
        ),
        "annotation_relative_precision": "tp_redteam_matched / (tp_redteam_matched + unannotated_background_alerts)",
        "unannotated_background_alerts": (
            "Predicted positive alerts unmatched in released redteam.txt.gz; does NOT establish confirmed benign false positives."
        ),
        "global_interval_normalized_alert_cap": (
            "Global alert cap computed as floor(rate_per_hour * interval_hours) across the full partition interval "
            "via retrospective score ranking; NOT a hard per-hour streaming rate limiter."
        ),
        "fixed_validation_threshold_vs_ranking_budget": (
            "Fixed validation-selected threshold points freeze one cutoff across splits (allowing alert count to vary "
            "with split prevalence), whereas matched alert-budget points adjust ranking thresholds on the scored split "
            "to match global alert volume targets."
        ),
        "roc_auc_supplementary": "Supplementary metric only; heavily skewed toward 1.0 under ~9e-6 positive prevalence.",
    }

    return {
        "split_role": split_role,
        "interval_hours": interval_hours,
        "total_rows": n_rows,
        "annotated_positives": n_pos,
        "unannotated_background_rows": n_bg,
        "positive_prevalence": prevalence,
        "sklearn_average_precision": round(ap, 6),
        "ap_over_prevalence_lift": round(pr_lift, 2),
        "xgboost_aucpr_reported": round(float(xgboost_aucpr_reported), 6) if xgboost_aucpr_reported is not None else None,
        "roc_auc_supplementary": round(roc, 6),
        "f1_optimal_val_operating_point": f1_opt,
        "uncalibrated_threshold_0_5_point": fixed_05,
        "selected_operating_point": selected_point,
        "matched_alert_budgets": budgets,
        "ntlm_network_logon_slice": slice_metrics,
        "host_recall_at_selected_point": host_breakdown,
        "pr_curve_summary": _downsample_from_pr_curve(precisions_pr, recalls_pr, thresholds_pr),
        "metric_definitions": metric_defs,
    }


def measure_batch_scoring_latency(
    predict_fn: Callable[[Any], np.ndarray],
    X_data: Any,
    batch_size: int = 100_000,
    max_rows_to_benchmark: int = 500_000,
) -> Dict[str, Any]:
    """
    Measures warm batch inference throughput (rows/s) and amortized latency per 10k rows
    and per observation over slices up to `max_rows_to_benchmark`.
    """
    n_total = X_data.shape[0]
    n_eval = min(n_total, max_rows_to_benchmark)
    if n_eval == 0:
        return {"rows_measured": 0, "throughput_rows_per_sec": 0.0, "us_per_row": 0.0}

    X_slice = X_data[:n_eval]
    # Warm-up pass on tiny slice
    _ = predict_fn(X_slice[: min(1024, n_eval)])

    t0 = time.perf_counter()
    for start in range(0, n_eval, batch_size):
        end = min(n_eval, start + batch_size)
        _ = predict_fn(X_slice[start:end])
    dt = max(time.perf_counter() - t0, 1e-9)

    return {
        "measurement_method": f"Warm sequential batch predict (batch_size={batch_size}, cpu) over first {n_eval} rows",
        "rows_measured": int(n_eval),
        "batch_size": int(batch_size),
        "elapsed_seconds": round(dt, 4),
        "throughput_rows_per_sec": round(n_eval / dt, 1),
        "ms_per_10k_rows": round((dt * 1000.0) / (n_eval / 10_000.0), 3),
        "us_per_row": round((dt * 1_000_000.0) / n_eval, 3),
    }
