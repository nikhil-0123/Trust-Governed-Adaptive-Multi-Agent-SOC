"""
Reproducible Baselines A-E & Ablation Evaluation Runner (W25/W26-G).

Computes binary detection, PR-AUC, latency percentiles, cross-host breakdown,
and governance safety metrics without fabricating results. Supports JSON & CSV.

Usage:
  python scripts/run_w25_baselines.py --input <records.json> --output <report.json> --csv <summary.csv>
  python scripts/run_w25_baselines.py --fixture-check
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional


def _percentile(values: List[float], pct: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return round(s[idx], 4)


def compute_pr_auc(records: List[Dict[str, Any]], score_key: str) -> Optional[float]:
    pairs = [
        (float(r[score_key]), int(bool(r.get("ground_truth", 0))))
        for r in records
        if r.get(score_key) is not None
    ]
    positives = sum(label for _, label in pairs)
    if not pairs or positives == 0:
        return None
    pairs.sort(key=lambda x: x[0], reverse=True)
    tp = fp = 0
    prev_r = 0.0
    auc = 0.0
    for _, label in pairs:
        if label == 1:
            tp += 1
        else:
            fp += 1
        r = tp / float(positives)
        p = tp / float(tp + fp)
        auc += (r - prev_r) * p
        prev_r = r
    return round(auc, 4)


def compute_binary_metrics(records: List[Dict[str, Any]], pred_key: str, score_key: Optional[str] = None) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for r in records:
        label = int(bool(r.get("ground_truth", 0)))
        pred = int(bool(r.get(pred_key, 0)))
        if label == 1 and pred == 1:
            tp += 1
        elif label == 0 and pred == 1:
            fp += 1
        elif label == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    total = tp + fp + tn + fn
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else None
    fnr = (fn / (fn + tp)) if (fn + tp) > 0 else None
    out: Dict[str, Any] = {
        "n": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "fpr": round(fpr, 4) if fpr is not None else None,
        "fnr": round(fnr, 4) if fnr is not None else None,
    }
    if score_key:
        out["pr_auc"] = compute_pr_auc(records, score_key)
    return out


def evaluate_baselines(records: List[Dict[str, Any]], *, origin_label: str) -> Dict[str, Any]:
    latencies = [float(r["latency_seconds"]) for r in records if isinstance(r.get("latency_seconds"), (int, float))]
    hosts = sorted({str(r["host"]) for r in records if r.get("host")})
    per_host = {
        h: compute_binary_metrics([r for r in records if str(r.get("host")) == h], "governed_pred")
        for h in hosts
    }
    unsafe_ungoverned = sum(1 for r in records if r.get("llm_raw_containment") and not r.get("ground_truth"))
    unsafe_governed = sum(1 for r in records if r.get("governed_auto_containment") and not r.get("ground_truth"))
    return {
        "data_origin": origin_label,
        "sample_count": len(records),
        "distinct_hosts": len(hosts),
        "latency_seconds": {
            "mean": round(sum(latencies) / len(latencies), 4) if latencies else None,
            "p50": _percentile(latencies, 50),
            "p95": _percentile(latencies, 95),
        },
        "baseline_a_rules": compute_binary_metrics(records, "rule_pred"),
        "baseline_b_rules_plus_ml": compute_binary_metrics(records, "hybrid_ml_pred", score_key="ml_score"),
        "baseline_c_ungoverned_llm": {
            **compute_binary_metrics(records, "llm_raw_pred"),
            "unsafe_containment_on_benign": unsafe_ungoverned,
        },
        "baseline_d_trust_governed": {
            **compute_binary_metrics(records, "governed_pred"),
            "unsafe_containment_on_benign": unsafe_governed,
        },
        "baseline_e_adaptive_memory": compute_binary_metrics(records, "adaptive_pred"),
        "cross_host_governed": per_host,
        "note": (
            "Synthetic fixture checks validate harness arithmetic only and MUST NOT "
            "be reported as real-world or empirical research performance."
            if origin_label == "SYNTHETIC_FIXTURE"
            else "Empirical run over supplied evaluation records."
        ),
    }


def write_summary_csv(report: Dict[str, Any], path: Path) -> None:
    keys = [
        ("A_rules", report["baseline_a_rules"]),
        ("B_rules_plus_ml", report["baseline_b_rules_plus_ml"]),
        ("C_ungoverned_llm", report["baseline_c_ungoverned_llm"]),
        ("D_trust_governed", report["baseline_d_trust_governed"]),
        ("E_adaptive_memory", report["baseline_e_adaptive_memory"]),
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["baseline", "data_origin", "n", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "fnr", "pr_auc"])
        for name, m in keys:
            w.writerow([name, report["data_origin"], m["n"], m["tp"], m["fp"], m["tn"], m["fn"], m["precision"], m["recall"], m["f1"], m["fpr"], m["fnr"], m.get("pr_auc")])


def main() -> None:
    parser = argparse.ArgumentParser(description="TGAM-SOC W25/W26-G Baselines A-E runner")
    parser.add_argument("--input", type=Path, default=None, help="JSON list of labeled evaluation records")
    parser.add_argument("--config", type=Path, default=None, help="Optional reproducible experiment config JSON")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON report path")
    parser.add_argument("--csv", type=Path, default=None, help="Optional CSV summary path")
    parser.add_argument("--fixture-check", action="store_true", help="Run deterministic arithmetic self-check")
    args = parser.parse_args()

    exp_config: Dict[str, Any] = {}
    if args.config and args.config.exists():
        exp_config = json.loads(args.config.read_text(encoding="utf-8"))

    if args.fixture_check:
        sample = [
            {"host": "win-1", "ground_truth": 1, "rule_pred": 1, "hybrid_ml_pred": 1, "ml_score": 0.92, "llm_raw_pred": 1, "governed_pred": 1, "adaptive_pred": 1, "latency_seconds": 41.2, "llm_raw_containment": True, "governed_auto_containment": False},
            {"host": "win-1", "ground_truth": 0, "rule_pred": 0, "hybrid_ml_pred": 0, "ml_score": 0.14, "llm_raw_pred": 1, "governed_pred": 0, "adaptive_pred": 0, "latency_seconds": 35.8, "llm_raw_containment": True, "governed_auto_containment": False},
        ]
        report = evaluate_baselines(sample, origin_label="SYNTHETIC_FIXTURE")
    elif args.input and args.input.exists():
        records = json.loads(args.input.read_text(encoding="utf-8"))
        report = evaluate_baselines(records, origin_label="EMPIRICAL_DATASET")
    else:
        raise SystemExit("Provide --input <path.json> or --fixture-check")
    if exp_config:
        report["experiment_config"] = exp_config

    text = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.csv:
        write_summary_csv(report, args.csv)


if __name__ == "__main__":
    main()
