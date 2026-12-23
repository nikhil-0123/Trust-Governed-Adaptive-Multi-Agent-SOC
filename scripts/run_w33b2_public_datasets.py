"""
Executable CLI for Public Security Dataset Conversion & Experimental Training (W33-B.2).

Converts OTRF, LMD-2023, and AIT V2.0 logs into canonical TGAM-SOC native feature
JSONL datasets and trains EXPERIMENTAL / shadow-only Windows XGBoost `.ubj` models
from genuine labeled public data (e.g. LMD-2023).

Usage:
  python scripts/run_w33b2_public_datasets.py convert-otrf --input <file.zip> --output <out.jsonl>
  python scripts/run_w33b2_public_datasets.py convert-lmd --input <lmd.csv> --output <out.jsonl>
  python scripts/run_w33b2_public_datasets.py convert-ait --input <auth.log> --hostname <host> --output <out.jsonl>
  python scripts/run_w33b2_public_datasets.py train-windows-xgb --input <lmd_features.jsonl> --output <model_dir>
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from ml.auth_anomaly.models import (  # noqa: E402
    apply_calibration,
    compute_binary_classification_metrics,
    fit_platt_calibrator,
    select_threshold_on_validation,
)
from ml.native_ml.features import get_extractor_revision, get_schema_spec  # noqa: E402
from ml.public_datasets.native_adapters import (  # noqa: E402
    adapt_ait_auth_line_to_ubuntu_normalized,
    extract_public_ubuntu_feature_rows,
    extract_public_windows_feature_rows,
    iter_ait_auth_log_as_ubuntu_normalized,
    iter_extract_public_ubuntu_feature_rows,
    iter_extract_public_windows_feature_rows,
    iter_lmd2023_csv_as_windows_normalized,
    iter_lmd2023_csv_sorted_by_host_time,
    iter_otrf_zip_as_windows_normalized,
    load_ait_v21_line_labels,
)


def _write_jsonl(rows: Iterable[Dict[str, Any]], out_path: Path) -> int:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out_path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")
            count += 1
    return count


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_ts_epoch(ts_str: str) -> float:
    raw = ts_str[:-1] + "+00:00" if ts_str.endswith("Z") else ts_str
    return datetime.fromisoformat(raw).timestamp()


def _select_host_disjoint_split(
    compact_rows: List[tuple],
) -> Optional[Tuple[List[tuple], List[tuple], List[tuple], Dict[str, Any]]]:
    """
    Deterministic host-disjoint 3-way split across >= 3 public hosts.
    Prefers assigning two smaller mixed-class hosts (both classes present) to
    validation and held-out test while keeping the remaining hosts in training.
    """
    by_host: Dict[str, List[tuple]] = defaultdict(list)
    host_counts: Dict[str, Tuple[int, int]] = {}
    for r in compact_rows:
        by_host[r[2]].append(r)

    if len(by_host) < 3:
        return None

    for h, h_rows in by_host.items():
        n_pos = sum(1 for r in h_rows if r[3] == 1)
        n_neg = len(h_rows) - n_pos
        host_counts[h] = (n_neg, n_pos)

    mixed_hosts = sorted(
        [h for h, (neg, pos) in host_counts.items() if neg > 0 and pos > 0],
        key=lambda h: (-min(host_counts[h][0], host_counts[h][1]), len(by_host[h]), h),
    )

    chosen: Optional[Tuple[set, set, set]] = None
    if len(mixed_hosts) >= 2:
        # Prefer the two best-balanced mixed hosts for val & test (smaller of the two -> test)
        h_a, h_b = mixed_hosts[0], mixed_hosts[1]
        val_h, test_h = (h_a, h_b) if len(by_host[h_a]) >= len(by_host[h_b]) else (h_b, h_a)
        train_hs = {h for h in by_host if h not in (test_h, val_h)}
        tr_neg = sum(host_counts[h][0] for h in train_hs)
        tr_pos = sum(host_counts[h][1] for h in train_hs)
        if train_hs and tr_neg > 0 and tr_pos > 0:
            chosen = (train_hs, {val_h}, {test_h})

    if chosen is None and len(by_host) <= 12:
        # Deterministic fallback search over host-disjoint partitions when mixed hosts are unbalanced
        all_hosts = sorted(by_host.keys())
        pos_only = [h for h in all_hosts if host_counts[h][1] > 0 and host_counts[h][0] == 0]
        neg_only = [h for h in all_hosts if host_counts[h][0] > 0 and host_counts[h][1] == 0]
        if len(mixed_hosts) == 1 and pos_only and neg_only:
            # e.g. mixed -> test, 1 pos + 1 neg -> val, rest -> train if remaining has both
            test_hs = {mixed_hosts[0]}
            val_hs = {pos_only[0], neg_only[0]}
            train_hs = set(all_hosts) - test_hs - val_hs
            if train_hs and sum(host_counts[h][0] for h in train_hs) > 0 and sum(host_counts[h][1] for h in train_hs) > 0:
                chosen = (train_hs, val_hs, test_hs)

    if chosen is None:
        return None

    train_hs, val_hs, test_hs = chosen
    train_rows = [r for h in sorted(train_hs) for r in by_host[h]]
    val_rows = [r for h in sorted(val_hs) for r in by_host[h]]
    test_rows = [r for h in sorted(test_hs) for r in by_host[h]]

    train_rows.sort(key=lambda r: (r[0], r[1]))
    val_rows.sort(key=lambda r: (r[0], r[1]))
    test_rows.sort(key=lambda r: (r[0], r[1]))

    meta = {
        "split_protocol": "cross_host_experimental_host_disjoint",
        "evaluation_scope": "cross_host_experimental_not_prospective_temporal",
        "split_hosts": {
            "train": sorted(train_hs),
            "val": sorted(val_hs),
            "test": sorted(test_hs),
        },
        "embargo_seconds": 0,
        "host_disjoint": True,
    }
    return train_rows, val_rows, test_rows, meta


def _split_public_windows_rows(
    compact_rows: List[tuple],
    *,
    embargo_seconds: float = 900.0,
) -> Tuple[List[tuple], List[tuple], List[tuple], Dict[str, Any]]:
    host_disjoint = _select_host_disjoint_split(compact_rows)
    if host_disjoint is not None:
        return host_disjoint

    # Fallback: chronological split with 900s embargo (unless total span < 2*embargo_seconds)
    ordered = sorted(compact_rows, key=lambda r: (r[0], r[1]))
    epochs = [_parse_ts_epoch(r[0]) for r in ordered]
    span = (epochs[-1] - epochs[0]) if epochs else 0.0
    eff_embargo = float(embargo_seconds) if span >= (2.5 * embargo_seconds) else 0.0

    n = len(ordered)
    i1 = int(n * 0.70)
    i2 = int(n * 0.85)
    t1 = epochs[i1]
    t2 = epochs[i2]

    if eff_embargo > 0.0:
        train_rows = [r for r, ep in zip(ordered, epochs) if ep < (t1 - eff_embargo)]
        val_rows = [r for r, ep in zip(ordered, epochs) if (t1 <= ep < (t2 - eff_embargo))]
        test_rows = [r for r, ep in zip(ordered, epochs) if ep >= t2]
        proto = "chronological_with_900s_embargo"
    else:
        train_rows, val_rows, test_rows = ordered[:i1], ordered[i1:i2], ordered[i2:]
        proto = "chronological_short_span"

    for split_name, s_rows in (("train", train_rows), ("val", val_rows), ("test", test_rows)):
        ys = {r[3] for r in s_rows}
        if ys != {0, 1}:
            raise ValueError(
                f"Leakage-safe split ({proto}) partition '{split_name}' lacks both classes: {ys}"
            )

    meta = {
        "split_protocol": proto,
        "evaluation_scope": "prospective_temporal_public_dataset",
        "split_hosts": {
            "train": sorted({r[2] for r in train_rows}),
            "val": sorted({r[2] for r in val_rows}),
            "test": sorted({r[2] for r in test_rows}),
        },
        "embargo_seconds": eff_embargo,
        "host_disjoint": False,
    }
    return train_rows, val_rows, test_rows, meta


def _select_fpr_constrained_threshold(
    y_val: Any,
    p_val: Any,
    *,
    target_max_fpr: float = 0.05,
) -> Dict[str, Any]:
    """
    Strictly obey `fpr <= target_max_fpr` on validation probabilities using exact
    ROC thresholds when achievable with positive recall > 0; otherwise explicitly
    report infeasibility instead of silently violating the FPR budget.
    """
    import numpy as np
    from sklearn.metrics import roc_curve

    y_arr = np.asarray(y_val, dtype=np.int64)
    p_arr = np.asarray(p_val, dtype=np.float64)
    n_pos = int(np.sum(y_arr == 1))
    n_neg = int(np.sum(y_arr == 0))

    fprs, tprs, thresholds = roc_curve(y_arr, p_arr)
    feasible: List[Tuple[float, float, float, float]] = []
    min_fpr_pos: Optional[Tuple[float, float, float, float]] = None

    for fpr_i, tpr_i, thr_i in zip(fprs, tprs, thresholds):
        if not np.isfinite(thr_i):
            continue
        tp = float(tpr_i) * n_pos
        fp = float(fpr_i) * n_neg
        fn = float(n_pos) - tp
        denom = (2.0 * tp + fp + fn)
        f1 = (2.0 * tp / denom) if denom > 0.0 else 0.0
        if tpr_i > 0.0:
            if min_fpr_pos is None or (fpr_i, -f1) < (min_fpr_pos[1], -min_fpr_pos[3]):
                min_fpr_pos = (float(thr_i), float(fpr_i), float(tpr_i), f1)
            if fpr_i <= float(target_max_fpr):
                feasible.append((float(thr_i), float(fpr_i), float(tpr_i), f1))

    if feasible:
        best_thr, _, _, _ = max(feasible, key=lambda item: (item[3], item[2], -item[1], -abs(item[0] - 0.5)))
        val_m = compute_binary_classification_metrics(y_arr, p_arr, threshold=best_thr)
        return {
            "anomaly_threshold": round(float(best_thr), 6),
            "target_max_fpr": float(target_max_fpr),
            "target_max_fpr_feasible": True,
            "feasibility_note": "strict_target_max_fpr_satisfied",
            "validation_metrics_at_threshold": val_m,
        }

    # Infeasible to obtain recall > 0 at fpr <= target_max_fpr: report honestly!
    # Pick highest threshold achieving <= target_max_fpr (zero-FP operating point) or minimum-FPR positive point.
    zero_fp_candidates = [float(thr) for fpr_i, thr in zip(fprs, thresholds) if np.isfinite(thr) and fpr_i <= float(target_max_fpr)]
    fallback_thr = max(zero_fp_candidates) if zero_fp_candidates else (min_fpr_pos[0] if min_fpr_pos else 0.999999)
    val_m = compute_binary_classification_metrics(y_arr, p_arr, threshold=fallback_thr)
    return {
        "anomaly_threshold": round(float(fallback_thr), 6),
        "target_max_fpr": float(target_max_fpr),
        "target_max_fpr_feasible": False,
        "feasibility_note": f"INFEASIBLE: no threshold achieves FPR <= {target_max_fpr} with recall > 0 on validation split",
        "validation_metrics_at_threshold": val_m,
    }


def train_public_windows_xgboost(
    feature_jsonl: Path,
    output_dir: Path,
    *,
    model_id: str = "windows_xgb_lmd2023_public",
    model_version: str = "1.0.0",
    n_estimators: int = 120,
    max_depth: int = 4,
    learning_rate: float = 0.05,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Deterministic, group-aware (host-disjoint preferred, else chronological with
    900s embargo) training of an EXPERIMENTAL / shadow-only Windows XGBoost `.ubj`
    model from converted public-dataset feature rows.
    """
    import numpy as np
    import xgboost as xgb

    _schema_ver, raw_cols = get_schema_spec("windows")
    feature_cols = list(raw_cols)
    ext_rev = get_extractor_revision("windows")

    # Compact tuple storage: (observed_at_utc, source_event_id, hostname, label, [floats], orig_class)
    compact_rows: List[tuple] = []
    class_counts: Counter = Counter()
    seen_event_ids: set = set()
    skipped_unlabeled_or_late = 0
    duplicate_source_event_ids_dropped = 0
    with feature_jsonl.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            orig_cls = str(obj.get("original_label_class") or obj.get("label"))
            class_counts[orig_cls] += 1
            if obj.get("label") in (0, 1) and obj.get("can_predict", True):
                ev_id = str(obj.get("source_event_id") or "")
                if ev_id and ev_id in seen_event_ids:
                    duplicate_source_event_ids_dropped += 1
                    continue
                if ev_id:
                    seen_event_ids.add(ev_id)
                feats = obj.get("features") or {}
                vec = [
                    float(feats[col]) if feats.get(col) is not None else np.nan
                    for col in feature_cols
                ]
                compact_rows.append((
                    str(obj.get("observed_at_utc") or ""),
                    ev_id,
                    str(obj.get("hostname") or ""),
                    int(obj["label"]),
                    vec,
                    orig_cls,
                ))
            else:
                skipped_unlabeled_or_late += 1

    if len(compact_rows) < 60:
        raise ValueError(f"Insufficient labeled public Windows rows ({len(compact_rows)} < 60)")

    labels = [r[3] for r in compact_rows]
    if len(set(labels)) < 2:
        raise ValueError("Supervised training requires both benign (0) and malicious (1) labels")

    train_rows, val_rows, test_rows, split_meta = _split_public_windows_rows(compact_rows)

    def _to_xy(subset: List[tuple]):
        X = np.array([r[4] for r in subset], dtype=np.float64)
        y = np.array([r[3] for r in subset], dtype=np.int32)
        return X, y

    def _class_dist(subset: List[tuple]) -> Dict[str, int]:
        pos = sum(1 for r in subset if r[3] == 1)
        neg = len(subset) - pos
        return {"0": neg, "1": pos}

    def _subclass_dist(subset: List[tuple]) -> Dict[str, int]:
        c: Counter = Counter()
        for r in subset:
            c[str(r[5])] += 1
        return dict(c)

    def _subclass_recall(subset: List[tuple], probs: Any, thr: float) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for cls_name in sorted({str(r[5]) for r in subset if r[3] == 1}):
            idxs = [i for i, r in enumerate(subset) if str(r[5]) == cls_name]
            tp_c = sum(1 for i in idxs if float(probs[i]) >= thr)
            out[cls_name] = {
                "support": len(idxs),
                "detected": tp_c,
                "recall": round(tp_c / len(idxs), 6) if idxs else 0.0,
            }
        return out

    X_train, y_train = _to_xy(train_rows)
    X_val, y_val = _to_xy(val_rows)
    X_test, y_test = _to_xy(test_rows)

    n_pos = int(np.sum(y_train == 1))
    n_neg = int(np.sum(y_train == 0))
    # Subclass-balanced sample weights on training split only (never touching val/test)
    # so minority attack subclasses (e.g., EoHT vs EoRS) are not drowned out.
    sub_counts = Counter(str(r[5]) for r in train_rows)
    n_classes = max(len(sub_counts), 1)
    sample_weights = np.array(
        [len(train_rows) / (n_classes * max(sub_counts[str(r[5])], 1)) for r in train_rows],
        dtype=np.float64,
    )
    clf = xgb.XGBClassifier(
        n_estimators=int(n_estimators),
        max_depth=int(max_depth),
        learning_rate=float(learning_rate),
        tree_method="hist",
        missing=np.nan,
        eval_metric="logloss",
        random_state=int(random_state),
        n_jobs=1,
    )
    clf.fit(X_train, y_train, sample_weight=sample_weights, eval_set=[(X_val, y_val)], verbose=False)

    raw_val = clf.predict_proba(X_val)[:, 1]
    calibration = fit_platt_calibrator(y_val, raw_val, method="sigmoid")
    # Monotonicity guard: never invert model ranking when validation slope is non-positive.
    if float(calibration.get("coef", 0.0)) <= 0.0:
        calibration = {
            "method": "none",
            "rejected_non_monotonic_sigmoid": True,
            "rejected_coef": calibration.get("coef"),
        }
    cal_val = apply_calibration(raw_val, calibration)
    thr_sel = _select_fpr_constrained_threshold(y_val, cal_val, target_max_fpr=0.05)
    op_thr = float(thr_sel["anomaly_threshold"])

    t0 = time.perf_counter()
    raw_test = clf.predict_proba(X_test)[:, 1]
    batch_ms = (time.perf_counter() - t0) * 1000.0
    cal_test = apply_calibration(raw_test, calibration)
    val_metrics = compute_binary_classification_metrics(y_val, cal_val, threshold=op_thr)
    test_metrics = compute_binary_classification_metrics(y_test, cal_test, threshold=op_thr)
    subclass_val = _subclass_recall(val_rows, cal_val, op_thr)
    subclass_test = _subclass_recall(test_rows, cal_test, op_thr)

    latency_info = {
        "n_test_events": len(test_rows),
        "batch_total_ms": round(batch_ms, 3),
        "mean_ms_per_event": round(batch_ms / max(len(test_rows), 1), 6),
    }

    per_host_test: Dict[str, Any] = {}
    for h in split_meta["split_hosts"]["test"]:
        idxs = [i for i, r in enumerate(test_rows) if r[2] == h]
        if idxs:
            per_host_test[h] = compute_binary_classification_metrics(
                y_test[idxs], cal_test[idxs], threshold=op_thr
            )

    per_host_val: Dict[str, Any] = {}
    for h in split_meta["split_hosts"]["val"]:
        idxs = [i for i, r in enumerate(val_rows) if r[2] == h]
        if idxs:
            per_host_val[h] = compute_binary_classification_metrics(
                y_val[idxs], cal_val[idxs], threshold=op_thr
            )

    output_dir.mkdir(parents=True, exist_ok=True)
    model_file = f"{model_id}_v{model_version}.ubj"
    model_path = output_dir / model_file
    model_path.write_bytes(bytes(clf.get_booster().save_raw(raw_format="ubj")))
    artifact_hash = _sha256_file(model_path)

    manifest = {
        "os": "windows",
        "detection_domain": "windows_native_supervised_public",
        "model_id": model_id,
        "model_type": "xgboost",
        "model_version": model_version,
        "feature_schema": "windows_native_features_v1",
        "feature_columns": feature_cols,
        "feature_extractor_revision": ext_rev,
        "model_file": model_file,
        "artifact_hash": artifact_hash,
        "artifact_size_bytes": model_path.stat().st_size,
        "validation_status": "NOT_QUALIFIED",
        "lifecycle_state": "EXPERIMENTAL",
        "permitted_execution_mode": "shadow",
        "telemetry_origins": ["public_security_dataset"],
        "public_host_count": len({r[2] for r in compact_rows}),
        "distinct_physical_native_hosts": 0,
        "skipped_unlabeled_or_late": skipped_unlabeled_or_late,
        "label_distribution": dict(class_counts),
        "split_protocol": split_meta["split_protocol"],
        "evaluation_scope": split_meta["evaluation_scope"],
        "split_hosts": split_meta["split_hosts"],
        "split_counts": {"train": len(train_rows), "val": len(val_rows), "test": len(test_rows)},
        "split_class_counts": {
            "train": _class_dist(train_rows),
            "val": _class_dist(val_rows),
            "test": _class_dist(test_rows),
        },
        "split_subclass_counts": {
            "train": _subclass_dist(train_rows),
            "val": _subclass_dist(val_rows),
            "test": _subclass_dist(test_rows),
        },
        "leakage_checks": {
            "host_disjoint": split_meta["host_disjoint"],
            "embargo_seconds": split_meta["embargo_seconds"],
            "duplicate_source_event_ids_dropped": duplicate_source_event_ids_dropped,
        },
        "calibration": calibration,
        "threshold_policy": {
            "threshold_id": "val_f1_opt_fpr_constrained",
            "threshold_value": op_thr,
            "threshold_comparison": ">=",
            "selection_source": "validation_split",
            "target_max_fpr": thr_sel["target_max_fpr"],
            "target_max_fpr_feasible": thr_sel["target_max_fpr_feasible"],
            "feasibility_note": thr_sel["feasibility_note"],
        },
        "evaluation_report": {
            "xgboost_val": val_metrics,
            "xgboost_test": test_metrics,
            "subclass_recall_val": subclass_val,
            "subclass_recall_test": subclass_test,
            "per_host_val": per_host_val,
            "per_host_test": per_host_test,
            "inference_latency_ms": latency_info,
        },
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = output_dir / "model_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"model_path": str(model_path), "manifest_path": str(manifest_path), "manifest": manifest}


def _select_tie_aware_iforest_threshold(
    val_benign_scores: Any,
    *,
    target_val_fpr: float = 0.02,
) -> Tuple[float, float, bool]:
    """
    Deterministic, tie-aware threshold selection on validation benign scores using
    exact `>=` comparison semantics at 6-decimal JSON manifest precision.
    Returns `(threshold, observed_val_exceedance, target_satisfied)`.
    """
    import numpy as np

    scores = np.asarray(val_benign_scores, dtype=np.float64)
    uniq = sorted({round(float(s), 6) for s in scores})
    cands: List[float] = []
    for u in uniq:
        cands.append(u)
        cands.append(round(u + 1e-6, 6))
    cands.append(round(float(np.max(scores)) + 1e-6, 6))
    cands = sorted(set(cands))

    q_raw = float(np.quantile(scores, max(0.0, min(1.0, 1.0 - float(target_val_fpr)))))
    q_round = round(q_raw, 6)
    for c in cands:
        if c < q_round:
            continue
        exc = float(np.mean(scores >= c))
        if exc <= float(target_val_fpr):
            return c, exc, True

    # Fallback: smallest candidate >= q_round with minimal exceedance
    for c in cands:
        exc = float(np.mean(scores >= c))
        if exc <= float(target_val_fpr):
            return c, exc, True
    top_c = cands[-1]
    top_exc = float(np.mean(scores >= top_c))
    return top_c, top_exc, bool(top_exc <= float(target_val_fpr))


def train_public_ubuntu_iforest(
    feature_jsonl: Path,
    output_dir: Path,
    *,
    model_id: str = "ubuntu_iforest_public",
    model_version: str = "1.0.0",
    n_estimators: int = 100,
    max_samples: int = 512,
    target_val_fpr: float = 0.02,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    W34: Train an EXPERIMENTAL / shadow-only Ubuntu Isolation Forest `.joblib` model
    using `ubuntu_native_features_v1` benign/baseline training records (`can_predict=True`,
    `label != 1`). Uses host-disjoint splitting when >= 3 hosts exist so both
    benign exceedance and held-out anomaly detection metrics are evaluated cleanly.
    """
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest

    _schema_ver, raw_cols = get_schema_spec("ubuntu")
    feature_cols = list(raw_cols)
    ext_rev = get_extractor_revision("ubuntu")

    all_rows: List[tuple] = []
    seen_ids: set = set()
    skipped_late = 0
    with feature_jsonl.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            if obj.get("can_predict", True) is not True:
                skipped_late += 1
                continue
            ev_id = str(obj.get("source_event_id") or "")
            if ev_id and ev_id in seen_ids:
                continue
            if ev_id:
                seen_ids.add(ev_id)
            lbl = obj.get("label")
            lbl_int = int(lbl) if lbl in (0, 1) else 0
            feats = obj.get("features") or {}
            vec = [float(feats[c]) if feats.get(c) is not None else 0.0 for c in feature_cols]
            all_rows.append((
                str(obj.get("observed_at_utc") or ""),
                ev_id,
                str(obj.get("hostname") or ""),
                lbl_int,
                vec,
                obj.get("label") in (0, 1),
            ))

    benign_only = [r for r in all_rows if r[3] == 0]
    if len(benign_only) < 60:
        raise ValueError(f"Insufficient benign/unlabeled Ubuntu rows for IsolationForest ({len(benign_only)} < 60)")

    # If >=3 hosts with both classes exist, use the exact same host-disjoint split as XGBoost
    split_meta: Dict[str, Any]
    has_both_all = len({r[3] for r in all_rows if r[5]}) == 2
    host_split = _select_host_disjoint_split(all_rows) if has_both_all else None
    if host_split is not None:
        tr_all, val_all, test_all, split_meta = host_split
        train_benign = [r for r in tr_all if r[3] == 0]
        val_benign = [r for r in val_all if r[3] == 0]
    else:
        benign_only.sort(key=lambda r: (r[0], r[1]))
        split_idx = int(len(benign_only) * 0.70)
        train_benign = benign_only[:split_idx]
        val_benign = benign_only[split_idx:]
        val_all = val_benign
        test_all = []
        split_meta = {
            "split_protocol": "chronological_benign_70_30",
            "evaluation_scope": "unsupervised_benign_baseline",
            "split_hosts": {
                "train": sorted({r[2] for r in train_benign}),
                "val": sorted({r[2] for r in val_benign}),
                "test": [],
            },
            "host_disjoint": False,
        }

    X_train = np.array([r[4] for r in train_benign], dtype=np.float64)
    X_val_benign = np.array([r[4] for r in val_benign], dtype=np.float64)

    eff_max_samples = min(int(max_samples), len(X_train))
    model = IsolationForest(
        n_estimators=int(n_estimators),
        max_samples=eff_max_samples,
        contamination="auto",
        random_state=int(random_state),
        n_jobs=1,
    )
    model.fit(X_train)

    val_benign_scores = -model.decision_function(X_val_benign)
    thr, exceedance, target_ok = _select_tie_aware_iforest_threshold(
        val_benign_scores, target_val_fpr=float(target_val_fpr)
    )

    val_eval: Dict[str, Any] = {
        "benign_support": len(val_benign),
        "threshold": thr,
        "benign_exceedance_rate": round(exceedance, 6),
    }
    if val_all and len({r[3] for r in val_all if r[5]}) == 2:
        X_va = np.array([r[4] for r in val_all], dtype=np.float64)
        y_va = np.array([r[3] for r in val_all], dtype=np.int32)
        s_va = -model.decision_function(X_va)
        val_eval["anomaly_detection"] = compute_binary_classification_metrics(y_va, s_va, threshold=thr)

    test_eval: Optional[Dict[str, Any]] = None
    latency_info: Dict[str, Any]
    if test_all:
        X_te = np.array([r[4] for r in test_all], dtype=np.float64)
        y_te = np.array([r[3] for r in test_all], dtype=np.int32)
        t0 = time.perf_counter()
        s_te = -model.decision_function(X_te)
        batch_ms = (time.perf_counter() - t0) * 1000.0
        test_eval = compute_binary_classification_metrics(y_te, s_te, threshold=thr)
        latency_info = {
            "n_eval_events": len(test_all),
            "batch_total_ms": round(batch_ms, 3),
            "mean_ms_per_event": round(batch_ms / max(len(test_all), 1), 6),
        }
    else:
        t0 = time.perf_counter()
        _ = -model.decision_function(X_val_benign)
        batch_ms = (time.perf_counter() - t0) * 1000.0
        latency_info = {
            "n_eval_events": len(val_benign),
            "batch_total_ms": round(batch_ms, 3),
            "mean_ms_per_event": round(batch_ms / max(len(val_benign), 1), 6),
        }

    output_dir.mkdir(parents=True, exist_ok=True)
    model_file = f"{model_id}_v{model_version}.joblib"
    model_path = output_dir / model_file
    joblib.dump(model, model_path)
    artifact_hash = _sha256_file(model_path)

    manifest = {
        "os": "ubuntu",
        "detection_domain": "ubuntu_native_unsupervised_public",
        "model_id": model_id,
        "model_type": "isolation_forest",
        "model_version": model_version,
        "feature_schema": "ubuntu_native_features_v1",
        "feature_columns": feature_cols,
        "feature_extractor_revision": ext_rev,
        "model_file": model_file,
        "artifact_hash": artifact_hash,
        "artifact_size_bytes": model_path.stat().st_size,
        "score_orientation": "negated_decision_function",
        "validation_status": "NOT_QUALIFIED",
        "lifecycle_state": "EXPERIMENTAL",
        "permitted_execution_mode": "shadow",
        "telemetry_origins": ["public_security_dataset"],
        "public_host_count": len({r[2] for r in all_rows}),
        "distinct_physical_native_hosts": 0,
        "skipped_late_or_unpredictable": skipped_late,
        "split_protocol": split_meta["split_protocol"],
        "evaluation_scope": split_meta["evaluation_scope"],
        "split_hosts": split_meta["split_hosts"],
        "split_counts": {
            "train_benign_only": len(train_benign),
            "val_benign": len(val_benign),
            "val_total": len(val_all),
            "test_total": len(test_all),
        },
        "threshold_policy": {
            "threshold_id": "iforest_q98_tie_aware",
            "threshold_value": thr,
            "threshold_comparison": ">=",
            "selection_source": "validation_benign_split",
            "target_val_fpr": float(target_val_fpr),
            "target_val_fpr_satisfied": target_ok,
            "observed_val_exceedance": round(exceedance, 6),
        },
        "evaluation_report": {
            "iforest_val": val_eval,
            "iforest_test": test_eval,
            "inference_latency_ms": latency_info,
        },
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = output_dir / "model_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"model_path": str(model_path), "manifest_path": str(manifest_path), "manifest": manifest}


def train_public_ubuntu_xgboost(
    feature_jsonl: Path,
    output_dir: Path,
    *,
    model_id: str = "ubuntu_xgb_public",
    model_version: str = "1.0.0",
    n_estimators: int = 120,
    max_depth: int = 4,
    learning_rate: float = 0.05,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    W34: Train an EXPERIMENTAL / shadow-only Ubuntu XGBoost `.ubj` model with
    host-disjoint (or 900s-embargoed chronological) 3-way split, Platt calibration,
    and strict FPR <= 0.05 validation threshold selection.
    """
    import numpy as np
    import xgboost as xgb

    _schema_ver, raw_cols = get_schema_spec("ubuntu")
    feature_cols = list(raw_cols)
    ext_rev = get_extractor_revision("ubuntu")

    compact_rows: List[tuple] = []
    class_counts: Counter = Counter()
    seen_event_ids: set = set()
    skipped_unlabeled_or_late = 0
    duplicate_source_event_ids_dropped = 0
    with feature_jsonl.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            orig_cls = str(obj.get("original_label_class") or obj.get("label"))
            class_counts[orig_cls] += 1
            if obj.get("label") in (0, 1) and obj.get("can_predict", True):
                ev_id = str(obj.get("source_event_id") or "")
                if ev_id and ev_id in seen_event_ids:
                    duplicate_source_event_ids_dropped += 1
                    continue
                if ev_id:
                    seen_event_ids.add(ev_id)
                feats = obj.get("features") or {}
                vec = [
                    float(feats[col]) if feats.get(col) is not None else np.nan
                    for col in feature_cols
                ]
                compact_rows.append((
                    str(obj.get("observed_at_utc") or ""),
                    ev_id,
                    str(obj.get("hostname") or ""),
                    int(obj["label"]),
                    vec,
                    orig_cls,
                ))
            else:
                skipped_unlabeled_or_late += 1

    if len(compact_rows) < 60:
        raise ValueError(f"Insufficient labeled public Ubuntu rows ({len(compact_rows)} < 60)")
    if len({r[3] for r in compact_rows}) < 2:
        raise ValueError("Ubuntu supervised training requires both benign (0) and malicious (1) labels")

    train_rows, val_rows, test_rows, split_meta = _split_public_windows_rows(compact_rows)

    def _to_xy(subset: List[tuple]):
        return np.array([r[4] for r in subset], dtype=np.float64), np.array([r[3] for r in subset], dtype=np.int32)

    def _class_dist(subset: List[tuple]) -> Dict[str, int]:
        pos = sum(1 for r in subset if r[3] == 1)
        return {"0": len(subset) - pos, "1": pos}

    X_train, y_train = _to_xy(train_rows)
    X_val, y_val = _to_xy(val_rows)
    X_test, y_test = _to_xy(test_rows)

    n_pos = int(np.sum(y_train == 1))
    n_neg = int(np.sum(y_train == 0))
    # Subclass-balanced sample weights on training split only (never touching val/test)
    # so minority attack subclasses (e.g., EoHT vs EoRS) are not drowned out.
    sub_counts = Counter(str(r[5]) for r in train_rows)
    n_classes = max(len(sub_counts), 1)
    sample_weights = np.array(
        [len(train_rows) / (n_classes * max(sub_counts[str(r[5])], 1)) for r in train_rows],
        dtype=np.float64,
    )
    clf = xgb.XGBClassifier(
        n_estimators=int(n_estimators),
        max_depth=int(max_depth),
        learning_rate=float(learning_rate),
        tree_method="hist",
        missing=np.nan,
        eval_metric="logloss",
        random_state=int(random_state),
        n_jobs=1,
    )
    clf.fit(X_train, y_train, sample_weight=sample_weights, eval_set=[(X_val, y_val)], verbose=False)

    raw_val = clf.predict_proba(X_val)[:, 1]
    calibration = fit_platt_calibrator(y_val, raw_val, method="sigmoid")
    # Monotonicity guard: never invert model ranking when validation slope is non-positive.
    if float(calibration.get("coef", 0.0)) <= 0.0:
        calibration = {
            "method": "none",
            "rejected_non_monotonic_sigmoid": True,
            "rejected_coef": calibration.get("coef"),
        }
    cal_val = apply_calibration(raw_val, calibration)
    thr_sel = _select_fpr_constrained_threshold(y_val, cal_val, target_max_fpr=0.05)
    op_thr = float(thr_sel["anomaly_threshold"])

    t0 = time.perf_counter()
    raw_test = clf.predict_proba(X_test)[:, 1]
    batch_ms = (time.perf_counter() - t0) * 1000.0
    cal_test = apply_calibration(raw_test, calibration)
    val_metrics = compute_binary_classification_metrics(y_val, cal_val, threshold=op_thr)
    test_metrics = compute_binary_classification_metrics(y_test, cal_test, threshold=op_thr)

    per_host_test: Dict[str, Any] = {}
    for h in split_meta["split_hosts"]["test"]:
        idxs = [i for i, r in enumerate(test_rows) if r[2] == h]
        if idxs:
            per_host_test[h] = compute_binary_classification_metrics(y_test[idxs], cal_test[idxs], threshold=op_thr)

    output_dir.mkdir(parents=True, exist_ok=True)
    model_file = f"{model_id}_v{model_version}.ubj"
    model_path = output_dir / model_file
    model_path.write_bytes(bytes(clf.get_booster().save_raw(raw_format="ubj")))
    artifact_hash = _sha256_file(model_path)

    manifest = {
        "os": "ubuntu",
        "detection_domain": "ubuntu_native_supervised_public",
        "model_id": model_id,
        "model_type": "xgboost",
        "model_version": model_version,
        "feature_schema": "ubuntu_native_features_v1",
        "feature_columns": feature_cols,
        "feature_extractor_revision": ext_rev,
        "model_file": model_file,
        "artifact_hash": artifact_hash,
        "artifact_size_bytes": model_path.stat().st_size,
        "validation_status": "NOT_QUALIFIED",
        "lifecycle_state": "EXPERIMENTAL",
        "permitted_execution_mode": "shadow",
        "telemetry_origins": ["public_security_dataset"],
        "public_host_count": len({r[2] for r in compact_rows}),
        "distinct_physical_native_hosts": 0,
        "skipped_unlabeled_or_late": skipped_unlabeled_or_late,
        "label_distribution": dict(class_counts),
        "split_protocol": split_meta["split_protocol"],
        "evaluation_scope": split_meta["evaluation_scope"],
        "split_hosts": split_meta["split_hosts"],
        "split_counts": {"train": len(train_rows), "val": len(val_rows), "test": len(test_rows)},
        "split_class_counts": {
            "train": _class_dist(train_rows),
            "val": _class_dist(val_rows),
            "test": _class_dist(test_rows),
        },
        "leakage_checks": {
            "host_disjoint": split_meta["host_disjoint"],
            "embargo_seconds": split_meta["embargo_seconds"],
            "duplicate_source_event_ids_dropped": duplicate_source_event_ids_dropped,
        },
        "calibration": calibration,
        "threshold_policy": {
            "threshold_id": "val_f1_opt_fpr_constrained",
            "threshold_value": op_thr,
            "threshold_comparison": ">=",
            "selection_source": "validation_split",
            "target_max_fpr": thr_sel["target_max_fpr"],
            "target_max_fpr_feasible": thr_sel["target_max_fpr_feasible"],
            "feasibility_note": thr_sel["feasibility_note"],
        },
        "evaluation_report": {
            "xgboost_val": val_metrics,
            "xgboost_test": test_metrics,
            "per_host_test": per_host_test,
            "inference_latency_ms": {
                "n_test_events": len(test_rows),
                "batch_total_ms": round(batch_ms, 3),
                "mean_ms_per_event": round(batch_ms / max(len(test_rows), 1), 6),
            },
        },
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = output_dir / "model_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"model_path": str(model_path), "manifest_path": str(manifest_path), "manifest": manifest}


def main() -> None:
    parser = argparse.ArgumentParser(description="TGAM-SOC W33-B.2 Public Dataset Adapter & Training CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_otrf = sub.add_parser("convert-otrf", help="Convert OTRF .zip to windows_native_features_v1 JSONL")
    p_otrf.add_argument("--input", type=Path, required=True)
    p_otrf.add_argument("--output", type=Path, required=True)
    p_otrf.add_argument("--limit", type=int, default=0)

    p_lmd = sub.add_parser("convert-lmd", help="Convert LMD-2023 Sysmon .csv to windows_native_features_v1 JSONL")
    p_lmd.add_argument("--input", type=Path, required=True)
    p_lmd.add_argument("--output", type=Path, required=True)
    p_lmd.add_argument("--limit", type=int, default=0)
    p_lmd.add_argument("--no-sort", action="store_true", help="Skip external host+SystemTime merge sort")

    p_ait = sub.add_parser("convert-ait", help="Convert AIT V2.0 auth.log to ubuntu_native_features_v1 JSONL")
    p_ait.add_argument("--input", type=Path, required=True)
    p_ait.add_argument("--hostname", required=True)
    p_ait.add_argument("--output", type=Path, required=True)
    p_ait.add_argument("--year", type=int, default=2022)
    p_ait.add_argument("--labels-json", type=Path, default=None, help="Optional JSON with attack_windows/attack_lines")
    p_ait.add_argument("--default-label", type=int, default=None, choices=[0, 1])

    p_ait21 = sub.add_parser("convert-ait-v21", help="Convert all annotated AIT V2.1 testbeds to ubuntu_native_features_v1 JSONL")
    p_ait21.add_argument("--input", type=Path, required=True, help="AIT V2.1 root containing russellmitchell/santos/harrison")
    p_ait21.add_argument("--output", type=Path, required=True)
    p_ait21.add_argument("--testbeds", nargs="+", default=["russellmitchell", "santos", "harrison"])

    p_xgb = sub.add_parser("train-windows-xgb", help="Train EXPERIMENTAL/shadow Windows XGBoost .ubj from public JSONL")
    p_xgb.add_argument("--input", type=Path, required=True)
    p_xgb.add_argument("--output", type=Path, required=True)
    p_xgb.add_argument("--model-id", default="windows_xgb_lmd2023_public")
    p_xgb.add_argument("--model-version", default="1.0.0")

    p_uif = sub.add_parser("train-ubuntu-iforest", help="Train EXPERIMENTAL/shadow Ubuntu IsolationForest .joblib")
    p_uif.add_argument("--input", type=Path, required=True)
    p_uif.add_argument("--output", type=Path, required=True)
    p_uif.add_argument("--model-id", default="ubuntu_iforest_public")
    p_uif.add_argument("--model-version", default="1.0.0")

    p_uxgb = sub.add_parser("train-ubuntu-xgb", help="Train EXPERIMENTAL/shadow Ubuntu XGBoost .ubj")
    p_uxgb.add_argument("--input", type=Path, required=True)
    p_uxgb.add_argument("--output", type=Path, required=True)
    p_uxgb.add_argument("--model-id", default="ubuntu_xgb_public")
    p_uxgb.add_argument("--model-version", default="1.0.0")

    args = parser.parse_args()
    if not args.input.exists():
        raise SystemExit(f"Input file not found: {args.input}")

    if args.cmd == "convert-otrf":
        stream = iter_otrf_zip_as_windows_normalized(args.input)
        if args.limit > 0:
            def _limited_otrf():
                for idx, item in enumerate(stream):
                    if idx >= args.limit:
                        break
                    yield item
            rows = iter_extract_public_windows_feature_rows(_limited_otrf())
        else:
            rows = iter_extract_public_windows_feature_rows(stream)
        written = _write_jsonl(rows, args.output)
        print(json.dumps({"cmd": args.cmd, "input": str(args.input), "output": str(args.output), "rows": written}, indent=2))
    elif args.cmd == "convert-lmd":
        lmd_stats: Dict[str, Any] = {}
        if args.no_sort:
            stream = iter_lmd2023_csv_as_windows_normalized(args.input, stats=lmd_stats)
        else:
            stream = iter_lmd2023_csv_sorted_by_host_time(args.input, stats=lmd_stats)
        if args.limit > 0:
            def _limited_lmd():
                for idx, item in enumerate(stream):
                    if idx >= args.limit:
                        break
                    yield item
            rows = iter_extract_public_windows_feature_rows(_limited_lmd(), stats=lmd_stats)
        else:
            rows = iter_extract_public_windows_feature_rows(stream, stats=lmd_stats)
        written = _write_jsonl(rows, args.output)
        prov_path = args.output.with_suffix(args.output.suffix + ".provenance.json")
        prov_path.write_text(json.dumps({"cmd": args.cmd, "input": str(args.input), "output": str(args.output), "rows": written, "stats": lmd_stats}, indent=2), encoding="utf-8")
        print(json.dumps({"cmd": args.cmd, "input": str(args.input), "output": str(args.output), "rows": written, "provenance": str(prov_path), "stats": lmd_stats}, indent=2))
    elif args.cmd == "convert-ait":
        ait_stats: Dict[str, Any] = {}
        attack_windows = None
        attack_lines = None
        if args.labels_json and args.labels_json.is_file():
            lbl_cfg = json.loads(args.labels_json.read_text(encoding="utf-8"))
            attack_windows = lbl_cfg.get("attack_windows")
            if lbl_cfg.get("attack_lines"):
                attack_lines = {int(x) for x in lbl_cfg["attack_lines"]}
        events = iter_ait_auth_log_as_ubuntu_normalized(
            args.input,
            hostname=args.hostname,
            year=args.year,
            attack_windows=attack_windows,
            attack_lines=attack_lines,
            default_label=args.default_label,
            stats=ait_stats,
        )
        rows = iter_extract_public_ubuntu_feature_rows(events, stats=ait_stats)
        written = _write_jsonl(rows, args.output)
        prov_path = args.output.with_suffix(args.output.suffix + ".provenance.json")
        prov_path.write_text(json.dumps({"cmd": args.cmd, "input": str(args.input), "output": str(args.output), "rows": written, "stats": ait_stats}, indent=2), encoding="utf-8")
        print(json.dumps({"cmd": args.cmd, "input": str(args.input), "output": str(args.output), "rows": written, "provenance": str(prov_path), "stats": ait_stats}, indent=2))
    elif args.cmd == "convert-ait-v21":
        import re as _re
        per_testbed: Dict[str, Any] = {}
        all_feat_rows: List[Dict[str, Any]] = []
        for tb in args.testbeds:
            tb_dir = args.input / tb
            raw_log = tb_dir / "gather" / "intranet_server" / "logs" / "auth.log"
            lbl_log = tb_dir / "labels" / "intranet_server" / "logs" / "auth.log"
            ds_yaml = tb_dir / "dataset.yaml"
            year = 2022
            if ds_yaml.is_file():
                m_yr = _re.search(r"start:\s*['\"]?(\d{4})-", ds_yaml.read_text(encoding="utf-8", errors="replace"))
                if m_yr:
                    year = int(m_yr.group(1))
            if not raw_log.is_file() or not lbl_log.is_file():
                raise SystemExit(f"Missing gather/labels auth.log for testbed '{tb}' under {tb_dir}")
            line_labels = load_ait_v21_line_labels(lbl_log)
            tb_stats: Dict[str, Any] = {"simulation_year": year, "scoped_hostname": f"{tb}-intranet_server"}
            events = iter_ait_auth_log_as_ubuntu_normalized(
                raw_log,
                hostname=f"{tb}-intranet_server",
                year=year,
                capture_id=f"ait_v21_{tb}_intranet_server",
                line_label_map=line_labels,
                default_label=0,
                negative_provenance="ait_v21_benchmark_negative",
                stats=tb_stats,
            )
            tb_rows = list(iter_extract_public_ubuntu_feature_rows(events, stats=tb_stats))
            all_feat_rows.extend(tb_rows)
            per_testbed[tb] = tb_stats
        written = _write_jsonl(all_feat_rows, args.output)
        prov_path = args.output.with_suffix(args.output.suffix + ".provenance.json")
        prov_payload = {
            "cmd": args.cmd,
            "input_root": str(args.input),
            "output": str(args.output),
            "rows": written,
            "telemetry_semantics": "simulated_enterprise_auth_benchmark_not_native_ubuntu_desktop",
            "per_testbed": per_testbed,
        }
        prov_path.write_text(json.dumps(prov_payload, indent=2), encoding="utf-8")
        print(json.dumps({**prov_payload, "provenance": str(prov_path)}, indent=2))
    elif args.cmd == "train-ubuntu-iforest":
        res = train_public_ubuntu_iforest(
            args.input,
            args.output,
            model_id=args.model_id,
            model_version=args.model_version,
        )
        print(json.dumps({
            "cmd": args.cmd,
            "model_path": res["model_path"],
            "manifest_path": res["manifest_path"],
            "artifact_hash": res["manifest"]["artifact_hash"],
            "split_counts": res["manifest"]["split_counts"],
            "iforest_val": res["manifest"]["evaluation_report"]["iforest_val"],
        }, indent=2))
    elif args.cmd == "train-ubuntu-xgb":
        res = train_public_ubuntu_xgboost(
            args.input,
            args.output,
            model_id=args.model_id,
            model_version=args.model_version,
        )
        print(json.dumps({
            "cmd": args.cmd,
            "model_path": res["model_path"],
            "manifest_path": res["manifest_path"],
            "artifact_hash": res["manifest"]["artifact_hash"],
            "split_counts": res["manifest"]["split_counts"],
            "xgboost_test": res["manifest"]["evaluation_report"]["xgboost_test"],
        }, indent=2))
    else:
        res = train_public_windows_xgboost(
            args.input,
            args.output,
            model_id=args.model_id,
            model_version=args.model_version,
        )
        print(json.dumps({
            "cmd": args.cmd,
            "model_path": res["model_path"],
            "manifest_path": res["manifest_path"],
            "artifact_hash": res["manifest"]["artifact_hash"],
            "split_counts": res["manifest"]["split_counts"],
            "xgboost_test": res["manifest"]["evaluation_report"]["xgboost_test"],
        }, indent=2))


if __name__ == "__main__":
    main()
