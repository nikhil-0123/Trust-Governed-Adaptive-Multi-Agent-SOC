"""
Phase 3D-4: Supervised Native Windows & Ubuntu XGBoost Training Pipelines.

Reuses shared chronological embargo splits, binary evaluation metrics, validation-only
calibration and thresholding, and atomic model serialization. Refuses to promote
or fabricate qualified models when underlying native datasets are NOT_QUALIFIED.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
import sklearn
import xgboost as xgb

from ml.auth_anomaly.models import (
    apply_calibration,
    compute_binary_classification_metrics,
    fit_platt_calibrator,
    select_threshold_on_validation,
)

from .export_adapter import resolve_export_dataset_provenance
from .features import get_extractor_revision, get_schema_spec
from .metrics_util import get_process_memory_mb, measure_inference_profile
from .qualification import (
    LabelCategory,
    NativeDatasetRecord,
    QualificationPolicy,
    QualificationReport,
    QualificationStatus,
    QUALIFIED_TELEMETRY_ORIGINS,
    chronological_split_native,
    qualify_native_dataset,
    records_to_feature_matrix,
)


@dataclass(frozen=True)
class NativeXGBoostConfig:
    os_name: str  # "windows" | "ubuntu"
    model_id: str = ""
    model_version: str = "1.0.0"
    random_state: int = 42
    n_estimators: int = 120
    max_depth: int = 4
    learning_rate: float = 0.05
    subsample: float = 0.85
    colsample_bytree: float = 0.85
    min_child_weight: float = 1.0
    reg_lambda: float = 1.0
    early_stopping_rounds: int = 20
    calibration_method: str = "sigmoid"  # "none" | "sigmoid"
    target_max_fpr: Optional[float] = 0.05
    allow_unqualified_experimental: bool = False

    def __post_init__(self):
        norm = self.os_name.strip().lower()
        if norm not in ("windows", "ubuntu"):
            raise ValueError(f"os_name must be 'windows' or 'ubuntu', got {self.os_name!r}")


@dataclass(frozen=True)
class NativeXGBoostTrainResult:
    status: str  # "QUALIFIED" | "NOT_QUALIFIED"
    qualification_report: QualificationReport
    model_path: Optional[Path]
    manifest_path: Optional[Path]
    manifest: Dict[str, Any]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _recall_at_hourly_budgets(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    span_hours: float,
    budgets_per_hour: Tuple[int, ...] = (10, 50, 100),
) -> Dict[str, Any]:
    if len(y_true) == 0 or int(np.sum(y_true == 1)) == 0:
        return {}
    hrs = max(span_hours, 1.0 / 60.0)
    total_pos = int(np.sum(y_true == 1))
    order = np.argsort(-y_prob, kind="mergesort")
    y_sorted = y_true[order]
    p_sorted = y_prob[order]

    out: Dict[str, Any] = {}
    for rate in budgets_per_hour:
        cap = int(rate * hrs)
        if cap <= 0:
            out[f"{rate}_per_hour"] = {"cap": 0, "recall": 0.0, "achieved_alerts": 0}
            continue
        k = min(cap, len(y_sorted))
        tp_k = int(np.sum(y_sorted[:k] == 1))
        thr_k = float(p_sorted[k - 1])
        out[f"{rate}_per_hour"] = {
            "cap": cap,
            "achieved_alerts": k,
            "tp": tp_k,
            "recall": round(tp_k / total_pos, 6),
            "score_cutoff": round(thr_k, 6),
        }
    return out


def _per_host_metrics(
    records: Sequence[NativeDatasetRecord],
    y_prob: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:
    by_host: Dict[str, List[int]] = {}
    for idx, rec in enumerate(records):
        by_host.setdefault(rec.hostname, []).append(idx)
    out: Dict[str, Any] = {}
    for host, idxs in sorted(by_host.items()):
        y_h = np.asarray([int(records[i].label or 0) for i in idxs], dtype=np.int64)
        p_h = y_prob[idxs]
        out[host] = compute_binary_classification_metrics(y_h, p_h, threshold=threshold)
    return out


def train_native_xgboost(
    records: Sequence[NativeDatasetRecord],
    output_dir: Path,
    config: NativeXGBoostConfig,
    qualification_policy: Optional[QualificationPolicy] = None,
    dataset_sha256: Optional[str] = None,
    dataset_manifest_sha256: Optional[str] = None,
    code_revision: str = "working_tree",
    dataset_sha256_scope: Optional[str] = None,
    dataset_fingerprint_algorithm: Optional[str] = None,
    export_metadata: Optional[Mapping[str, Any]] = None,
) -> NativeXGBoostTrainResult:
    """
    Train & evaluate a separate native Windows or Ubuntu XGBoost model with deterministic
    training, validation-only calibration/thresholding, and baseline comparison.
    """
    os_name = config.os_name.strip().lower()
    schema_version, feature_cols = get_schema_spec(os_name)
    model_id = config.model_id or f"{os_name}_xgboost_v1"

    prov = resolve_export_dataset_provenance(
        dataset_sha256=dataset_sha256,
        dataset_sha256_scope=dataset_sha256_scope,
        dataset_fingerprint_algorithm=dataset_fingerprint_algorithm,
        export_metadata=export_metadata,
    )
    resolved_sha = prov["dataset_sha256"]
    resolved_scope = prov["dataset_sha256_scope"]
    resolved_algo = prov["dataset_fingerprint_algorithm"]

    qual = qualify_native_dataset(
        records,
        os_name=os_name,
        task_type="supervised",
        policy=qualification_policy,
        data_sha256=resolved_sha,
    )

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    telemetry_origins = sorted({str(r.telemetry_origin) for r in records})
    contains_synthetic = any(
        str(r.telemetry_origin).lower() in ("simulated_test_fixture", "synthetic", "mock")
        for r in records
    )

    ext_rev = get_extractor_revision(os_name)
    if qual.status != QualificationStatus.QUALIFIED.value:
        report_manifest: Dict[str, Any] = {
            "manifest_version": "1.0",
            "os": os_name,
            "detection_domain": f"{os_name}_native_multi_source",
            "model_id": model_id,
            "model_type": "xgboost",
            "model_version": config.model_version,
            "feature_schema": schema_version,
            "feature_columns": list(feature_cols),
            "dataset_sha256": resolved_sha,
            "dataset_manifest_sha256": dataset_manifest_sha256,
            "validation_status": QualificationStatus.NOT_QUALIFIED.value,
            "permitted_execution_mode": "disabled",
            "telemetry_origins": telemetry_origins,
            "contains_synthetic_or_simulated": contains_synthetic,
            "authenticity_boundary": "local_sha256_integrity_only_not_signed_PKI",
            "deficiencies": list(qual.deficiencies),
            "qualification_report": qual.to_dict(),
            "created_at_utc": now_utc,
        }
        if resolved_scope:
            report_manifest["dataset_sha256_scope"] = resolved_scope
        if resolved_algo:
            report_manifest["dataset_fingerprint_algorithm"] = resolved_algo
        if prov["active_file_sha256"]:
            report_manifest["active_file_sha256"] = prov["active_file_sha256"]
        if prov["dataset_shard_count"] is not None:
            report_manifest["dataset_shard_count"] = prov["dataset_shard_count"]
        if ext_rev is not None:
            report_manifest["feature_extractor_revision"] = ext_rev
        man_path = out_dir / "model_manifest.json"
        _atomic_write_json(man_path, report_manifest)
        return NativeXGBoostTrainResult(
            status=QualificationStatus.NOT_QUALIFIED.value,
            qualification_report=qual,
            model_path=None,
            manifest_path=man_path,
            manifest=report_manifest,
        )

    labeled = [
        r
        for r in records
        if r.can_predict
        and r.label in (0, 1)
        and r.label_category in (
            LabelCategory.VERIFIED_POSITIVE.value,
            LabelCategory.VERIFIED_BENIGN.value,
        )
        and str(r.telemetry_origin).lower() in QUALIFIED_TELEMETRY_ORIGINS
    ]
    split = chronological_split_native(
        labeled,
        embargo_seconds=(qualification_policy.embargo_seconds if qualification_policy else 900.0),
    )
    if not split["sufficient_3way"]:
        raise ValueError(f"Insufficient 3-way split for XGBoost training: {split['reason']}")

    train_recs, val_recs, test_recs = split["train"], split["val"], split["test"]
    X_train, y_train, _ = records_to_feature_matrix(train_recs, os_name)
    X_val, y_val, _ = records_to_feature_matrix(val_recs, os_name)
    X_test, y_test, _ = records_to_feature_matrix(test_recs, os_name)

    for s_name, y_arr in (("train", y_train), ("val", y_val), ("test", y_test)):
        if set(int(v) for v in np.unique(y_arr)) != {0, 1}:
            raise ValueError(f"Split '{s_name}' requires both positive and benign examples")

    n_pos = int(np.sum(y_train == 1))
    n_neg = int(np.sum(y_train == 0))
    scale_pos_weight = float(n_neg / max(n_pos, 1))

    xgb_params = {
        "n_estimators": int(config.n_estimators),
        "max_depth": int(config.max_depth),
        "learning_rate": float(config.learning_rate),
        "subsample": float(config.subsample),
        "colsample_bytree": float(config.colsample_bytree),
        "min_child_weight": float(config.min_child_weight),
        "reg_lambda": float(config.reg_lambda),
        "scale_pos_weight": round(scale_pos_weight, 6),
        "tree_method": "hist",
        "missing": np.nan,
        "eval_metric": "logloss",
        "early_stopping_rounds": int(config.early_stopping_rounds),
        "random_state": int(config.random_state),
        "n_jobs": 1,
    }
    model = xgb.XGBClassifier(**xgb_params)

    cpu0 = time.process_time()
    t0 = time.perf_counter()
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
    fit_sec = time.perf_counter() - t0
    fit_cpu_sec = time.process_time() - cpu0

    raw_val_probs = model.predict_proba(X_val)[:, 1]
    calibration = fit_platt_calibrator(y_val, raw_val_probs, method=config.calibration_method)
    cal_val_probs = apply_calibration(raw_val_probs, calibration)
    thr_sel = select_threshold_on_validation(y_val, cal_val_probs, target_max_fpr=config.target_max_fpr)
    op_thr = float(thr_sel["anomaly_threshold"])

    raw_test_probs = model.predict_proba(X_test)[:, 1]
    cal_test_probs = apply_calibration(raw_test_probs, calibration)

    # Rule baseline metrics on identical test set
    y_rule_test = np.asarray([1.0 if r.rule_detected else 0.0 for r in test_recs], dtype=np.float64)
    rule_test_metrics = compute_binary_classification_metrics(y_test, y_rule_test, threshold=0.5)
    xgb_val_metrics = compute_binary_classification_metrics(y_val, cal_val_probs, threshold=op_thr)
    xgb_test_metrics = compute_binary_classification_metrics(y_test, cal_test_probs, threshold=op_thr)

    test_span_h = (
        max((test_recs[-1].observed_epoch - test_recs[0].observed_epoch) / 3600.0, 1.0 / 60.0)
        if len(test_recs) >= 2
        else 1.0 / 60.0
    )
    alerts_per_hour = round(xgb_test_metrics["fp"] / test_span_h, 4)

    # Missingness shift between train and test
    train_miss = np.mean(np.isnan(X_train), axis=0)
    test_miss = np.mean(np.isnan(X_test), axis=0)
    missingness_shift = {
        feature_cols[i]: round(float(test_miss[i] - train_miss[i]), 6)
        for i in range(len(feature_cols))
    }

    model_filename = f"{model_id}_v{config.model_version}.ubj"
    model_path = out_dir / model_filename
    tmp_model = out_dir / f"{model_filename}.tmp"
    raw_bytes = bytes(model.get_booster().save_raw(raw_format="ubj"))
    with open(tmp_model, "wb") as mf:
        mf.write(raw_bytes)
        mf.flush()
        os.fsync(mf.fileno())
    os.replace(tmp_model, model_path)
    artifact_sha = _sha256_file(model_path)
    artifact_size_bytes = model_path.stat().st_size

    bench_X = X_test if len(X_test) > 0 else (X_val if len(X_val) > 0 else X_train)
    resource_profile = measure_inference_profile(
        lambda arr: apply_calibration(model.predict_proba(arr)[:, 1], calibration),
        bench_X,
        artifact_size_bytes,
    )
    inf_ms_per_row = float(resource_profile["warm_per_record_ms"]["mean"])

    validation_status = (
        QualificationStatus.QUALIFIED.value
        if qual.status == QualificationStatus.QUALIFIED.value
        else QualificationStatus.NOT_QUALIFIED.value
    )
    lifecycle_state = "SHADOW" if validation_status == "QUALIFIED" else "EXPERIMENTAL"

    evaluation_report = {
        "xgboost_val": xgb_val_metrics,
        "xgboost_test": xgb_test_metrics,
        "rule_baseline_test": rule_test_metrics,
        "test_fp_alerts_per_hour": alerts_per_hour,
        "recall_at_fixed_budgets": _recall_at_hourly_budgets(y_test, cal_test_probs, test_span_h),
        "per_host_test": _per_host_metrics(test_recs, cal_test_probs, op_thr),
        "missingness_shift_test_minus_train": missingness_shift,
        "fit_seconds": round(fit_sec, 6),
        "fit_cpu_seconds": round(fit_cpu_sec, 6),
        "inference_ms_per_row": round(inf_ms_per_row, 6),
        "process_rss_mb": resource_profile["process_rss_mb"],
        "process_peak_rss_mb": resource_profile["process_peak_rss_mb"],
        "artifact_size_bytes": artifact_size_bytes,
        "resource_profile": resource_profile,
    }

    telemetry_origins = sorted({str(r.telemetry_origin) for r in records})
    contains_synthetic = any(
        str(r.telemetry_origin).lower() in ("simulated_test_fixture", "synthetic", "mock")
        for r in records
    )

    manifest = {
        "manifest_version": "1.0",
        "os": os_name,
        "detection_domain": f"{os_name}_native_multi_source",
        "model_id": model_id,
        "model_type": "xgboost",
        "model_version": config.model_version,
        "feature_schema": schema_version,
        "feature_columns": list(feature_cols),
        "dataset_sha256": resolved_sha,
        "dataset_manifest_sha256": dataset_manifest_sha256,
        "code_revision": code_revision,
        "dependency_versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scikit_learn": sklearn.__version__,
            "xgboost": xgb.__version__,
        },
        "random_seed": config.random_state,
        "calibration": calibration,
        "threshold_policy": {
            "threshold_id": "val_f1_opt_fpr_constrained",
            "threshold_value": op_thr,
            "high_severity_threshold": float(thr_sel["high_severity_threshold"]),
            "selection_source": "validation_split",
        },
        "evaluation_report": evaluation_report,
        "qualification_report": qual.to_dict(),
        "telemetry_origins": telemetry_origins,
        "contains_synthetic_or_simulated": contains_synthetic,
        "authenticity_boundary": "local_sha256_integrity_only_not_signed_PKI",
        "validation_status": validation_status,
        "lifecycle_state": lifecycle_state,
        "permitted_execution_mode": "shadow" if validation_status == "QUALIFIED" else "disabled",
        "model_file": model_filename,
        "artifact_hash": artifact_sha,
        "artifact_size_bytes": artifact_size_bytes,
        "created_at_utc": now_utc,
    }
    if resolved_scope:
        manifest["dataset_sha256_scope"] = resolved_scope
    if resolved_algo:
        manifest["dataset_fingerprint_algorithm"] = resolved_algo
    if prov["active_file_sha256"]:
        manifest["active_file_sha256"] = prov["active_file_sha256"]
    if prov["dataset_shard_count"] is not None:
        manifest["dataset_shard_count"] = prov["dataset_shard_count"]
    if ext_rev is not None:
        manifest["feature_extractor_revision"] = ext_rev
    man_path = out_dir / "model_manifest.json"
    _atomic_write_json(man_path, manifest)

    return NativeXGBoostTrainResult(
        status=validation_status,
        qualification_report=qual,
        model_path=model_path,
        manifest_path=man_path,
        manifest=manifest,
    )


def train_native_xgboost_from_export(
    events_jsonl_path: Path,
    *,
    output_dir: Path,
    config: NativeXGBoostConfig,
    sessions_json_path: Optional[Path] = None,
    source_format: str = "auto",
    qualification_policy: Optional[QualificationPolicy] = None,
    code_revision: Optional[str] = None,
) -> NativeXGBoostTrainResult:
    """
    End-to-end export-adapter training entry point for native XGBoost:
    reads rotated/active endpoint exports, enforces capture completeness gates, and
    propagates full multi-shard dataset provenance through qualification into manifests.
    """
    from .capture_workflow import prepare_export_for_native_training

    os_name = config.os_name.strip().lower()
    prep = prepare_export_for_native_training(
        os_name=os_name,
        events_jsonl_path=events_jsonl_path,
        sessions_json_path=sessions_json_path,
        source_format=source_format,
        qualification_policy=qualification_policy,
        code_revision=code_revision,
        task_type="supervised",
        model_id=config.model_id or f"{os_name}_xgboost_v1",
        model_type="xgboost",
        model_version=config.model_version,
        output_dir=output_dir,
    )
    if prep["fail_manifest"] is not None:
        fail_m = dict(prep["fail_manifest"])
        man_path = Path(fail_m.pop("_written_manifest_path"))
        return NativeXGBoostTrainResult(
            status=QualificationStatus.NOT_QUALIFIED.value,
            qualification_report=prep["fail_qual"],
            model_path=None,
            manifest_path=man_path,
            manifest=fail_m,
        )

    return train_native_xgboost(
        prep["records"],
        output_dir=output_dir,
        config=config,
        qualification_policy=qualification_policy,
        dataset_manifest_sha256=prep["sessions_sha"],
        code_revision=prep["code_revision"],
        export_metadata=prep["export_meta"],
    )
