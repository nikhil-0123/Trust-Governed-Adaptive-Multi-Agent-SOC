"""
Phase 3D-3: Unsupervised Isolation Forest Pipelines for Native Windows & Ubuntu.

Uses scikit-learn IsolationForest with explicit random seed, ordered feature schema,
train-only median imputation + scaling, strict anomaly score orientation
(higher = more anomalous), validation-selected threshold, distribution/stability
metrics, and fail-closed qualification gating (NOT_QUALIFIED when baseline data fails).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.feature_selection import VarianceThreshold
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .export_adapter import load_endpoint_exports_readonly, resolve_export_dataset_provenance
from .features import get_extractor_revision, get_schema_spec
from .metrics_util import get_process_memory_mb, measure_inference_profile
from .qualification import (
    LabelCategory,
    QualificationPolicy,
    QualificationReport,
    QualificationStatus,
    NativeDatasetRecord,
    QUALIFIED_TELEMETRY_ORIGINS,
    chronological_split_native,
    qualify_native_dataset,
    records_to_feature_matrix,
)


ALLOWED_THRESHOLD_COMPARISONS = (">=", ">")
DEFAULT_EXCESS_TOLERANCE = 0.01


@dataclass(frozen=True)
class IsolationForestConfig:
    os_name: str  # "windows" | "ubuntu"
    model_id: str = ""
    model_version: str = "1.0.0"
    random_state: int = 42
    n_estimators: int = 100
    max_samples: Any = "auto"
    contamination: float = 0.02
    threshold_quantile: float = 0.98
    threshold_excess_tolerance: float = DEFAULT_EXCESS_TOLERANCE
    max_val_alert_rate: Optional[float] = None
    allow_unqualified_experimental: bool = False
    development_only: bool = False
    drop_zero_variance_train_cols: bool = False

    def __post_init__(self):
        norm = self.os_name.strip().lower()
        if norm not in ("windows", "ubuntu"):
            raise ValueError(f"os_name must be 'windows' or 'ubuntu', got {self.os_name!r}")
        if not (0.0 < self.contamination <= 0.5):
            raise ValueError(f"contamination must be in (0, 0.5], got {self.contamination}")
        if not (0.5 < self.threshold_quantile < 1.0):
            raise ValueError(f"threshold_quantile must be in (0.5, 1.0), got {self.threshold_quantile}")
        if not math.isfinite(self.threshold_excess_tolerance) or not (0.0 <= self.threshold_excess_tolerance <= 0.25):
            raise ValueError(
                f"threshold_excess_tolerance must be finite in [0.0, 0.25], got {self.threshold_excess_tolerance}"
            )
        target_rate = 1.0 - float(self.threshold_quantile)
        if self.max_val_alert_rate is not None:
            if not math.isfinite(self.max_val_alert_rate) or not (0.0 < self.max_val_alert_rate <= 0.5):
                raise ValueError(
                    f"max_val_alert_rate must be finite in (0.0, 0.5], got {self.max_val_alert_rate}"
                )
            if self.max_val_alert_rate + 1e-12 < target_rate:
                raise ValueError(
                    f"max_val_alert_rate ({self.max_val_alert_rate}) cannot be below target alert rate ({target_rate})"
                )


@dataclass(frozen=True)
class IsolationForestTrainResult:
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


def _apply_threshold_comparison(scores: np.ndarray, threshold: float, comparison: str = ">=") -> np.ndarray:
    if comparison not in ALLOWED_THRESHOLD_COMPARISONS:
        raise ValueError(f"Unsupported threshold comparison operator {comparison!r}")
    if not math.isfinite(float(threshold)):
        raise ValueError(f"Threshold must be finite, got {threshold!r}")
    thr = float(threshold)
    return (scores > thr) if comparison == ">" else (scores >= thr)


def _calibrate_validation_threshold(
    val_scores: np.ndarray,
    *,
    quantile: float,
    excess_tolerance: float,
    max_val_alert_rate: Optional[float] = None,
) -> Tuple[float, Dict[str, Any]]:
    """
    Calibrate anomaly threshold strictly on validation scores with tie-saturation protection.
    Never uses test data and never approves '>' merely because switching reduces alerts to zero.
    """
    scores = np.asarray(val_scores, dtype=np.float64)
    if len(scores) == 0:
        raise ValueError("Cannot calibrate threshold on empty validation scores")
    if not np.all(np.isfinite(scores)):
        raise ValueError("Validation scores contain non-finite values")

    n_val = int(len(scores))
    unique_count = int(len(np.unique(scores)))
    raw_q = float(np.quantile(scores, float(quantile)))

    # Eliminate IEEE-754 linear interpolation drift across tied validation scores.
    sorted_scores = np.sort(scores)
    near_matches = sorted_scores[np.isclose(sorted_scores, raw_q, rtol=0.0, atol=1e-12)]
    if len(near_matches) > 0 and float(np.max(near_matches) - np.min(near_matches)) <= 1e-15:
        threshold = float(near_matches[0])
    else:
        threshold = raw_q

    if not math.isfinite(threshold):
        raise ValueError(f"Non-finite calibrated threshold: {threshold!r}")

    eq_count = int(np.sum(scores == threshold))
    tie_count = eq_count if eq_count >= 2 else 0
    tie_rate = float(tie_count / n_val)
    ge_count = int(np.sum(scores >= threshold))
    gt_count = int(np.sum(scores > threshold))
    ge_rate = float(ge_count / n_val)
    gt_rate = float(gt_count / n_val)

    target_alert_rate = round(1.0 - float(quantile), 12)
    allowed_alert_rate = (
        float(max_val_alert_rate)
        if max_val_alert_rate is not None
        else round(min(0.5, target_alert_rate + float(excess_tolerance)), 12)
    )

    if ge_rate <= allowed_alert_rate + 1e-12:
        comparison = ">="
        observed_alert_count = ge_count
        observed_alert_rate = ge_rate
        calibration_status = "CALIBRATED"
        calibration_qualified = True
    elif gt_count > 0 and gt_rate <= allowed_alert_rate + 1e-12:
        comparison = ">"
        observed_alert_count = gt_count
        observed_alert_rate = gt_rate
        calibration_status = "CALIBRATED_STRICT_GT"
        calibration_qualified = True
    else:
        comparison = ">="
        observed_alert_count = ge_count
        observed_alert_rate = ge_rate
        calibration_status = "TIE_SATURATED_REVIEW_REQUIRED"
        calibration_qualified = False

    diagnostics = {
        "val_sample_count": n_val,
        "val_unique_score_count": unique_count,
        "val_unique_score_ratio": round(unique_count / n_val, 6),
        "val_tie_count_at_threshold": tie_count,
        "val_tie_rate_at_threshold": round(tie_rate, 6),
        "val_equal_to_threshold_count": eq_count,
        "val_strictly_above_count": gt_count,
        "val_ge_count": ge_count,
        "target_benign_alert_rate": target_alert_rate,
        "excess_tolerance": float(excess_tolerance),
        "max_acceptable_val_alert_rate": allowed_alert_rate,
        "val_observed_alert_count": observed_alert_count,
        "val_observed_alert_rate": round(observed_alert_rate, 6),
        "threshold_comparison": comparison,
        "threshold_calibration_status": calibration_status,
        "calibration_qualified": calibration_qualified,
    }
    return threshold, diagnostics


def _score_distribution(
    scores: np.ndarray,
    threshold: float,
    duration_hours: float,
    comparison: str = ">=",
) -> Dict[str, Any]:
    if len(scores) == 0:
        return {
            "count": 0,
            "mean": None,
            "std": None,
            "p50": None,
            "p90": None,
            "p95": None,
            "p99": None,
            "alert_count": 0,
            "alert_rate": 0.0,
            "alerts_per_hour": 0.0,
        }
    alerts = int(np.sum(_apply_threshold_comparison(scores, threshold, comparison)))
    hrs = max(duration_hours, 1.0 / 60.0)
    return {
        "count": int(len(scores)),
        "mean": round(float(np.mean(scores)), 6),
        "std": round(float(np.std(scores)), 6),
        "p50": round(float(np.percentile(scores, 50)), 6),
        "p90": round(float(np.percentile(scores, 90)), 6),
        "p95": round(float(np.percentile(scores, 95)), 6),
        "p99": round(float(np.percentile(scores, 99)), 6),
        "alert_count": alerts,
        "alert_rate": round(alerts / len(scores), 6),
        "alerts_per_hour": round(alerts / hrs, 4),
    }


def _span_hours(recs: Sequence[NativeDatasetRecord]) -> float:
    if len(recs) < 2:
        return 1.0 / 60.0
    ts = [r.observed_epoch for r in recs]
    return max((max(ts) - min(ts)) / 3600.0, 1.0 / 60.0)


def train_native_isolation_forest(
    records: Sequence[NativeDatasetRecord],
    output_dir: Path,
    config: IsolationForestConfig,
    qualification_policy: Optional[QualificationPolicy] = None,
    dataset_sha256: Optional[str] = None,
    dataset_manifest_sha256: Optional[str] = None,
    code_revision: str = "working_tree",
    dataset_sha256_scope: Optional[str] = None,
    dataset_fingerprint_algorithm: Optional[str] = None,
    export_metadata: Optional[Mapping[str, Any]] = None,
) -> IsolationForestTrainResult:
    """
    Train & evaluate a separate native IsolationForest baseline model for Windows or Ubuntu.
    Never treats contamination as attack prevalence; refuses qualified promotion on
    insufficient baseline data.
    """
    os_name = config.os_name.strip().lower()
    schema_version, feature_cols = get_schema_spec(os_name)
    model_id = config.model_id or f"{os_name}_isolation_forest_v1"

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
        task_type="baseline_unsupervised",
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
            "model_type": "isolation_forest",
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
        return IsolationForestTrainResult(
            status=QualificationStatus.NOT_QUALIFIED.value,
            qualification_report=qual,
            model_path=None,
            manifest_path=man_path,
            manifest=report_manifest,
        )

    baseline_records = [
        r
        for r in records
        if r.can_predict
        and r.label_category == LabelCategory.VERIFIED_BENIGN.value
        and str(r.telemetry_origin).lower() in QUALIFIED_TELEMETRY_ORIGINS
    ]
    split = chronological_split_native(
        baseline_records,
        train_ratio=0.6,
        val_ratio=0.2,
        embargo_seconds=(qualification_policy.embargo_seconds if qualification_policy else 900.0),
    )
    if not split["sufficient_3way"]:
        raise ValueError(f"Qualified baseline did not produce a valid 3-way split: {split['reason']}")
    train_recs, val_recs, test_recs = split["train"], split["val"], split["test"]

    X_train, _, _ = records_to_feature_matrix(train_recs, os_name)
    X_val, _, _ = records_to_feature_matrix(val_recs, os_name)
    X_test = np.empty((0, len(feature_cols)), dtype=np.float64) if config.development_only else records_to_feature_matrix(test_recs, os_name)[0]

    steps: List[Tuple[str, Any]] = [
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
    ]
    if config.drop_zero_variance_train_cols:
        steps.append(("variance_filter", VarianceThreshold(threshold=0.0)))
    steps.append(("scaler", StandardScaler()))
    steps.append(
        (
            "iforest",
            IsolationForest(
                n_estimators=config.n_estimators,
                max_samples=config.max_samples,
                contamination=config.contamination,
                random_state=config.random_state,
                n_jobs=1,
            ),
        )
    )
    pipe = Pipeline(steps=steps)

    cpu0 = time.process_time()
    t0 = time.perf_counter()
    pipe.fit(X_train)
    fit_sec = time.perf_counter() - t0
    fit_cpu_sec = time.process_time() - cpu0

    # Orientation: anomaly_score = -decision_function(X) so higher strictly means more anomalous
    def _anomaly_scores(X: np.ndarray) -> np.ndarray:
        if len(X) == 0:
            return np.empty((0,), dtype=np.float64)
        X_scaled = pipe[:-1].transform(X)
        return -np.asarray(pipe[-1].decision_function(X_scaled), dtype=np.float64)

    train_scores = _anomaly_scores(X_train)
    val_scores = _anomaly_scores(X_val)
    test_scores = np.empty((0,), dtype=np.float64) if config.development_only else _anomaly_scores(X_test)

    threshold, cal_diag = _calibrate_validation_threshold(
        val_scores,
        quantile=config.threshold_quantile,
        excess_tolerance=config.threshold_excess_tolerance,
        max_val_alert_rate=config.max_val_alert_rate,
    )
    comparison = str(cal_diag["threshold_comparison"])
    calibration_status = str(cal_diag["threshold_calibration_status"])
    calibration_qualified = bool(cal_diag["calibration_qualified"])

    if config.development_only:
        stability_mean_shift = (
            abs(float(np.mean(val_scores)) - float(np.mean(train_scores)))
            if len(val_scores) > 0 and len(train_scores) > 0
            else 0.0
        )
    else:
        stability_mean_shift = (
            abs(float(np.mean(test_scores)) - float(np.mean(train_scores)))
            if len(test_scores) > 0 and len(train_scores) > 0
            else 0.0
        )

    validation_status = (
        QualificationStatus.QUALIFIED.value
        if (qual.status == QualificationStatus.QUALIFIED.value and calibration_qualified)
        else QualificationStatus.NOT_QUALIFIED.value
    )
    if config.development_only:
        lifecycle_state = "EXPERIMENTAL"
        permitted_execution_mode = "disabled"
    else:
        lifecycle_state = "SHADOW" if validation_status == QualificationStatus.QUALIFIED.value else "EXPERIMENTAL"
        permitted_execution_mode = "shadow" if validation_status == QualificationStatus.QUALIFIED.value else "disabled"

    model_filename = f"{model_id}_v{config.model_version}.joblib"
    model_path = out_dir / model_filename
    tmp_model = out_dir / f"{model_filename}.tmp"
    joblib.dump(
        {
            "pipeline": pipe,
            "feature_schema": schema_version,
            "feature_columns": list(feature_cols),
            "os": os_name,
            "score_orientation": "negated_decision_function",
        },
        tmp_model,
    )
    os.replace(tmp_model, model_path)
    artifact_sha = _sha256_file(model_path)
    artifact_size_bytes = model_path.stat().st_size

    bench_X = X_val if config.development_only else (X_test if len(X_test) > 0 else (X_val if len(X_val) > 0 else X_train))
    resource_profile = measure_inference_profile(_anomaly_scores, bench_X, artifact_size_bytes)
    inf_ms_per_row = float(resource_profile["warm_per_record_ms"]["mean"])

    evaluation_report = {
        "note": "Contamination is a model bound only, never interpreted as attack prevalence or accuracy.",
        "development_only": bool(config.development_only),
        "threshold_value": float(threshold),
        "threshold_value_display": round(float(threshold), 6),
        "threshold_comparison": comparison,
        "threshold_calibration_status": calibration_status,
        "threshold_provenance": f"validation_quantile_{config.threshold_quantile}",
        "calibration_diagnostics": cal_diag,
        "train_distribution": _score_distribution(train_scores, threshold, _span_hours(train_recs), comparison),
        "val_distribution": _score_distribution(val_scores, threshold, _span_hours(val_recs), comparison),
        "test_distribution": (
            {"count": 0, "status": "LOCKED_TEST_EXCLUDED_DEVELOPMENT_ONLY"}
            if config.development_only
            else _score_distribution(test_scores, threshold, _span_hours(test_recs), comparison)
        ),
        "stability_mean_score_shift": round(stability_mean_shift, 6),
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

    manifest: Dict[str, Any] = {
        "manifest_version": "1.0",
        "os": os_name,
        "detection_domain": f"{os_name}_native_multi_source",
        "model_id": model_id,
        "model_type": "isolation_forest",
        "model_version": config.model_version,
        "feature_schema": schema_version,
        "feature_columns": list(feature_cols),
        "preprocessing_config": {
            "imputer_strategy": "median",
            "variance_filter": "VarianceThreshold(0.0)" if config.drop_zero_variance_train_cols else "none",
            "scaler": "StandardScaler",
            "keep_empty_features": True,
            "missingness_handling": "explicit_mask_columns_plus_train_median",
        },
        "training_period_utc": list(qual.time_range_utc),
        "dataset_sha256": resolved_sha,
        "dataset_manifest_sha256": dataset_manifest_sha256,
        "code_revision": code_revision,
        "dependency_versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scikit_learn": sklearn.__version__,
            "joblib": joblib.__version__,
        },
        "random_seed": config.random_state,
        "score_orientation": "higher_is_more_anomalous (-decision_function)",
        "threshold_calibration_status": calibration_status,
        "threshold_policy": {
            "threshold_id": f"iforest_q{int(round(config.threshold_quantile * 100))}",
            "threshold_value": float(threshold),
            "threshold_value_display": round(float(threshold), 6),
            "threshold_comparison": comparison,
            "threshold_calibration_status": calibration_status,
            "target_benign_alert_rate": cal_diag["target_benign_alert_rate"],
            "max_acceptable_val_alert_rate": cal_diag["max_acceptable_val_alert_rate"],
            "excess_tolerance": cal_diag["excess_tolerance"],
            "contamination_param": config.contamination,
            "selection_source": "validation_split_quantile",
        },
        "evaluation_report": evaluation_report,
        "qualification_report": qual.to_dict(),
        "telemetry_origins": telemetry_origins,
        "contains_synthetic_or_simulated": contains_synthetic,
        "authenticity_boundary": "local_sha256_integrity_only_not_signed_PKI",
        "validation_status": validation_status,
        "lifecycle_state": lifecycle_state,
        "permitted_execution_mode": permitted_execution_mode,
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
    if not calibration_qualified:
        manifest["deficiencies"] = list(qual.deficiencies) + [f"threshold_calibration_failed:{calibration_status}"]
    man_path = out_dir / "model_manifest.json"
    _atomic_write_json(man_path, manifest)

    return IsolationForestTrainResult(
        status=validation_status,
        qualification_report=qual,
        model_path=model_path,
        manifest_path=man_path,
        manifest=manifest,
    )


def train_native_isolation_forest_from_export(
    events_jsonl_path: Path,
    *,
    output_dir: Path,
    config: IsolationForestConfig,
    sessions_json_path: Optional[Path] = None,
    source_format: str = "auto",
    qualification_policy: Optional[QualificationPolicy] = None,
    code_revision: Optional[str] = None,
) -> IsolationForestTrainResult:
    """
    End-to-end export-adapter training entry point for native IsolationForest:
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
        task_type="baseline_unsupervised",
        model_id=config.model_id or f"{os_name}_isolation_forest_v1",
        model_type="isolation_forest",
        model_version=config.model_version,
        output_dir=output_dir,
    )
    if prep["fail_manifest"] is not None:
        fail_m = dict(prep["fail_manifest"])
        man_path = Path(fail_m.pop("_written_manifest_path"))
        return IsolationForestTrainResult(
            status=QualificationStatus.NOT_QUALIFIED.value,
            qualification_report=prep["fail_qual"],
            model_path=None,
            manifest_path=man_path,
            manifest=fail_m,
        )

    return train_native_isolation_forest(
        prep["records"],
        output_dir=output_dir,
        config=config,
        qualification_policy=qualification_policy,
        dataset_manifest_sha256=prep["sessions_sha"],
        code_revision=prep["code_revision"],
        export_metadata=prep["export_meta"],
    )


def train_native_isolation_forest_from_multi_capture(
    captures: Sequence[Mapping[str, Any]],
    *,
    output_dir: Path,
    config: IsolationForestConfig,
    prep_manifest_output_path: Optional[Path] = None,
    expected_prep_manifest_path: Optional[Path] = None,
    qualification_policy: Optional[QualificationPolicy] = None,
    code_revision: Optional[str] = None,
) -> IsolationForestTrainResult:
    """
    End-to-end multi-capture training entry point for native IsolationForest
    (e.g., B3 train/val + B4 locked test) preserving independent capture feature extraction.
    """
    from .capture_workflow import prepare_multi_capture_for_native_training

    os_name = config.os_name.strip().lower()
    prep = prepare_multi_capture_for_native_training(
        captures,
        os_name=os_name,
        output_manifest_path=(None if expected_prep_manifest_path is not None else prep_manifest_output_path),
        qualification_policy=qualification_policy,
        code_revision=code_revision,
    )
    if expected_prep_manifest_path is not None:
        exp_path = Path(expected_prep_manifest_path).resolve()
        if not exp_path.is_file():
            raise FileNotFoundError(f"Frozen preparation manifest not found: {exp_path}")
        frozen = json.loads(exp_path.read_text(encoding="utf-8"))
        actual = prep["manifest"]
        for key in ("composite_dataset_sha256", "composite_sessions_sha256", "split_scenario_ids", "split_record_counts"):
            if frozen.get(key) != actual.get(key):
                raise ValueError(
                    f"Frozen preparation manifest mismatch on '{key}': "
                    f"expected={frozen.get(key)!r} != actual={actual.get(key)!r}"
                )
    export_meta = {
        "export_sha256": prep["composite_dataset_sha256"],
        "export_sha256_scope": "composite_multi_capture_ordered_shards_v1",
        "export_fingerprint_algorithm": "sha256_composite_multi_capture_v1",
        "active_file_sha256": prep["composite_dataset_sha256"],
        "shard_count": sum(int(c["dataset_shard_count"] or 0) for c in prep["manifest"]["captures"]),
        "sessions_json_sha256": prep["composite_sessions_sha256"],
    }
    labeled_records = [
        r
        for r in prep["records"]
        if r.label_category in (LabelCategory.VERIFIED_BENIGN.value, LabelCategory.VERIFIED_POSITIVE.value)
        and r.scenario_id != "unlabeled"
    ]
    return train_native_isolation_forest(
        labeled_records,
        output_dir=output_dir,
        config=config,
        qualification_policy=qualification_policy,
        dataset_manifest_sha256=prep["composite_sessions_sha256"],
        code_revision=prep["code_revision"],
        export_metadata=export_meta,
    )


def _wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> Optional[Dict[str, float]]:
    if n <= 0:
        return None
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return {
        "lower": round(max(0.0, center - half), 6),
        "upper": round(min(1.0, center + half), 6),
    }


def _extended_score_distribution(
    scores: np.ndarray,
    threshold: float,
    duration_hours: float,
    comparison: str = ">=",
) -> Dict[str, Any]:
    base = _score_distribution(scores, threshold, duration_hours, comparison)
    if len(scores) == 0:
        base.update(
            {
                "min": None,
                "p10": None,
                "p25": None,
                "p75": None,
                "max": None,
                "unique_score_count": 0,
                "threshold_tie_count": 0,
            }
        )
        return base
    thr = float(threshold)
    base.update(
        {
            "min": round(float(np.min(scores)), 6),
            "p10": round(float(np.percentile(scores, 10)), 6),
            "p25": round(float(np.percentile(scores, 25)), 6),
            "p75": round(float(np.percentile(scores, 75)), 6),
            "max": round(float(np.max(scores)), 6),
            "unique_score_count": int(len(np.unique(scores))),
            "threshold_tie_count": int(np.sum(scores == thr)),
        }
    )
    return base


def evaluate_frozen_native_isolation_forest(
    *,
    model_path: Path,
    manifest_path: Path,
    expected_artifact_sha256: str,
    expected_manifest_sha256: str,
    test_records: Sequence[NativeDatasetRecord],
    output_dir: Path,
    composite_dataset_sha256: str,
    composite_sessions_sha256: str,
    expected_extractor_revision: str,
    expected_test_count: int = 12535,
    expected_test_scenario_ids: Optional[Sequence[str]] = None,
    max_test_benign_exceedance_rate: float = 0.03,
    excluded_counts: Optional[Mapping[str, Any]] = None,
    capture_completeness: Optional[Mapping[str, Any]] = None,
    dataset_qualification_summary: Optional[Mapping[str, Any]] = None,
    allow_re_evaluation: bool = False,
    clear_interrupted: bool = False,
    operation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    One-time locked evaluation of a frozen IsolationForest artifact without retraining,
    refitting, or threshold recalibration.
    """
    import csv
    import uuid

    m_path = Path(model_path).resolve()
    man_path = Path(manifest_path).resolve()
    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Phase A1: Verify manifest & artifact SHA-256 BEFORE deserialization
    if not man_path.is_file():
        raise FileNotFoundError(f"Frozen manifest not found: {man_path}")
    actual_manifest_sha = _sha256_file(man_path).lower()
    if actual_manifest_sha != expected_manifest_sha256.strip().lower():
        raise ValueError(
            f"Frozen manifest SHA-256 mismatch: expected={expected_manifest_sha256.lower()} != actual={actual_manifest_sha}"
        )
    manifest = json.loads(man_path.read_text(encoding="utf-8"))

    if not m_path.is_file():
        raise FileNotFoundError(f"Frozen model artifact not found: {m_path}")
    actual_artifact_sha = _sha256_file(m_path).lower()
    if actual_artifact_sha != expected_artifact_sha256.strip().lower():
        raise ValueError(
            f"Frozen artifact SHA-256 mismatch before deserialization: "
            f"expected={expected_artifact_sha256.lower()} != actual={actual_artifact_sha}"
        )
    if str(manifest.get("artifact_hash") or "").lower() != actual_artifact_sha:
        raise ValueError("Manifest artifact_hash does not match verified artifact SHA-256")

    # Phase A2: Verify dataset, extractor revision, schema, and split membership
    os_name = str(manifest.get("os") or "").strip().lower()
    if os_name not in ("windows", "ubuntu"):
        raise ValueError(f"Unsupported OS in frozen manifest: {os_name!r}")
    schema_version, feature_cols = get_schema_spec(os_name)
    if manifest.get("feature_schema") != schema_version:
        raise ValueError(f"Feature schema mismatch: {manifest.get('feature_schema')!r} != {schema_version!r}")
    if list(manifest.get("feature_columns") or []) != list(feature_cols):
        raise ValueError("Feature column ordering mismatch in frozen manifest")
    current_ext_rev = get_extractor_revision(os_name)
    if manifest.get("feature_extractor_revision") != expected_extractor_revision:
        raise ValueError(
            f"Manifest extractor revision mismatch: {manifest.get('feature_extractor_revision')!r} != {expected_extractor_revision!r}"
        )
    if current_ext_rev != expected_extractor_revision:
        raise ValueError(
            f"Runtime extractor revision mismatch: {current_ext_rev!r} != {expected_extractor_revision!r}"
        )
    if str(manifest.get("dataset_sha256") or "").lower() != composite_dataset_sha256.strip().lower():
        raise ValueError(
            f"Composite dataset SHA-256 mismatch: {manifest.get('dataset_sha256')!r} != {composite_dataset_sha256!r}"
        )
    if str(manifest.get("dataset_manifest_sha256") or "").lower() != composite_sessions_sha256.strip().lower():
        raise ValueError(
            f"Composite sessions SHA-256 mismatch: {manifest.get('dataset_manifest_sha256')!r} != {composite_sessions_sha256!r}"
        )

    test_recs = list(test_records)
    if len(test_recs) != int(expected_test_count):
        raise ValueError(f"Expected {expected_test_count} eligible test observations, got {len(test_recs)}")
    if expected_test_scenario_ids is not None:
        allowed_scenarios = set(expected_test_scenario_ids)
        actual_scenarios = {r.scenario_id for r in test_recs}
        if not actual_scenarios.issubset(allowed_scenarios):
            raise ValueError(
                f"Test split contains unexpected scenario_ids: {sorted(actual_scenarios - allowed_scenarios)}"
            )
    if any(r.label_category != LabelCategory.VERIFIED_BENIGN.value or not r.can_predict for r in test_recs):
        raise ValueError("Locked test records must all be predictable VERIFIED_BENIGN observations")

    tp = manifest.get("threshold_policy") or {}
    threshold = float(tp["threshold_value"])
    comparison = str(tp["threshold_comparison"])
    if comparison not in ALLOWED_THRESHOLD_COMPARISONS or not math.isfinite(threshold):
        raise ValueError(f"Invalid frozen threshold policy: {tp!r}")

    # Phase B: Check evaluation ledger BEFORE deserializing/scoring
    ledger_path = out_dir / "evaluation_ledger.json"
    if ledger_path.is_file():
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    else:
        ledger = {"schema_version": "locked_evaluation_ledger_v1", "entries": []}

    entries: List[Dict[str, Any]] = list(ledger.get("entries") or [])
    for entry in entries:
        if entry.get("status") == "IN_PROGRESS" and not clear_interrupted:
            raise RuntimeError(
                f"INTERRUPTED_EVALUATION_DETECTED: operation_id={entry.get('operation_id')}. "
                "Resolve interrupted state explicitly before retrying."
            )
        if (
            not allow_re_evaluation
            and entry.get("status") == "COMPLETED"
            and entry.get("composite_dataset_sha256") == composite_dataset_sha256.lower()
            and entry.get("artifact_sha256") == actual_artifact_sha
        ):
            raise RuntimeError(
                f"LOCKED_EVALUATION_ALREADY_COMPLETED: operation_id={entry.get('operation_id')}. "
                "Repeated evaluation on locked test set is prohibited to prevent tuning."
            )

    op_id = operation_id or f"locked_eval_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
    started_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    dep_versions_runtime = {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__,
    }
    dep_versions_manifest = dict(manifest.get("dependency_versions") or {})

    integrity_report = {
        "schema_version": "frozen_artifact_integrity_v1",
        "verified_at_utc": started_utc,
        "operation_id": op_id,
        "model_id": manifest.get("model_id"),
        "model_version": manifest.get("model_version"),
        "model_path": str(m_path),
        "manifest_path": str(man_path),
        "expected_artifact_sha256": expected_artifact_sha256.lower(),
        "actual_artifact_sha256": actual_artifact_sha,
        "artifact_sha256_verified": True,
        "expected_manifest_sha256": expected_manifest_sha256.lower(),
        "actual_manifest_sha256": actual_manifest_sha,
        "manifest_sha256_verified": True,
        "composite_dataset_sha256": composite_dataset_sha256.lower(),
        "composite_sessions_sha256": composite_sessions_sha256.lower(),
        "feature_schema": schema_version,
        "feature_column_count": len(feature_cols),
        "feature_extractor_revision": expected_extractor_revision,
        "test_record_count_verified": len(test_recs),
        "test_scenario_ids": sorted({r.scenario_id for r in test_recs}),
        "test_agents": sorted({r.agent_id for r in test_recs}),
        "test_hosts": sorted({r.hostname for r in test_recs}),
        "software_manifest": dep_versions_manifest,
        "software_runtime": dep_versions_runtime,
        "software_exact_match": dep_versions_manifest == dep_versions_runtime,
        "authenticity_boundary": manifest.get("authenticity_boundary"),
    }
    _atomic_write_json(out_dir / "frozen_artifact_integrity.json", integrity_report)

    protocol = {
        "schema_version": "locked_pre_evaluation_protocol_v1",
        "frozen_at_utc": started_utc,
        "operation_id": op_id,
        "model_id": manifest.get("model_id"),
        "model_version": manifest.get("model_version"),
        "frozen_artifact_sha256": actual_artifact_sha,
        "frozen_manifest_sha256": actual_manifest_sha,
        "composite_dataset_sha256": composite_dataset_sha256.lower(),
        "composite_sessions_sha256": composite_sessions_sha256.lower(),
        "feature_extractor_revision": expected_extractor_revision,
        "frozen_threshold_value": threshold,
        "frozen_threshold_comparison": comparison,
        "test_session_identity": {
            "scenario_ids": sorted({r.scenario_id for r in test_recs}),
            "agent_ids": sorted({r.agent_id for r in test_recs}),
            "hostnames": sorted({r.hostname for r in test_recs}),
            "eligible_test_count": len(test_recs),
            "time_range_utc": [
                min(r.observed_at_utc for r in test_recs),
                max(r.observed_at_utc for r in test_recs),
            ],
        },
        "evaluation_metrics": [
            "global_benign_exceedance_rate",
            "anomalous_observations_per_verified_benign_hour",
            "threshold_tie_count",
            "unique_anomaly_score_count",
            "score_quantiles_and_distribution",
            "validation_to_test_score_drift",
            "per_event_family_metrics",
            "feature_missingness_and_availability_masks",
            "performance_benchmark",
        ],
        "qualification_gates": {
            "max_test_benign_exceedance_rate": float(max_test_benign_exceedance_rate),
            "note": (
                "The <= 3% global B4 benign exceedance rate is a project-specific experimental "
                "acceptance criterion, not an established industry standard."
            ),
            "family_threshold_policy": "No post-hoc family-specific thresholds permitted after observing B4.",
        },
    }
    _atomic_write_json(out_dir / "pre_evaluation_protocol.json", protocol)

    ledger_entry = {
        "operation_id": op_id,
        "status": "IN_PROGRESS",
        "started_at_utc": started_utc,
        "completed_at_utc": None,
        "model_id": manifest.get("model_id"),
        "model_version": manifest.get("model_version"),
        "artifact_sha256": actual_artifact_sha,
        "manifest_sha256": actual_manifest_sha,
        "composite_dataset_sha256": composite_dataset_sha256.lower(),
        "test_record_count": len(test_recs),
        "outcome": None,
    }
    entries.append(ledger_entry)
    ledger["entries"] = entries
    _atomic_write_json(ledger_path, ledger)

    try:
        # Load trusted local artifact AFTER integrity checks and ledger lock
        rss_before = get_process_memory_mb()["rss_mb"]
        t_load0 = time.perf_counter()
        cpu_load0 = time.process_time()
        bundle = joblib.load(m_path)
        load_wall_ms = (time.perf_counter() - t_load0) * 1000.0
        load_cpu_ms = (time.process_time() - cpu_load0) * 1000.0

        if list(bundle.get("feature_columns") or []) != list(feature_cols):
            raise ValueError("Bundle feature_columns mismatch")
        if bundle.get("feature_schema") != schema_version:
            raise ValueError("Bundle feature_schema mismatch")
        pipe = bundle["pipeline"]

        X_test, _, _ = records_to_feature_matrix(test_recs, os_name)

        # Scoring strictly uses transform() + decision_function(); never fit() or fit_transform()
        def _score_only(X: np.ndarray) -> np.ndarray:
            if len(X) == 0:
                return np.empty((0,), dtype=np.float64)
            X_scaled = pipe[:-1].transform(X)
            return -np.asarray(pipe[-1].decision_function(X_scaled), dtype=np.float64)

        perf = measure_inference_profile(_score_only, X_test, int(m_path.stat().st_size))
        rss_after = get_process_memory_mb()["rss_mb"]

        test_scores = _score_only(X_test)
        exceed_mask = _apply_threshold_comparison(test_scores, threshold, comparison)
        anomalous_count = int(np.sum(exceed_mask))
        global_rate = float(anomalous_count / len(test_recs))
        span_hrs = _span_hours(test_recs)
        dist = _extended_score_distribution(test_scores, threshold, span_hrs, comparison)

        val_dist = (manifest.get("evaluation_report") or {}).get("val_distribution") or {}
        train_dist = (manifest.get("evaluation_report") or {}).get("train_distribution") or {}
        val_mean = val_dist.get("mean")
        train_mean = train_dist.get("mean")
        val_rate = val_dist.get("alert_rate")

        # Per-event-family breakdown
        test_families = [r.event_family for r in test_recs]
        per_family_rows: List[Dict[str, Any]] = []
        for fam in sorted(set(test_families)):
            idx = [i for i, f in enumerate(test_families) if f == fam]
            f_scores = test_scores[idx]
            f_exc = int(np.sum(exceed_mask[idx]))
            cnt = len(idx)
            per_family_rows.append(
                {
                    "event_family": fam,
                    "sample_count": cnt,
                    "anomalous_count": f_exc,
                    "exceedance_rate": round(f_exc / cnt, 6) if cnt else 0.0,
                    "mean_score": round(float(np.mean(f_scores)), 6),
                    "p50_score": round(float(np.percentile(f_scores, 50)), 6),
                    "p95_score": round(float(np.percentile(f_scores, 95)), 6),
                    "max_score": round(float(np.max(f_scores)), 6),
                }
            )

        with open(out_dir / "per_family_test_metrics.csv", "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "event_family",
                    "sample_count",
                    "anomalous_count",
                    "exceedance_rate",
                    "mean_score",
                    "p50_score",
                    "p95_score",
                    "max_score",
                ],
            )
            writer.writeheader()
            writer.writerows(per_family_rows)

        # Feature missingness & availability masks on X_test
        missing_rates = {}
        avail_mask_rates = {}
        for j, col in enumerate(feature_cols):
            col_arr = X_test[:, j]
            missing_rates[col] = round(float(np.mean(np.isnan(col_arr))), 6)
            if col.endswith("_available"):
                avail_mask_rates[col] = round(float(np.nanmean(col_arr)), 6)

        locked_eval_passed = global_rate <= float(max_test_benign_exceedance_rate) + 1e-12
        single_obs_eps = round(1000.0 / float(perf["warm_per_record_ms"]["mean"]), 2) if perf["warm_per_record_ms"]["mean"] > 0 else 0.0

        perf_report = {
            "schema_version": "locked_performance_benchmark_v1",
            "operation_id": op_id,
            "model_load_wall_ms": round(load_wall_ms, 4),
            "model_load_cpu_ms": round(load_cpu_ms, 4),
            "cold_single_inference_ms": perf["cold_single_latency_ms"],
            "warm_single_inference_ms": perf["warm_per_record_ms"],
            "single_observation_throughput_eps": single_obs_eps,
            "vectorized_batch_throughput_eps": perf["batch_throughput_rows_per_sec"],
            "vectorized_batch_rows": len(X_test),
            "vectorized_batch_wall_ms": perf["batch_wall_ms"],
            "vectorized_batch_cpu_ms": perf["batch_cpu_ms"],
            "process_rss_before_load_mb": rss_before,
            "process_rss_after_eval_mb": rss_after,
            "process_rss_increment_mb": round(rss_after - rss_before, 4),
            "process_peak_rss_mb": perf["process_peak_rss_mb"],
            "artifact_size_bytes": perf["artifact_size_bytes"],
            "measurement_boundary_clarification": {
                "previous_142_89_eps": (
                    "The 142.89 observations/second figure reported in validation_evaluation.json "
                    "measured sequential single-row inference throughput (1000.0 / warm_mean_ms = 1000 / 6.998483), "
                    "whereas vectorized batch throughput on the 9,698 validation rows was 140,435.73 rows/sec."
                ),
                "latency_scope": (
                    "Measured times cover model-only scoring (pipeline transform + IsolationForest decision_function), "
                    "excluding upstream event normalization, rolling window state lookup, and 53-feature extraction."
                ),
            },
        }
        _atomic_write_json(out_dir / "performance_benchmark.json", perf_report)

        locked_eval_report = {
            "schema_version": "locked_test_evaluation_v1",
            "operation_id": op_id,
            "evaluated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "model_id": manifest.get("model_id"),
            "model_version": manifest.get("model_version"),
            "frozen_artifact_sha256": actual_artifact_sha,
            "frozen_threshold_value": threshold,
            "frozen_threshold_comparison": comparison,
            "eligible_test_observations": len(test_recs),
            "verified_benign_duration_hours": round(span_hrs, 6),
            "excluded_and_ambiguous_observations": dict(excluded_counts or {}),
            "anomalous_observation_count": anomalous_count,
            "global_benign_exceedance_rate": round(global_rate, 6),
            "anomalous_observations_per_verified_benign_hour": dist["alerts_per_hour"],
            "threshold_tie_count": dist["threshold_tie_count"],
            "unique_anomaly_score_count": dist["unique_score_count"],
            "score_quantiles_and_distribution": dist,
            "confidence_interval_wilson_95": {
                "interval": _wilson_ci(anomalous_count, len(test_recs)),
                "temporal_dependence_caveat": (
                    "Telemetry observations on a single physical host are temporally autocorrelated; "
                    "binomial Wilson intervals assume i.i.d. trials and therefore understate uncertainty "
                    "for correlated bursts. Do not interpret as independent incident rate bounds."
                ),
            },
            "validation_to_test_score_drift": {
                "val_mean_score": val_mean,
                "test_mean_score": dist["mean"],
                "abs_val_to_test_mean_shift": round(abs(dist["mean"] - float(val_mean)), 6) if val_mean is not None else None,
                "signed_val_to_test_mean_shift": round(dist["mean"] - float(val_mean), 6) if val_mean is not None else None,
                "train_to_test_mean_shift": round(abs(dist["mean"] - float(train_mean)), 6) if train_mean is not None else None,
                "val_exceedance_rate": val_rate,
                "test_exceedance_rate": round(global_rate, 6),
                "exceedance_rate_delta": round(global_rate - float(val_rate), 6) if val_rate is not None else None,
            },
            "per_event_family_metrics": per_family_rows,
            "feature_missingness_rates": missing_rates,
            "availability_mask_means": avail_mask_rates,
            "capture_completeness_and_ordering": dict(capture_completeness or {}),
            "locked_test_criterion_max_rate": float(max_test_benign_exceedance_rate),
            "locked_test_passed": locked_eval_passed,
        }
        _atomic_write_json(out_dir / "locked_test_evaluation.json", locked_eval_report)

        qual_verdict = "QUALIFIED_BENIGN_BASELINE_ONLY" if locked_eval_passed else QualificationStatus.NOT_QUALIFIED.value
        qual_report = {
            "schema_version": "locked_qualification_report_v1",
            "operation_id": op_id,
            "evaluated_at_utc": locked_eval_report["evaluated_at_utc"],
            "model_id": manifest.get("model_id"),
            "model_version": manifest.get("model_version"),
            "dimensions": {
                "1_dataset_qualification": dict(
                    dataset_qualification_summary
                    or {
                        "baseline_unsupervised": (manifest.get("qualification_report") or {}).get("status", "QUALIFIED"),
                        "supervised": "NOT_QUALIFIED",
                        "reason": "Single physical host NIKHIL; two agent IDs do not satisfy 2-host supervised requirement.",
                    }
                ),
                "2_validation_threshold_calibration": {
                    "status": manifest.get("threshold_calibration_status"),
                    "val_exceedance_rate": val_rate,
                    "threshold_value": threshold,
                    "threshold_comparison": comparison,
                    "threshold_tie_count": (manifest.get("evaluation_report") or {}).get("calibration_diagnostics", {}).get("val_tie_count_at_threshold"),
                },
                "3_locked_benign_test_evaluation": {
                    "status": "PASS" if locked_eval_passed else "FAIL",
                    "eligible_test_observations": len(test_recs),
                    "anomalous_observation_count": anomalous_count,
                    "global_benign_exceedance_rate": round(global_rate, 6),
                    "criterion_max_rate": float(max_test_benign_exceedance_rate),
                    "criterion_note": "Project-specific experimental benign baseline criterion, not an industry standard.",
                },
                "4_engineering_compatibility": {
                    "status": "COMPATIBLE",
                    "feature_schema": schema_version,
                    "feature_column_count": len(feature_cols),
                    "feature_extractor_revision": expected_extractor_revision,
                    "artifact_sha256_verified": True,
                    "software_exact_match": dep_versions_manifest == dep_versions_runtime,
                },
                "5_model_qualification_eligibility": {
                    "verdict": qual_verdict,
                    "benign_only_single_host_scope": True,
                    "attack_detection_claims_permitted": False,
                },
                "6_operational_deployment_readiness": {
                    "status": "NOT_READY_DISABLED_PENDING_W6E",
                    "lifecycle_state": manifest.get("lifecycle_state", "EXPERIMENTAL"),
                    "permitted_execution_mode": manifest.get("permitted_execution_mode", "disabled"),
                    "real_containment_enabled": False,
                    "pending_governance_review": "W6-E",
                },
            },
            "preserved_limitations": [
                "Benign-only evaluation on one physical host (NIKHIL); no attack recall, precision, F1, or cross-host generalization established.",
                "Development validation showed 63.33% sysmon_dns and 22.38% sysmon_net exceedance; high family-level noise remains.",
                "No post-hoc family-specific thresholds applied.",
            ],
        }
        _atomic_write_json(out_dir / "qualification_report.json", qual_report)

        limitations_md = (
            "# W6-D.4 Locked Isolation Forest Evaluation Limitations\n\n"
            f"- **Model**: `{manifest.get('model_id')}` v`{manifest.get('model_version')}` (`{actual_artifact_sha}`)\n"
            f"- **Verdict**: `{qual_verdict}` (Lifecycle: `{manifest.get('lifecycle_state')}`, Execution: `{manifest.get('permitted_execution_mode')}`)\n"
            f"- **Global B4 Benign Exceedance**: `{global_rate:.6%}` ({anomalous_count}/{len(test_recs)})\n\n"
            "## Explicit Scope & Limitations\n"
            "1. **Benign-Only, Single Physical Host (`NIKHIL`)**: B3 and B4 are benign captures from one physical host; "
            "supervised metrics (attack recall, attack precision, F1-score, supervised accuracy) and cross-host generalization are NOT established.\n"
            "2. **Family-Level Noise Concentration**: Development validation produced 63.33% `sysmon_dns` and 22.38% `sysmon_net` exceedance. "
            "Per-family B4 test exceedance is reported in `per_family_test_metrics.csv`; no family-specific thresholds were added.\n"
            "3. **Experimental Threshold Criterion**: The <= 3% global B4 benign exceedance criterion is a project-specific experimental gate, "
            "not an established industry standard.\n"
            "4. **Temporal Dependence**: Telemetry observations within a host session are autocorrelated; binomial CIs understate variance.\n"
            "5. **Latency Scope**: `performance_benchmark.json` measures model-only scoring latency, excluding upstream normalization and 53-feature extraction.\n"
            "6. **Operational Status**: Candidate remains `EXPERIMENTAL` and operationally `disabled` pending W6-E governance review.\n"
        )
        (out_dir / "limitations.md").write_text(limitations_md, encoding="utf-8", newline="\n")

        # Update ledger to COMPLETED
        ledger_entry["status"] = "COMPLETED"
        ledger_entry["completed_at_utc"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        ledger_entry["outcome"] = qual_verdict
        _atomic_write_json(ledger_path, ledger)

        # Record SHA-256 of all deliverables
        hash_map = {}
        for fname in (
            "pre_evaluation_protocol.json",
            "frozen_artifact_integrity.json",
            "locked_test_evaluation.json",
            "per_family_test_metrics.csv",
            "performance_benchmark.json",
            "evaluation_ledger.json",
            "qualification_report.json",
            "limitations.md",
        ):
            fpath = out_dir / fname
            hash_map[fname] = _sha256_file(fpath)
        _atomic_write_json(
            out_dir / "artifact_hashes.json",
            {
                "schema_version": "locked_eval_artifact_hashes_v1",
                "operation_id": op_id,
                "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "hashes_sha256": hash_map,
            },
        )

        return {
            "operation_id": op_id,
            "verdict": qual_verdict,
            "locked_eval_passed": locked_eval_passed,
            "integrity": integrity_report,
            "protocol": protocol,
            "evaluation": locked_eval_report,
            "performance": perf_report,
            "qualification": qual_report,
        }
    except Exception as exc:
        ledger_entry["status"] = "FAILED"
        ledger_entry["completed_at_utc"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        ledger_entry["outcome"] = f"FAILED:{type(exc).__name__}"
        _atomic_write_json(ledger_path, ledger)
        raise
