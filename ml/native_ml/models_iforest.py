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
import os
from pathlib import Path
import platform
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .features import get_schema_spec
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
    allow_unqualified_experimental: bool = False

    def __post_init__(self):
        norm = self.os_name.strip().lower()
        if norm not in ("windows", "ubuntu"):
            raise ValueError(f"os_name must be 'windows' or 'ubuntu', got {self.os_name!r}")
        if not (0.0 < self.contamination <= 0.5):
            raise ValueError(f"contamination must be in (0, 0.5], got {self.contamination}")
        if not (0.5 < self.threshold_quantile < 1.0):
            raise ValueError(f"threshold_quantile must be in (0.5, 1.0), got {self.threshold_quantile}")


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


def _score_distribution(scores: np.ndarray, threshold: float, duration_hours: float) -> Dict[str, Any]:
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
    alerts = int(np.sum(scores >= threshold))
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
) -> IsolationForestTrainResult:
    """
    Train & evaluate a separate native IsolationForest baseline model for Windows or Ubuntu.
    Never treats contamination as attack prevalence; refuses qualified promotion on
    insufficient baseline data.
    """
    os_name = config.os_name.strip().lower()
    schema_version, feature_cols = get_schema_spec(os_name)
    model_id = config.model_id or f"{os_name}_isolation_forest_v1"

    qual = qualify_native_dataset(
        records,
        os_name=os_name,
        task_type="baseline_unsupervised",
        policy=qualification_policy,
        data_sha256=dataset_sha256,
    )

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    telemetry_origins = sorted({str(r.telemetry_origin) for r in records})
    contains_synthetic = any(
        str(r.telemetry_origin).lower() in ("simulated_test_fixture", "synthetic", "mock")
        for r in records
    )

    if qual.status != QualificationStatus.QUALIFIED.value:
        report_manifest = {
            "manifest_version": "1.0",
            "os": os_name,
            "detection_domain": f"{os_name}_native_multi_source",
            "model_id": model_id,
            "model_type": "isolation_forest",
            "model_version": config.model_version,
            "feature_schema": schema_version,
            "feature_columns": list(feature_cols),
            "validation_status": QualificationStatus.NOT_QUALIFIED.value,
            "permitted_execution_mode": "disabled",
            "telemetry_origins": telemetry_origins,
            "contains_synthetic_or_simulated": contains_synthetic,
            "authenticity_boundary": "local_sha256_integrity_only_not_signed_PKI",
            "deficiencies": list(qual.deficiencies),
            "qualification_report": qual.to_dict(),
            "created_at_utc": now_utc,
        }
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
    X_test, _, _ = records_to_feature_matrix(test_recs, os_name)

    pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=config.n_estimators,
                    max_samples=config.max_samples,
                    contamination=config.contamination,
                    random_state=config.random_state,
                    n_jobs=1,
                ),
            ),
        ]
    )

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
    test_scores = _anomaly_scores(X_test)

    threshold = float(np.quantile(val_scores, config.threshold_quantile)) if len(val_scores) > 0 else 0.0
    stability_mean_shift = (
        abs(float(np.mean(test_scores)) - float(np.mean(train_scores)))
        if len(test_scores) > 0 and len(train_scores) > 0
        else 0.0
    )

    validation_status = (
        QualificationStatus.QUALIFIED.value
        if qual.status == QualificationStatus.QUALIFIED.value
        else QualificationStatus.NOT_QUALIFIED.value
    )
    lifecycle_state = "SHADOW" if validation_status == "QUALIFIED" else "EXPERIMENTAL"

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

    bench_X = X_test if len(X_test) > 0 else (X_val if len(X_val) > 0 else X_train)
    resource_profile = measure_inference_profile(_anomaly_scores, bench_X, artifact_size_bytes)
    inf_ms_per_row = float(resource_profile["warm_per_record_ms"]["mean"])

    evaluation_report = {
        "note": "Contamination is a model bound only, never interpreted as attack prevalence or accuracy.",
        "threshold_value": round(threshold, 6),
        "threshold_provenance": f"validation_quantile_{config.threshold_quantile}",
        "train_distribution": _score_distribution(train_scores, threshold, _span_hours(train_recs)),
        "val_distribution": _score_distribution(val_scores, threshold, _span_hours(val_recs)),
        "test_distribution": _score_distribution(test_scores, threshold, _span_hours(test_recs)),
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

    manifest = {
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
            "scaler": "StandardScaler",
            "keep_empty_features": True,
            "missingness_handling": "explicit_mask_columns_plus_train_median",
        },
        "training_period_utc": list(qual.time_range_utc),
        "dataset_sha256": dataset_sha256,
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
        "threshold_policy": {
            "threshold_id": f"iforest_q{int(config.threshold_quantile * 100)}",
            "threshold_value": round(threshold, 6),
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
        "permitted_execution_mode": "shadow" if validation_status == "QUALIFIED" else "disabled",
        "model_file": model_filename,
        "artifact_hash": artifact_sha,
        "artifact_size_bytes": artifact_size_bytes,
        "created_at_utc": now_utc,
    }
    man_path = out_dir / "model_manifest.json"
    _atomic_write_json(man_path, manifest)

    return IsolationForestTrainResult(
        status=validation_status,
        qualification_report=qual,
        model_path=model_path,
        manifest_path=man_path,
        manifest=manifest,
    )
