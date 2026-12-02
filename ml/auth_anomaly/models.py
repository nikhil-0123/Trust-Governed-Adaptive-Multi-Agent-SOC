"""
Offline Native Windows XGBoost Model Training, Calibration & Export (Phase 3B+).

Trains, evaluates, and exports an immutable XGBoost artifact + cryptographic
model_manifest.json strictly under the auth_anomaly_features_v1 contract
(17 ordered MODEL_INPUT_COLUMNS). Compares against frozen BruteForceRule and
a LogisticRegression baseline using chronological scenario-grouped splits with
temporal embargo separation, validation-only calibration/thresholding, and
held-out test evaluation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    log_loss,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
import xgboost as xgb

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WIN_TELEMETRY_ROOT = str(_REPO_ROOT / "windows-telemetry")
if _WIN_TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _WIN_TELEMETRY_ROOT)

from canonical import canonicalize_tgam_rcc_v1  # noqa: E402
from detection.features import BusinessHoursConfig  # noqa: E402
from detection.manifest import (  # noqa: E402
    build_detector_revision_manifest,
    compute_detector_revision_hash,
)

from .dataset_builder import compute_file_sha256, load_exported_rows
from .schema import (
    DATASET_SCHEMA_VERSION,
    MODEL_INPUT_COLUMNS,
    AuthDatasetRow,
    TelemetryOrigin,
    validate_feature_row,
)
from .splitting import assert_no_partition_leakage, combined_chronological_scenario_split

MODEL_MANIFEST_VERSION = "1.0"
DEFAULT_DETECTOR_NAME = "xgboost_auth_anomaly"
DEFAULT_MODEL_VERSION = "1.0.0"
SUPPORTED_MODEL_FORMATS = ("ubj", "json")


@dataclass(frozen=True)
class ModelTrainingConfig:
    model_name: str = DEFAULT_DETECTOR_NAME
    model_version: str = DEFAULT_MODEL_VERSION
    detector_version: str = "1.1.0"
    model_format: str = "ubj"
    random_state: int = 42
    n_estimators: int = 200
    max_depth: int = 4
    learning_rate: float = 0.05
    subsample: float = 0.85
    colsample_bytree: float = 0.85
    min_child_weight: float = 1.0
    reg_lambda: float = 1.0
    early_stopping_rounds: int = 20
    calibration_method: str = "none"  # "none" | "sigmoid"
    target_max_fpr: Optional[float] = 0.05
    train_ratio: float = 0.6
    val_ratio: float = 0.2
    embargo_seconds: float = 900.0
    allow_synthetic_fixtures: bool = False

    def __post_init__(self):
        if not self.model_name or not str(self.model_name).strip():
            raise ValueError("model_name must be non-empty")
        if not self.model_version or not str(self.model_version).strip():
            raise ValueError("model_version must be non-empty")
        if self.model_format not in SUPPORTED_MODEL_FORMATS:
            raise ValueError(
                f"Unsupported model_format '{self.model_format}'; expected one of {SUPPORTED_MODEL_FORMATS}"
            )
        if self.calibration_method not in ("none", "sigmoid"):
            raise ValueError(
                f"Unsupported calibration_method '{self.calibration_method}'; expected 'none' or 'sigmoid'"
            )
        if self.n_estimators < 1 or self.max_depth < 1:
            raise ValueError("n_estimators and max_depth must be >= 1")
        if self.embargo_seconds < 0.0:
            raise ValueError("embargo_seconds must be non-negative")


@dataclass(frozen=True)
class TrainedModelResult:
    model_path: Path
    manifest_path: Path
    manifest: Dict[str, Any]
    split_summary: Dict[str, Any]
    metrics: Dict[str, Any]


def feature_dict_to_matrix(feature_dict: Mapping[str, Optional[float]]) -> np.ndarray:
    """Convert a single ordered feature dictionary into a (1, 17) float32 array with NaN missingness."""
    vals: List[float] = []
    for col in MODEL_INPUT_COLUMNS:
        if col not in feature_dict:
            raise ValueError(f"Missing required model input column: '{col}'")
        raw = feature_dict[col]
        if raw is None:
            vals.append(float("nan"))
        else:
            fval = float(raw)
            if math.isinf(fval):
                raise ValueError(f"Non-finite infinite value for column '{col}': {raw!r}")
            vals.append(fval)
    return np.asarray([vals], dtype=np.float32)


def rows_to_feature_matrix(
    rows: Sequence[AuthDatasetRow],
    filter_predictable: bool = True,
) -> Tuple[np.ndarray, np.ndarray, List[AuthDatasetRow]]:
    """
    Convert AuthDatasetRow objects into strict (X, y, kept_rows) matrices aligned to MODEL_INPUT_COLUMNS.
    Preserves None -> NaN so tree models learn native missingness patterns.
    """
    kept: List[AuthDatasetRow] = []
    vectors: List[List[float]] = []
    labels: List[int] = []

    for row in rows:
        validate_feature_row(row)
        if filter_predictable and not row.can_predict:
            continue
        fdict = row.to_model_feature_dict()
        row_vec: List[float] = []
        for col in MODEL_INPUT_COLUMNS:
            raw = fdict[col]
            if raw is None:
                row_vec.append(float("nan"))
            else:
                fval = float(raw)
                if math.isinf(fval):
                    raise ValueError(f"Infinite value in column '{col}' for event_id={row.event_id}")
                row_vec.append(fval)
        vectors.append(row_vec)
        labels.append(int(row.label))
        kept.append(row)

    if not vectors:
        return (
            np.empty((0, len(MODEL_INPUT_COLUMNS)), dtype=np.float32),
            np.empty((0,), dtype=np.int64),
            kept,
        )

    return (
        np.asarray(vectors, dtype=np.float32),
        np.asarray(labels, dtype=np.int64),
        kept,
    )


def _safe_ratio(numerator: float, denominator: float) -> float:
    return float(numerator / denominator) if denominator > 0 else 0.0


def compute_binary_classification_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:
    """Compute held-out confusion matrix, precision, recall, F1, FPR, AUC, Brier, and log-loss."""
    y_arr = np.asarray(y_true, dtype=np.int64)
    p_arr = np.asarray(y_prob, dtype=np.float64)
    if len(y_arr) == 0:
        return {
            "support": 0,
            "positives": 0,
            "negatives": 0,
            "threshold": float(threshold),
            "tp": 0,
            "fp": 0,
            "tn": 0,
            "fn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "fpr": 0.0,
            "roc_auc": None,
            "pr_auc": None,
            "brier_score": None,
            "log_loss": None,
        }

    y_pred = (p_arr >= float(threshold)).astype(np.int64)
    cm = confusion_matrix(y_arr, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    f1 = _safe_ratio(2.0 * precision * recall, precision + recall)
    fpr = _safe_ratio(fp, fp + tn)

    unique_classes = np.unique(y_arr)
    has_both = len(unique_classes) == 2
    roc_auc = float(roc_auc_score(y_arr, p_arr)) if has_both else None
    pr_auc = float(average_precision_score(y_arr, p_arr)) if has_both else None
    brier = float(brier_score_loss(y_arr, np.clip(p_arr, 0.0, 1.0)))
    clipped_p = np.clip(p_arr, 1e-7, 1.0 - 1e-7)
    ll = float(log_loss(y_arr, clipped_p, labels=[0, 1]))

    return {
        "support": int(len(y_arr)),
        "positives": int(np.sum(y_arr == 1)),
        "negatives": int(np.sum(y_arr == 0)),
        "threshold": round(float(threshold), 6),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "fpr": round(fpr, 6),
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        "brier_score": round(brier, 6),
        "log_loss": round(ll, 6),
    }


def evaluate_bruteforce_rule_baseline(rows: Sequence[AuthDatasetRow]) -> Dict[str, Any]:
    """Evaluate recorded deterministic BruteForceRule output without altering features."""
    if not rows:
        return compute_binary_classification_metrics(
            np.empty((0,), dtype=np.int64),
            np.empty((0,), dtype=np.float64),
            threshold=0.5,
        )
    y_true = np.asarray([int(r.label) for r in rows], dtype=np.int64)
    y_prob = np.asarray([1.0 if r.baseline_rule_bruteforce_detected else 0.0 for r in rows], dtype=np.float64)
    return compute_binary_classification_metrics(y_true, y_prob, threshold=0.5)


def select_threshold_on_validation(
    y_val: np.ndarray,
    p_val: np.ndarray,
    target_max_fpr: Optional[float] = 0.05,
) -> Dict[str, Any]:
    """
    Select anomaly classification threshold strictly using validation probabilities.
    Maximizes F1 (preferring target_max_fpr compliance when positive recall > 0),
    breaking ties by higher precision, lower FPR, and proximity to 0.5.
    """
    grid = [round(x * 0.05, 4) for x in range(1, 20)]
    unique_probs = sorted({float(round(p, 6)) for p in p_val if 0.01 <= float(p) <= 0.99})
    candidates = sorted(set(grid) | set(unique_probs))
    if not candidates:
        candidates = [0.5]

    evaluated: List[Tuple[float, Dict[str, Any]]] = []
    for thr in candidates:
        metrics = compute_binary_classification_metrics(y_val, p_val, threshold=thr)
        evaluated.append((thr, metrics))

    feasible = evaluated
    if target_max_fpr is not None:
        constrained = [
            item
            for item in evaluated
            if item[1]["fpr"] <= float(target_max_fpr) and item[1]["recall"] > 0.0
        ]
        if constrained:
            feasible = constrained

    best_thr, best_metrics = max(
        feasible,
        key=lambda item: (
            item[1]["f1"],
            item[1]["precision"],
            -item[1]["fpr"],
            -abs(item[0] - 0.5),
        ),
    )
    high_sev_thr = min(0.99, max(0.85, float(best_thr)))
    return {
        "anomaly_threshold": round(float(best_thr), 6),
        "high_severity_threshold": round(float(high_sev_thr), 6),
        "target_max_fpr": float(target_max_fpr) if target_max_fpr is not None else None,
        "validation_metrics_at_threshold": best_metrics,
    }


def _probs_to_logits(probs: np.ndarray) -> np.ndarray:
    clipped = np.clip(np.asarray(probs, dtype=np.float64), 1e-6, 1.0 - 1e-6)
    return np.log(clipped / (1.0 - clipped))


def fit_platt_calibrator(
    y_val: np.ndarray,
    raw_probs_val: np.ndarray,
    method: str = "none",
) -> Dict[str, Any]:
    """
    Fit a lightweight validation-only Platt sigmoid calibrator whose parameters
    (coef, intercept) serialize directly to JSON without requiring scikit-learn at runtime.
    """
    if method != "sigmoid":
        return {"method": "none", "coef": None, "intercept": None}

    y_arr = np.asarray(y_val, dtype=np.int64)
    n_pos = int(np.sum(y_arr == 1))
    n_neg = int(np.sum(y_arr == 0))
    if n_pos < 2 or n_neg < 2:
        return {"method": "none", "coef": None, "intercept": None, "fallback_reason": "insufficient_validation_class_support"}

    logits = _probs_to_logits(raw_probs_val).reshape(-1, 1)
    cal = LogisticRegression(solver="lbfgs", C=1e6, max_iter=1000)
    cal.fit(logits, y_arr)
    return {
        "method": "sigmoid",
        "coef": round(float(cal.coef_[0][0]), 8),
        "intercept": round(float(cal.intercept_[0]), 8),
    }


def apply_calibration(raw_probs: np.ndarray, calibration: Mapping[str, Any]) -> np.ndarray:
    """Apply serialized calibration parameters to raw model probabilities."""
    arr = np.asarray(raw_probs, dtype=np.float64)
    if calibration.get("method") != "sigmoid":
        return arr
    coef = float(calibration["coef"])
    intercept = float(calibration["intercept"])
    logits = _probs_to_logits(arr)
    z = np.clip(coef * logits + intercept, -60.0, 60.0)
    return 1.0 / (1.0 + np.exp(-z))


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _train_and_eval_logreg_baseline(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    target_max_fpr: Optional[float],
    random_state: int,
) -> Tuple[Pipeline, Dict[str, Any]]:
    """Train imputed & scaled LogisticRegression baseline strictly on training split."""
    pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("scaler", StandardScaler()),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=random_state,
                ),
            ),
        ]
    )
    pipe.fit(X_train, y_train)
    p_val = pipe.predict_proba(X_val)[:, 1]
    thr_sel = select_threshold_on_validation(y_val, p_val, target_max_fpr=target_max_fpr)
    thr = thr_sel["anomaly_threshold"]
    p_test = pipe.predict_proba(X_test)[:, 1]
    return pipe, {
        "threshold": thr,
        "val": compute_binary_classification_metrics(y_val, p_val, threshold=thr),
        "test": compute_binary_classification_metrics(y_test, p_test, threshold=thr),
    }


def _validate_binary_split_support(split_name: str, y: np.ndarray) -> None:
    unique = set(int(v) for v in np.unique(y))
    if unique != {0, 1}:
        raise ValueError(
            f"Split '{split_name}' must contain both benign (0) and attack (1) samples; found {sorted(unique)}"
        )


def train_and_export_xgboost_model(
    output_dir: Path,
    config: ModelTrainingConfig,
    business_hours: BusinessHoursConfig,
    rows: Optional[Sequence[AuthDatasetRow]] = None,
    dataset_path: Optional[Path] = None,
    dataset_manifest_path: Optional[Path] = None,
    created_at_utc_override: Optional[str] = None,
) -> TrainedModelResult:
    """
    Train an auth_anomaly XGBoost model with strict temporal embargo splits,
    compare against BruteForceRule and LogisticRegression baselines, export
    deterministic model binary + cryptographic model_manifest.json, and return results.
    """
    if (rows is None and dataset_path is None) or (rows is not None and dataset_path is not None):
        raise ValueError("Provide exactly one of 'rows' or 'dataset_path'")

    dataset_sha256: Optional[str] = None
    dataset_manifest_sha256: Optional[str] = None
    dataset_name = "in_memory_auth_dataset"
    dataset_version = "1.0.0"

    if dataset_path is not None:
        dataset_path = Path(dataset_path)
        dataset_sha256 = compute_file_sha256(dataset_path)
        dataset_name = dataset_path.stem
        rows = load_exported_rows(dataset_path)

    if dataset_manifest_path is not None:
        dataset_manifest_path = Path(dataset_manifest_path)
        dataset_manifest_sha256 = compute_file_sha256(dataset_manifest_path)
        ds_manifest = json.loads(dataset_manifest_path.read_text(encoding="utf-8"))
        if ds_manifest.get("schema_version") != DATASET_SCHEMA_VERSION:
            raise ValueError(
                f"Incompatible dataset schema_version: {ds_manifest.get('schema_version')!r}"
            )
        if tuple(ds_manifest.get("model_input_columns", ())) != MODEL_INPUT_COLUMNS:
            raise ValueError("Dataset manifest model_input_columns do not match MODEL_INPUT_COLUMNS")
        if dataset_sha256 and ds_manifest.get("output_sha256") and ds_manifest["output_sha256"] != dataset_sha256:
            raise ValueError("Dataset file SHA-256 mismatch against dataset manifest")
        dataset_name = str(ds_manifest.get("dataset_name", dataset_name))
        dataset_version = str(ds_manifest.get("dataset_version", dataset_version))
        if ds_manifest.get("business_hours_config"):
            bh_dict = ds_manifest["business_hours_config"]
            business_hours = BusinessHoursConfig(
                iana_timezone=str(bh_dict["iana_timezone"]),
                workdays=tuple(int(d) for d in bh_dict["workdays"]),
                work_start_hour=int(bh_dict["work_start_hour"]),
                work_end_hour=int(bh_dict["work_end_hour"]),
            )

    assert rows is not None
    predictable_rows = [r for r in rows if r.can_predict]
    if not predictable_rows:
        raise ValueError("No predictable rows (can_predict=True) found in dataset")

    telemetry_origins = sorted({r.telemetry_origin for r in predictable_rows})
    has_synthetic = TelemetryOrigin.SIMULATED_TEST_FIXTURE.value in telemetry_origins
    if has_synthetic and not config.allow_synthetic_fixtures:
        raise ValueError(
            "Dataset contains simulated_test_fixture rows; set allow_synthetic_fixtures=True "
            "explicitly for controlled shadow/lab harness training."
        )

    split = combined_chronological_scenario_split(
        predictable_rows,
        train_ratio=config.train_ratio,
        val_ratio=config.val_ratio,
        embargo_seconds=config.embargo_seconds,
    )
    if not split.get("sufficient_for_3way_split"):
        raise ValueError(
            f"Dataset cannot form a valid 3-way embargoed split: {split.get('reason')}"
        )

    train_rows = split["train"]
    val_rows = split["val"]
    test_rows = split["test"]
    embargo_dropped = split["embargo_dropped"]

    assert_no_partition_leakage(
        {"train": train_rows, "val": val_rows, "test": test_rows},
        min_chronological_embargo_seconds=config.embargo_seconds,
    )

    X_train, y_train, train_kept = rows_to_feature_matrix(train_rows, filter_predictable=True)
    X_val, y_val, val_kept = rows_to_feature_matrix(val_rows, filter_predictable=True)
    X_test, y_test, test_kept = rows_to_feature_matrix(test_rows, filter_predictable=True)

    _validate_binary_split_support("train", y_train)
    _validate_binary_split_support("val", y_val)
    _validate_binary_split_support("test", y_test)

    # Baselines
    bruteforce_test_metrics = evaluate_bruteforce_rule_baseline(test_kept)
    bruteforce_val_metrics = evaluate_bruteforce_rule_baseline(val_kept)
    _, logreg_metrics = _train_and_eval_logreg_baseline(
        X_train,
        y_train,
        X_val,
        y_val,
        X_test,
        y_test,
        target_max_fpr=config.target_max_fpr,
        random_state=config.random_state,
    )

    # Train XGBoost classifier strictly with train-derived class weighting & NaN missingness
    n_pos_train = int(np.sum(y_train == 1))
    n_neg_train = int(np.sum(y_train == 0))
    scale_pos_weight = float(n_neg_train / max(n_pos_train, 1))

    xgb_params: Dict[str, Any] = {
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
        "random_state": int(config.random_state),
        "n_jobs": 1,
    }
    if config.early_stopping_rounds > 0:
        xgb_params["early_stopping_rounds"] = int(config.early_stopping_rounds)

    model = xgb.XGBClassifier(**xgb_params)
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

    raw_val_probs = model.predict_proba(X_val)[:, 1]
    calibration = fit_platt_calibrator(y_val, raw_val_probs, method=config.calibration_method)
    cal_val_probs = apply_calibration(raw_val_probs, calibration)
    threshold_selection = select_threshold_on_validation(
        y_val,
        cal_val_probs,
        target_max_fpr=config.target_max_fpr,
    )
    anomaly_threshold = float(threshold_selection["anomaly_threshold"])
    high_sev_threshold = float(threshold_selection["high_severity_threshold"])

    raw_test_probs = model.predict_proba(X_test)[:, 1]
    cal_test_probs = apply_calibration(raw_test_probs, calibration)

    xgb_val_metrics = compute_binary_classification_metrics(y_val, cal_val_probs, threshold=anomaly_threshold)
    xgb_test_metrics = compute_binary_classification_metrics(y_test, cal_test_probs, threshold=anomaly_threshold)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    model_filename = f"{config.model_name}_v{config.model_version}.{config.model_format}"
    model_path = out_dir / model_filename
    tmp_model_path = out_dir / f"{model_filename}.tmp"
    raw_model_bytes = bytes(model.get_booster().save_raw(raw_format=config.model_format))
    with open(tmp_model_path, "wb") as mf:
        mf.write(raw_model_bytes)
        mf.flush()
        os.fsync(mf.fileno())
    os.replace(tmp_model_path, model_path)
    model_artifact_digest = compute_file_sha256(model_path)

    thresholds_payload = {
        "anomaly_threshold": anomaly_threshold,
        "high_severity_threshold": high_sev_threshold,
        "target_max_fpr": config.target_max_fpr,
        "threshold_selection_source": "validation_split",
    }
    detector_config_payload = {
        "tree_method": "hist",
        "n_estimators": int(config.n_estimators),
        "max_depth": int(config.max_depth),
        "learning_rate": float(config.learning_rate),
        "subsample": float(config.subsample),
        "colsample_bytree": float(config.colsample_bytree),
        "min_child_weight": float(config.min_child_weight),
        "reg_lambda": float(config.reg_lambda),
        "scale_pos_weight": round(scale_pos_weight, 6),
        "best_iteration": int(getattr(model, "best_iteration", config.n_estimators - 1) or 0),
        "calibration": calibration,
        "embargo_seconds": float(config.embargo_seconds),
    }
    rules_digest = hashlib.sha256(
        canonicalize_tgam_rcc_v1(
            {
                "schema_version": DATASET_SCHEMA_VERSION,
                "feature_columns": list(MODEL_INPUT_COLUMNS),
                "thresholds": thresholds_payload,
                "calibration": calibration,
            }
        )
    ).hexdigest()
    rev_manifest = build_detector_revision_manifest(
        detector_name=config.model_name,
        detector_version=config.detector_version,
        rules_digest=rules_digest,
        thresholds=thresholds_payload,
        detector_config=detector_config_payload,
        model_artifact_digest=model_artifact_digest,
    )
    detector_revision = compute_detector_revision_hash(rev_manifest)

    split_summary = {
        "train_count": len(train_kept),
        "val_count": len(val_kept),
        "test_count": len(test_kept),
        "embargo_dropped_count": len(embargo_dropped),
        "train_positives": n_pos_train,
        "train_negatives": n_neg_train,
        "val_positives": int(np.sum(y_val == 1)),
        "test_positives": int(np.sum(y_test == 1)),
        "embargo_seconds": float(config.embargo_seconds),
        "train_scenarios": sorted({r.scenario_id for r in train_kept}),
        "val_scenarios": sorted({r.scenario_id for r in val_kept}),
        "test_scenarios": sorted({r.scenario_id for r in test_kept}),
    }
    metrics_payload = {
        "xgboost": {
            "val": xgb_val_metrics,
            "test": xgb_test_metrics,
        },
        "baselines": {
            "bruteforce_rule_val": bruteforce_val_metrics,
            "bruteforce_rule_test": bruteforce_test_metrics,
            "logreg_val": logreg_metrics["val"],
            "logreg_test": logreg_metrics["test"],
            "logreg_threshold": logreg_metrics["threshold"],
        },
    }
    deployment_eligibility = (
        "shadow_only_synthetic_or_simulated_fixture"
        if has_synthetic
        else "shadow_candidate_genuine_or_lab"
    )
    created_at = created_at_utc_override or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    import sklearn as _sklearn

    manifest: Dict[str, Any] = {
        "manifest_version": MODEL_MANIFEST_VERSION,
        "model_name": config.model_name,
        "model_version": config.model_version,
        "detector_name": config.model_name,
        "detector_version": config.detector_version,
        "detector_revision": detector_revision,
        "rules_digest": rules_digest,
        "schema_version": DATASET_SCHEMA_VERSION,
        "feature_columns": list(MODEL_INPUT_COLUMNS),
        "missing_value_representation": "NaN",
        "model_format": config.model_format,
        "model_file": model_filename,
        "model_artifact_digest": model_artifact_digest,
        "dataset_name": dataset_name,
        "dataset_version": dataset_version,
        "dataset_sha256": dataset_sha256,
        "dataset_manifest_sha256": dataset_manifest_sha256,
        "telemetry_origins": telemetry_origins,
        "contains_synthetic_or_simulated": has_synthetic,
        "deployment_eligibility": deployment_eligibility,
        "business_hours_config": {
            "iana_timezone": business_hours.iana_timezone,
            "workdays": list(business_hours.workdays),
            "work_start_hour": int(business_hours.work_start_hour),
            "work_end_hour": int(business_hours.work_end_hour),
        },
        "thresholds": thresholds_payload,
        "calibration": calibration,
        "detector_config": detector_config_payload,
        "dependency_versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "xgboost": xgb.__version__,
            "scikit_learn": _sklearn.__version__,
        },
        "split_summary": split_summary,
        "metrics": metrics_payload,
        "created_at_utc": created_at,
    }

    manifest_path = out_dir / "model_manifest.json"
    _atomic_write_json(manifest_path, manifest)

    return TrainedModelResult(
        model_path=model_path,
        manifest_path=manifest_path,
        manifest=manifest,
        split_summary=split_summary,
        metrics=metrics_payload,
    )
