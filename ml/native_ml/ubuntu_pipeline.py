"""
Offline Ubuntu Native ML Dataset Export, Isolation Forest Training,
Calibration, and Registry Manifest Pipeline (W10-B).

Guarantees:
- Uses the exact canonical `UbuntuNativeFeatureExtractor` (`ubuntu_native_features_v1`).
- Enforces strict missingness parity (`None` for unavailable, genuine `0.0` preserved).
- Fails closed on missing/empty real datasets (never fabricates data, labels, or metrics).
- Always emits manifests as `EXPERIMENTAL` / `shadow` with SHA-256 artifact digests;
  never auto-activates production models.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .features import (
    DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
    UBUNTU_NATIVE_MODEL_INPUT_COLUMNS,
    UBUNTU_NATIVE_SCHEMA_VERSION,
    UbuntuNativeFeatureExtractor,
    validate_ubuntu_native_feature_types_and_invariants,
)


class UbuntuDatasetUnavailableError(ValueError):
    """Raised when no valid real Ubuntu feature observations are available for training."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def export_ubuntu_feature_dataset(
    events: Iterable[Dict[str, Any]],
    output_jsonl_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """
    Runs normalized Ubuntu events chronologically through `UbuntuNativeFeatureExtractor`,
    validates missingness parity, and optionally writes JSONL rows.
    """
    extractor = UbuntuNativeFeatureExtractor()
    rows: List[Dict[str, Any]] = []
    for ev in events:
        vec = extractor.process_event(ev)
        ok, err = validate_ubuntu_native_feature_types_and_invariants(
            vec.feature_values, vec.availability_flags
        )
        if not ok:
            raise ValueError(f"Ubuntu feature invariant failure during export: {err}")
        row = {
            "agent_id": vec.agent_id,
            "hostname": vec.hostname,
            "source_event_id": vec.source_event_id,
            "detection_event_id": vec.detection_event_id,
            "channel": vec.channel,
            "observed_at_utc": vec.observed_at_utc,
            "observed_epoch": vec.observed_epoch,
            "event_family": vec.event_family,
            "can_predict": vec.can_predict,
            "feature_schema_version": vec.feature_schema_version,
            "feature_extractor_revision": DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
            "features": vec.to_ordered_feature_dict(),
        }
        rows.append(row)

    if output_jsonl_path is not None:
        out_p = Path(output_jsonl_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with out_p.open("w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, separators=(",", ":")) + "\n")
    return rows


def _rows_to_matrix(rows: Sequence[Dict[str, Any]]) -> np.ndarray:
    """
    Convert ordered `ubuntu_native_features_v1` rows to a float64 matrix.
    Uses NaN-safe median-free explicit indicator encoding: unavailable values become 0.0
    only alongside their explicit `*_available == 0` column already present in the 53-col vector.
    """
    mat = np.zeros((len(rows), len(UBUNTU_NATIVE_MODEL_INPUT_COLUMNS)), dtype=np.float64)
    for i, r in enumerate(rows):
        feats = r.get("features") or {}
        for j, col in enumerate(UBUNTU_NATIVE_MODEL_INPUT_COLUMNS):
            val = feats.get(col)
            mat[i, j] = float(val) if val is not None else 0.0
    return mat


def train_ubuntu_isolation_forest(
    rows: Sequence[Dict[str, Any]],
    output_dir: Path,
    *,
    model_id: str = "ubuntu_iforest_v1",
    model_version: str = "1.0.0",
    n_estimators: int = 100,
    max_samples: int = 256,
    target_val_fpr: float = 0.02,
    random_state: int = 42,
    min_train_rows: int = 20,
    min_val_rows: int = 10,
) -> Dict[str, Any]:
    """
    Chronology-aware training and validation-only threshold calibration for an
    Ubuntu native IsolationForest anomaly detector.

    Emits `EXPERIMENTAL` / `shadow`-only manifest + SHA-256 artifact digest.
    Raises UbuntuDatasetUnavailableError when insufficient real data is provided.
    """
    predictable = [r for r in rows if r.get("can_predict") is True]
    predictable.sort(key=lambda r: (float(r["observed_epoch"]), str(r["source_event_id"])))

    if len(predictable) < (min_train_rows + min_val_rows):
        raise UbuntuDatasetUnavailableError(
            f"Insufficient predictable Ubuntu observations ({len(predictable)}); "
            f"require at least {min_train_rows + min_val_rows} (train={min_train_rows}, val={min_val_rows})."
        )

    split_idx = max(min_train_rows, int(len(predictable) * 0.7))
    if len(predictable) - split_idx < min_val_rows:
        split_idx = len(predictable) - min_val_rows

    train_rows = predictable[:split_idx]
    val_rows = predictable[split_idx:]
    X_train = _rows_to_matrix(train_rows)
    X_val = _rows_to_matrix(val_rows)

    eff_max_samples = min(max_samples, len(train_rows))
    model = IsolationForest(
        n_estimators=int(n_estimators),
        max_samples=int(eff_max_samples),
        random_state=int(random_state),
        contamination="auto",
    )
    model.fit(X_train)

    # Higher anomaly score = more anomalous (-decision_function)
    val_scores = -model.decision_function(X_val)
    quantile_level = max(0.0, min(1.0, 1.0 - float(target_val_fpr)))
    threshold = float(np.quantile(val_scores, quantile_level))
    exceedance = float(np.mean(val_scores >= threshold))

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = out_dir / f"{model_id}.joblib"
    joblib.dump(model, artifact_path)
    artifact_sha256 = _sha256_file(artifact_path)

    distinct_hosts = sorted({str(r.get("hostname") or "") for r in predictable if r.get("hostname")})
    manifest: Dict[str, Any] = {
        "os": "ubuntu",
        "detection_domain": "ubuntu_native_anomaly",
        "model_id": model_id,
        "model_type": "isolation_forest",
        "model_version": model_version,
        "feature_schema": UBUNTU_NATIVE_SCHEMA_VERSION,
        "feature_columns": list(UBUNTU_NATIVE_MODEL_INPUT_COLUMNS),
        "extractor_revision": DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
        "artifact_path": str(artifact_path.resolve()),
        "artifact_sha256": artifact_sha256,
        "lifecycle_state": "EXPERIMENTAL",
        "permitted_execution_mode": "shadow",
        "qualification_status": "EXPERIMENTAL_UNQUALIFIED",
        "calibration": {
            "threshold": threshold,
            "comparison": ">=",
            "target_val_fpr": float(target_val_fpr),
            "observed_val_exceedance": exceedance,
            "val_row_count": len(val_rows),
        },
        "training_provenance": {
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "train_row_count": len(train_rows),
            "val_row_count": len(val_rows),
            "distinct_hosts": distinct_hosts,
            "hyperparameters": {
                "n_estimators": int(n_estimators),
                "max_samples": int(eff_max_samples),
                "random_state": int(random_state),
            },
        },
    }
    manifest_path = out_dir / f"{model_id}_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"manifest": manifest, "manifest_path": str(manifest_path), "artifact_path": str(artifact_path)}


def audit_ubuntu_dataset_quality(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """
    W31-A: Computes dataset statistics, host diversity, label distribution,
    missingness rates, and chronological ordering checks for Ubuntu native features.
    """
    total = len(rows)
    predictable = sum(1 for r in rows if r.get("can_predict") is True)
    hosts = sorted({str(r.get("hostname") or "") for r in rows if r.get("hostname")})
    labeled = [r for r in rows if r.get("label") in (0, 1)]
    positives = sum(1 for r in labeled if int(r["label"]) == 1)
    negatives = sum(1 for r in labeled if int(r["label"]) == 0)
    epochs = [float(r["observed_epoch"]) for r in rows if r.get("observed_epoch") is not None]
    is_sorted = all(epochs[i] <= epochs[i + 1] for i in range(len(epochs) - 1)) if len(epochs) > 1 else True
    missing_counts: Dict[str, int] = {}
    for col in UBUNTU_NATIVE_MODEL_INPUT_COLUMNS:
        missing_counts[col] = sum(1 for r in rows if (r.get("features") or {}).get(col) is None)
    return {
        "schema_version": UBUNTU_NATIVE_SCHEMA_VERSION,
        "total_rows": total,
        "predictable_rows": predictable,
        "distinct_hosts": hosts,
        "distinct_host_count": len(hosts),
        "labeled_rows": len(labeled),
        "positive_rows": positives,
        "negative_rows": negatives,
        "chronologically_sorted": is_sorted,
        "multi_host_qualified": len(hosts) >= 2,
        "missing_feature_counts": missing_counts,
        "supervised_ready": len(hosts) >= 2 and positives >= 5 and negatives >= 5,
    }


def train_ubuntu_xgboost(
    rows: Sequence[Dict[str, Any]],
    output_dir: Path,
    *,
    model_id: str = "ubuntu_xgb_v1",
    model_version: str = "1.0.0",
    n_estimators: int = 100,
    max_depth: int = 4,
    learning_rate: float = 0.05,
    random_state: int = 42,
    min_train_rows: int = 20,
    min_val_rows: int = 10,
) -> Dict[str, Any]:
    """
    W31-B: Chronological, imbalance-aware supervised XGBoost trainer for
    `ubuntu_native_features_v1`. Always emits `EXPERIMENTAL` / `shadow`-only
    manifests and fails closed when real labeled data is insufficient.
    """
    labeled = [r for r in rows if r.get("can_predict") is True and r.get("label") in (0, 1)]
    labeled.sort(key=lambda r: (float(r["observed_epoch"]), str(r["source_event_id"])))
    if len(labeled) < (min_train_rows + min_val_rows):
        raise UbuntuDatasetUnavailableError(
            f"Insufficient labeled Ubuntu observations ({len(labeled)}); "
            f"require at least {min_train_rows + min_val_rows}."
        )
    labels_all = [int(r["label"]) for r in labeled]
    if len(set(labels_all)) < 2:
        raise UbuntuDatasetUnavailableError("Ubuntu supervised training requires both positive (1) and negative (0) labels.")

    import xgboost as xgb  # local import to keep offline dep isolated

    split_idx = max(min_train_rows, int(len(labeled) * 0.7))
    if len(labeled) - split_idx < min_val_rows:
        split_idx = len(labeled) - min_val_rows
    train_rows = labeled[:split_idx]
    val_rows = labeled[split_idx:]
    X_train = _rows_to_matrix(train_rows)
    y_train = np.array([int(r["label"]) for r in train_rows], dtype=np.int32)
    X_val = _rows_to_matrix(val_rows)
    y_val = np.array([int(r["label"]) for r in val_rows], dtype=np.int32)

    pos_n = int(np.sum(y_train == 1))
    neg_n = int(np.sum(y_train == 0))
    if pos_n == 0 or neg_n == 0:
        raise UbuntuDatasetUnavailableError("Training split must contain both classes (no single-class XGBoost fit).")
    scale_pos_weight = float(neg_n) / float(pos_n)

    clf = xgb.XGBClassifier(
        n_estimators=int(n_estimators),
        max_depth=int(max_depth),
        learning_rate=float(learning_rate),
        scale_pos_weight=scale_pos_weight,
        random_state=int(random_state),
        eval_metric="logloss",
    )
    clf.fit(X_train, y_train)
    val_probs = clf.predict_proba(X_val)[:, 1]
    threshold = 0.5
    val_preds = (val_probs >= threshold).astype(np.int32)
    tp = int(np.sum((val_preds == 1) & (y_val == 1)))
    fp = int(np.sum((val_preds == 1) & (y_val == 0)))
    fn = int(np.sum((val_preds == 0) & (y_val == 1)))
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = out_dir / f"{model_id}.joblib"
    joblib.dump(clf, artifact_path)
    artifact_sha256 = _sha256_file(artifact_path)

    distinct_hosts = sorted({str(r.get("hostname") or "") for r in labeled if r.get("hostname")})
    qual_status = "EXPERIMENTAL_UNQUALIFIED" if len(distinct_hosts) < 2 else "CANDIDATE_PENDING_REVIEW"
    manifest: Dict[str, Any] = {
        "os": "ubuntu",
        "detection_domain": "ubuntu_native_supervised",
        "model_id": model_id,
        "model_type": "xgboost",
        "model_version": model_version,
        "feature_schema": UBUNTU_NATIVE_SCHEMA_VERSION,
        "feature_columns": list(UBUNTU_NATIVE_MODEL_INPUT_COLUMNS),
        "extractor_revision": DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
        "artifact_path": str(artifact_path.resolve()),
        "artifact_sha256": artifact_sha256,
        "lifecycle_state": "EXPERIMENTAL",
        "permitted_execution_mode": "shadow",
        "qualification_status": qual_status,
        "calibration": {
            "threshold": threshold,
            "comparison": ">=",
            "val_precision": round(precision, 4),
            "val_recall": round(recall, 4),
            "val_f1": round(f1, 4),
            "val_row_count": len(val_rows),
        },
        "training_provenance": {
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "train_row_count": len(train_rows),
            "val_row_count": len(val_rows),
            "scale_pos_weight": round(scale_pos_weight, 4),
            "distinct_hosts": distinct_hosts,
            "hyperparameters": {
                "n_estimators": int(n_estimators),
                "max_depth": int(max_depth),
                "learning_rate": float(learning_rate),
                "random_state": int(random_state),
            },
        },
    }
    manifest_path = out_dir / f"{model_id}_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"manifest": manifest, "manifest_path": str(manifest_path), "artifact_path": str(artifact_path)}
