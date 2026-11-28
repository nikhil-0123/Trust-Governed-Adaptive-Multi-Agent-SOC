"""
Frozen Experimental Protocol, Allowlist Enforcement, Locked Test Guard, and
Resource-Aware Parquet Loading for LANL Cyber1 Phase 3C (`lanl_auth_features_v1`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd

from .dataset_ops import (
    ACCEPTED_LANL_MANIFEST_SHA256,
    compute_file_sha256,
    verify_accepted_lanl_dataset,
)
from .schema import (
    LANL_AVAILABILITY_COLUMNS,
    LANL_CONTEXT_COLUMNS,
    LANL_FEATURE_COLUMNS,
    LANL_MODEL_INPUT_COLUMNS,
    LANL_PROVENANCE_COLUMNS,
    LANL_SCHEMA_VERSION,
)

# Forbidden metadata / identity / outcome columns that must NEVER be passed as model inputs
FORBIDDEN_PREDICTOR_COLUMNS: frozenset[str] = frozenset(
    LANL_PROVENANCE_COLUMNS
    + (
        "unavailable_reasons",
        "source_ip",
        "source_ip_pseudonym",
        "windows_event_id",
        "event_id",
        "username",
        "hostname",
    )
)

# Ordered rolling feature columns (excluding relative offset hour `lanl_rel_hour_mod24`)
LANL_ROLLING_BEHAVIOR_COLUMNS: Tuple[str, ...] = (
    "lanl_fail_count_1m",
    "lanl_fail_count_5m",
    "lanl_fail_count_15m",
    "lanl_auth_count_15m",
    "lanl_unique_dest_users_15m",
    "lanl_unique_dst_hosts_per_src_15m",
    "lanl_logon_type_entropy_15m",
)

LANL_ROLLING_AVAILABILITY_COLUMNS: Tuple[str, ...] = (
    "lanl_fail_1m_available",
    "lanl_fail_5m_available",
    "lanl_fail_15m_available",
    "lanl_auth_15m_available",
    "lanl_unique_dest_users_15m_available",
    "lanl_unique_dst_hosts_per_src_15m_available",
    "lanl_logon_type_entropy_15m_available",
)

LANL_CATEGORICAL_COLUMNS: Tuple[str, ...] = (
    "auth_type_cat",
    "logon_type_cat",
    "auth_orientation_cat",
)

ABLATION_MODE_SPEC: Dict[str, Tuple[str, ...]] = {
    "full": LANL_MODEL_INPUT_COLUMNS,
    "context_only": LANL_CONTEXT_COLUMNS,
    "rolling_only": LANL_ROLLING_BEHAVIOR_COLUMNS + LANL_ROLLING_AVAILABILITY_COLUMNS,
    "full_no_rel_hour": tuple(
        c for c in LANL_MODEL_INPUT_COLUMNS if c not in ("lanl_rel_hour_mod24", "lanl_rel_hour_available")
    ),
}

TRACKED_ML_SOURCE_FILES_FOR_FINGERPRINT: Tuple[str, ...] = (
    "ml/__init__.py",
    "ml/requirements.txt",
    "ml/DATASET_SELECTION.md",
    "ml/dataset_registry.json",
    "ml/lanl_benchmark/__init__.py",
    "ml/lanl_benchmark/BASELINE_METHODOLOGY.md",
    "ml/lanl_benchmark/schema.py",
    "ml/lanl_benchmark/parser.py",
    "ml/lanl_benchmark/labels.py",
    "ml/lanl_benchmark/features.py",
    "ml/lanl_benchmark/pipeline.py",
    "ml/lanl_benchmark/dataset_ops.py",
    "ml/lanl_benchmark/protocol.py",
    "ml/lanl_benchmark/metrics.py",
    "ml/lanl_benchmark/models.py",
    "ml/lanl_benchmark/experiment.py",
    "ml/lanl_benchmark/cli.py",
)

# Expanded v2 evaluation source inventory preserving v1 untouched while capturing
# previously omitted entrypoints, docs, spec, and tests.
EVALUATION_SOURCE_FILES_FOR_FINGERPRINT_V2: Tuple[str, ...] = TRACKED_ML_SOURCE_FILES_FOR_FINGERPRINT + (
    "AGENTS.md",
    "PLANS.md",
    "ml/README.md",
    "ml/RUNTIME_PARITY_SPEC.md",
    "ml/lanl_benchmark/__main__.py",
    "ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json",
    "ml/tests/__init__.py",
    "ml/tests/test_auth_dataset_pipeline.py",
    "ml/tests/test_lanl_benchmark_pipeline.py",
    "ml/tests/test_phase3b_collection_and_semantics.py",
    "ml/tests/test_phase3c_lanl_benchmark.py",
)

RANDOM_SEED = 42
PROTOCOL_VERSION = "1.0.0"


class PartitionAccessError(PermissionError):
    """Raised when locked held-out test data is accessed without explicit authorization."""


def get_ablation_predictors(ablation_mode: str) -> Tuple[str, ...]:
    if ablation_mode not in ABLATION_MODE_SPEC:
        raise ValueError(
            f"Unknown ablation_mode {ablation_mode!r}. Expected one of {sorted(ABLATION_MODE_SPEC.keys())}"
        )
    cols = ABLATION_MODE_SPEC[ablation_mode]
    validate_predictor_allowlist(cols, expected_order=cols)
    return cols


def validate_predictor_allowlist(
    predictor_columns: Sequence[str],
    expected_order: Optional[Sequence[str]] = None,
) -> None:
    """
    Strictly enforces that model predictors contain zero forbidden identity/outcome/provenance
    fields, zero duplicates, belong solely to `LANL_MODEL_INPUT_COLUMNS`, and preserve order.
    """
    cols = list(predictor_columns)
    if not cols:
        raise ValueError("predictor_columns must not be empty")
    if len(set(cols)) != len(cols):
        raise ValueError(f"Duplicate predictor column detected in {cols}")
    forbidden = [c for c in cols if c in FORBIDDEN_PREDICTOR_COLUMNS]
    if forbidden:
        raise ValueError(f"Forbidden identity/label/provenance columns in predictors: {forbidden}")
    unknown = [c for c in cols if c not in LANL_MODEL_INPUT_COLUMNS]
    if unknown:
        raise ValueError(f"Predictor columns outside LANL_MODEL_INPUT_COLUMNS allowlist: {unknown}")
    if expected_order is not None and tuple(cols) != tuple(expected_order):
        raise ValueError(
            f"Predictor ordering mismatch: expected {tuple(expected_order)}, got {tuple(cols)}"
        )


def measure_process_memory_mb() -> Dict[str, float]:
    """Returns current and peak process working-set RSS in MiB where supported."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return {
                    "working_set_mb": round(pmc.WorkingSetSize / (1024 * 1024), 2),
                    "peak_working_set_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 2),
                }
        except Exception:
            pass
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        return {
            "working_set_mb": round(usage.ru_maxrss / 1024.0, 2),
            "peak_working_set_mb": round(usage.ru_maxrss / 1024.0, 2),
        }
    except Exception:
        return {"working_set_mb": -1.0, "peak_working_set_mb": -1.0}


def get_system_resources() -> Dict[str, Any]:
    cpu_count = os.cpu_count() or 1
    bounded_jobs = max(1, min(6, max(1, cpu_count // 2)))
    total_ram_gb = -1.0
    avail_ram_gb = -1.0
    if sys.platform == "win32":
        try:
            import ctypes

            class MEMSTAT(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_uint32),
                    ("dwMemoryLoad", ctypes.c_uint32),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            m = MEMSTAT()
            m.dwLength = ctypes.sizeof(m)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                total_ram_gb = round(m.ullTotalPhys / (1024**3), 2)
                avail_ram_gb = round(m.ullAvailPhys / (1024**3), 2)
        except Exception:
            pass
    return {
        "cpu_count": cpu_count,
        "bounded_n_jobs": bounded_jobs,
        "total_ram_gb": total_ram_gb,
        "avail_ram_gb": avail_ram_gb,
    }


def collect_software_versions() -> Dict[str, str]:
    import joblib
    import pyarrow as pa
    import scipy
    import sklearn
    import xgboost as xgb

    return {
        "python": sys.version.split()[0],
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "scikit_learn": sklearn.__version__,
        "xgboost": xgb.__version__,
        "pyarrow": pa.__version__,
        "scipy": scipy.__version__,
        "joblib": joblib.__version__,
    }


def compute_source_tree_fingerprint(
    repo_root: Path,
    file_list: Sequence[str] = TRACKED_ML_SOURCE_FILES_FOR_FINGERPRINT,
    fingerprint_version: str = "v1",
) -> Dict[str, Any]:
    git_head = "UNKNOWN"
    try:
        git_head = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(repo_root), text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        pass

    file_hashes: Dict[str, str] = {}
    agg = hashlib.sha256()
    for rel in file_list:
        fp = repo_root / rel
        if fp.exists():
            digest = compute_file_sha256(fp)
            file_hashes[rel] = digest
            agg.update(f"{rel}:{digest}\n".encode("utf-8"))
        else:
            file_hashes[rel] = "MISSING"
            agg.update(f"{rel}:MISSING\n".encode("utf-8"))

    return {
        "fingerprint_version": fingerprint_version,
        "git_head": git_head,
        "source_tree_sha256": agg.hexdigest(),
        "files_hashed": len(file_hashes),
        "file_sha256s": file_hashes,
    }


def compute_evaluation_source_fingerprint_v2(repo_root: Path) -> Dict[str, Any]:
    """
    Expanded evaluation-code fingerprint (`v2`) extending original 17-file `v1` to cover
    `__main__.py`, docs, tracked evaluation spec, and regression tests without altering v1.
    """
    return compute_source_tree_fingerprint(
        repo_root=repo_root,
        file_list=EVALUATION_SOURCE_FILES_FOR_FINGERPRINT_V2,
        fingerprint_version="v2_evaluation_extended",
    )


def estimate_partition_memory_mb(num_rows: int, predictor_columns: Sequence[str]) -> Dict[str, float]:
    """
    Conservative memory estimate prior to loading large Parquet matrices into RAM.
    Counts float32 numeric features, uint8 binary indicators, dictionary/categorical indices,
    and CSR sparse design buffer overhead.
    """
    n_num = sum(1 for c in predictor_columns if c in LANL_FEATURE_COLUMNS)
    n_bin = sum(1 for c in predictor_columns if c in LANL_AVAILABILITY_COLUMNS or c in ("is_auth_failure", "is_cross_host"))
    n_cat = sum(1 for c in predictor_columns if c in LANL_CATEGORICAL_COLUMNS)
    # float32 numeric + uint8 flags + int16/categorical indices
    raw_df_bytes = num_rows * (n_num * 4 + n_bin * 1 + n_cat * 4)
    # Sparse CSR linear design buffer: ~(n_num + n_bin + n_cat) nonzeros * 8B + row ptrs
    sparse_csr_bytes = num_rows * ((n_num + n_bin + n_cat) * 8 + 8)
    # Tight 4-byte labels/masks/audit slice
    aux_bytes = num_rows * 16
    return {
        "estimated_dataframe_mb": round(raw_df_bytes / (1024 * 1024), 2),
        "estimated_sparse_csr_mb": round(sparse_csr_bytes / (1024 * 1024), 2),
        "estimated_total_working_mb": round((raw_df_bytes + sparse_csr_bytes + aux_bytes) / (1024 * 1024), 2),
    }


@dataclass(frozen=True)
class LoadedLanlPartition:
    """
    Memory-efficient loaded partition strictly separating predictors `X_df`
    from labels `y`, ambiguity mask `is_ambiguous`, and evaluation-only audit fields.
    """

    split_role: str
    partition_name: str
    label_policy: str  # "strict" or "inclusive"
    ablation_mode: str
    predictor_columns: Tuple[str, ...]
    X_df: pd.DataFrame
    y: np.ndarray
    is_ambiguous: np.ndarray
    source_computers: Optional[np.ndarray]
    time_rel: Optional[np.ndarray]
    ntlm_network_logon_mask: Optional[np.ndarray]
    memory_estimate_mb: Dict[str, float]
    load_seconds: float
    total_exported_rows: int
    retained_rows: int
    ambiguous_excluded_rows: int
    positive_rows: int
    negative_unannotated_rows: int


def load_lanl_partition(
    processed_dir: Path,
    verified_dataset: Dict[str, Any],
    split_role: str,
    ablation_mode: str = "full",
    exclude_ambiguous: bool = True,
    allow_locked_test: bool = False,
    include_audit_columns: bool = True,
    max_ram_fraction: float = 0.70,
) -> LoadedLanlPartition:
    """
    Loads one verified LANL Parquet partition using ONLY the ordered schema allowlist.
    Refuses locked `test` access unless explicitly authorized (`allow_locked_test=True`).
    Estimates RAM before materializing matrices and preserves genuine `NaN` missingness.
    """
    import time
    import pyarrow.parquet as pq

    if split_role == "test" and not allow_locked_test:
        raise PartitionAccessError(
            "Access to locked held-out 'test' partition is blocked during development/validation. "
            "Pass allow_locked_test=True only under explicit owner test authorization."
        )

    part_meta = next((p for p in verified_dataset["partitions"] if p["split_role"] == split_role), None)
    if part_meta is None:
        raise ValueError(f"Partition with split_role={split_role!r} not found in verified dataset")

    predictor_cols = get_ablation_predictors(ablation_mode)
    validate_predictor_allowlist(predictor_cols, expected_order=ABLATION_MODE_SPEC[ablation_mode])

    pq_path = processed_dir / part_meta["file"]
    num_rows = int(part_meta["inclusive_rows"])
    mem_est = estimate_partition_memory_mb(num_rows, predictor_cols)
    sys_res = get_system_resources()
    avail_mb = sys_res["avail_ram_gb"] * 1024.0 if sys_res["avail_ram_gb"] > 0 else float("inf")
    if avail_mb != float("inf") and mem_est["estimated_total_working_mb"] > max_ram_fraction * avail_mb:
        raise MemoryError(
            f"Estimated working memory ({mem_est['estimated_total_working_mb']} MB) exceeds "
            f"{int(max_ram_fraction * 100)}% of available RAM ({avail_mb:.1f} MB) for {split_role}"
        )

    read_cols = list(predictor_cols) + ["label", "is_ambiguous_match"]
    audit_extra: List[str] = []
    if include_audit_columns:
        for col in ("source_computer", "time_rel", "auth_type_cat", "logon_type_cat", "auth_orientation_cat"):
            if col not in read_cols:
                audit_extra.append(col)
    read_cols.extend(audit_extra)

    t0 = time.perf_counter()
    tbl = pq.read_table(pq_path, columns=read_cols)

    ambig_full = tbl["is_ambiguous_match"].to_numpy(zero_copy_only=False).astype(bool)
    if exclude_ambiguous and np.any(ambig_full):
        keep_mask = ~ambig_full
        tbl = tbl.filter(keep_mask)
        ambig_arr = np.zeros(tbl.num_rows, dtype=bool)
        excluded_ambig = int(np.sum(ambig_full))
    else:
        ambig_arr = ambig_full
        excluded_ambig = 0

    y_arr = tbl["label"].to_numpy(zero_copy_only=False).astype(np.int32)

    # Extract audit-only metadata BEFORE constructing X_df so predictors stay isolated
    src_arr = tbl["source_computer"].to_numpy(zero_copy_only=False) if include_audit_columns else None
    t_rel_arr = tbl["time_rel"].to_numpy(zero_copy_only=False).astype(np.int64) if include_audit_columns else None
    ntlm_slice_mask = None
    if include_audit_columns:
        at_np = np.asarray(tbl["auth_type_cat"].to_pylist(), dtype=object)
        lt_np = np.asarray(tbl["logon_type_cat"].to_pylist(), dtype=object)
        ao_np = np.asarray(tbl["auth_orientation_cat"].to_pylist(), dtype=object)
        ntlm_slice_mask = (at_np == "NTLM") & (lt_np == "Network") & (ao_np == "LogOn")

    # Build memory-efficient predictor DataFrame strictly in ordered predictor_cols
    data_cols: Dict[str, Any] = {}
    for col in predictor_cols:
        arr = tbl[col].to_numpy(zero_copy_only=False)
        if col in LANL_CATEGORICAL_COLUMNS:
            data_cols[col] = pd.Series(arr, dtype="string")
        elif col in LANL_FEATURE_COLUMNS:
            # Float32 preserves NaN values natively without dense 64-bit expansion
            data_cols[col] = arr.astype(np.float32, copy=False)
        else:
            # Availability indicators & binary flags as compact float32 (exact {0.0, 1.0})
            data_cols[col] = arr.astype(np.float32, copy=False)

    X_df = pd.DataFrame(data_cols, columns=list(predictor_cols))
    del tbl

    dt = time.perf_counter() - t0
    pos_cnt = int(np.sum(y_arr == 1))
    neg_cnt = int(np.sum(y_arr == 0))
    return LoadedLanlPartition(
        split_role=split_role,
        partition_name=part_meta["name"],
        label_policy="strict" if exclude_ambiguous else "inclusive",
        ablation_mode=ablation_mode,
        predictor_columns=predictor_cols,
        X_df=X_df,
        y=y_arr,
        is_ambiguous=ambig_arr,
        source_computers=src_arr,
        time_rel=t_rel_arr,
        ntlm_network_logon_mask=ntlm_slice_mask,
        memory_estimate_mb=mem_est,
        load_seconds=round(dt, 3),
        total_exported_rows=num_rows,
        retained_rows=int(len(y_arr)),
        ambiguous_excluded_rows=excluded_ambig,
        positive_rows=pos_cnt,
        negative_unannotated_rows=neg_cnt,
    )


def build_frozen_protocol(
    processed_dir: Path,
    repo_root: Path,
    protocol_out_path: Optional[Path] = None,
    expected_manifest_sha256: Optional[str] = ACCEPTED_LANL_MANIFEST_SHA256,
    created_at_utc_override: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validates accepted dataset hashes, freezes feature allowlists, strict/inclusive policies,
    candidate model configurations, evaluation metrics, alert budgets, and test access locks.
    Writes protocol JSON + SHA-256 sidecar when `protocol_out_path` is provided.
    """
    verified = verify_accepted_lanl_dataset(
        processed_dir=processed_dir,
        expected_manifest_sha256=expected_manifest_sha256,
        check_parquet_hashes=True,
        check_parquet_schemas=True,
    )
    sys_res = get_system_resources()
    sw = collect_software_versions()
    src_fp = compute_source_tree_fingerprint(repo_root)

    spec: Dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "schema_version": LANL_SCHEMA_VERSION,
        "created_at_utc": created_at_utc_override or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "random_seed": RANDOM_SEED,
        "research_only": True,
        "native_windows_deployment_allowed": False,
        "source_provenance": src_fp,
        "software_versions": sw,
        "workstation_resources": sys_res,
        "verified_dataset": verified,
        "feature_allowlists": {k: list(v) for k, v in ABLATION_MODE_SPEC.items()},
        "forbidden_predictor_columns": sorted(FORBIDDEN_PREDICTOR_COLUMNS),
        "label_policies": {
            "primary_strict": {
                "positive_definition": "EXACT_UNIQUE_MATCH against LANL redteam.txt.gz (label=1, is_ambiguous_match=False)",
                "negative_definition": "UNMATCHED_NON_REDTEAM unannotated enterprise background (NOT independently proven benign)",
                "ambiguous_rows": "excluded_from_supervised_fitting_and_scoring_retained_in_causal_history",
            },
            "sensitivity_inclusive": {
                "positive_definition": "All redteam annotation matches (label=1, including is_ambiguous_match=True)",
                "negative_definition": "UNMATCHED_NON_REDTEAM unannotated enterprise background",
                "ambiguous_rows": "retained_for_sensitivity_reporting",
            },
        },
        "candidate_models": {
            "tier1_deterministic": {
                "name": "lanl_count_threshold_v1",
                "note": "NOT identical to native Windows BruteForceRule; aggregates on LANL computer/pair streams.",
                "candidates": [
                    "C1_fail_15m_threshold",
                    "C2_cross_host_auth_15m_and_dst_hosts",
                    "C3_composite_causal_count_intensity",
                ],
            },
            "tier2_logistic_regression": {
                "name": "logreg_lanl_v1",
                "preprocessing": "median_imputation + standard_scaler (numeric) + train_only OneHotEncoder(handle_unknown=ignore) sparse CSR",
                "candidates": [
                    {"C": 0.1, "class_weight": None, "max_iter": 300},
                    {"C": 1.0, "class_weight": None, "max_iter": 300},
                    {"C": 0.1, "class_weight": "balanced", "max_iter": 300},
                    {"C": 1.0, "class_weight": {0: 1.0, 1: 100.0}, "max_iter": 300},
                ],
            },
            "tier3_xgboost": {
                "name": "xgb_lanl_v1",
                "base_params": {
                    "objective": "binary:logistic",
                    "tree_method": "hist",
                    "device": "cpu",
                    "max_depth": 3,
                    "learning_rate": 0.05,
                    "n_estimators": 300,
                    "min_child_weight": 5,
                    "subsample": 0.8,
                    "colsample_bytree": 0.8,
                    "reg_lambda": 5.0,
                    "early_stopping_rounds": 30,
                    "eval_metric": "aucpr",
                    "enable_categorical": True,
                    "random_state": RANDOM_SEED,
                    "n_jobs": sys_res["bounded_n_jobs"],
                },
                "candidates": [
                    {"id": "X1_unweighted_d3", "scale_pos_weight": 1.0, "max_depth": 3, "min_child_weight": 5, "reg_lambda": 5.0},
                    {"id": "X2_weighted_50_d3", "scale_pos_weight": 50.0, "max_depth": 3, "min_child_weight": 5, "reg_lambda": 5.0},
                    {"id": "X3_weighted_sqrt_d3", "scale_pos_weight": 137.3, "max_depth": 3, "min_child_weight": 5, "reg_lambda": 5.0},
                    {"id": "X4_unweighted_d4_reg10", "scale_pos_weight": 1.0, "max_depth": 4, "min_child_weight": 10, "reg_lambda": 10.0},
                ],
                "calibration_policy": "NONE_DEFERRED",
            },
            "tier4_hybrid": {
                "name": "hybrid_rule_plus_xgb_lanl_v1",
                "semantics": "Single per-observation rank/score blend and deduplicated OR-union at matched validation alert budgets (each row counted at most once; NOT TGAM-SOC trust governance).",
            },
        },
        "selection_criteria": {
            "primary_metric": "sklearn_average_precision_val_strict",
            "secondary_metrics": ["recall_at_matched_alert_budgets", "alerts_per_million", "ntlm_network_logon_slice_ap"],
            "matched_alert_budgets": {
                "alerts_per_hour": [10, 50, 100],
                "alerts_per_million": [100, 500, 1000, 5000],
            },
        },
        "ablations": ["full", "context_only", "rolling_only", "full_no_rel_hour", "strict_vs_inclusive_labels"],
        "final_test_access_policy": {
            "locked_during_phase_3c_development": True,
            "requires_explicit_owner_authorization": True,
            "strict_test_positive_count": 6,
            "strict_test_source_hosts": ["C19932"],
            "test_tuning_prohibited": True,
        },
    }

    if protocol_out_path is not None:
        protocol_out_path.parent.mkdir(parents=True, exist_ok=True)
        raw_text = json.dumps(spec, indent=2, sort_keys=True) + "\n"
        protocol_out_path.write_text(raw_text, encoding="utf-8", newline="\n")
        proto_sha = compute_file_sha256(protocol_out_path)
        sha_path = protocol_out_path.with_suffix(protocol_out_path.suffix + ".sha256")
        sha_path.write_text(f"{proto_sha}  {protocol_out_path.name}\n", encoding="utf-8", newline="\n")
        spec["protocol_file_path"] = str(protocol_out_path)
        spec["protocol_file_sha256"] = proto_sha
    return spec


def verify_frozen_protocol(protocol_path: Path) -> Dict[str, Any]:
    if not protocol_path.exists():
        raise FileNotFoundError(f"Protocol specification not found: {protocol_path}")
    sha_path = protocol_path.with_suffix(protocol_path.suffix + ".sha256")
    actual_sha = compute_file_sha256(protocol_path)
    if sha_path.exists():
        recorded = sha_path.read_text(encoding="utf-8").strip().split()[0]
        if recorded != actual_sha:
            raise ValueError(f"Protocol SHA-256 mismatch: expected {recorded}, got {actual_sha}")

    spec = json.loads(protocol_path.read_text(encoding="utf-8"))
    if spec.get("schema_version") != LANL_SCHEMA_VERSION:
        raise ValueError("Protocol schema_version mismatch")
    for mode, expected_cols in ABLATION_MODE_SPEC.items():
        recorded_cols = tuple(spec.get("feature_allowlists", {}).get(mode, ()))
        if recorded_cols != expected_cols:
            raise ValueError(f"Protocol feature_allowlists mismatch for ablation '{mode}'")
    return {"status": "VALID", "protocol_sha256": actual_sha, "spec": spec}
