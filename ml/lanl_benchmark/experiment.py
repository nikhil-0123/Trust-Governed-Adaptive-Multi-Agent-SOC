"""
End-to-End Phase 3C Experiment Orchestration, Mandatory Ablations, Validation
Evaluation, Report Generation, and Locked Test Gate (`lanl_auth_features_v1`).
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
import gc
import hashlib
import json
import math
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Sequence
import uuid

import numpy as np

from .dataset_ops import ACCEPTED_LANL_MANIFEST_SHA256, compute_file_sha256
from .metrics import (
    compute_comprehensive_metrics,
    confusion_at_threshold,
    evaluate_host_recall_breakdown,
    measure_batch_scoring_latency,
)
from .models import (
    ArtifactVerificationError,
    DEFAULT_DETERMINISTIC_CANDIDATES,
    LanlPreprocessor,
    evaluate_deterministic_candidates,
    evaluate_hybrid_combinations,
    load_and_verify_artifact_bundle,
    predict_with_loaded_artifact,
    save_research_artifact_bundle,
    train_logreg_candidates,
    train_xgb_candidates,
)
from .protocol import (
    ABLATION_MODE_SPEC,
    PartitionAccessError,
    build_frozen_protocol,
    compute_evaluation_source_fingerprint_v2,
    compute_source_tree_fingerprint,
    load_lanl_partition,
    measure_process_memory_mb,
    verify_frozen_protocol,
)
from .schema import LANL_SCHEMA_VERSION

DEFAULT_EVALUATION_SPEC_PATH = Path(__file__).with_name("phase3c_evaluation_spec_v1.0.0.json")


class LockedTestExecutionError(RuntimeError):
    """Raised when locked held-out test single-shot reservation or immutability invariants fail."""


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_path, path)


def _atomic_write_json_with_sha256(path: Path, payload: Any) -> str:
    raw = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    _atomic_write_text(path, raw)
    sha = compute_file_sha256(path)
    sha_path = path.with_suffix(path.suffix + ".sha256")
    _atomic_write_text(sha_path, f"{sha}  {path.name}\n")
    return sha


def run_phase3c_training_and_validation(
    processed_dir: Path,
    artifacts_dir: Path,
    repo_root: Path,
    expected_manifest_sha256: Optional[str] = ACCEPTED_LANL_MANIFEST_SHA256,
    logreg_configs: Optional[Sequence[Dict[str, Any]]] = None,
    xgb_candidates: Optional[Sequence[Dict[str, Any]]] = None,
    xgb_base_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Executes the full Phase 3C training and validation protocol strictly on train + val:
      - Verifies dataset & writes frozen protocol spec + SHA-256
      - Evaluates Tier 1 deterministic count baseline (`lanl_count_threshold_v1`)
      - Trains & validates Tier 2 logistic regression (`logreg_lanl_v1`)
      - Trains & validates Tier 3 conservative XGBoost (`xgb_lanl_v1`)
      - Evaluates Tier 4 hybrid rule + XGBoost combination (`hybrid_rule_plus_xgb_lanl_v1`)
      - Executes mandatory ablations A–E (full, context_only, rolling_only, full_no_rel_hour, strict vs inclusive)
      - Serializes research-only artifacts outside Git & locks held-out test command metadata
    """
    t_suite0 = time.perf_counter()
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    protocol_path = artifacts_dir / "experiment_protocol_v1.0.0.json"
    protocol = build_frozen_protocol(
        processed_dir=processed_dir,
        repo_root=repo_root,
        protocol_out_path=protocol_path,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    verified = protocol["verified_dataset"]
    source_prov = protocol["source_provenance"]

    # Load strict primary train and val partitions ONLY (test locked)
    train_strict = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="train",
        ablation_mode="full",
        exclude_ambiguous=True,
        allow_locked_test=False,
    )
    val_strict = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="val",
        ablation_mode="full",
        exclude_ambiguous=True,
        allow_locked_test=False,
    )

    sample_n = min(1024, len(val_strict.X_df))
    consistency_sample = val_strict.X_df.iloc[:sample_n].copy()

    # Tier 1: Deterministic Count Baseline
    print("[phase3c] Running Tier 1 deterministic baseline candidates...", flush=True)
    tier1 = evaluate_deterministic_candidates(train_strict, val_strict, DEFAULT_DETERMINISTIC_CANDIDATES)
    best_rule_obj = tier1["best_rule_obj"]
    best_rule_entry = next(c for c in tier1["candidates"] if c["rule_id"] == tier1["best_candidate_id"])

    # Fit canonical train-only preprocessor on strict full predictors
    print("[phase3c] Fitting train-only preprocessor and Tier 2 logistic regression candidates...", flush=True)
    preproc_full = LanlPreprocessor(ABLATION_MODE_SPEC["full"], ablation_mode="full").fit(train_strict.X_df)

    # Tier 2: Logistic Regression
    lr_cfgs = logreg_configs or protocol["candidate_models"]["tier2_logistic_regression"]["candidates"]
    tier2 = train_logreg_candidates(train_strict, val_strict, preproc_full, lr_cfgs)
    best_lr_model = tier2["best_model"]
    best_lr_summary = tier2["best_summary"]

    # Tier 3: Conservative XGBoost
    print("[phase3c] Training Tier 3 conservative XGBoost candidates...", flush=True)
    xgb_base = dict(protocol["candidate_models"]["tier3_xgboost"]["base_params"])
    if xgb_base_override:
        xgb_base.update(xgb_base_override)
    xgb_cands = xgb_candidates or protocol["candidate_models"]["tier3_xgboost"]["candidates"]
    tier3 = train_xgb_candidates(train_strict, val_strict, preproc_full, xgb_base, xgb_cands)
    best_xgb_model = tier3["best_model"]
    best_xgb_summary = tier3["best_summary"]
    best_xgb_val_scores = tier3["best_val_scores"]

    # Tier 4: Hybrid Rule + XGBoost
    print("[phase3c] Evaluating Tier 4 hybrid rule + XGBoost combinations...", flush=True)
    tier4 = evaluate_hybrid_combinations(val_strict, best_rule_obj, best_xgb_val_scores, interval_hours=5.0)
    best_alpha = tier4["combination_spec"]["alpha_rule_weight"]

    # Strict vs Ambiguous-Inclusive Sensitivity (Ablation E)
    print("[phase3c] Running Ablation E strict vs inclusive label sensitivity...", flush=True)
    # Note: score both with the fixed strict-trained XGBoost & LogReg models on inclusive validation,
    # and explicitly record whether training data changed (train_day8 has 0 ambiguous rows, so re-fit weights are invariant).
    val_inclusive = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="val",
        ablation_mode="full",
        exclude_ambiguous=False,
        allow_locked_test=False,
    )
    train_inclusive = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="train",
        ablation_mode="full",
        exclude_ambiguous=False,
        allow_locked_test=False,
    )
    lr_inc_scores = best_lr_model.predict_proba(preproc_full.transform_linear_sparse(val_inclusive.X_df))[:, 1]
    xgb_inc_scores = best_xgb_model.predict_proba(preproc_full.transform_xgb_frame(val_inclusive.X_df))[:, 1]
    rule_inc_scores = best_rule_obj.score_continuous(val_inclusive.X_df)
    ablation_e = {
        "train_ambiguous_rows": int(train_inclusive.retained_rows - train_strict.retained_rows),
        "val_ambiguous_rows_added": int(val_inclusive.retained_rows - val_strict.retained_rows),
        "weights_invariant_note": (
            "Train partition has 0 ambiguous rows, so strict and inclusive fitting sets are identical; "
            "predictions below use fixed strict-fitted models over the inclusive validation set (53 positives)."
        ),
        "deterministic_rule_inclusive_val": compute_comprehensive_metrics(
            val_inclusive.y,
            rule_inc_scores,
            split_role="val_inclusive",
            ntlm_network_logon_mask=val_inclusive.ntlm_network_logon_mask,
            source_computers=val_inclusive.source_computers,
        ),
        "logreg_inclusive_val": compute_comprehensive_metrics(
            val_inclusive.y,
            lr_inc_scores,
            split_role="val_inclusive",
            ntlm_network_logon_mask=val_inclusive.ntlm_network_logon_mask,
            source_computers=val_inclusive.source_computers,
        ),
        "xgb_inclusive_val": compute_comprehensive_metrics(
            val_inclusive.y,
            xgb_inc_scores,
            split_role="val_inclusive",
            ntlm_network_logon_mask=val_inclusive.ntlm_network_logon_mask,
            source_computers=val_inclusive.source_computers,
        ),
    }
    del val_inclusive, train_inclusive
    gc.collect()

    # Save verified research-only artifact bundles BEFORE releasing strict partitions
    saved_bundles: Dict[str, Any] = {}
    saved_bundles["lanl_count_threshold_v1"] = save_research_artifact_bundle(
        bundle_dir=artifacts_dir / "bundles" / "lanl_count_threshold_v1",
        model_name="lanl_count_threshold_v1",
        model_type="rule",
        model_obj=best_rule_obj,
        preproc=None,
        ablation_mode="full",
        label_policy="primary_strict",
        hyperparameters={"rule_id": best_rule_entry["rule_id"], "trigger_description": best_rule_entry["trigger_description"]},
        training_duration_seconds=best_rule_entry["eval_seconds"],
        peak_memory_mb=measure_process_memory_mb()["peak_working_set_mb"],
        validation_summary=best_rule_entry["continuous_ranking_eval"],
        verified_dataset=verified,
        source_provenance=source_prov,
        consistency_sample_X=consistency_sample,
    )
    saved_bundles["logreg_lanl_v1"] = save_research_artifact_bundle(
        bundle_dir=artifacts_dir / "bundles" / "logreg_lanl_v1",
        model_name="logreg_lanl_v1",
        model_type="logreg",
        model_obj=best_lr_model,
        preproc=preproc_full,
        ablation_mode="full",
        label_policy="primary_strict",
        hyperparameters=best_lr_summary["config"],
        training_duration_seconds=best_lr_summary["training_duration_seconds"],
        peak_memory_mb=best_lr_summary["memory_after_fit_mb"]["peak_working_set_mb"],
        validation_summary=best_lr_summary["validation_metrics"],
        verified_dataset=verified,
        source_provenance=source_prov,
        consistency_sample_X=consistency_sample,
    )
    saved_bundles["xgb_lanl_v1"] = save_research_artifact_bundle(
        bundle_dir=artifacts_dir / "bundles" / "xgb_lanl_v1",
        model_name="xgb_lanl_v1",
        model_type="xgboost",
        model_obj=best_xgb_model,
        preproc=preproc_full,
        ablation_mode="full",
        label_policy="primary_strict",
        hyperparameters=best_xgb_summary["hyperparameters"],
        training_duration_seconds=best_xgb_summary["training_duration_seconds"],
        peak_memory_mb=best_xgb_summary["memory_after_fit_mb"]["peak_working_set_mb"],
        validation_summary=best_xgb_summary["validation_metrics"],
        verified_dataset=verified,
        source_provenance=source_prov,
        consistency_sample_X=consistency_sample,
    )
    saved_bundles["hybrid_rule_plus_xgb_lanl_v1"] = save_research_artifact_bundle(
        bundle_dir=artifacts_dir / "bundles" / "hybrid_rule_plus_xgb_lanl_v1",
        model_name="hybrid_rule_plus_xgb_lanl_v1",
        model_type="hybrid",
        model_obj=(best_xgb_model, preproc_full, best_rule_obj, best_alpha),
        preproc=preproc_full,
        ablation_mode="full",
        label_policy="primary_strict",
        hyperparameters={"alpha_rule_weight": best_alpha, "rule_id": best_rule_entry["rule_id"], "xgb_candidate": best_xgb_summary["candidate_id"]},
        training_duration_seconds=best_xgb_summary["training_duration_seconds"],
        peak_memory_mb=measure_process_memory_mb()["peak_working_set_mb"],
        validation_summary=tier4["best_blend_metrics"],
        verified_dataset=verified,
        source_provenance=source_prov,
        consistency_sample_X=consistency_sample,
    )

    # Free strict full data before feature ablation B, C, D runs
    del train_strict, val_strict, best_lr_model, best_xgb_model, best_xgb_val_scores, preproc_full
    gc.collect()

    # Mandatory Feature-Set Ablations B (context_only), C (rolling_only), D (full_no_rel_hour)
    # Using the selected LogReg config and selected XGBoost config under identical strict split
    best_lr_raw_cfg = next(
        cfg for idx, cfg in enumerate(lr_cfgs)
        if (cfg.get("id") or f"LR_{idx + 1}_C{cfg['C']}_cw_{cfg['class_weight']}") == best_lr_summary["candidate_id"]
    )
    best_xgb_raw_cand = next(c for c in xgb_cands if c["id"] == best_xgb_summary["candidate_id"])

    ablation_runs: Dict[str, Any] = {
        "A_full": {
            "ablation_mode": "full",
            "predictors": list(ABLATION_MODE_SPEC["full"]),
            "logreg": best_lr_summary,
            "xgb": best_xgb_summary,
        }
    }
    for key, mode in (("B_context_only", "context_only"), ("C_rolling_only", "rolling_only"), ("D_full_no_rel_hour", "full_no_rel_hour")):
        print(f"[phase3c] Running ablation {key} ({mode})...", flush=True)
        tr_ab = load_lanl_partition(processed_dir, verified, "train", ablation_mode=mode, exclude_ambiguous=True, allow_locked_test=False)
        va_ab = load_lanl_partition(processed_dir, verified, "val", ablation_mode=mode, exclude_ambiguous=True, allow_locked_test=False)
        pp_ab = LanlPreprocessor(ABLATION_MODE_SPEC[mode], ablation_mode=mode).fit(tr_ab.X_df)
        lr_ab = train_logreg_candidates(tr_ab, va_ab, pp_ab, [best_lr_raw_cfg])
        xgb_ab = train_xgb_candidates(tr_ab, va_ab, pp_ab, xgb_base, [best_xgb_raw_cand])
        ablation_runs[key] = {
            "ablation_mode": mode,
            "predictors": list(ABLATION_MODE_SPEC[mode]),
            "logreg": lr_ab["best_summary"],
            "xgb": xgb_ab["best_summary"],
        }
        del tr_ab, va_ab, pp_ab, lr_ab, xgb_ab
        gc.collect()

    # Strip non-serializable live model objects from tier summaries
    tier1_clean = {"best_candidate_id": tier1["best_candidate_id"], "candidates": tier1["candidates"]}
    tier2_clean = {"best_candidate_id": tier2["best_candidate_id"], "candidates": tier2["candidates"]}
    tier3_clean = {"best_candidate_id": tier3["best_candidate_id"], "candidates": tier3["candidates"]}
    tier4_clean = {
        "combination_spec": tier4["combination_spec"],
        "blend_candidates": tier4["blend_candidates"],
        "or_union_deduplicated_budgets": tier4["or_union_deduplicated_budgets"],
        "best_blend_metrics": tier4["best_blend_metrics"],
    }

    locked_test_manifest = {
        "locked_test_authorized": False,
        "target_partition": "test_day29_h708_710",
        "strict_test_positives": 6,
        "strict_test_source_hosts": ["C19932"],
        "frozen_operating_thresholds": {
            "lanl_count_threshold_v1": best_rule_entry["continuous_ranking_eval"]["f1_optimal_val_operating_point"]["threshold"],
            "lanl_count_threshold_v1_original_binary": best_rule_entry["train_p99_cap"],
            "logreg_lanl_v1": best_lr_summary["validation_metrics"]["f1_optimal_val_operating_point"]["threshold"],
            "xgb_lanl_v1": best_xgb_summary["validation_metrics"]["f1_optimal_val_operating_point"]["threshold"],
            "hybrid_rule_plus_xgb_lanl_v1": tier4_clean["best_blend_metrics"]["f1_optimal_val_operating_point"]["threshold"],
        },
        "intended_cli_command": (
            f"python -m ml.lanl_benchmark evaluate-test --processed-dir {processed_dir} "
            f"--protocol {protocol_path} --artifacts-dir {artifacts_dir} "
            f"--evaluation-spec {DEFAULT_EVALUATION_SPEC_PATH} "
            f"--output {artifacts_dir / 'locked_test_evaluation_v1.0.0.json'} --authorize-locked-test"
        ),
        "note": "Owner authorization required before executing one-time exploratory held-out test pass.",
    }
    lock_path = artifacts_dir / "locked_test_evaluation_manifest.json"
    lock_path.write_text(json.dumps(locked_test_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    results = {
        "phase": "3C",
        "schema_version": LANL_SCHEMA_VERSION,
        "completed_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "total_wall_seconds": round(time.perf_counter() - t_suite0, 2),
        "peak_memory_mb": measure_process_memory_mb(),
        "protocol_file": str(protocol_path),
        "protocol_sha256": protocol.get("protocol_file_sha256"),
        "tier1_deterministic": tier1_clean,
        "tier2_logistic_regression": tier2_clean,
        "tier3_xgboost": tier3_clean,
        "tier4_hybrid": tier4_clean,
        "ablations": ablation_runs,
        "ablation_E_strict_vs_inclusive": ablation_e,
        "saved_artifact_bundles": saved_bundles,
        "locked_test_gate": locked_test_manifest,
    }

    res_path = artifacts_dir / "phase3c_validation_results_v1.0.0.json"
    res_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    res_sha = compute_file_sha256(res_path)
    (res_path.with_suffix(".json.sha256")).write_text(
        f"{res_sha}  {res_path.name}\n", encoding="utf-8", newline="\n"
    )
    results["results_json_path"] = str(res_path)
    results["results_json_sha256"] = res_sha
    return results


def evaluate_bundle_on_validation(
    processed_dir: Path,
    bundle_dir: Path,
    protocol_path: Optional[Path] = None,
    expected_manifest_sha256: Optional[str] = ACCEPTED_LANL_MANIFEST_SHA256,
) -> Dict[str, Any]:
    """Loads a verified research bundle and evaluates it strictly on `val` (strict primary)."""
    if protocol_path is not None:
        verify_frozen_protocol(protocol_path)

    loaded = load_and_verify_artifact_bundle(bundle_dir=bundle_dir, expected_schema_version=LANL_SCHEMA_VERSION)
    meta = loaded["metadata"]
    verified = load_verified_manifest_summary(processed_dir, expected_manifest_sha256)
    val_part = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="val",
        ablation_mode=meta["ablation_mode"],
        exclude_ambiguous=True,
        allow_locked_test=False,
    )
    t0 = time.perf_counter()
    scores = predict_with_loaded_artifact(loaded["model"], loaded["preprocessor"], meta["model_type"], val_part.X_df)
    dt = time.perf_counter() - t0
    lat = measure_batch_scoring_latency(
        lambda df: predict_with_loaded_artifact(loaded["model"], loaded["preprocessor"], meta["model_type"], df),
        val_part.X_df,
    )
    metrics = compute_comprehensive_metrics(
        y_true=val_part.y,
        scores=scores,
        split_role="val",
        ntlm_network_logon_mask=val_part.ntlm_network_logon_mask,
        source_computers=val_part.source_computers,
    )
    return {
        "model_name": meta["model_name"],
        "model_sha256": meta["model_sha256"],
        "scoring_seconds": round(dt, 3),
        "latency": lat,
        "validation_metrics": metrics,
    }


def load_verified_manifest_summary(
    processed_dir: Path,
    expected_manifest_sha256: Optional[str] = ACCEPTED_LANL_MANIFEST_SHA256,
) -> Dict[str, Any]:
    from .dataset_ops import verify_accepted_lanl_dataset

    return verify_accepted_lanl_dataset(
        processed_dir=processed_dir,
        expected_manifest_sha256=expected_manifest_sha256,
        check_parquet_hashes=True,
        check_parquet_schemas=True,
    )


def load_and_verify_evaluation_spec(eval_spec_path: Path) -> Dict[str, Any]:
    """Loads and validates an external comparative evaluation specification + optional .sha256 sidecar."""
    if not eval_spec_path.exists():
        raise FileNotFoundError(f"Evaluation specification not found: {eval_spec_path}")
    actual_sha = compute_file_sha256(eval_spec_path)
    sha_file = eval_spec_path.with_suffix(eval_spec_path.suffix + ".sha256")
    if sha_file.exists():
        recorded = sha_file.read_text(encoding="utf-8").strip().split()[0]
        if recorded != actual_sha:
            raise ArtifactVerificationError(
                f"Evaluation spec SHA-256 mismatch for {eval_spec_path.name}: {actual_sha} != {recorded}"
            )
    spec = json.loads(eval_spec_path.read_text(encoding="utf-8"))
    if not spec.get("research_only", False) or spec.get("native_windows_deployment_allowed", True):
        raise ArtifactVerificationError("Evaluation spec violates mandatory research_only / non-deployment classification")
    if spec.get("schema_version") != LANL_SCHEMA_VERSION:
        raise ArtifactVerificationError(
            f"Evaluation spec schema_version mismatch: {spec.get('schema_version')!r} != {LANL_SCHEMA_VERSION!r}"
        )
    bundles = spec.get("evaluated_bundles", [])
    expected_names = {
        "lanl_count_threshold_v1",
        "logreg_lanl_v1",
        "xgb_lanl_v1",
        "hybrid_rule_plus_xgb_lanl_v1",
    }
    if len(bundles) != 4 or {b.get("model_name") for b in bundles} != expected_names:
        raise ArtifactVerificationError(
            f"Evaluation spec must pin exactly the 4 comparative bundles {sorted(expected_names)}"
        )
    return {"evaluation_spec_path": str(eval_spec_path), "evaluation_spec_sha256": actual_sha, "spec": spec}


def _enforce_canonical_spec_for_approved_protocol(
    eval_spec_sha256: str,
    protocol_sha256: str,
) -> None:
    """
    When running against the frozen canonical Phase 3C protocol SHA-256 pinned inside the tracked
    `phase3c_evaluation_spec_v1.0.0.json`, reject any alternate or modified `--evaluation-spec`
    whose SHA-256 differs from the tracked specification.
    """
    if not DEFAULT_EVALUATION_SPEC_PATH.exists():
        return
    canonical_spec = json.loads(DEFAULT_EVALUATION_SPEC_PATH.read_text(encoding="utf-8"))
    approved_proto_sha = canonical_spec.get("expected_protocol_sha256")
    if approved_proto_sha and protocol_sha256 == approved_proto_sha:
        canonical_spec_sha = compute_file_sha256(DEFAULT_EVALUATION_SPEC_PATH)
        if eval_spec_sha256 != canonical_spec_sha:
            raise ArtifactVerificationError(
                "Alternate evaluation specification rejected for approved Phase 3C protocol: "
                f"spec SHA-256 {eval_spec_sha256} != canonical {canonical_spec_sha}"
            )


def compute_locked_test_experiment_id(
    protocol_sha256: str,
    eval_spec_sha256: str,
    eval_spec: Dict[str, Any],
) -> str:
    """
    Computes a deterministic experiment reservation ID bound strictly to the canonical experiment
    identity (schema, protocol, dataset manifest, test partition, and 4 model names) so alternate
    evaluation spec files, formatting edits, or parameter changes cannot allocate a fresh lock ID.
    """
    canonical_obj = {
        "schema_version": LANL_SCHEMA_VERSION,
        "protocol_sha256": protocol_sha256,
        "approved_dataset_manifest_sha256": eval_spec["approved_dataset_manifest_sha256"],
        "test_partition_sha256": eval_spec["expected_partitions"]["test"]["sha256"],
        "evaluated_models": sorted(b["model_name"] for b in eval_spec["evaluated_bundles"]),
    }
    digest = hashlib.sha256(
        json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return f"phase3c_test_{digest[:24]}"


def _inspect_lock_status(artifacts_dir: Path, experiment_id: str) -> Dict[str, Any]:
    locks_dir = artifacts_dir / "execution_locks"
    lock_path = locks_dir / f"{experiment_id}.lock.json"
    completed_path = locks_dir / f"{experiment_id}.completed.json"
    if completed_path.exists():
        comp = json.loads(completed_path.read_text(encoding="utf-8"))
        return {
            "status": "COMPLETED",
            "experiment_id": experiment_id,
            "lock_file": str(lock_path),
            "completed_receipt_file": str(completed_path),
            "completed_at_utc": comp.get("completed_at_utc"),
            "output_path": comp.get("output_path"),
            "output_sha256": comp.get("output_sha256"),
        }
    if lock_path.exists():
        raw = json.loads(lock_path.read_text(encoding="utf-8"))
        return {
            "status": raw.get("status", "UNKNOWN"),
            "experiment_id": experiment_id,
            "run_id": raw.get("run_id"),
            "lock_file": str(lock_path),
            "reserved_at_utc": raw.get("reserved_at_utc"),
            "failed_at_utc": raw.get("failed_at_utc"),
        }
    return {
        "status": "UNLOCKED",
        "experiment_id": experiment_id,
        "lock_file": str(lock_path),
    }


def _verify_test_manifest_metadata_only(
    processed_dir: Path,
    eval_spec: Dict[str, Any],
) -> Dict[str, Any]:
    """Reads dataset manifest JSON + SHA-256 WITHOUT opening held-out test Parquet files."""
    manifest_candidates = sorted(processed_dir.glob("lanl_research_subset_*.manifest.json"))
    if len(manifest_candidates) != 1:
        raise FileNotFoundError(
            f"Expected exactly 1 dataset manifest in {processed_dir}, found {len(manifest_candidates)}"
        )
    mpath = manifest_candidates[0]
    msha = compute_file_sha256(mpath)
    if msha != eval_spec["approved_dataset_manifest_sha256"]:
        raise ArtifactVerificationError(
            f"Dataset manifest SHA-256 mismatch: {msha} != {eval_spec['approved_dataset_manifest_sha256']}"
        )
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    test_meta = next((p for p in manifest.get("partitions", []) if p.get("split_role") == "test"), None)
    if test_meta is None:
        raise ValueError(f"Test partition entry missing from {mpath}")
    return {
        "manifest_path": str(mpath),
        "manifest_sha256": msha,
        "test_partition_file": test_meta.get("output_parquet_file"),
        "test_partition_sha256": test_meta.get("output_parquet_sha256"),
        "test_inclusive_rows": int(test_meta.get("eval_rows_exported", 0)),
        "test_inclusive_positives": int(test_meta.get("label_distribution", {}).get("1", 0)),
        "test_ambiguous_rows": int(test_meta.get("ambiguous_matches_retained", 0)),
    }


def describe_comparative_test_scope(
    processed_dir: Path,
    artifacts_dir: Path,
    protocol_path: Optional[Path] = None,
    evaluation_spec_path: Optional[Path] = None,
    authorize_locked_test: bool = False,
) -> Dict[str, Any]:
    """
    Safe preflight inspection for comparative locked held-out test evaluation.
    Verifies spec, protocol, manifest metadata, all 4 external bundle anchors, and lock status
    strictly WITHOUT loading held-out test Parquet arrays or reserving a lock.
    """
    proto_p = protocol_path or (artifacts_dir / "experiment_protocol_v1.0.0.json")
    eval_spec_p = evaluation_spec_path or DEFAULT_EVALUATION_SPEC_PATH
    spec_info = load_and_verify_evaluation_spec(eval_spec_p)
    eval_spec = spec_info["spec"]
    proto_res = verify_frozen_protocol(proto_p)
    if proto_res["protocol_sha256"] != eval_spec["expected_protocol_sha256"]:
        raise ArtifactVerificationError(
            f"Protocol SHA-256 mismatch: {proto_res['protocol_sha256']} != {eval_spec['expected_protocol_sha256']}"
        )
    _enforce_canonical_spec_for_approved_protocol(
        spec_info["evaluation_spec_sha256"], proto_res["protocol_sha256"]
    )
    manifest_info = _verify_test_manifest_metadata_only(processed_dir, eval_spec)

    verified_models: List[Dict[str, Any]] = []
    for b_spec in eval_spec["evaluated_bundles"]:
        b_dir = artifacts_dir / b_spec["bundle_subdir"]
        loaded = load_and_verify_artifact_bundle(
            bundle_dir=b_dir,
            expected_schema_version=LANL_SCHEMA_VERSION,
            expected_anchors=b_spec,
            expected_dataset_manifest_sha256=eval_spec["approved_dataset_manifest_sha256"],
        )
        verified_models.append(
            {
                "model_name": loaded["metadata"]["model_name"],
                "model_type": loaded["metadata"]["model_type"],
                "ablation_mode": loaded["metadata"]["ablation_mode"],
                "metadata_sha256": loaded["metadata_sha256"],
                "model_sha256": loaded["metadata"]["model_sha256"],
                "frozen_operating_threshold": b_spec["frozen_operating_threshold"],
                "original_binary_threshold": b_spec.get("original_binary_threshold"),
            }
        )

    exp_id = compute_locked_test_experiment_id(
        protocol_sha256=proto_res["protocol_sha256"],
        eval_spec_sha256=spec_info["evaluation_spec_sha256"],
        eval_spec=eval_spec,
    )
    lock_status = _inspect_lock_status(artifacts_dir, exp_id)
    interval_h = float(eval_spec["test_interval_hours"])
    rate_budgets = [float(x) for x in eval_spec["hybrid_or_union_rate_budgets_per_hour"]]
    return {
        "scope": "LOCKED_HELD_OUT_TEST_DRY_RUN",
        "authorized": bool(authorize_locked_test),
        "test_arrays_loaded": False,
        "experiment_id": exp_id,
        "lock_state": lock_status,
        "artifacts_dir": str(artifacts_dir),
        "protocol_path": str(proto_p),
        "protocol_sha256": proto_res["protocol_sha256"],
        "evaluation_spec_path": str(eval_spec_p),
        "evaluation_spec_sha256": spec_info["evaluation_spec_sha256"],
        "dataset_manifest_info": manifest_info,
        "test_interval_hours": interval_h,
        "test_or_union_budget_caps": {
            f"{int(hr)}_per_hour": max(1, int(math.floor(hr * interval_h))) for hr in rate_budgets
        },
        "evaluated_models": verified_models,
        "excluded_ablation_models": eval_spec.get("excluded_ablation_models", []),
        "final_test_access_policy": proto_res["spec"]["final_test_access_policy"],
        "single_shot_protection_limits": eval_spec.get("single_shot_protection_note"),
    }


def _evaluate_all_models_on_partition(
    part: Any,
    split_role_label: str,
    loaded_bundles: Dict[str, Dict[str, Any]],
    bundle_specs_by_name: Dict[str, Dict[str, Any]],
    interval_hours: float,
    rate_budgets_per_hour: Sequence[float],
) -> Dict[str, Any]:
    # 1. Deterministic count rule baseline (score both continuous F1-opt=8.0 AND original binary=683.0)
    rule_loaded = loaded_bundles["lanl_count_threshold_v1"]
    rule_obj = rule_loaded["model"]
    rule_spec = bundle_specs_by_name["lanl_count_threshold_v1"]
    thr_rule_cont = float(rule_spec["frozen_operating_threshold"])
    thr_rule_bin = float(rule_spec["original_binary_threshold"])

    t0 = time.perf_counter()
    rule_scores = predict_with_loaded_artifact(rule_obj, None, "rule", part.X_df)
    rule_dt = time.perf_counter() - t0
    rule_bin_pred = rule_obj.predict_binary_trigger(part.X_df)
    if not bool(np.array_equal(rule_bin_pred, rule_scores >= thr_rule_bin)):
        raise RuntimeError("Rule predict_binary_trigger disagreed with threshold >= original_binary_threshold")

    rule_cont_metrics = compute_comprehensive_metrics(
        y_true=part.y,
        scores=rule_scores,
        split_role=split_role_label,
        interval_hours=interval_hours,
        ntlm_network_logon_mask=part.ntlm_network_logon_mask,
        source_computers=part.source_computers,
        operating_threshold=thr_rule_cont,
    )
    rule_bin_confusion = confusion_at_threshold(part.y, rule_scores, thr_rule_bin)
    rule_bin_hosts = evaluate_host_recall_breakdown(part.y, rule_scores, part.source_computers, thr_rule_bin)

    # 2. Logistic regression baseline
    lr_loaded = loaded_bundles["logreg_lanl_v1"]
    lr_spec = bundle_specs_by_name["logreg_lanl_v1"]
    thr_lr = float(lr_spec["frozen_operating_threshold"])
    t0 = time.perf_counter()
    lr_scores = predict_with_loaded_artifact(lr_loaded["model"], lr_loaded["preprocessor"], "logreg", part.X_df)
    lr_dt = time.perf_counter() - t0
    lr_metrics = compute_comprehensive_metrics(
        y_true=part.y,
        scores=lr_scores,
        split_role=split_role_label,
        interval_hours=interval_hours,
        ntlm_network_logon_mask=part.ntlm_network_logon_mask,
        source_computers=part.source_computers,
        operating_threshold=thr_lr,
    )

    # 3. Standalone conservative XGBoost model
    xgb_loaded = loaded_bundles["xgb_lanl_v1"]
    xgb_spec = bundle_specs_by_name["xgb_lanl_v1"]
    thr_xgb = float(xgb_spec["frozen_operating_threshold"])
    t0 = time.perf_counter()
    xgb_scores = predict_with_loaded_artifact(xgb_loaded["model"], xgb_loaded["preprocessor"], "xgboost", part.X_df)
    xgb_dt = time.perf_counter() - t0
    xgb_metrics = compute_comprehensive_metrics(
        y_true=part.y,
        scores=xgb_scores,
        split_role=split_role_label,
        interval_hours=interval_hours,
        ntlm_network_logon_mask=part.ntlm_network_logon_mask,
        source_computers=part.source_computers,
        operating_threshold=thr_xgb,
    )

    # 4. Hybrid rule + XGBoost (exact alpha=0.05 + interval-normalized OR-union budgets)
    hyb_loaded = loaded_bundles["hybrid_rule_plus_xgb_lanl_v1"]
    hyb_spec = bundle_specs_by_name["hybrid_rule_plus_xgb_lanl_v1"]
    thr_hyb = float(hyb_spec["frozen_operating_threshold"])
    hyb_xgb_clf, hyb_pp, hyb_rule_obj, hyb_alpha = hyb_loaded["model"]

    t0 = time.perf_counter()
    hyb_scores = predict_with_loaded_artifact(hyb_loaded["model"], hyb_loaded["preprocessor"], "hybrid", part.X_df)
    hyb_dt = time.perf_counter() - t0
    hyb_metrics = compute_comprehensive_metrics(
        y_true=part.y,
        scores=hyb_scores,
        split_role=split_role_label,
        interval_hours=interval_hours,
        ntlm_network_logon_mask=part.ntlm_network_logon_mask,
        source_computers=part.source_computers,
        operating_threshold=thr_hyb,
    )

    # Verify hybrid's embedded XGBoost booster produces identical probabilities to standalone xgb_lanl_v1
    hyb_xgb_probs = hyb_xgb_clf.predict_proba(hyb_pp.transform_xgb_frame(part.X_df))[:, 1]
    max_xgb_diff = float(np.max(np.abs(hyb_xgb_probs - xgb_scores))) if len(xgb_scores) > 0 else 0.0
    if max_xgb_diff > 1e-12:
        raise RuntimeError(f"Hybrid embedded XGBoost diverged from standalone xgb_lanl_v1: max_abs_diff={max_xgb_diff}")

    hyb_part = dataclasses.replace(part, split_role=split_role_label)
    hyb_combo = evaluate_hybrid_combinations(
        hyb_part,
        hyb_rule_obj,
        hyb_xgb_probs,
        alphas=(float(hyb_alpha),),
        interval_hours=interval_hours,
        or_union_rate_budgets_per_hour=rate_budgets_per_hour,
    )

    return {
        "split_role": split_role_label,
        "label_policy": part.label_policy,
        "retained_rows": int(part.retained_rows),
        "positive_rows": int(part.positive_rows),
        "ambiguous_excluded_rows": int(part.ambiguous_excluded_rows),
        "interval_hours": float(interval_hours),
        "models": {
            "lanl_count_threshold_v1": {
                "scoring_seconds": round(rule_dt, 3),
                "frozen_thresholds": {
                    "continuous_f1_optimal_threshold": thr_rule_cont,
                    "original_train_p99_binary_trigger_threshold": thr_rule_bin,
                },
                "continuous_threshold_8_0_eval": rule_cont_metrics,
                "binary_trigger_threshold_683_0_eval": {
                    "threshold_name": "original_train_p99_cap_binary_trigger",
                    "operating_point": rule_bin_confusion,
                    "host_recall_breakdown": rule_bin_hosts,
                    "note": (
                        "Evaluates the fixed binary rule trigger rule_score >= score_cap_p99 (683.0) separately "
                        "from continuous ranking threshold 8.0."
                    ),
                },
            },
            "logreg_lanl_v1": {
                "scoring_seconds": round(lr_dt, 3),
                "frozen_operating_threshold_from_val": thr_lr,
                "metrics": lr_metrics,
            },
            "xgb_lanl_v1": {
                "scoring_seconds": round(xgb_dt, 3),
                "frozen_operating_threshold_from_val": thr_xgb,
                "expected_best_iteration": xgb_spec.get("expected_best_iteration"),
                "metrics": xgb_metrics,
            },
            "hybrid_rule_plus_xgb_lanl_v1": {
                "scoring_seconds": round(hyb_dt, 3),
                "frozen_operating_threshold_from_val": thr_hyb,
                "alpha_rule_weight": float(hyb_alpha),
                "embedded_xgb_vs_standalone_max_abs_diff": max_xgb_diff,
                "metrics": hyb_metrics,
                "or_union_deduplicated_budgets": hyb_combo["or_union_deduplicated_budgets"],
            },
        },
    }


def run_comparative_locked_test_evaluation(
    processed_dir: Path,
    artifacts_dir: Path,
    output_path: Path,
    protocol_path: Optional[Path] = None,
    evaluation_spec_path: Optional[Path] = None,
    authorize_locked_test: bool = False,
    recovery_authorization_path: Optional[Path] = None,
    expected_manifest_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Fail-closed single-shot comparative evaluator across all 4 frozen Phase 3C tiers
    (`lanl_count_threshold_v1`, `logreg_lanl_v1`, `xgb_lanl_v1`, `hybrid_rule_plus_xgb_lanl_v1`)
    on both primary strict and sensitivity inclusive held-out test views.
    """
    if not authorize_locked_test:
        raise PartitionAccessError(
            "Locked held-out test evaluation refused: --authorize-locked-test is required by owner gate."
        )
    if output_path is None:
        raise ValueError("--output path is required for comparative locked test evaluation")
    if output_path.exists():
        raise FileExistsError(f"Refusing to silently overwrite existing locked test output: {output_path}")
    out_sha_path = output_path.with_suffix(output_path.suffix + ".sha256")
    if out_sha_path.exists():
        raise FileExistsError(f"Refusing to silently overwrite existing locked test output sidecar: {out_sha_path}")

    proto_p = protocol_path or (artifacts_dir / "experiment_protocol_v1.0.0.json")
    eval_spec_p = evaluation_spec_path or DEFAULT_EVALUATION_SPEC_PATH

    spec_info = load_and_verify_evaluation_spec(eval_spec_p)
    eval_spec = spec_info["spec"]
    proto_res = verify_frozen_protocol(proto_p)
    if proto_res["protocol_sha256"] != eval_spec["expected_protocol_sha256"]:
        raise ArtifactVerificationError(
            f"Protocol SHA-256 mismatch: {proto_res['protocol_sha256']} != {eval_spec['expected_protocol_sha256']}"
        )
    _enforce_canonical_spec_for_approved_protocol(
        spec_info["evaluation_spec_sha256"], proto_res["protocol_sha256"]
    )

    manifest_expected = expected_manifest_sha256 or eval_spec["approved_dataset_manifest_sha256"]
    if manifest_expected != eval_spec["approved_dataset_manifest_sha256"]:
        raise ArtifactVerificationError(
            f"Requested expected_manifest_sha256 ({manifest_expected}) disagrees with pinned evaluation spec "
            f"({eval_spec['approved_dataset_manifest_sha256']})"
        )

    verified = load_verified_manifest_summary(processed_dir, manifest_expected)
    test_meta = next((p for p in verified["partitions"] if p["split_role"] == "test"), None)
    exp_test = eval_spec["expected_partitions"]["test"]
    if test_meta is None or test_meta["sha256"] != exp_test["sha256"]:
        raise ArtifactVerificationError(
            f"Held-out test partition SHA-256 mismatch against pinned spec: {test_meta} vs {exp_test}"
        )

    # Verify all 4 external bundle anchors BEFORE reserving single-shot lock or reading test predictors
    loaded_bundles: Dict[str, Dict[str, Any]] = {}
    bundle_specs_by_name: Dict[str, Dict[str, Any]] = {}
    for b_spec in eval_spec["evaluated_bundles"]:
        b_dir = artifacts_dir / b_spec["bundle_subdir"]
        loaded = load_and_verify_artifact_bundle(
            bundle_dir=b_dir,
            expected_schema_version=LANL_SCHEMA_VERSION,
            expected_anchors=b_spec,
            expected_dataset_manifest_sha256=eval_spec["approved_dataset_manifest_sha256"],
        )
        mname = b_spec["model_name"]
        loaded_bundles[mname] = loaded
        bundle_specs_by_name[mname] = b_spec

    experiment_id = compute_locked_test_experiment_id(
        protocol_sha256=proto_res["protocol_sha256"],
        eval_spec_sha256=spec_info["evaluation_spec_sha256"],
        eval_spec=eval_spec,
    )
    locks_dir = artifacts_dir / "execution_locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    lock_path = locks_dir / f"{experiment_id}.lock.json"
    completed_path = locks_dir / f"{experiment_id}.completed.json"
    if completed_path.exists():
        comp = json.loads(completed_path.read_text(encoding="utf-8"))
        raise LockedTestExecutionError(
            f"Single-shot execution already COMPLETED for experiment_id={experiment_id} "
            f"(output={comp.get('output_path')}, sha256={comp.get('output_sha256')}). "
            f"Refusing repeat run regardless of requested --output path."
        )

    run_id = uuid.uuid4().hex
    reserved_record: Dict[str, Any] = {
        "experiment_id": experiment_id,
        "run_id": run_id,
        "status": "RESERVED",
        "reserved_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "pid": os.getpid(),
        "output_path": str(output_path),
        "protocol_sha256": proto_res["protocol_sha256"],
        "evaluation_spec_sha256": spec_info["evaluation_spec_sha256"],
    }

    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(reserved_record, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileExistsError:
        try:
            existing_raw = json.loads(lock_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise LockedTestExecutionError(
                f"Existing reservation lock {lock_path} is unreadable/corrupted ({exc}); failing closed."
            ) from exc

        existing_status = existing_raw.get("status")
        prior_run_id = existing_raw.get("run_id")
        if existing_status == "COMPLETED":
            raise LockedTestExecutionError(
                f"Single-shot execution already COMPLETED for experiment_id={experiment_id} "
                f"(prior_output={existing_raw.get('output_path')}); refusing repeat execution."
            )
        if recovery_authorization_path is None:
            if existing_status == "FAILED":
                raise LockedTestExecutionError(
                    f"Prior FAILED reservation exists for experiment_id={experiment_id} (run_id={prior_run_id}). "
                    "Supply a separate reviewed --recovery-authorization JSON to retry."
                )
            raise LockedTestExecutionError(
                f"Active or interrupted RESERVED lock already exists for experiment_id={experiment_id} "
                f"(run_id={prior_run_id}); refusing concurrent execution."
            )

        if not recovery_authorization_path.exists():
            raise LockedTestExecutionError(
                f"Recovery authorization file not found: {recovery_authorization_path}"
            )
        rec_auth = json.loads(recovery_authorization_path.read_text(encoding="utf-8"))
        if existing_status not in ("FAILED", "RESERVED"):
            raise LockedTestExecutionError(f"Lock status {existing_status!r} is not recoverable")
        if rec_auth.get("authorized_by_owner") is not True:
            raise LockedTestExecutionError("Recovery authorization rejected: authorized_by_owner must be true")
        if rec_auth.get("experiment_id") != experiment_id:
            raise LockedTestExecutionError(
                f"Recovery authorization experiment_id mismatch: {rec_auth.get('experiment_id')!r} != {experiment_id!r}"
            )
        if not prior_run_id or rec_auth.get("prior_run_id") != prior_run_id:
            raise LockedTestExecutionError(
                f"Recovery authorization prior_run_id mismatch: {rec_auth.get('prior_run_id')!r} != {prior_run_id!r}"
            )
        if not str(rec_auth.get("reason", "")).strip() or not str(rec_auth.get("reviewed_at_utc", "")).strip():
            raise LockedTestExecutionError("Recovery authorization requires non-empty reason and reviewed_at_utc")

        claim_path = locks_dir / f"{experiment_id}.recovery_{prior_run_id}.claim"
        try:
            cfd = os.open(claim_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(
                    cfd,
                    (
                        json.dumps(
                            {
                                "experiment_id": experiment_id,
                                "prior_run_id": prior_run_id,
                                "claimed_by_run_id": run_id,
                                "claimed_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                            },
                            indent=2,
                            sort_keys=True,
                        )
                        + "\n"
                    ).encode("utf-8"),
                )
                os.fsync(cfd)
            finally:
                os.close(cfd)
        except FileExistsError as exc:
            raise LockedTestExecutionError(
                f"Recovery claim for prior_run_id={prior_run_id} was already consumed."
            ) from exc

        reserved_record["recovered_from_run_id"] = prior_run_id
        reserved_record["recovery_reason"] = str(rec_auth["reason"]).strip()
        reserved_record["recovery_authorization_sha256"] = compute_file_sha256(recovery_authorization_path)
        _atomic_write_text(lock_path, json.dumps(reserved_record, indent=2, sort_keys=True) + "\n")

    if completed_path.exists():
        raise LockedTestExecutionError(f"Completed receipt appeared concurrently for {experiment_id}")

    t_eval0 = time.perf_counter()
    try:
        interval_hours = float(eval_spec["test_interval_hours"])
        rate_budgets = [float(x) for x in eval_spec["hybrid_or_union_rate_budgets_per_hour"]]

        test_strict = load_lanl_partition(
            processed_dir=processed_dir,
            verified_dataset=verified,
            split_role="test",
            ablation_mode="full",
            exclude_ambiguous=True,
            allow_locked_test=True,
        )
        if test_strict.retained_rows != int(exp_test["strict_rows"]) or test_strict.positive_rows != int(exp_test["strict_positives"]):
            raise ArtifactVerificationError(
                f"Strict test row/positive count mismatch: got ({test_strict.retained_rows}, {test_strict.positive_rows}), "
                f"expected ({exp_test['strict_rows']}, {exp_test['strict_positives']})"
            )
        strict_eval = _evaluate_all_models_on_partition(
            part=test_strict,
            split_role_label="test",
            loaded_bundles=loaded_bundles,
            bundle_specs_by_name=bundle_specs_by_name,
            interval_hours=interval_hours,
            rate_budgets_per_hour=rate_budgets,
        )
        del test_strict
        gc.collect()

        test_inclusive = load_lanl_partition(
            processed_dir=processed_dir,
            verified_dataset=verified,
            split_role="test",
            ablation_mode="full",
            exclude_ambiguous=False,
            allow_locked_test=True,
        )
        if test_inclusive.retained_rows != int(exp_test["inclusive_rows"]) or test_inclusive.positive_rows != int(exp_test["inclusive_positives"]):
            raise ArtifactVerificationError(
                f"Inclusive test row/positive count mismatch: got ({test_inclusive.retained_rows}, {test_inclusive.positive_rows}), "
                f"expected ({exp_test['inclusive_rows']}, {exp_test['inclusive_positives']})"
            )
        inclusive_eval = _evaluate_all_models_on_partition(
            part=test_inclusive,
            split_role_label="test_inclusive",
            loaded_bundles=loaded_bundles,
            bundle_specs_by_name=bundle_specs_by_name,
            interval_hours=interval_hours,
            rate_budgets_per_hour=rate_budgets,
        )
        del test_inclusive
        gc.collect()

        out: Dict[str, Any] = {
            "locked_test_executed": True,
            "evaluation_mode": "comparative_all_four_frozen_tiers",
            "experiment_id": experiment_id,
            "run_id": run_id,
            "completed_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "total_wall_seconds": round(time.perf_counter() - t_eval0, 2),
            "peak_memory_mb": measure_process_memory_mb(),
            "schema_version": LANL_SCHEMA_VERSION,
            "research_only": True,
            "native_windows_deployment_allowed": False,
            "protocol_sha256": proto_res["protocol_sha256"],
            "evaluation_spec_sha256": spec_info["evaluation_spec_sha256"],
            "dataset_manifest_sha256": verified["manifest_sha256"],
            "test_partition_sha256": test_meta["sha256"],
            "verified_bundles": {
                name: {
                    "model_name": bundle["metadata"]["model_name"],
                    "model_type": bundle["metadata"]["model_type"],
                    "ablation_mode": bundle["metadata"]["ablation_mode"],
                    "label_policy": bundle["metadata"]["label_policy"],
                    "metadata_sha256": bundle["metadata_sha256"],
                    "model_sha256": bundle["metadata"]["model_sha256"],
                    "preprocessor_sha256": bundle["metadata"].get("preprocessor_sha256"),
                }
                for name, bundle in loaded_bundles.items()
            },
            "excluded_ablation_models": eval_spec.get("excluded_ablation_models", []),
            "primary_strict_test": strict_eval,
            "sensitivity_inclusive_test": inclusive_eval,
            "tie_handling_policy": eval_spec.get("tie_handling_policy"),
            "caveats": proto_res["spec"]["final_test_access_policy"],
            "single_shot_protection_note": eval_spec.get("single_shot_protection_note"),
        }

        out_sha = _atomic_write_json_with_sha256(output_path, out)
        completed_record = {
            "experiment_id": experiment_id,
            "run_id": run_id,
            "status": "COMPLETED",
            "reserved_at_utc": reserved_record["reserved_at_utc"],
            "completed_at_utc": out["completed_at_utc"],
            "output_path": str(output_path),
            "output_sha256": out_sha,
            "protocol_sha256": proto_res["protocol_sha256"],
            "evaluation_spec_sha256": spec_info["evaluation_spec_sha256"],
        }
        _atomic_write_json_with_sha256(completed_path, completed_record)
        _atomic_write_text(lock_path, json.dumps(completed_record, indent=2, sort_keys=True) + "\n")
        out["output_json_path"] = str(output_path)
        out["output_json_sha256"] = out_sha
        return out
    except Exception as exc:
        failed_record = dict(reserved_record)
        failed_record["status"] = "FAILED"
        failed_record["failed_at_utc"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        failed_record["error"] = f"{type(exc).__name__}: {exc}"
        _atomic_write_text(lock_path, json.dumps(failed_record, indent=2, sort_keys=True) + "\n")
        raise


def verify_validation_compatibility_and_write_records(
    processed_dir: Path,
    artifacts_dir: Path,
    repo_root: Path,
    protocol_path: Optional[Path] = None,
    evaluation_spec_path: Optional[Path] = None,
    write_compat_files: bool = True,
) -> Dict[str, Any]:
    """
    Re-verifies saved Phase 3C validation bundles strictly against `val` (NEVER touching held-out
    `test`), proves zero prediction/metric drift vs original `phase3c_validation_results_v1.0.0.json`,
    computes corrected 5.0h hybrid OR-union infeasibility dispositions, and emits external
    compatibility provenance records without overwriting original frozen Phase 3C artifacts.
    """
    proto_p = protocol_path or (artifacts_dir / "experiment_protocol_v1.0.0.json")
    eval_spec_p = evaluation_spec_path or DEFAULT_EVALUATION_SPEC_PATH
    val_res_path = artifacts_dir / "phase3c_validation_results_v1.0.0.json"
    if not val_res_path.exists():
        raise FileNotFoundError(f"Original validation results missing: {val_res_path}")

    spec_info = load_and_verify_evaluation_spec(eval_spec_p)
    eval_spec = spec_info["spec"]
    proto_res = verify_frozen_protocol(proto_p)
    if proto_res["protocol_sha256"] != eval_spec["expected_protocol_sha256"]:
        raise ArtifactVerificationError(
            f"Protocol SHA-256 mismatch: {proto_res['protocol_sha256']} != {eval_spec['expected_protocol_sha256']}"
        )
    _enforce_canonical_spec_for_approved_protocol(
        spec_info["evaluation_spec_sha256"], proto_res["protocol_sha256"]
    )

    val_res_sha = compute_file_sha256(val_res_path)
    if val_res_sha != eval_spec["expected_validation_results_sha256"]:
        raise ArtifactVerificationError(
            f"Validation results SHA-256 mismatch: {val_res_sha} != {eval_spec['expected_validation_results_sha256']}"
        )
    orig_val = json.loads(val_res_path.read_text(encoding="utf-8"))

    verified = load_verified_manifest_summary(processed_dir, eval_spec["approved_dataset_manifest_sha256"])
    loaded_bundles: Dict[str, Dict[str, Any]] = {}
    bundle_specs_by_name: Dict[str, Dict[str, Any]] = {}
    for b_spec in eval_spec["evaluated_bundles"]:
        b_dir = artifacts_dir / b_spec["bundle_subdir"]
        loaded = load_and_verify_artifact_bundle(
            bundle_dir=b_dir,
            expected_schema_version=LANL_SCHEMA_VERSION,
            expected_anchors=b_spec,
            expected_dataset_manifest_sha256=eval_spec["approved_dataset_manifest_sha256"],
        )
        loaded_bundles[b_spec["model_name"]] = loaded
        bundle_specs_by_name[b_spec["model_name"]] = b_spec

    val_strict = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="val",
        ablation_mode="full",
        exclude_ambiguous=True,
        allow_locked_test=False,
    )
    recomputed = _evaluate_all_models_on_partition(
        part=val_strict,
        split_role_label="val",
        loaded_bundles=loaded_bundles,
        bundle_specs_by_name=bundle_specs_by_name,
        interval_hours=5.0,
        rate_budgets_per_hour=(10.0, 50.0, 100.0, 200.0),
    )

    best_r = next(
        c for c in orig_val["tier1_deterministic"]["candidates"]
        if c["rule_id"] == orig_val["tier1_deterministic"]["best_candidate_id"]
    )["continuous_ranking_eval"]
    best_lr = next(
        c for c in orig_val["tier2_logistic_regression"]["candidates"]
        if c["candidate_id"] == orig_val["tier2_logistic_regression"]["best_candidate_id"]
    )["validation_metrics"]
    best_xgb = next(
        c for c in orig_val["tier3_xgboost"]["candidates"]
        if c["candidate_id"] == orig_val["tier3_xgboost"]["best_candidate_id"]
    )["validation_metrics"]
    best_hyb = orig_val["tier4_hybrid"]["best_blend_metrics"]

    pairs = (
        ("lanl_count_threshold_v1", recomputed["models"]["lanl_count_threshold_v1"]["continuous_threshold_8_0_eval"], best_r),
        ("logreg_lanl_v1", recomputed["models"]["logreg_lanl_v1"]["metrics"], best_lr),
        ("xgb_lanl_v1", recomputed["models"]["xgb_lanl_v1"]["metrics"], best_xgb),
        ("hybrid_rule_plus_xgb_lanl_v1", recomputed["models"]["hybrid_rule_plus_xgb_lanl_v1"]["metrics"], best_hyb),
    )

    invariance_checks: Dict[str, Any] = {}
    for mname, new_m, old_m in pairs:
        ap_diff = abs(float(new_m["sklearn_average_precision"]) - float(old_m["sklearn_average_precision"]))
        roc_diff = abs(float(new_m["roc_auc_supplementary"]) - float(old_m["roc_auc_supplementary"]))
        old_f1 = old_m["f1_optimal_val_operating_point"]
        new_f1 = new_m["f1_optimal_val_operating_point"]
        thr_diff = abs(float(new_f1["threshold"]) - float(old_f1["threshold"]))
        f1_diff = abs(float(new_f1["f1_score"]) - float(old_f1["f1_score"]))
        cnt_diffs = {
            k: int(new_f1[k]) - int(old_f1[k])
            for k in ("tp_redteam_matched", "unannotated_background_alerts", "fn_missed_redteam", "tn_unannotated_background", "total_alerts")
        }
        old_budgets = {b["budget_name"]: b for b in old_m["matched_alert_budgets"]}
        new_budgets = {b["budget_name"]: b for b in new_m["matched_alert_budgets"]}
        budget_core_match = True
        for bname, ob in old_budgets.items():
            nb = new_budgets.get(bname, {})
            for fld in ("target_budget_alerts", "achieved_alerts", "tp_redteam_matched", "selected_threshold", "tie_blocked_exact_budget"):
                if nb.get(fld) != ob.get(fld):
                    budget_core_match = False
        slice_match = new_m.get("ntlm_network_logon_slice") == old_m.get("ntlm_network_logon_slice")
        host_match = new_m.get("host_recall_at_selected_point") == old_m.get("host_recall_at_selected_point")
        pr_match = new_m.get("pr_curve_summary") == old_m.get("pr_curve_summary")
        if any(x != 0.0 for x in (ap_diff, roc_diff, thr_diff, f1_diff)) or any(v != 0 for v in cnt_diffs.values()) or not (budget_core_match and slice_match and host_match and pr_match):
            raise RuntimeError(f"Validation invariance check failed for {mname}!")
        invariance_checks[mname] = {
            "sklearn_ap_abs_diff": ap_diff,
            "roc_auc_abs_diff": roc_diff,
            "threshold_abs_diff": thr_diff,
            "f1_score_abs_diff": f1_diff,
            "confusion_count_diffs": cnt_diffs,
            "matched_alert_budgets_original_fields_exact_match": budget_core_match,
            "ntlm_slice_exact_match": slice_match,
            "host_recall_exact_match": host_match,
            "pr_curve_summary_exact_match": pr_match,
        }

    del val_strict
    gc.collect()

    orig_v1_sha = proto_res["spec"]["source_provenance"]["source_tree_sha256"]
    cur_v1_fp = compute_source_tree_fingerprint(repo_root)
    cur_v2_fp = compute_evaluation_source_fingerprint_v2(repo_root)

    exp_id = compute_locked_test_experiment_id(
        protocol_sha256=proto_res["protocol_sha256"],
        eval_spec_sha256=spec_info["evaluation_spec_sha256"],
        eval_spec=eval_spec,
    )

    compat_record = {
        "compatibility_version": "1.1.0",
        "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "research_only": True,
        "native_windows_deployment_allowed": False,
        "original_artifacts_preserved_untouched": {
            "experiment_protocol_v1.0.0.json": proto_res["protocol_sha256"],
            "phase3c_validation_results_v1.0.0.json": val_res_sha,
            "dataset_manifest_sha256": verified["manifest_sha256"],
            "bundle_hashes": {
                name: {
                    "metadata_sha256": bundle["metadata_sha256"],
                    "model_sha256": bundle["metadata"]["model_sha256"],
                    "preprocessor_sha256": bundle["metadata"].get("preprocessor_sha256"),
                }
                for name, bundle in loaded_bundles.items()
            },
        },
        "source_provenance_bridge": {
            "original_training_v1_source_tree_sha256": orig_v1_sha,
            "current_v1_tracked_source_tree_sha256": cur_v1_fp["source_tree_sha256"],
            "current_v2_extended_evaluation_fingerprint": cur_v2_fp,
            "training_artifacts_reused_without_retraining": True,
            "reason_v1_changed": (
                "Post-training evaluation infrastructure updates fixed CLI comparative orchestration, "
                "external hash pinning, atomic single-shot locking, and hybrid interval budget reporting; "
                "feature extraction, preprocessing, model weights, and validation predictions remain invariant."
            ),
        },
        "validation_invariance_summary": invariance_checks,
        "locked_test_experiment_id": exp_id,
        "updated_comparative_cli_command": (
            f"python -m ml.lanl_benchmark evaluate-test --processed-dir {processed_dir} "
            f"--protocol {proto_p} --artifacts-dir {artifacts_dir} "
            f"--evaluation-spec {eval_spec_p} "
            f"--output {artifacts_dir / 'locked_test_evaluation_v1.1.0.json'} --authorize-locked-test"
        ),
        "single_shot_enforcement_scope": eval_spec.get("single_shot_protection_note"),
    }

    val_compat_addendum = {
        "addendum_version": "1.1.0",
        "created_at_utc": compat_record["created_at_utc"],
        "split_role": "val",
        "interval_hours": 5.0,
        "original_validation_results_sha256": val_res_sha,
        "validation_invariance_checks": invariance_checks,
        "corrected_hybrid_or_union_budgets_5h": recomputed["models"]["hybrid_rule_plus_xgb_lanl_v1"]["or_union_deduplicated_budgets"],
        "rule_threshold_separation_note": {
            "continuous_f1_optimal_threshold": 8.0,
            "original_train_p99_binary_trigger_threshold": 683.0,
            "val_binary_trigger_confusion_at_683_0": recomputed["models"]["lanl_count_threshold_v1"]["binary_trigger_threshold_683_0_eval"]["operating_point"],
        },
        "budget_semantics_note": (
            "All 4 rate targets (10/h=50, 50/h=250, 100/h=500, 200/h=1000) are global_interval_normalized_alert_cap "
            "targets over the 5.0h validation partition and are INFEASIBLE for additive OR-union with C3's binary trigger "
            "(44,025 rule triggers alone)."
        ),
    }

    result: Dict[str, Any] = {
        "status": "COMPATIBLE_INVARIANCE_VERIFIED",
        "invariance_checks": invariance_checks,
        "evaluation_compatibility": compat_record,
        "validation_compatibility_addendum": val_compat_addendum,
    }
    if write_compat_files:
        compat_path = artifacts_dir / "evaluation_compatibility_v1.1.0.json"
        val_compat_path = artifacts_dir / "phase3c_validation_compatibility_v1.1.0.json"
        compat_sha = _atomic_write_json_with_sha256(compat_path, compat_record)
        val_compat_sha = _atomic_write_json_with_sha256(val_compat_path, val_compat_addendum)
        result["evaluation_compatibility_path"] = str(compat_path)
        result["evaluation_compatibility_sha256"] = compat_sha
        result["validation_compatibility_path"] = str(val_compat_path)
        result["validation_compatibility_sha256"] = val_compat_sha
    return result


def run_locked_test_evaluation(
    processed_dir: Path,
    protocol_path: Path,
    bundle_dir: Path,
    output_path: Optional[Path] = None,
    authorize_locked_test: bool = False,
    expected_manifest_sha256: Optional[str] = ACCEPTED_LANL_MANIFEST_SHA256,
) -> Dict[str, Any]:
    """
    Deprecated single-bundle helper retained strictly with identical fail-closed reservation/overwrite
    protections for isolated unit compatibility; comparative production evaluations must use
    `run_comparative_locked_test_evaluation`.
    """
    if not authorize_locked_test:
        raise PartitionAccessError(
            "Locked held-out test evaluation refused: --authorize-locked-test is required by owner gate."
        )
    if output_path is not None and output_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing locked test output: {output_path}")
    proto_res = verify_frozen_protocol(protocol_path)
    loaded = load_and_verify_artifact_bundle(
        bundle_dir=bundle_dir,
        expected_schema_version=LANL_SCHEMA_VERSION,
        expected_dataset_manifest_sha256=expected_manifest_sha256,
    )
    meta = loaded["metadata"]
    frozen_thr = float(meta["validation_summary"]["f1_optimal_val_operating_point"]["threshold"])

    verified = load_verified_manifest_summary(processed_dir, expected_manifest_sha256)
    test_strict = load_lanl_partition(
        processed_dir=processed_dir,
        verified_dataset=verified,
        split_role="test",
        ablation_mode=meta["ablation_mode"],
        exclude_ambiguous=True,
        allow_locked_test=True,
    )
    scores = predict_with_loaded_artifact(loaded["model"], loaded["preprocessor"], meta["model_type"], test_strict.X_df)
    strict_metrics = compute_comprehensive_metrics(
        y_true=test_strict.y,
        scores=scores,
        split_role="test",
        interval_hours=3.0,
        ntlm_network_logon_mask=test_strict.ntlm_network_logon_mask,
        source_computers=test_strict.source_computers,
        operating_threshold=frozen_thr,
    )
    out = {
        "locked_test_executed": True,
        "protocol_sha256": proto_res["protocol_sha256"],
        "model_name": meta["model_name"],
        "model_sha256": meta["model_sha256"],
        "frozen_operating_threshold_from_val": frozen_thr,
        "test_strict_metrics": strict_metrics,
        "caveats": proto_res["spec"]["final_test_access_policy"],
    }
    if output_path is not None:
        _atomic_write_json_with_sha256(output_path, out)
    return out


def generate_benchmark_markdown_report(results_json_path: Path, report_md_path: Path) -> Path:
    """Renders a structured comparative Markdown report strictly from verified JSON outputs."""
    data = json.loads(results_json_path.read_text(encoding="utf-8"))
    lines: List[str] = [
        "# TGAM-SOC Phase 3C — LANL Cyber1 Comparative Authentication Benchmark Report",
        "",
        f"- **Schema Contract:** `{data['schema_version']}` (Research-only; zero Windows deployment)",
        f"- **Protocol SHA-256:** `{data.get('protocol_sha256')}`",
        f"- **Results JSON SHA-256:** `{compute_file_sha256(results_json_path)}`",
        f"- **Total Wall Time:** `{data['total_wall_seconds']} s` | **Peak RSS:** `{data['peak_memory_mb']['peak_working_set_mb']} MiB`",
        "",
        "## 1. Validation Comparison Across All Four Tiers (Strict Primary: 5,511,544 rows, 50 positives)",
        "",
        "| Model Tier / Candidate | Val AP (`sklearn`) | AP Lift | Val ROC-AUC (supp.) | Best Val F1 | Recall @ Val F1-Opt | Unannotated Alerts @ F1-Opt | Recall @ 100/h (`500` cap) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]

    def _row_line(label: str, vm: Dict[str, Any]) -> str:
        f1o = vm["f1_optimal_val_operating_point"]
        b100 = next((b for b in vm["matched_alert_budgets"] if b["budget_name"] == "100_per_hour"), {})
        return (
            f"| {label} | {vm['sklearn_average_precision']:.6f} | {vm['ap_over_prevalence_lift']}x | "
            f"{vm['roc_auc_supplementary']:.6f} | {f1o['f1_score']:.6f} | {f1o['annotated_positive_recall']:.4f} | "
            f"{f1o['unannotated_background_alerts']:,} | {b100.get('annotated_positive_recall', 0.0):.4f} "
            f"({b100.get('achieved_alerts', 0)} alerts) |"
        )

    best_r = next(c for c in data["tier1_deterministic"]["candidates"] if c["rule_id"] == data["tier1_deterministic"]["best_candidate_id"])
    best_lr = next(c for c in data["tier2_logistic_regression"]["candidates"] if c["candidate_id"] == data["tier2_logistic_regression"]["best_candidate_id"])
    best_xgb = next(c for c in data["tier3_xgboost"]["candidates"] if c["candidate_id"] == data["tier3_xgboost"]["best_candidate_id"])

    lines.append(_row_line(f"Tier 1 Rule (`{best_r['rule_id']}`)", best_r["continuous_ranking_eval"]))
    lines.append(_row_line(f"Tier 2 LogReg (`{best_lr['candidate_id']}`)", best_lr["validation_metrics"]))
    lines.append(_row_line(f"Tier 3 XGBoost (`{best_xgb['candidate_id']}`)", best_xgb["validation_metrics"]))
    lines.append(_row_line(f"Tier 4 Hybrid (alpha={data['tier4_hybrid']['combination_spec']['alpha_rule_weight']})", data["tier4_hybrid"]["best_blend_metrics"]))

    lines.extend(
        [
            "",
            "## 2. Mandatory Ablations A–D (Strict Validation AP)",
            "",
            "| Ablation | LogReg Val AP | XGBoost Val AP | XGBoost NTLM/Network/LogOn Slice AP |",
            "|---|---:|---:|---:|",
        ]
    )
    for key in ("A_full", "B_context_only", "C_rolling_only", "D_full_no_rel_hour"):
        ab = data["ablations"][key]
        lr_m = ab["logreg"]["validation_metrics"]
        xg_m = ab["xgb"]["validation_metrics"]
        sl_ap = xg_m["ntlm_network_logon_slice"]["sklearn_average_precision"] if xg_m.get("ntlm_network_logon_slice") else 0.0
        lines.append(f"| `{key}` | {lr_m['sklearn_average_precision']:.6f} | {xg_m['sklearn_average_precision']:.6f} | {sl_ap:.6f} |")

    lines.extend(
        [
            "",
            "## 3. Locked Held-Out Test Gate",
            "",
            f"- **Authorized:** `{data['locked_test_gate']['locked_test_authorized']}`",
            f"- **Strict Test Positives:** `{data['locked_test_gate']['strict_test_positives']}` (Source host: `{', '.join(data['locked_test_gate']['strict_test_source_hosts'])}`)",
            f"- **Locked CLI:** `{data['locked_test_gate']['intended_cli_command']}`",
            "",
        ]
    )
    report_md_path.parent.mkdir(parents=True, exist_ok=True)
    report_md_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return report_md_path
