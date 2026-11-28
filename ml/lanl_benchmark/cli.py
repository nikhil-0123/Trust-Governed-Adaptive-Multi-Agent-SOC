"""
Documented Reproducible CLI Entrypoint for LANL Cyber1 Benchmark (`python -m ml.lanl_benchmark`).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List, Optional

from .dataset_ops import (
    ACCEPTED_LANL_MANIFEST_SHA256,
    DEFAULT_PILOT_BLOCK_BOUNDS,
    DEFAULT_SUBSET_BLOCK_BOUNDS,
    build_reproducible_lanl_subset,
    extract_lanl_contiguous_blocks,
    verify_accepted_lanl_dataset,
)
from .experiment import (
    DEFAULT_EVALUATION_SPEC_PATH,
    describe_comparative_test_scope,
    evaluate_bundle_on_validation,
    generate_benchmark_markdown_report,
    run_comparative_locked_test_evaluation,
    run_locked_test_evaluation,
    run_phase3c_training_and_validation,
    verify_validation_compatibility_and_write_records,
)
from .protocol import build_frozen_protocol, verify_frozen_protocol


DEFAULT_PROCESSED_DIR = Path(r"D:\TGAM-SOC-Datasets\lanl_cyber1\processed")
DEFAULT_RAW_AUTH = Path(r"D:\TGAM-SOC-Datasets\lanl_cyber1\raw\auth.txt.gz")
DEFAULT_RAW_REDTEAM = Path(r"D:\TGAM-SOC-Datasets\lanl_cyber1\raw\redteam.txt.gz")
DEFAULT_RAW_BLOCKS_DIR = Path(r"D:\TGAM-SOC-Datasets\lanl_cyber1\raw_blocks")
DEFAULT_ARTIFACTS_DIR = Path(r"D:\TGAM-SOC-Datasets\lanl_cyber1\artifacts\phase3c_v1.0.0")


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m ml.lanl_benchmark",
        description="Reproducible offline CLI for LANL Cyber1 benchmark verification, extraction, training, validation, and locked test evaluation.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    # 1. verify-dataset
    p_ver = sub.add_parser("verify-dataset", help="Verify manifest, Parquet hashes, Arrow schemas, and strict/inclusive counts.")
    p_ver.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_ver.add_argument("--manifest", type=Path, default=None)
    p_ver.add_argument("--expected-manifest-sha256", type=str, default=ACCEPTED_LANL_MANIFEST_SHA256)
    p_ver.add_argument("--no-hash-check", action="store_true")

    # 2. extract-blocks
    p_ext = sub.add_parser("extract-blocks", help="Extract bounded contiguous `.csv.gz` blocks from `auth.txt.gz`.")
    p_ext.add_argument("--auth-gz", type=Path, default=DEFAULT_RAW_AUTH)
    p_ext.add_argument("--output-dir", type=Path, default=DEFAULT_RAW_BLOCKS_DIR)
    p_ext.add_argument("--include-pilot", action="store_true")
    p_ext.add_argument("--overwrite", action="store_true")

    # 3. build-subset
    p_bld = sub.add_parser("build-subset", help="Build typed Zstd Parquet subset & manifest from extracted block `.csv.gz` files.")
    p_bld.add_argument("--raw-blocks-dir", type=Path, default=DEFAULT_RAW_BLOCKS_DIR)
    p_bld.add_argument("--redteam-gz", type=Path, default=DEFAULT_RAW_REDTEAM)
    p_bld.add_argument("--output-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_bld.add_argument("--dataset-version", type=str, default="1.0.0")
    p_bld.add_argument("--overwrite", action="store_true")

    # 4. validate-config
    p_cfg = sub.add_parser("validate-config", help="Validate dataset hashes and freeze protocol specification + checksum.")
    p_cfg.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_cfg.add_argument("--protocol-out", type=Path, default=DEFAULT_ARTIFACTS_DIR / "experiment_protocol_v1.0.0.json")
    p_cfg.add_argument("--expected-manifest-sha256", type=str, default=ACCEPTED_LANL_MANIFEST_SHA256)
    p_cfg.add_argument("--verify-existing", type=Path, default=None)

    # 5. train
    p_trn = sub.add_parser("train", help="Run full Phase 3C training, validation, hybrid, and ablation suite.")
    p_trn.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_trn.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    p_trn.add_argument("--expected-manifest-sha256", type=str, default=ACCEPTED_LANL_MANIFEST_SHA256)

    # 6. evaluate-val
    p_val = sub.add_parser("evaluate-val", help="Evaluate a saved verified bundle on the strict validation partition.")
    p_val.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_val.add_argument("--bundle-dir", type=Path, required=True)
    p_val.add_argument("--protocol", type=Path, default=None)
    p_val.add_argument("--expected-manifest-sha256", type=str, default=ACCEPTED_LANL_MANIFEST_SHA256)

    # 7. evaluate-test (locked comparative gate)
    p_tst = sub.add_parser(
        "evaluate-test",
        help="Locked comparative held-out test evaluation across all 4 frozen tiers (fails closed unless --authorize-locked-test).",
    )
    p_tst.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_tst.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    p_tst.add_argument("--protocol", type=Path, default=None)
    p_tst.add_argument("--evaluation-spec", type=Path, default=DEFAULT_EVALUATION_SPEC_PATH)
    p_tst.add_argument("--output", type=Path, default=None)
    p_tst.add_argument("--expected-manifest-sha256", type=str, default=None)
    p_tst.add_argument("--authorize-locked-test", action="store_true")
    p_tst.add_argument(
        "--describe-scope",
        action="store_true",
        help="Print locked comparative test scope without reading test Parquet.",
    )
    p_tst.add_argument(
        "--recovery-authorization",
        type=Path,
        default=None,
        help="Separate reviewed owner recovery JSON allowing retry only after an interrupted/failed reservation.",
    )

    # 8. verify-compat (safe validation-only compatibility + invariance verification)
    p_cmp = sub.add_parser(
        "verify-compat",
        help="Verify saved bundle invariance on validation only and write external provenance compatibility records.",
    )
    p_cmp.add_argument("--processed-dir", type=Path, default=DEFAULT_PROCESSED_DIR)
    p_cmp.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    p_cmp.add_argument("--protocol", type=Path, default=None)
    p_cmp.add_argument("--evaluation-spec", type=Path, default=DEFAULT_EVALUATION_SPEC_PATH)
    p_cmp.add_argument("--no-write", action="store_true")

    # 9. generate-report
    p_rep = sub.add_parser("generate-report", help="Render comparative Markdown report from saved Phase 3C results JSON.")
    p_rep.add_argument("--results-json", type=Path, required=True)
    p_rep.add_argument("--report-md", type=Path, required=True)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "verify-dataset":
        expected = None if args.expected_manifest_sha256 == "NONE" else args.expected_manifest_sha256
        res = verify_accepted_lanl_dataset(
            processed_dir=args.processed_dir,
            manifest_path=args.manifest,
            expected_manifest_sha256=expected,
            check_parquet_hashes=not args.no_hash_check,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "extract-blocks":
        bounds = list(DEFAULT_SUBSET_BLOCK_BOUNDS)
        if args.include_pilot:
            bounds.insert(0, DEFAULT_PILOT_BLOCK_BOUNDS)
        res = extract_lanl_contiguous_blocks(
            auth_gz_path=args.auth_gz,
            block_bounds=bounds,
            output_dir=args.output_dir,
            overwrite=args.overwrite,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "build-subset":
        res = build_reproducible_lanl_subset(
            raw_blocks_dir=args.raw_blocks_dir,
            redteam_path=args.redteam_gz,
            output_dir=args.output_dir,
            dataset_version=args.dataset_version,
            overwrite=args.overwrite,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "validate-config":
        if args.verify_existing is not None:
            res = verify_frozen_protocol(args.verify_existing)
        else:
            expected = None if args.expected_manifest_sha256 == "NONE" else args.expected_manifest_sha256
            res = build_frozen_protocol(
                processed_dir=args.processed_dir,
                repo_root=_repo_root(),
                protocol_out_path=args.protocol_out,
                expected_manifest_sha256=expected,
            )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "train":
        expected = None if args.expected_manifest_sha256 == "NONE" else args.expected_manifest_sha256
        res = run_phase3c_training_and_validation(
            processed_dir=args.processed_dir,
            artifacts_dir=args.artifacts_dir,
            repo_root=_repo_root(),
            expected_manifest_sha256=expected,
        )
        print(json.dumps({
            "results_json_path": res["results_json_path"],
            "results_json_sha256": res["results_json_sha256"],
            "protocol_sha256": res["protocol_sha256"],
            "total_wall_seconds": res["total_wall_seconds"],
            "peak_memory_mb": res["peak_memory_mb"],
            "best_rule": res["tier1_deterministic"]["best_candidate_id"],
            "best_logreg": res["tier2_logistic_regression"]["best_candidate_id"],
            "best_xgb": res["tier3_xgboost"]["best_candidate_id"],
        }, indent=2, sort_keys=True))
        return 0

    if args.command == "evaluate-val":
        expected = None if args.expected_manifest_sha256 == "NONE" else args.expected_manifest_sha256
        res = evaluate_bundle_on_validation(
            processed_dir=args.processed_dir,
            bundle_dir=args.bundle_dir,
            protocol_path=args.protocol,
            expected_manifest_sha256=expected,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "evaluate-test":
        expected = None if args.expected_manifest_sha256 == "NONE" else args.expected_manifest_sha256
        if args.describe_scope:
            res = describe_comparative_test_scope(
                processed_dir=args.processed_dir,
                artifacts_dir=args.artifacts_dir,
                protocol_path=args.protocol,
                evaluation_spec_path=args.evaluation_spec,
                authorize_locked_test=args.authorize_locked_test,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        res = run_comparative_locked_test_evaluation(
            processed_dir=args.processed_dir,
            artifacts_dir=args.artifacts_dir,
            output_path=args.output,
            protocol_path=args.protocol,
            evaluation_spec_path=args.evaluation_spec,
            authorize_locked_test=args.authorize_locked_test,
            recovery_authorization_path=args.recovery_authorization,
            expected_manifest_sha256=expected,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "verify-compat":
        res = verify_validation_compatibility_and_write_records(
            processed_dir=args.processed_dir,
            artifacts_dir=args.artifacts_dir,
            repo_root=_repo_root(),
            protocol_path=args.protocol,
            evaluation_spec_path=args.evaluation_spec,
            write_compat_files=not args.no_write,
        )
        print(json.dumps({
            "status": res["status"],
            "invariance_checks": res["invariance_checks"],
            "evaluation_compatibility_path": res.get("evaluation_compatibility_path"),
            "evaluation_compatibility_sha256": res.get("evaluation_compatibility_sha256"),
            "validation_compatibility_path": res.get("validation_compatibility_path"),
            "validation_compatibility_sha256": res.get("validation_compatibility_sha256"),
            "corrected_hybrid_or_union_budgets_5h": res["validation_compatibility_addendum"]["corrected_hybrid_or_union_budgets_5h"],
        }, indent=2, sort_keys=True))
        return 0

    if args.command == "generate-report":
        out_p = generate_benchmark_markdown_report(args.results_json, args.report_md)
        print(json.dumps({"report_md_path": str(out_p)}, indent=2))
        return 0

    parser.print_help()
    return 2
