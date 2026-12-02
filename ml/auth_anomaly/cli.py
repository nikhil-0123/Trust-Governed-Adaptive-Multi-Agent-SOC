"""
Offline CLI Entrypoint for TGAM-SOC Native Windows Authentication ML Pipeline (`ml.auth_anomaly`).

Enforces strict isolation from frozen `windows-telemetry/` runtime state, `SOC/` databases,
and repository source directories while exposing reproducible readiness checks, read-only
capture helpers, independent scenario validation, dataset assembly, and pilot audits.
"""

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WIN_TELEMETRY_ROOT = str(_REPO_ROOT / "windows-telemetry")
if _WIN_TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _WIN_TELEMETRY_ROOT)

from detection.features import BusinessHoursConfig  # noqa: E402

from .collector import OfflineSecurityAuthCollector, validate_isolated_ml_paths
from .dataset_builder import (
    DatasetBuildConfig,
    analyze_dataset_statistics,
    build_auth_feature_dataset,
    compute_file_sha256,
    load_exported_rows,
)
from .models import (
    DEFAULT_DETECTOR_NAME,
    DEFAULT_MODEL_VERSION,
    ModelTrainingConfig,
    train_and_export_xgboost_model,
)
from .scenarios import (
    load_scenario_manifest,
    scenario_manifest_to_label_assignments,
    validate_scenario_manifest,
    validate_v2_pilot_manifest,
)
from .schema import AuthDatasetRow, validate_feature_row
from .splitting import assess_pilot_and_training_readiness


DEFAULT_EXTERNAL_LAB_ROOT = Path(r"D:\TGAM-SOC-Datasets\native_windows_lab")


def _load_salt(args: argparse.Namespace) -> str:
    salt_env = getattr(args, "salt_env", "TGAM_ML_PSEUDONYM_SALT")
    salt = os.getenv(salt_env, "")
    if not salt and getattr(args, "salt", None):
        salt = str(args.salt)
    if not salt or len(salt) < 8:
        raise ValueError(
            f"Pseudonymization salt (>= 8 chars) is required via environment variable '{salt_env}'."
        )
    return salt


def _load_exported_rows(dataset_path: Path) -> List[AuthDatasetRow]:
    return load_exported_rows(dataset_path)


def cmd_readiness(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    output_dir = Path(args.output_dir)
    validate_isolated_ml_paths(state_dir, output_dir)
    if args.dry_run:
        report: Dict[str, Any] = {
            "dry_run": True,
            "state_dir": str(state_dir.resolve()),
            "output_dir": str(output_dir.resolve()),
            "paths_isolated": True,
            "planned_read_only_commands": [
                "wevtutil gl Security",
                "wevtutil qe Security /c:1 /f:xml",
                "wevtutil qe Security /c:1 /rd:true /f:xml",
                "auditpol /get /category:Logon/Logoff",
                "tzutil /g",
                "w32tm /query /status",
            ],
        }
    else:
        collector = OfflineSecurityAuthCollector(state_dir=state_dir, output_dir=output_dir)
        report = collector.assess_readiness(min_recommended_log_bytes=args.min_log_bytes)
    if args.out_json:
        out_p = Path(args.out_json)
        validate_isolated_ml_paths(state_dir, out_p.parent)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    output_dir = Path(args.output_dir)
    validate_isolated_ml_paths(state_dir, output_dir)
    if args.dry_run:
        preview = {
            "dry_run": True,
            "session_id": args.session_id,
            "state_dir": str(state_dir.resolve()),
            "output_dir": str(output_dir.resolve()),
            "paths_isolated": True,
            "batch_size": args.batch_size,
            "max_batches": args.max_batches,
            "read_only_xpath": "*[System[(EventID=4624 or EventID=4625) and EventRecordID > <checkpoint>]]",
        }
        print(json.dumps(preview, indent=2, sort_keys=True))
        return 0

    collector = OfflineSecurityAuthCollector(
        state_dir=state_dir,
        output_dir=output_dir,
        batch_size=args.batch_size,
    )
    summary = collector.collect_incremental(
        session_id=args.session_id,
        max_batches=args.max_batches,
        output_filename=args.output_filename,
    )
    print(json.dumps(asdict(summary), indent=2, sort_keys=True))
    return 0


def cmd_validate_scenarios(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    records = load_scenario_manifest(manifest_path)
    if args.v1_compat:
        validate_scenario_manifest(records)
        summary: Dict[str, Any] = {
            "manifest_path": str(manifest_path),
            "validation_mode": "v1_compat",
            "total": len(records),
        }
    else:
        counts = validate_v2_pilot_manifest(records)
        summary = {
            "manifest_path": str(manifest_path),
            "validation_mode": "v2_strict",
            **counts,
        }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def cmd_build_dataset(args: argparse.Namespace) -> int:
    raw_paths = [Path(p) for p in args.raw_jsonl]
    manifest_path = Path(args.scenario_manifest)
    output_dir = Path(args.output_dir)
    quarantine_path = Path(args.quarantine_unlabeled) if args.quarantine_unlabeled else None

    for p in raw_paths:
        validate_isolated_ml_paths(p.parent, output_dir)
    if quarantine_path is not None:
        validate_isolated_ml_paths(quarantine_path.parent, output_dir)

    records = load_scenario_manifest(manifest_path)
    assignments = scenario_manifest_to_label_assignments(
        records,
        exclude_incomplete_coverage=True,
        require_v2_evidence=not args.v1_compat,
    )

    if args.dry_run:
        preview = {
            "dry_run": True,
            "raw_files": [str(p) for p in raw_paths],
            "scenario_records_loaded": len(records),
            "supervised_label_assignments": len(assignments),
            "output_dir": str(output_dir.resolve()),
            "quarantine_unlabeled_path": str(quarantine_path.resolve()) if quarantine_path else None,
            "output_format": args.output_format,
        }
        print(json.dumps(preview, indent=2, sort_keys=True))
        return 0

    salt = _load_salt(args)
    bh = BusinessHoursConfig(
        iana_timezone=args.timezone,
        workdays=(0, 1, 2, 3, 4),
        work_start_hour=args.work_start_hour,
        work_end_hour=args.work_end_hour,
    )
    cfg = DatasetBuildConfig(
        dataset_name=args.dataset_name,
        dataset_version=args.dataset_version,
        business_hours=bh,
        pseudonymization_salt=salt,
        exclude_unpredictable_rows=not args.keep_unpredictable,
        output_format=args.output_format,
        replay_order=args.replay_order,
    )
    rows, manifest = build_auth_feature_dataset(
        raw_event_paths=raw_paths,
        label_assignments=assignments,
        output_dir=output_dir,
        config=cfg,
        quarantine_unlabeled_path=quarantine_path,
    )
    readiness = assess_pilot_and_training_readiness(rows)
    result = {
        "manifest": asdict(manifest),
        "pilot_and_training_readiness": readiness,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_audit_pilot(args: argparse.Namespace) -> int:
    dataset_path = Path(args.dataset)
    actual_sha = compute_file_sha256(dataset_path)
    manifest_sha = None
    if args.manifest:
        manifest_obj = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        manifest_sha = manifest_obj.get("output_sha256")
        if manifest_sha and manifest_sha != actual_sha:
            raise ValueError(
                f"Dataset SHA-256 mismatch against manifest: expected {manifest_sha}, got {actual_sha}"
            )

    rows = _load_exported_rows(dataset_path)
    stats = analyze_dataset_statistics(rows)
    readiness = assess_pilot_and_training_readiness(rows)
    report = {
        "dataset_path": str(dataset_path),
        "verified_sha256": actual_sha,
        "manifest_sha256": manifest_sha,
        "statistics": stats,
        "pilot_and_training_readiness": readiness,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def cmd_train_xgb(args: argparse.Namespace) -> int:
    dataset_path = Path(args.dataset)
    manifest_path = Path(args.dataset_manifest) if args.dataset_manifest else None
    output_dir = Path(args.output_dir)
    validate_isolated_ml_paths(dataset_path.parent, output_dir)

    if args.dry_run:
        preview = {
            "dry_run": True,
            "dataset_path": str(dataset_path.resolve()),
            "dataset_manifest_path": str(manifest_path.resolve()) if manifest_path else None,
            "output_dir": str(output_dir.resolve()),
            "model_name": args.model_name,
            "model_version": args.model_version,
            "model_format": args.model_format,
            "calibration_method": args.calibration,
            "embargo_seconds": float(args.embargo_seconds),
        }
        print(json.dumps(preview, indent=2, sort_keys=True))
        return 0

    bh = BusinessHoursConfig(
        iana_timezone=args.timezone,
        workdays=(0, 1, 2, 3, 4),
        work_start_hour=args.work_start_hour,
        work_end_hour=args.work_end_hour,
    )
    cfg = ModelTrainingConfig(
        model_name=args.model_name,
        model_version=args.model_version,
        detector_version=args.detector_version,
        model_format=args.model_format,
        random_state=args.random_state,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        learning_rate=args.learning_rate,
        calibration_method=args.calibration,
        target_max_fpr=args.target_max_fpr,
        embargo_seconds=args.embargo_seconds,
        allow_synthetic_fixtures=bool(args.allow_simulated_fixtures),
    )
    result = train_and_export_xgboost_model(
        output_dir=output_dir,
        config=cfg,
        business_hours=bh,
        dataset_path=dataset_path,
        dataset_manifest_path=manifest_path,
    )
    summary = {
        "model_path": str(result.model_path),
        "manifest_path": str(result.manifest_path),
        "model_artifact_digest": result.manifest["model_artifact_digest"],
        "detector_revision": result.manifest["detector_revision"],
        "deployment_eligibility": result.manifest["deployment_eligibility"],
        "split_summary": result.split_summary,
        "metrics": result.metrics,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m ml.auth_anomaly",
        description="TGAM-SOC Offline Native Windows Authentication Lab Tooling",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ready = sub.add_parser("readiness", help="Non-mutating host/VM collection readiness check")
    p_ready.add_argument("--state-dir", default=str(DEFAULT_EXTERNAL_LAB_ROOT / "collector_state"))
    p_ready.add_argument("--output-dir", default=str(DEFAULT_EXTERNAL_LAB_ROOT / "raw"))
    p_ready.add_argument("--min-log-bytes", type=int, default=134_217_728)
    p_ready.add_argument("--out-json", default=None)
    p_ready.add_argument("--dry-run", action="store_true")
    p_ready.set_defaults(func=cmd_readiness)

    p_coll = sub.add_parser("collect", help="Incremental read-only Security 4624/4625 offline export")
    p_coll.add_argument("--session-id", required=True)
    p_coll.add_argument("--state-dir", default=str(DEFAULT_EXTERNAL_LAB_ROOT / "collector_state"))
    p_coll.add_argument("--output-dir", default=str(DEFAULT_EXTERNAL_LAB_ROOT / "raw"))
    p_coll.add_argument("--output-filename", default=None)
    p_coll.add_argument("--batch-size", type=int, default=250)
    p_coll.add_argument("--max-batches", type=int, default=20)
    p_coll.add_argument("--dry-run", action="store_true")
    p_coll.set_defaults(func=cmd_collect)

    p_val = sub.add_parser("validate-scenarios", help="Validate independent scenario ground-truth manifest")
    p_val.add_argument("--manifest", required=True)
    p_val.add_argument("--v1-compat", action="store_true")
    p_val.set_defaults(func=cmd_validate_scenarios)

    p_build = sub.add_parser("build-dataset", help="Build pseudonymized causal auth_anomaly_features_v1 dataset")
    p_build.add_argument("--raw-jsonl", nargs="+", required=True)
    p_build.add_argument("--scenario-manifest", required=True)
    p_build.add_argument("--output-dir", default=str(DEFAULT_EXTERNAL_LAB_ROOT / "processed"))
    p_build.add_argument("--quarantine-unlabeled", default=None)
    p_build.add_argument("--dataset-name", default="tgam_native_lab")
    p_build.add_argument("--dataset-version", default="1.0.0")
    p_build.add_argument("--output-format", choices=("jsonl", "parquet"), default="jsonl")
    p_build.add_argument("--replay-order", choices=("auto", "arrival", "chronological"), default="auto")
    p_build.add_argument("--timezone", default="Asia/Kolkata")
    p_build.add_argument("--work-start-hour", type=int, default=8)
    p_build.add_argument("--work-end-hour", type=int, default=18)
    p_build.add_argument("--salt-env", default="TGAM_ML_PSEUDONYM_SALT")
    p_build.add_argument("--salt", default=None, help="Prefer --salt-env for real sessions")
    p_build.add_argument("--keep-unpredictable", action="store_true")
    p_build.add_argument("--v1-compat", action="store_true")
    p_build.add_argument("--dry-run", action="store_true")
    p_build.set_defaults(func=cmd_build_dataset)

    p_audit = sub.add_parser("audit-pilot", help="Verify exported dataset integrity and Phase 3B-L acceptance")
    p_audit.add_argument("--dataset", required=True)
    p_audit.add_argument("--manifest", default=None)
    p_audit.set_defaults(func=cmd_audit_pilot)

    p_train = sub.add_parser("train-xgb", help="Train, evaluate, and export XGBoost auth anomaly model + manifest")
    p_train.add_argument("--dataset", required=True)
    p_train.add_argument("--dataset-manifest", default=None)
    p_train.add_argument("--output-dir", default=str(DEFAULT_EXTERNAL_LAB_ROOT / "models"))
    p_train.add_argument("--model-name", default=DEFAULT_DETECTOR_NAME)
    p_train.add_argument("--model-version", default=DEFAULT_MODEL_VERSION)
    p_train.add_argument("--detector-version", default="1.1.0")
    p_train.add_argument("--model-format", choices=("ubj", "json"), default="ubj")
    p_train.add_argument("--random-state", type=int, default=42)
    p_train.add_argument("--n-estimators", type=int, default=200)
    p_train.add_argument("--max-depth", type=int, default=4)
    p_train.add_argument("--learning-rate", type=float, default=0.05)
    p_train.add_argument("--calibration", choices=("none", "sigmoid"), default="none")
    p_train.add_argument("--target-max-fpr", type=float, default=0.05)
    p_train.add_argument("--embargo-seconds", type=float, default=900.0)
    p_train.add_argument("--timezone", default="Asia/Kolkata")
    p_train.add_argument("--work-start-hour", type=int, default=8)
    p_train.add_argument("--work-end-hour", type=int, default=18)
    p_train.add_argument("--allow-simulated-fixtures", action="store_true")
    p_train.add_argument("--dry-run", action="store_true")
    p_train.set_defaults(func=cmd_train_xgb)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
