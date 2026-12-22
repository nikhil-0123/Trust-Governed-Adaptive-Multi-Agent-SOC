"""
Executable CLI for Ubuntu Native ML Dataset Audit & Model Training (W32).

Connects `audit_ubuntu_dataset_quality()`, `train_ubuntu_isolation_forest()`,
and `train_ubuntu_xgboost()` to real command-line entry points.

Usage:
  python scripts/run_ubuntu_ml_pipeline.py audit --input <ubuntu_features.jsonl>
  python scripts/run_ubuntu_ml_pipeline.py train-iforest --input <ubuntu_features.jsonl> --output <dir>
  python scripts/run_ubuntu_ml_pipeline.py train-xgb --input <ubuntu_features.jsonl> --output <dir>
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from ml.native_ml.ubuntu_pipeline import (  # noqa: E402
    UbuntuDatasetUnavailableError,
    audit_ubuntu_dataset_quality,
    train_ubuntu_isolation_forest,
    train_ubuntu_xgboost,
)


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="TGAM-SOC Ubuntu Native ML CLI (W32)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit Ubuntu native feature JSONL quality")
    p_audit.add_argument("--input", type=Path, required=True)

    p_if = sub.add_parser("train-iforest", help="Train EXPERIMENTAL/shadow Ubuntu Isolation Forest")
    p_if.add_argument("--input", type=Path, required=True)
    p_if.add_argument("--output", type=Path, required=True)
    p_if.add_argument("--model-id", default="ubuntu_iforest_v1")
    p_if.add_argument("--model-version", default="1.0.0")

    p_xgb = sub.add_parser("train-xgb", help="Train EXPERIMENTAL/shadow Ubuntu XGBoost classifier")
    p_xgb.add_argument("--input", type=Path, required=True)
    p_xgb.add_argument("--output", type=Path, required=True)
    p_xgb.add_argument("--model-id", default="ubuntu_xgb_v1")
    p_xgb.add_argument("--model-version", default="1.0.0")

    args = parser.parse_args()
    if not args.input.exists():
        raise SystemExit(f"Dataset file not found: {args.input}")

    rows = _load_jsonl(args.input)
    try:
        if args.cmd == "audit":
            out = audit_ubuntu_dataset_quality(rows)
        elif args.cmd == "train-iforest":
            out = train_ubuntu_isolation_forest(
                rows,
                args.output,
                model_id=args.model_id,
                model_version=args.model_version,
            )
        else:
            out = train_ubuntu_xgboost(
                rows,
                args.output,
                model_id=args.model_id,
                model_version=args.model_version,
            )
    except UbuntuDatasetUnavailableError as exc:
        raise SystemExit(f"TRAINING_BLOCKED: {exc}") from exc

    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
