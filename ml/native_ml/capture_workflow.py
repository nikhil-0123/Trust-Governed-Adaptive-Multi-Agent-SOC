"""
Phase 3D Tasks B, C & D: Executable Read-Only Physical Data-Quality Capture Workflow
for PC2 (Windows Employee) and PC3 (Ubuntu Employee).

Reads exported normalized JSONL, endpoint detections JSONL (`detections.jsonl`), or
read-only `outbox.db` SQLite databases via `export_adapter`, rejects rule/Event-ID/LLM
pseudo-labels, verifies accurate Git + working-tree source provenance, runs native
feature extraction and qualification gates, and emits a physical acceptance manifest.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import sklearn
import xgboost as xgb

from .collection_acceptance import PhysicalSessionSpec, build_physical_acceptance_manifest
from .export_adapter import load_endpoint_exports_readonly
from .features import get_schema_spec
from .qualification import (
    FORBIDDEN_EVENT_TYPE_LABEL_RE,
    FORBIDDEN_RULE_LABEL_RE,
    LabelCategory,
    NativeScenarioLabel,
    QualificationPolicy,
    QualificationStatus,
    build_native_dataset,
    qualify_native_dataset,
)

CAPTURE_WORKFLOW_VERSION = "1.1.0"
FORBIDDEN_LLM_PROVENANCE_TOKENS = ("llm", "autonomous_ai", "model_auto", "self_learning")

_PROVENANCE_SOURCE_GLOBS = (
    "ml/native_ml/*.py",
    "ml/auth_anomaly/*.py",
    "windows-telemetry/pipeline.py",
    "windows-telemetry/canonical.py",
    "windows-telemetry/config/*.py",
    "windows-telemetry/collectors/*.py",
    "windows-telemetry/normalizer/*.py",
    "windows-telemetry/detection/*.py",
    "windows-telemetry/output/*.py",
    "ubuntu-telemetry/pipeline.py",
    "ubuntu-telemetry/canonical.py",
    "ubuntu-telemetry/config/*.py",
    "ubuntu-telemetry/collectors/*.py",
    "ubuntu-telemetry/normalizer/*.py",
    "ubuntu-telemetry/detection/*.py",
    "ubuntu-telemetry/output/*.py",
    "SOC/backend/app/ml_shadow.py",
    "docs/contracts/normalized_event_contract_v1.schema.json",
)


def _parse_utc_epoch(raw_ts: str) -> float:
    text = str(raw_ts or "").strip()
    if not text:
        raise ValueError("Empty UTC timestamp in physical session specification")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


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
    out_p = Path(path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_p.with_name(out_p.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, out_p)


def compute_source_fingerprint_sha256(repo_root: Optional[Path] = None) -> str:
    """
    Compute a deterministic SHA-256 fingerprint across Phase 3D source files,
    normalizing CRLF/CR text line endings to LF so identical source matches across Windows and Unix checkouts.
    Exact-byte SHA-256 continues to be used separately for datasets and model artifacts via `_sha256_file`.
    """
    root = Path(repo_root or Path(__file__).resolve().parents[2]).resolve()
    files: List[Path] = []
    for pattern in _PROVENANCE_SOURCE_GLOBS:
        files.extend(root.glob(pattern))
    unique_sorted = sorted({p.resolve() for p in files if p.is_file()}, key=lambda p: p.relative_to(root).as_posix())
    h = hashlib.sha256()
    for p in unique_sorted:
        rel = p.relative_to(root).as_posix().encode("utf-8")
        h.update(rel)
        h.update(b"\x00")
        raw = p.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        h.update(raw)
        h.update(b"\x00")
    return h.hexdigest()


def collect_source_provenance(
    repo_root: Optional[Path] = None,
    *,
    os_name: str,
    agent_version: Optional[str] = None,
    normalizer_version: Optional[str] = None,
    requested_revision: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Capture truthful Git commit, branch, dirty-state, source fingerprint, schema version,
    and endpoint metadata. Rejects attributing uncommitted source to a clean commit SHA.
    """
    root = Path(repo_root or Path(__file__).resolve().parents[2]).resolve()
    schema_ver, _ = get_schema_spec(os_name)
    fingerprint = compute_source_fingerprint_sha256(root)

    git_commit: Optional[str] = None
    git_branch: Optional[str] = None
    dirty_paths: List[str] = []
    git_available = (root / ".git").exists()

    if git_available:
        try:
            r_head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
            r_br = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            r_st = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain=v1", "-uall"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if r_head.returncode == 0:
                git_commit = r_head.stdout.strip()
            if r_br.returncode == 0:
                git_branch = r_br.stdout.strip()
            if r_st.returncode == 0:
                dirty_paths = [line.strip() for line in r_st.stdout.splitlines() if line.strip()]
        except Exception:
            pass

    working_tree_dirty = bool(dirty_paths)
    if requested_revision:
        req = requested_revision.strip()
        if git_commit and working_tree_dirty and git_commit.startswith(req.rstrip("-dirty")) and "-dirty" not in req.lower():
            raise ValueError(
                f"Refusing to label dirty working tree as clean commit '{req}'; working tree has "
                f"{len(dirty_paths)} uncommitted path(s)."
            )
        effective_revision = req
    elif git_commit:
        short_sha = git_commit[:12]
        effective_revision = f"{short_sha}-dirty" if working_tree_dirty else short_sha
    else:
        effective_revision = f"export-{fingerprint[:12]}"

    return {
        "git_available": git_available and git_commit is not None,
        "git_commit": git_commit or "unavailable",
        "git_branch": git_branch or "unavailable",
        "working_tree_dirty": working_tree_dirty,
        "dirty_paths_count": len(dirty_paths),
        "effective_source_revision": effective_revision,
        "source_fingerprint_sha256": fingerprint,
        "capture_workflow_version": CAPTURE_WORKFLOW_VERSION,
        "native_feature_schema_version": schema_ver,
        "normalizer_version": normalizer_version or "contract_v1_v2_source_identity",
        "fingerprint_line_ending_normalization": "lf_normalized_source_text",
        "endpoint_os": os_name.strip().lower(),
        "agent_version": agent_version or "unknown",
        "uncommitted_code_present": working_tree_dirty or git_commit is None,
        "provenance_honesty_notice": (
            "Working tree contains uncommitted modifications; source_fingerprint_sha256 identifies exact code."
            if working_tree_dirty
            else "Matches committed HEAD or clean source export snapshot identified by source_fingerprint_sha256."
        ),
    }


def load_physical_sessions(sessions_json_path: Path, expected_os: str) -> Tuple[List[PhysicalSessionSpec], str]:
    """Load and validate PhysicalSessionSpec entries read-only from JSON without label fabrication."""
    path = Path(sessions_json_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Sessions manifest file not found: {path}")

    raw_obj = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw_obj, dict):
        raw_list = raw_obj.get("sessions", [])
    elif isinstance(raw_obj, list):
        raw_list = raw_obj
    else:
        raise ValueError("Sessions JSON must be a list of session objects or {'sessions': [...]}")

    norm_os = expected_os.strip().lower()
    specs: List[PhysicalSessionSpec] = []
    for item in raw_list:
        if not isinstance(item, dict):
            raise ValueError("Each session entry must be a JSON object")
        prov = str(item.get("ground_truth_provenance") or "").strip()
        if not prov:
            raise ValueError(f"Session '{item.get('session_id')}' missing ground_truth_provenance")
        if FORBIDDEN_RULE_LABEL_RE.search(prov) or FORBIDDEN_EVENT_TYPE_LABEL_RE.search(prov):
            raise ValueError(
                f"Session '{item.get('session_id')}' uses prohibited rule or event-type provenance: {prov!r}"
            )
        low_prov = prov.lower()
        if any(tok in low_prov for tok in FORBIDDEN_LLM_PROVENANCE_TOKENS):
            raise ValueError(
                f"Session '{item.get('session_id')}' uses prohibited LLM/autonomous label provenance: {prov!r}"
            )

        spec = PhysicalSessionSpec(
            session_id=str(item["session_id"]),
            os_name=str(item["os_name"]).strip().lower(),
            host_identity=str(item["host_identity"]),
            agent_id=str(item["agent_id"]),
            activity_class=str(item["activity_class"]),
            start_timestamp_utc=str(item["start_timestamp_utc"]),
            end_timestamp_utc=str(item["end_timestamp_utc"]),
            expected_channels=tuple(str(c) for c in (item.get("expected_channels") or ())),
            ground_truth_provenance=prov,
            independent_evidence_ref=item.get("independent_evidence_ref"),
            attacker_source_ip_pseudonym=item.get("attacker_source_ip_pseudonym"),
            agent_version=item.get("agent_version"),
            normalizer_version=item.get("normalizer_version"),
            clock_offset_seconds=item.get("clock_offset_seconds"),
            notes=str(item.get("notes") or ""),
        )
        if spec.os_name != norm_os:
            raise ValueError(
                f"Session '{spec.session_id}' OS '{spec.os_name}' does not match workflow OS '{norm_os}'"
            )
        specs.append(spec)

    return specs, _sha256_file(path)


def _sessions_to_scenarios(sessions: Sequence[PhysicalSessionSpec]) -> List[NativeScenarioLabel]:
    scenarios: List[NativeScenarioLabel] = []
    for sess in sessions:
        origin_default = "genuine_windows" if sess.os_name == "windows" else "genuine_ubuntu"
        t_start = _parse_utc_epoch(sess.start_timestamp_utc)
        t_end = _parse_utc_epoch(sess.end_timestamp_utc)

        if sess.activity_class == "verified_benign":
            cat = LabelCategory.VERIFIED_BENIGN
            origin = origin_default
        elif sess.activity_class == "verified_positive_controlled_attack":
            cat = LabelCategory.VERIFIED_POSITIVE
            origin = origin_default
        elif sess.activity_class == "synthetic_fixture":
            cat = LabelCategory.SYNTHETIC_OR_FIXTURE
            origin = "simulated_test_fixture"
        elif sess.activity_class == "ambiguous_excluded":
            cat = LabelCategory.AMBIGUOUS
            origin = origin_default
        else:
            continue

        scenarios.append(
            NativeScenarioLabel(
                scenario_id=sess.session_id,
                os_name=sess.os_name,
                start_epoch=t_start,
                end_epoch=t_end,
                label_category=cat,
                label_source=sess.ground_truth_provenance,
                telemetry_origin=origin,
                hostname=sess.host_identity,
                agent_id=sess.agent_id,
                independent_evidence_ref=sess.independent_evidence_ref,
            )
        )
    return scenarios


def _evaluate_capture_completeness(
    *,
    export_meta: Mapping[str, Any],
    sessions: Sequence[PhysicalSessionSpec],
    records: Sequence[Any],
) -> Dict[str, Any]:
    """
    Evaluate all 8 capture completeness and failure-evidence dimensions without inferring
    completeness merely from the presence of routine non-alert observations.
    """
    source_kind = str(export_meta.get("source_dataset_kind") or "")
    has_routine = bool(export_meta.get("has_routine_non_alert_observations"))
    sidecar_present = bool(export_meta.get("capture_metadata_present"))
    rotation_count = int(export_meta.get("rotation_count") or 0)
    expired_count = int(export_meta.get("expired_files_removed_count") or 0)
    expired_bytes = int(export_meta.get("expired_bytes_removed_total") or 0)
    write_attempts = export_meta.get("exporter_write_attempts")
    write_failures = int(export_meta.get("exporter_write_failures") or 0)
    last_error = export_meta.get("last_exporter_error")
    missing_id_count = int(export_meta.get("missing_event_id_count") or 0)
    duplicate_count = int(export_meta.get("duplicate_observation_count") or 0)
    late_count = int(export_meta.get("late_out_of_order_count") or 0)
    transfer_reasons = list(export_meta.get("transfer_incompleteness_reasons") or [])
    gaps = list(export_meta.get("collector_visibility_gaps") or [])
    observed_channels = set(export_meta.get("observed_channels") or [])
    observed_channels.update(str(getattr(r, "channel", "") or "") for r in records if getattr(r, "channel", None))
    verified_hashes = list(export_meta.get("verified_file_hashes") or [])
    utc_obs = dict(export_meta.get("utc_coverage_observed") or {})
    first_ts = _parse_utc_epoch(utc_obs["first_observed_utc"]) if utc_obs.get("first_observed_utc") else None
    last_ts = _parse_utc_epoch(utc_obs["last_observed_utc"]) if utc_obs.get("last_observed_utc") else None
    duration_seconds = round(max(0.0, last_ts - first_ts), 3) if (first_ts is not None and last_ts is not None) else None

    gap_by_channel: Dict[str, List[Dict[str, Any]]] = {}
    error_gaps: List[Dict[str, Any]] = []
    for g in gaps:
        ch = str(g.get("channel") or "unknown")
        gap_by_channel.setdefault(ch, []).append(dict(g))
        if str(g.get("gap_kind") or "collector_error") == "collector_error":
            error_gaps.append(dict(g))

    complete_intervals: List[Dict[str, Any]] = []
    partial_intervals: List[Dict[str, Any]] = []
    missing_expected_channels: List[str] = []

    for sess in sessions:
        s_start = _parse_utc_epoch(sess.start_timestamp_utc)
        s_end = _parse_utc_epoch(sess.end_timestamp_utc)
        in_win = [
            r
            for r in records
            if r.observed_epoch >= s_start
            and r.observed_epoch <= s_end
            and (not sess.host_identity or r.hostname == sess.host_identity)
            and (not sess.agent_id or r.agent_id == sess.agent_id)
        ]
        sess_reasons: List[str] = []
        if not in_win:
            sess_reasons.append("zero_observations_in_session_window")
        for exp_ch in sess.expected_channels:
            ch_str = str(exp_ch)
            if ch_str not in observed_channels:
                sess_reasons.append(f"missing_expected_channel:{ch_str}")
                if ch_str not in missing_expected_channels:
                    missing_expected_channels.append(ch_str)
            for ch_gap in gap_by_channel.get(ch_str, []):
                sess_reasons.append(f"collector_gap:{ch_str}:{ch_gap.get('gap_kind')}")
        if expired_count > 0:
            sess_reasons.append("rotated_files_expired")
        if write_failures > 0:
            sess_reasons.append("exporter_write_failures")
        if transfer_reasons:
            sess_reasons.append("data_transfer_incomplete_or_unverified")

        entry = {
            "session_id": sess.session_id,
            "activity_class": sess.activity_class,
            "start_timestamp_utc": sess.start_timestamp_utc,
            "end_timestamp_utc": sess.end_timestamp_utc,
            "observed_record_count": len(in_win),
            "expected_channels": list(sess.expected_channels),
            "partial_reasons": sorted(set(sess_reasons)),
        }
        if sess_reasons or source_kind != "complete_normalized_export" or not has_routine:
            partial_intervals.append(entry)
        else:
            complete_intervals.append(entry)

    deficiencies: List[str] = []
    if source_kind != "complete_normalized_export" or not has_routine:
        deficiencies.append("incomplete_dataset_missing_routine_background_observations")
    if "missing_capture_metadata_sidecar" in transfer_reasons:
        deficiencies.append("capture_metadata_sidecar_missing")
    if expired_count > 0:
        deficiencies.append("capture_expired_rotated_files_loss")
    if write_failures > 0:
        deficiencies.append("exporter_write_failures_recorded")
    if error_gaps or missing_expected_channels:
        deficiencies.append("collector_visibility_gap_detected")
    if missing_id_count > 0:
        deficiencies.append("missing_event_identifiers_detected")
    non_sidecar_transfer = [r for r in transfer_reasons if r != "missing_capture_metadata_sidecar"]
    if non_sidecar_transfer:
        deficiencies.append("data_transfer_incomplete_or_unverified")
    if partial_intervals:
        deficiencies.append("partial_session_interval_coverage")

    if source_kind != "complete_normalized_export" or not has_routine:
        overall_status = "INCOMPLETE_MISSING_ROUTINE_OBSERVATIONS"
    elif deficiencies:
        overall_status = "PARTIAL"
    else:
        overall_status = "COMPLETE"

    warnings: List[str] = []
    if duplicate_count > 0:
        warnings.append(f"duplicate_observations_observed:{duplicate_count}")
    if late_count > 0:
        warnings.append(f"late_out_of_order_observations_observed:{late_count}")
    if rotation_count > 0 and expired_count == 0:
        warnings.append(f"rotated_files_included_without_expiration:{rotation_count}")

    return {
        "schema_version": "capture_completeness_v1",
        "interval_completeness_status": overall_status,
        "completeness_deficiencies": sorted(set(deficiencies)),
        "completeness_warnings": warnings,
        "complete_intervals": complete_intervals,
        "partial_intervals": partial_intervals,
        "file_rotation_and_expiration": {
            "rotated_shards_present": len(verified_hashes) > 1,
            "rotation_count": rotation_count,
            "expired_files_removed_count": expired_count,
            "expired_bytes_removed_total": expired_bytes,
        },
        "exporter_failures": {
            "exporter_write_attempts": write_attempts,
            "exporter_write_failures": write_failures,
            "last_exporter_error": last_error,
        },
        "collector_visibility_gaps": {
            "recorded_gaps": gaps,
            "missing_expected_channels": sorted(missing_expected_channels),
            "collector_error_gap_count": len(error_gaps),
        },
        "missing_event_identifiers": {
            "missing_event_id_count": missing_id_count,
        },
        "duplicate_and_late_observations": {
            "duplicate_observation_count": duplicate_count,
            "late_out_of_order_count": late_count,
        },
        "data_transfer_completeness": {
            "capture_metadata_present": sidecar_present,
            "capture_metadata_path": export_meta.get("capture_metadata_path"),
            "verified_file_hashes": verified_hashes,
            "total_bytes_on_disk": export_meta.get("data_volume_bytes"),
            "exporter_reported_bytes_total": export_meta.get("exporter_reported_bytes_total"),
            "transfer_incompleteness_reasons": transfer_reasons,
        },
        "utc_coverage": {
            "first_observed_utc": utc_obs.get("first_observed_utc"),
            "last_observed_utc": utc_obs.get("last_observed_utc"),
            "duration_seconds": duration_seconds,
            "observed_channels": sorted(observed_channels),
        },
        "counts": {
            "total_records_observed": len(records),
            "routine_non_alert_count": int(export_meta.get("routine_non_alert_count") or 0),
            "detection_count": int(export_meta.get("detection_count") or 0),
        },
    }


def _apply_completeness_gates(manifest: Dict[str, Any], completeness: Mapping[str, Any]) -> None:
    """Fail qualification closed whenever complete interval coverage cannot be established."""
    status = str(completeness.get("interval_completeness_status") or "PARTIAL")
    if status == "COMPLETE":
        return
    defs_to_add = list(completeness.get("completeness_deficiencies") or [])
    if not defs_to_add:
        defs_to_add.append("partial_or_unverified_capture_interval")
    for qkey in ("qualification_baseline", "qualification_supervised"):
        qrep = manifest[qkey]
        defs = list(qrep.get("deficiencies") or [])
        for d in defs_to_add:
            if d not in defs:
                defs.append(d)
        qrep["deficiencies"] = defs
        qrep["status"] = "NOT_QUALIFIED"


def run_physical_capture_workflow(
    *,
    os_name: str,
    events_jsonl_path: Path,
    sessions_json_path: Optional[Path] = None,
    output_manifest_path: Optional[Path] = None,
    qualification_policy: Optional[QualificationPolicy] = None,
    source_format: str = "auto",
    code_revision: Optional[str] = None,
    agent_version: Optional[str] = None,
    normalizer_version: Optional[str] = None,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute read-only native data-quality capture validation for PC2 (Windows) or
    PC1-hosted PC3 (Ubuntu) exports, separating all 5 ground-truth classes with
    verified Git/fingerprint provenance and strict dataset qualification.
    """
    norm_os = os_name.strip().lower()
    if norm_os not in ("windows", "ubuntu"):
        raise ValueError(f"os_name must be 'windows' or 'ubuntu', got {os_name!r}")

    events, export_meta = load_endpoint_exports_readonly(
        events_jsonl_path, expected_os=norm_os, source_format=source_format
    )
    events_sha = str(export_meta["export_sha256"])

    sessions: List[PhysicalSessionSpec] = []
    sessions_sha: Optional[str] = None
    if sessions_json_path is not None:
        sessions, sessions_sha = load_physical_sessions(sessions_json_path, expected_os=norm_os)

    scenarios = _sessions_to_scenarios(sessions)
    records = build_native_dataset(norm_os, events, scenarios=scenarios)

    pol = qualification_policy or QualificationPolicy()
    qual_baseline = qualify_native_dataset(
        records, os_name=norm_os, task_type="baseline_unsupervised", policy=pol, data_sha256=events_sha
    )
    qual_supervised = qualify_native_dataset(
        records, os_name=norm_os, task_type="supervised", policy=pol, data_sha256=events_sha
    )

    manifest = build_physical_acceptance_manifest(
        os_name=norm_os,
        sessions=sessions,
        records=records,
        output_path=None,
    )
    schema_ver, feature_cols = get_schema_spec(norm_os)
    source_prov = collect_source_provenance(
        repo_root=repo_root,
        os_name=norm_os,
        agent_version=agent_version or next((s.agent_version for s in sessions if s.agent_version), None),
        normalizer_version=normalizer_version or next((s.normalizer_version for s in sessions if s.normalizer_version), None),
        requested_revision=code_revision,
    )

    manifest["workflow_mode"] = "read_only_capture_qualification"
    manifest["source_provenance"] = source_prov
    manifest["input_provenance"] = {
        **export_meta,
        "sessions_json_path": str(Path(sessions_json_path).resolve()) if sessions_json_path else None,
        "sessions_json_sha256": sessions_sha,
    }
    manifest["software_configuration"] = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "xgboost": xgb.__version__,
        "feature_schema": schema_ver,
        "feature_column_count": len(feature_cols),
        "feature_columns": list(feature_cols),
        "code_revision": source_prov["effective_source_revision"],
        "source_fingerprint_sha256": source_prov["source_fingerprint_sha256"],
        "capture_workflow_version": CAPTURE_WORKFLOW_VERSION,
        "normalizer_version": source_prov["normalizer_version"],
        "agent_version": source_prov["agent_version"],
        "execution_mode_env": os.getenv("EXECUTION_MODE", "unset"),
    }
    completeness = _evaluate_capture_completeness(
        export_meta=export_meta,
        sessions=sessions,
        records=records,
    )
    manifest["capture_completeness"] = completeness
    manifest["qualification_baseline"] = qual_baseline.to_dict()
    manifest["qualification_supervised"] = qual_supervised.to_dict()
    # Task 2 fail-closed invariant: never qualify partial, expired, failed-exporter, gap-affected,
    # missing-ID, transfer-incomplete, or detection-only exports; never infer completeness from routine counts alone.
    _apply_completeness_gates(manifest, completeness)
    manifest["missingness_summary"] = {
        "supervised_missingness_rates": qual_supervised.missingness_rates,
        "always_missing_features_count": len(manifest.get("always_missing_features", [])),
    }
    manifest["provenance_samples"] = [
        {
            "agent_id": r.agent_id,
            "hostname": r.hostname,
            "channel": r.channel,
            "channel_epoch": r.channel_epoch,
            "observed_at_utc": r.observed_at_utc,
            "source_event_id": r.source_event_id,
            "detection_event_id": r.detection_event_id,
            "event_family": r.event_family,
            "data_quality_status": r.data_quality_status,
            "label_category": r.label_category,
            "label_source": r.label_source,
            "scenario_id": r.scenario_id,
            "telemetry_origin": r.telemetry_origin,
            "unavailable_reasons": dict(r.unavailable_reasons),
        }
        for r in records[:10]
    ]
    manifest["cross_host_generalization_limitation"] = (
        "Single Windows host (PC2) + single Ubuntu host (PC3) capture validates endpoint-to-feature pipeline "
        "fidelity and initial behavior only; it provides 1 host per OS (< min_distinct_hosts_supervised=2) and "
        "does NOT establish within-OS cross-host generalization or production qualification."
    )

    if output_manifest_path is not None:
        _atomic_write_json(output_manifest_path, manifest)

    return manifest


def prepare_export_for_native_training(
    *,
    os_name: str,
    events_jsonl_path: Path,
    sessions_json_path: Optional[Path] = None,
    source_format: str = "auto",
    qualification_policy: Optional[QualificationPolicy] = None,
    code_revision: Optional[str] = None,
    task_type: str = "baseline_unsupervised",
    model_id: str,
    model_type: str,
    model_version: str,
    output_dir: Path,
) -> Dict[str, Any]:
    """Load, verify completeness, qualify, and build records + provenance for native trainers."""
    from .export_adapter import resolve_export_dataset_provenance

    norm_os = os_name.strip().lower()
    acceptance = run_physical_capture_workflow(
        os_name=norm_os,
        events_jsonl_path=events_jsonl_path,
        sessions_json_path=sessions_json_path,
        qualification_policy=qualification_policy,
        source_format=source_format,
        code_revision=code_revision,
    )
    export_meta = acceptance["input_provenance"]
    events, _ = load_endpoint_exports_readonly(events_jsonl_path, expected_os=norm_os, source_format=source_format)
    sessions: List[PhysicalSessionSpec] = []
    sessions_sha = export_meta.get("sessions_json_sha256")
    if sessions_json_path is not None:
        sessions, sessions_sha = load_physical_sessions(sessions_json_path, expected_os=norm_os)
    records = build_native_dataset(norm_os, events, scenarios=_sessions_to_scenarios(sessions))
    prov = resolve_export_dataset_provenance(export_metadata=export_meta)
    comp_status = str(acceptance["capture_completeness"]["interval_completeness_status"])

    fail_manifest: Optional[Dict[str, Any]] = None
    fail_qual: Optional[Any] = None
    if comp_status != "COMPLETE":
        q_key = "qualification_baseline" if task_type == "baseline_unsupervised" else "qualification_supervised"
        qual_dict = acceptance[q_key]
        fail_qual = qualify_native_dataset(
            records, os_name=norm_os, task_type=task_type, policy=qualification_policy, data_sha256=prov["dataset_sha256"]
        )
        man_out = Path(output_dir)
        man_out.mkdir(parents=True, exist_ok=True)
        fail_manifest = {
            "manifest_version": "1.0",
            "os": norm_os,
            "detection_domain": f"{norm_os}_native_multi_source",
            "model_id": model_id,
            "model_type": model_type,
            "model_version": model_version,
            "feature_schema": fail_qual.feature_schema_version,
            "feature_columns": list(get_schema_spec(norm_os)[1]),
            "dataset_sha256": prov["dataset_sha256"],
            "dataset_manifest_sha256": sessions_sha,
            "dataset_sha256_scope": prov["dataset_sha256_scope"],
            "dataset_fingerprint_algorithm": prov["dataset_fingerprint_algorithm"],
            "active_file_sha256": prov["active_file_sha256"],
            "dataset_shard_count": prov["dataset_shard_count"],
            "validation_status": QualificationStatus.NOT_QUALIFIED.value,
            "permitted_execution_mode": "disabled",
            "deficiencies": list(qual_dict.get("deficiencies") or []),
            "qualification_report": qual_dict,
            "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        fail_man_path = man_out / "model_manifest.json"
        _atomic_write_json(fail_man_path, fail_manifest)
        fail_manifest["_written_manifest_path"] = str(fail_man_path)

    return {
        "records": records,
        "export_meta": export_meta,
        "sessions_sha": sessions_sha,
        "code_revision": str(acceptance["source_provenance"]["effective_source_revision"]),
        "fail_manifest": fail_manifest,
        "fail_qual": fail_qual,
    }


def prepare_multi_capture_for_native_training(
    captures: Sequence[Mapping[str, Any]],
    *,
    os_name: str,
    output_manifest_path: Optional[Path] = None,
    qualification_policy: Optional[QualificationPolicy] = None,
    code_revision: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Prepare and qualify a multi-capture native dataset (e.g., B3 train/val + B4 locked test)
    without carrying feature-extractor rolling state across capture boundaries.
    """
    if len(captures) < 2:
        raise ValueError("prepare_multi_capture_for_native_training requires at least 2 captures")

    norm_os = os_name.strip().lower()
    pol = qualification_policy or QualificationPolicy()
    src_prov = collect_source_provenance(os_name=norm_os, requested_revision=code_revision)

    combined_records = []
    capture_entries: List[Dict[str, Any]] = []
    seen_agent_sources: set[Tuple[str, str]] = set()
    event_family_counts: Dict[str, int] = {}
    late_out_of_order_total = 0

    for cap in captures:
        cap_id = str(cap["capture_id"]).strip()
        ev_path = Path(cap["events_jsonl_path"]).resolve()
        sess_path = Path(cap["sessions_json_path"]).resolve()
        acc_path = Path(cap["acceptance_manifest_path"]).resolve() if cap.get("acceptance_manifest_path") else None
        src_fmt = str(cap.get("source_format") or "auto")

        from .export_adapter import resolve_export_dataset_provenance

        events, export_meta = load_endpoint_exports_readonly(ev_path, expected_os=norm_os, source_format=src_fmt)
        prov = resolve_export_dataset_provenance(export_metadata=export_meta)
        sessions, sessions_sha = load_physical_sessions(sess_path, expected_os=norm_os)

        if acc_path is not None:
            if not acc_path.is_file():
                raise FileNotFoundError(f"Acceptance manifest not found: {acc_path}")
            acc_obj = json.loads(acc_path.read_text(encoding="utf-8"))
            acc_comp = acc_obj.get("capture_completeness") or {}
            if acc_comp.get("interval_completeness_status") != "COMPLETE":
                raise ValueError(
                    f"Capture '{cap_id}' completeness is not COMPLETE: {acc_comp.get('interval_completeness_status')!r}"
                )
            acc_prov = acc_obj.get("input_provenance") or {}
            acc_dsha = acc_prov.get("dataset_sha256") or (acc_obj.get("qualification_baseline") or {}).get("data_sha256")
            if acc_dsha and acc_dsha != prov.get("dataset_sha256"):
                raise ValueError(
                    f"Capture '{cap_id}' acceptance dataset_sha256 mismatch: "
                    f"{acc_dsha!r} != {prov.get('dataset_sha256')!r}"
                )
            if acc_prov.get("sessions_json_sha256") and acc_prov.get("sessions_json_sha256") != sessions_sha:
                raise ValueError(
                    f"Capture '{cap_id}' sessions_json_sha256 mismatch: "
                    f"{acc_prov.get('sessions_json_sha256')!r} != {sessions_sha!r}"
                )

        # Build features independently per capture so extractor state never crosses capture gaps
        cap_records = build_native_dataset(norm_os, events, scenarios=_sessions_to_scenarios(sessions))
        for rec in cap_records:
            key = (rec.agent_id, rec.source_event_id)
            if key in seen_agent_sources:
                raise ValueError(f"Duplicate (agent_id, source_event_id) across captures: {key}")
            seen_agent_sources.add(key)
            event_family_counts[rec.event_family] = event_family_counts.get(rec.event_family, 0) + 1
            if rec.data_quality_status == "LATE_OUT_OF_ORDER":
                late_out_of_order_total += 1
        combined_records.extend(cap_records)

        capture_entries.append(
            {
                "capture_id": cap_id,
                "events_jsonl_path": str(ev_path),
                "sessions_json_path": str(sess_path),
                "acceptance_manifest_path": str(acc_path) if acc_path else None,
                "dataset_sha256": prov.get("dataset_sha256"),
                "dataset_sha256_scope": prov.get("dataset_sha256_scope"),
                "active_file_sha256": prov.get("active_file_sha256"),
                "dataset_shard_count": prov.get("dataset_shard_count"),
                "sessions_json_sha256": sessions_sha,
                "record_count": len(cap_records),
                "distinct_agents": sorted({r.agent_id for r in cap_records}),
                "distinct_hosts": sorted({r.hostname for r in cap_records}),
            }
        )

    composite_payload = {
        "schema": "multi_capture_native_dataset_v1",
        "os": norm_os,
        "source_revision": src_prov["effective_source_revision"],
        "source_fingerprint_sha256": src_prov["source_fingerprint_sha256"],
        "captures": [
            {
                "capture_id": c["capture_id"],
                "dataset_sha256": c["dataset_sha256"],
                "sessions_json_sha256": c["sessions_json_sha256"],
            }
            for c in capture_entries
        ],
    }
    composite_sha = hashlib.sha256(
        json.dumps(composite_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    composite_sessions_sha = hashlib.sha256(
        json.dumps([c["sessions_json_sha256"] for c in capture_entries], separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    from dataclasses import asdict
    from .qualification import LabelCategory, chronological_split_native

    labeled_records = [
        r
        for r in combined_records
        if r.label_category in (LabelCategory.VERIFIED_BENIGN.value, LabelCategory.VERIFIED_POSITIVE.value)
        and r.scenario_id != "unlabeled"
    ]
    split_res = chronological_split_native(labeled_records, embargo_seconds=pol.embargo_seconds)
    qual_baseline = qualify_native_dataset(
        combined_records,
        os_name=norm_os,
        task_type="baseline_unsupervised",
        policy=pol,
        data_sha256=composite_sha,
    )
    qual_supervised = qualify_native_dataset(
        combined_records,
        os_name=norm_os,
        task_type="supervised",
        policy=pol,
        data_sha256=composite_sha,
    )

    split_scenarios = {
        "train": sorted({r.scenario_id for r in split_res["train"]}),
        "val": sorted({r.scenario_id for r in split_res["val"]}),
        "test": sorted({r.scenario_id for r in split_res["test"]}),
    }

    manifest = {
        "manifest_version": "1.0",
        "schema_version": "multi_capture_prep_v1",
        "os": norm_os,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "composite_dataset_sha256": composite_sha,
        "composite_sessions_sha256": composite_sessions_sha,
        "source_provenance": src_prov,
        "captures": capture_entries,
        "total_records": len(combined_records),
        "distinct_agents": sorted({r.agent_id for r in combined_records}),
        "distinct_hosts": sorted({r.hostname for r in combined_records}),
        "event_family_counts": dict(sorted(event_family_counts.items())),
        "late_out_of_order_count": late_out_of_order_total,
        "embargo_seconds": pol.embargo_seconds,
        "embargo_dropped_count": len(split_res["embargo_dropped"]),
        "unlabeled_background_excluded_count": int(qual_baseline.label_category_counts.get("UNLABELED_BACKGROUND", 0)),
        "split_scenario_ids": split_scenarios,
        "split_record_counts": {
            "train": len(split_res["train"]),
            "val": len(split_res["val"]),
            "test": len(split_res["test"]),
        },
        "qualification_baseline": asdict(qual_baseline),
        "qualification_supervised": asdict(qual_supervised),
    }

    if output_manifest_path is not None:
        _atomic_write_json(Path(output_manifest_path), manifest)

    return {
        "manifest": manifest,
        "records": combined_records,
        "split": split_res,
        "qualification_baseline": qual_baseline,
        "qualification_supervised": qual_supervised,
        "composite_dataset_sha256": composite_sha,
        "composite_sessions_sha256": composite_sessions_sha,
        "code_revision": str(src_prov["effective_source_revision"]),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only physical PC2 (Windows) / PC3 (Ubuntu) data-quality capture workflow."
    )
    parser.add_argument("--os", required=True, choices=("windows", "ubuntu"), help="Target native OS.")
    parser.add_argument(
        "--events-jsonl",
        required=True,
        type=Path,
        help="Normalized JSONL, detections.jsonl, or read-only outbox.db export path.",
    )
    parser.add_argument("--source-format", default="auto", choices=("auto", "jsonl", "outbox_db"))
    parser.add_argument("--sessions-json", type=Path, default=None, help="Independent session manifest JSON.")
    parser.add_argument("--output-manifest", type=Path, default=None, help="Output acceptance manifest JSON path.")
    parser.add_argument("--code-revision", default=None, help="Optional explicit code revision override.")
    parser.add_argument("--agent-version", default=None, help="Reported endpoint agent software version.")
    parser.add_argument("--normalizer-version", default=None, help="Reported endpoint normalizer schema/version.")
    args = parser.parse_args(argv)

    manifest = run_physical_capture_workflow(
        os_name=args.os,
        events_jsonl_path=args.events_jsonl,
        sessions_json_path=args.sessions_json,
        output_manifest_path=args.output_manifest,
        source_format=args.source_format,
        code_revision=args.code_revision,
        agent_version=args.agent_version,
        normalizer_version=args.normalizer_version,
    )
    summary = {
        "os": manifest["os"],
        "source_revision": manifest["source_provenance"]["effective_source_revision"],
        "working_tree_dirty": manifest["source_provenance"]["working_tree_dirty"],
        "source_fingerprint_sha256": manifest["source_provenance"]["source_fingerprint_sha256"],
        "capture_completeness_status": manifest["capture_completeness"]["interval_completeness_status"],
        "completeness_deficiencies": manifest["capture_completeness"]["completeness_deficiencies"],
        "total_records_observed": manifest["total_records_observed"],
        "distinct_hosts_observed": manifest["distinct_hosts_observed"],
        "record_label_category_counts": manifest["record_label_category_counts"],
        "baseline_status": manifest["qualification_baseline"]["status"],
        "supervised_status": manifest["qualification_supervised"]["status"],
        "supervised_deficiencies": manifest["qualification_supervised"]["deficiencies"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
