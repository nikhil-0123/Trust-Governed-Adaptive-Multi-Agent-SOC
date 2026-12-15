"""
Phase 3D Task C: Read-Only Endpoint Export & Format Adapter for Windows and Ubuntu.

Inspects and consumes actual endpoint outputs without fabricating missing fields or timestamps:
- Direct normalized contract v1.1 JSONL (`normalized_events.jsonl`)
- Endpoint `DetectionEvent` JSONL (`detections.jsonl`) written by `DetectionEventWriter`
- Endpoint SQLite `outbox.db` (`events` table `payload_json`) opened strictly read-only

Also documents when an export is detection-only (`detections.jsonl` / `outbox_db`), since routine
non-detected observations (`4624`, benign `/proc`, benign sockets) are omitted by `DetectionEngine`
when rules do not trigger.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Tuple

FINGERPRINT_ALGORITHM_V1 = "sha256_ordered_shard_stream_v1"


def backup_sqlite_readonly(src_db_path: Path, dst_db_path: Path) -> Dict[str, Any]:
    """
    Task 3: Snapshot a live endpoint SQLite database (e.g., PC3 Ubuntu `outbox.db`)
    using Python stdlib `sqlite3.Connection.backup` without requiring the `sqlite3` CLI
    or tilde expansion in quoted shell arguments. Preserves source/backup SHA-256 digests.
    """
    src = Path(src_db_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Source SQLite database not found: {src}")

    dst = Path(dst_db_path).expanduser().resolve()
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst.with_name(dst.name + ".tmp")

    src_conn = sqlite3.connect(str(src), timeout=10.0)
    dst_conn = sqlite3.connect(str(tmp_dst))
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()

    with open(tmp_dst, "r+b") as f:
        os.fsync(f.fileno())
    os.replace(tmp_dst, dst)

    ro_conn = sqlite3.connect(f"{dst.as_uri()}?mode=ro", uri=True)
    try:
        tables = {
            r[0]: ro_conn.execute(f"SELECT COUNT(*) FROM {r[0]}").fetchone()[0]
            for r in ro_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    finally:
        ro_conn.close()

    return {
        "source_path": str(src),
        "backup_path": str(dst),
        "backup_sha256": _sha256_file(dst),
        "byte_size": dst.stat().st_size,
        "table_row_counts": tables,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _infer_event_type_from_evidence(os_key: str, evidence: Mapping[str, Any], current_event_type: Any) -> Optional[str]:
    if isinstance(current_event_type, str) and current_event_type.strip():
        return current_event_type.strip()

    if os_key == "windows":
        wid = evidence.get("windows_event_id") or evidence.get("sysmon_event_id")
        if wid == 1 or evidence.get("sysmon_event_id") == 1:
            return "windows_process_event"
        if wid == 3 or evidence.get("sysmon_event_id") == 3:
            return "windows_network_event"
        if wid == 22 or evidence.get("sysmon_event_id") == 22 or "query_name" in evidence:
            return "windows_dns_event"
        if wid is not None or "log_name" in evidence:
            return "windows_security_event"
        return "windows_detection_event"

    if os_key == "ubuntu":
        vis = str(evidence.get("visibility") or "").lower()
        if vis == "proc_snapshot" or ("cmdline" in evidence and "remote_port" not in evidence):
            return "linux_process_event"
        if vis == "socket_snapshot" or "remote_port" in evidence or "protocol" in evidence:
            return "linux_network_socket"
        if evidence.get("event_subtype") or evidence.get("auth_status") or evidence.get("process") in ("sshd", "sudo"):
            return "linux_auth_event"
        return "linux_detection_event"

    return None


def adapt_endpoint_record_to_normalized_contract(
    raw_record: Mapping[str, Any],
    *,
    expected_os: Optional[str] = None,
) -> Tuple[Dict[str, Any], str]:
    """
    Adapt either a direct normalized contract event or an endpoint DetectionEvent dict
    to the canonical dict consumed by `build_native_dataset` and native feature extractors.
    Never invents timestamps, IPs, usernames, or event IDs.
    Returns `(adapted_dict, record_origin_kind)`.
    """
    if not isinstance(raw_record, Mapping):
        raise ValueError("Endpoint export record must be a mapping")

    rec = dict(raw_record)
    evidence_raw = rec.get("evidence")
    evidence: Dict[str, Any] = dict(evidence_raw) if isinstance(evidence_raw, Mapping) else {}

    os_raw = str(rec.get("os") or "").strip().lower()
    os_key = "windows" if os_raw == "windows" else ("ubuntu" if os_raw in ("ubuntu", "linux") else os_raw)
    if expected_os:
        exp_key = "windows" if expected_os.strip().lower() == "windows" else "ubuntu"
        if os_key != exp_key:
            raise ValueError(f"Endpoint record OS {os_raw!r} does not match expected OS {expected_os!r}")

    is_detection_event_shape = bool(rec.get("detection_event_id")) and "event_id" not in rec
    kind = "detection_event" if is_detection_event_shape else "normalized_event"

    # Surface source_event_id / event_id faithfully without fabricating missing IDs
    source_eid = rec.get("source_event_id") or rec.get("event_id")
    if not source_eid:
        raise ValueError("Endpoint export record missing both 'event_id' and 'source_event_id'")

    out = dict(rec)
    out.setdefault("event_id", str(source_eid))
    out["source_event_id"] = str(source_eid)

    # Restore channel / channel_epoch into evidence if stored top-level on Ubuntu DetectionEvent
    if rec.get("channel") and "channel" not in evidence:
        evidence["channel"] = rec["channel"]
    if rec.get("channel_epoch") is not None and "channel_epoch" not in evidence:
        evidence["channel_epoch"] = rec["channel_epoch"]
    if rec.get("detector_version") and "detector_version" not in evidence:
        evidence["detector_version"] = rec["detector_version"]
    out["evidence"] = evidence

    # Restore source_ip / username top-level ONLY from already-present evidence fields
    if out.get("source_ip") is None:
        cand_ip = evidence.get("source_ip_canonical") or evidence.get("source_ip") or evidence.get("remote_ip")
        if cand_ip is not None:
            out["source_ip"] = cand_ip
    if out.get("username") is None:
        cand_user = evidence.get("username") or evidence.get("target_user")
        if cand_user is not None:
            out["username"] = cand_user

    inferred_type = _infer_event_type_from_evidence(os_key, evidence, out.get("event_type"))
    if inferred_type is not None:
        out["event_type"] = inferred_type

    return out, kind


def _parse_iso_epoch(raw_ts: Any) -> Optional[float]:
    if raw_ts is None:
        return None
    text = str(raw_ts).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _discover_jsonl_series(primary_path: Path) -> List[Path]:
    """Return rotated shards (oldest first) followed by primary active JSONL file."""
    parent = primary_path.parent
    prefix = f"{primary_path.name}."
    rotated: List[Tuple[int, Path]] = []
    for cand in parent.iterdir():
        if not cand.is_file() or not cand.name.startswith(prefix):
            continue
        suffix = cand.name[len(prefix) :]
        if suffix.isdigit():
            rotated.append((int(suffix), cand))
    rotated.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in rotated] + [primary_path]


def _load_capture_sidecar(primary_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[Path], Optional[str]]:
    if primary_path.name == "normalized_events.jsonl":
        candidates = [primary_path.parent / "normalized_capture_metadata.json"]
    else:
        candidates = [primary_path.parent / f"{primary_path.name}.capture_metadata.json"]
    for cand in candidates:
        if cand.is_file():
            try:
                obj = json.loads(cand.read_text(encoding="utf-8"))
                if not isinstance(obj, dict):
                    return None, cand, "corrupt_capture_metadata_sidecar"
                return obj, cand, None
            except Exception:
                return None, cand, "corrupt_capture_metadata_sidecar"
    return None, None, None


def load_endpoint_exports_readonly(
    export_path: Path,
    *,
    expected_os: str,
    source_format: str = "auto",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Read-only loader supporting JSONL (`normalized_events.jsonl`, rotated shards, or `detections.jsonl`)
    and SQLite `outbox.db` (`events`/`outbox` tables) across Windows and PC1-hosted Ubuntu imports.
    Verifies capture sidecar metadata, file SHA-256 digests, rotation/eviction counts,
    missing identifiers, duplicate observations, and late/out-of-order timestamps.
    """
    path = Path(export_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Endpoint export file not found: {path}")

    active_file_sha = _sha256_file(path)
    export_sha = active_file_sha
    export_sha_scope = "single_file"
    fingerprint_algorithm = FINGERPRINT_ALGORITHM_V1

    fmt = source_format.strip().lower()
    if fmt == "auto":
        fmt = "outbox_db" if path.suffix.lower() in (".db", ".sqlite", ".sqlite3") else "jsonl"

    raw_items: List[Dict[str, Any]] = []
    verified_file_hashes: List[Dict[str, Any]] = []
    sidecar_meta: Optional[Dict[str, Any]] = None
    sidecar_path: Optional[Path] = None
    transfer_incompleteness_reasons: List[str] = []

    if fmt == "outbox_db":
        export_sha_scope = "single_sqlite_file"
        byte_size = path.stat().st_size
        verified_file_hashes.append(
            {
                "filename": path.name,
                "byte_size": byte_size,
                "line_count": None,
                "sha256": active_file_sha,
            }
        )
        uri = f"{path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            rows = None
            for tbl, col in (("outbox", "event_data"), ("events", "payload_json"), ("events", "data")):
                if tbl in tables:
                    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                    if col in cols:
                        rows = conn.execute(f"SELECT {col} FROM {tbl} ORDER BY rowid ASC").fetchall()
                        break
            if rows is None:
                raise ValueError(
                    f"Unsupported SQLite schema in {path.name}; expected outbox(event_data) or events(payload_json/data)"
                )
            for (raw_json,) in rows:
                obj = json.loads(raw_json)
                if not isinstance(obj, dict):
                    raise ValueError(f"SQLite event row in {path.name} is not a JSON object")
                raw_items.append(obj)
        finally:
            conn.close()
    elif fmt == "jsonl":
        series_paths = _discover_jsonl_series(path)
        export_sha_scope = "single_file" if len(series_paths) == 1 else "ordered_shard_series"
        prefix = f"{path.name}."
        rotated_suffixes = [
            int(fp.name[len(prefix) :])
            for fp in series_paths[:-1]
            if fp.name.startswith(prefix) and fp.name[len(prefix) :].isdigit()
        ]
        if rotated_suffixes:
            expected_seq = list(range(max(rotated_suffixes), 0, -1))
            if rotated_suffixes != expected_seq:
                transfer_incompleteness_reasons.append("missing_rotated_shard_sequence")

        series_hasher = hashlib.sha256()
        byte_size = 0
        for fp in series_paths:
            fp_hasher = hashlib.sha256()
            with open(fp, "rb") as bf:
                while True:
                    chunk = bf.read(65536)
                    if not chunk:
                        break
                    fp_hasher.update(chunk)
                    series_hasher.update(chunk)
            f_sha = fp_hasher.hexdigest()
            f_sz = fp.stat().st_size
            byte_size += f_sz
            f_lines = 0
            with open(fp, "r", encoding="utf-8") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    f_lines += 1
                    obj = json.loads(stripped)
                    if not isinstance(obj, dict):
                        raise ValueError(f"Line {line_no} in {fp.name} is not a JSON object")
                    raw_items.append(obj)
            verified_file_hashes.append(
                {
                    "filename": fp.name,
                    "byte_size": f_sz,
                    "line_count": f_lines,
                    "sha256": f_sha,
                }
            )
        export_sha = series_hasher.hexdigest()
        sidecar_meta, sidecar_path, sidecar_err = _load_capture_sidecar(path)
        if sidecar_err:
            transfer_incompleteness_reasons.append(sidecar_err)
        elif sidecar_meta is None:
            transfer_incompleteness_reasons.append("missing_capture_metadata_sidecar")
        else:
            disk_by_name = {entry["filename"]: entry for entry in verified_file_hashes}
            expected_retained = sidecar_meta.get("retained_files")
            if isinstance(expected_retained, list) and expected_retained:
                expected_names = set()
                for exp_entry in expected_retained:
                    if not isinstance(exp_entry, dict):
                        continue
                    fname = str(exp_entry.get("filename") or "")
                    if fname:
                        expected_names.add(fname)
                    disk_entry = disk_by_name.get(fname)
                    if disk_entry is None:
                        transfer_incompleteness_reasons.append(f"missing_retained_file:{fname}")
                        continue
                    if exp_entry.get("byte_size") is not None and int(exp_entry["byte_size"]) != int(disk_entry["byte_size"]):
                        transfer_incompleteness_reasons.append(f"byte_size_mismatch:{fname}")
                    if exp_entry.get("line_count") is not None and int(exp_entry["line_count"]) != int(disk_entry["line_count"]):
                        transfer_incompleteness_reasons.append(f"line_count_mismatch:{fname}")
                    if exp_entry.get("sha256") and str(exp_entry["sha256"]) != str(disk_entry["sha256"]):
                        transfer_incompleteness_reasons.append(f"sha256_mismatch:{fname}")
                for fname in sorted(disk_by_name):
                    if fname not in expected_names:
                        transfer_incompleteness_reasons.append(f"unexpected_retained_file:{fname}")
            if (
                int(sidecar_meta.get("rotation_count") or 0) == 0
                and int(sidecar_meta.get("expired_files_removed_count") or 0) == 0
                and sidecar_meta.get("exported_observations_total") is not None
                and len(raw_items) != int(sidecar_meta["exported_observations_total"])
            ):
                transfer_incompleteness_reasons.append("exported_count_mismatch_on_unrotated_capture")
    else:
        raise ValueError(f"Unsupported source_format '{source_format}'; expected auto, jsonl, or outbox_db")

    adapted: List[Dict[str, Any]] = []
    kinds = set()
    capture_record_kinds = set()
    routine_non_alert_count = 0
    missing_event_id_count = 0
    seen_event_keys = set()
    duplicate_observation_count = 0
    late_out_of_order_count = 0
    min_ts_seen: Optional[float] = None
    max_ts_seen: Optional[float] = None
    min_ts_iso: Optional[str] = None
    max_ts_iso: Optional[str] = None
    observed_channels = set()

    for item in raw_items:
        try:
            norm_item, kind = adapt_endpoint_record_to_normalized_contract(item, expected_os=expected_os)
        except ValueError as ve:
            if "missing both 'event_id' and 'source_event_id'" in str(ve):
                missing_event_id_count += 1
                continue
            raise

        adapted.append(norm_item)
        kinds.add(kind)
        ev_blk = norm_item.get("evidence") or {}
        ch = str(ev_blk.get("log_name") or ev_blk.get("channel") or "").strip()
        if ch:
            observed_channels.add(ch)
        src_key = (str(norm_item.get("agent_id") or ""), ch, str(norm_item["source_event_id"]))
        if src_key in seen_event_keys:
            duplicate_observation_count += 1
        else:
            seen_event_keys.add(src_key)

        ts_str = str(norm_item.get("timestamp") or "").strip()
        ts_epoch = _parse_iso_epoch(ts_str)
        if ts_epoch is not None:
            if max_ts_seen is not None and ts_epoch < max_ts_seen:
                late_out_of_order_count += 1
            if max_ts_seen is None or ts_epoch > max_ts_seen:
                max_ts_seen = ts_epoch
                max_ts_iso = ts_str
            if min_ts_seen is None or ts_epoch < min_ts_seen:
                min_ts_seen = ts_epoch
                min_ts_iso = ts_str

        rec_kind = str(ev_blk.get("capture_record_kind") or "").strip()
        if not rec_kind:
            rec_kind = (
                "detection_derived_reconstruction"
                if kind == "detection_event"
                else "original_normalized_observation"
            )
        capture_record_kinds.add(rec_kind)
        if norm_item.get("detection_type") is None:
            routine_non_alert_count += 1

    detection_only = bool(adapted) and kinds == {"detection_event"}
    has_routine = routine_non_alert_count > 0
    if detection_only and fmt == "outbox_db":
        source_dataset_kind = "detection_only_outbox_db"
    elif detection_only:
        source_dataset_kind = "detection_only_jsonl"
    elif "detection_derived_reconstruction" in capture_record_kinds or (adapted and not has_routine):
        source_dataset_kind = "derived_reconstructed_observations"
    elif adapted:
        source_dataset_kind = "complete_normalized_export"
    else:
        source_dataset_kind = "empty_export"

    if sidecar_meta and isinstance(sidecar_meta.get("observed_channels"), list):
        observed_channels.update(str(c) for c in sidecar_meta["observed_channels"] if c)

    meta: Dict[str, Any] = {
        "export_path": str(path),
        "export_sha256": export_sha,
        "active_file_sha256": active_file_sha,
        "export_sha256_scope": export_sha_scope,
        "fingerprint_algorithm": fingerprint_algorithm,
        "data_volume_bytes": byte_size,
        "verified_file_hashes": verified_file_hashes,
        "capture_metadata_path": str(sidecar_path) if sidecar_path else None,
        "capture_metadata_present": sidecar_meta is not None,
        "source_format": fmt,
        "source_dataset_kind": source_dataset_kind,
        "record_kinds_observed": sorted(kinds),
        "capture_record_kinds_observed": sorted(capture_record_kinds),
        "has_routine_non_alert_observations": has_routine,
        "routine_non_alert_count": routine_non_alert_count,
        "detection_count": len(adapted) - routine_non_alert_count,
        "detection_only_source": detection_only,
        "missing_event_id_count": missing_event_id_count,
        "duplicate_observation_count": duplicate_observation_count,
        "late_out_of_order_count": late_out_of_order_count,
        "observed_channels": sorted(observed_channels),
        "utc_coverage_observed": {
            "first_observed_utc": (sidecar_meta or {}).get("first_observed_utc") or min_ts_iso,
            "last_observed_utc": (sidecar_meta or {}).get("last_observed_utc") or max_ts_iso,
        },
        "rotation_count": int((sidecar_meta or {}).get("rotation_count") or 0),
        "expired_files_removed_count": int((sidecar_meta or {}).get("expired_files_removed_count") or 0),
        "expired_bytes_removed_total": int((sidecar_meta or {}).get("expired_bytes_removed_total") or 0),
        "exporter_write_attempts": (sidecar_meta or {}).get("exporter_write_attempts"),
        "exporter_write_failures": int((sidecar_meta or {}).get("exporter_write_failures") or 0),
        "last_exporter_error": (sidecar_meta or {}).get("last_exporter_error"),
        "exporter_reported_bytes_total": (sidecar_meta or {}).get("exported_bytes_total"),
        "collector_visibility_gaps": list((sidecar_meta or {}).get("collector_visibility_gaps") or []),
        "transfer_incompleteness_reasons": transfer_incompleteness_reasons,
        "export_coverage_warning": (
            f"Dataset source kind '{source_dataset_kind}' lacks complete routine non-alert background "
            "observations and must remain NOT_QUALIFIED for baseline or supervised training."
            if source_dataset_kind != "complete_normalized_export"
            else None
        ),
    }
    return adapted, meta


def resolve_export_dataset_provenance(
    *,
    dataset_sha256: Optional[str] = None,
    dataset_sha256_scope: Optional[str] = None,
    dataset_fingerprint_algorithm: Optional[str] = None,
    export_metadata: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Validate and propagate complete export dataset fingerprint, scope, and algorithm
    metadata into qualification and model manifests. Rejects silent active-file-only
    fallback on multi-shard exports.
    """
    if export_metadata is None:
        if dataset_sha256_scope == "ordered_shard_series" and not (dataset_sha256 and str(dataset_sha256).strip()):
            raise ValueError("ordered_shard_series scope requires a non-empty dataset_sha256")
        return {
            "dataset_sha256": dataset_sha256,
            "dataset_sha256_scope": dataset_sha256_scope,
            "dataset_fingerprint_algorithm": dataset_fingerprint_algorithm,
            "active_file_sha256": None,
            "dataset_shard_count": None,
        }

    exp_sha = str(export_metadata.get("export_sha256") or "").strip()
    active_sha = str(export_metadata.get("active_file_sha256") or "").strip() or None
    exp_scope = str(export_metadata.get("export_sha256_scope") or "").strip() or None
    exp_algo = str(export_metadata.get("fingerprint_algorithm") or "").strip() or None
    verified_hashes = export_metadata.get("verified_file_hashes") or []
    shard_count = len(verified_hashes) if isinstance(verified_hashes, list) and verified_hashes else 1
    rotation_count = int(export_metadata.get("rotation_count") or 0)
    is_multi_shard = shard_count > 1 or rotation_count > 0 or exp_scope == "ordered_shard_series"

    if not exp_sha:
        raise ValueError("export_metadata missing export_sha256")

    if is_multi_shard:
        if exp_scope != "ordered_shard_series":
            raise ValueError(
                f"Multi-shard export requires export_sha256_scope='ordered_shard_series', got {exp_scope!r}"
            )
        if exp_algo != FINGERPRINT_ALGORITHM_V1:
            raise ValueError(
                f"Multi-shard export requires fingerprint_algorithm={FINGERPRINT_ALGORITHM_V1!r}, got {exp_algo!r}"
            )
        if active_sha and isinstance(verified_hashes, list) and len(verified_hashes) > 1:
            prior_bytes = sum(
                int(entry.get("byte_size") or 0)
                for entry in verified_hashes[:-1]
                if isinstance(entry, Mapping)
            )
            if prior_bytes > 0 and exp_sha == active_sha:
                raise ValueError(
                    "Refusing active-file-only dataset fingerprint on multi-shard export"
                )

    if dataset_sha256 is not None and str(dataset_sha256).strip() != exp_sha:
        if is_multi_shard and active_sha and str(dataset_sha256).strip() == active_sha:
            raise ValueError("Refusing active_file_sha256 fallback on multi-shard export")
        raise ValueError(
            f"Explicit dataset_sha256 {dataset_sha256!r} mismatches export_metadata.export_sha256 {exp_sha!r}"
        )

    if dataset_sha256_scope is not None and exp_scope is not None and dataset_sha256_scope != exp_scope:
        raise ValueError(
            f"Explicit dataset_sha256_scope {dataset_sha256_scope!r} mismatches export_metadata {exp_scope!r}"
        )
    if dataset_fingerprint_algorithm is not None and exp_algo is not None and dataset_fingerprint_algorithm != exp_algo:
        raise ValueError(
            "Explicit dataset_fingerprint_algorithm "
            f"{dataset_fingerprint_algorithm!r} mismatches export_metadata {exp_algo!r}"
        )

    return {
        "dataset_sha256": exp_sha,
        "dataset_sha256_scope": dataset_sha256_scope or exp_scope,
        "dataset_fingerprint_algorithm": dataset_fingerprint_algorithm or exp_algo,
        "active_file_sha256": active_sha,
        "dataset_shard_count": shard_count,
    }
