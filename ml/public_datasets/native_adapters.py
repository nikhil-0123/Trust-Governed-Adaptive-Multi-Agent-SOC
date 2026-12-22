"""
Public Security Dataset Adapters to Canonical TGAM-SOC Native Feature Schemas (W33-B.2).

Converts:
1. OTRF Security-Datasets (Mordor `.zip`/`.jsonl`) -> `windows_native_features_v1`
2. LMD-2023 Windows Sysmon (`.csv`/`.jsonl`) -> `windows_native_features_v1`
3. AIT Log Data Set V2.0 Linux `auth.log` -> `ubuntu_native_features_v1`

Safety & Scientific Guarantees:
- Never fabricates per-event malicious labels for mixed adversarial captures.
- Preserves explicit `telemetry_origin="public_security_dataset"`, `dataset_name`,
  `dataset_license`, `host_kind="public_dataset_host"`, and `label_provenance`.
- Public hosts NEVER count as physical native project hosts for qualification.
- Reuses canonical `WindowsNativeFeatureExtractor` and `UbuntuNativeFeatureExtractor`.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import heapq
import json
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from ml.native_ml.features import (
    DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
    UbuntuNativeFeatureExtractor,
    WindowsNativeFeatureExtractor,
    get_extractor_revision,
)
from .otrf_adapter import iter_otrf_zip_records

_SSH_FAIL_RE = re.compile(
    r"(?:Failed password for (?:invalid user )?(?P<user>\S+)|Invalid user (?P<inv_user>\S+))\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_OK_RE = re.compile(
    r"Accepted\s+(?:password|publickey)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)


def _deterministic_event_id(prefix: str, raw_obj: Any) -> str:
    payload = json.dumps(raw_obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{prefix}|{payload}".encode("utf-8")).hexdigest()


_SENTINEL_EMPTY = frozenset({"", "-", "0", "0.0", "nan", "none", "null", "n/a"})

_WINDOWS_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y/%m/%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%d/%m/%Y %H:%M:%S.%f",
    "%d/%m/%Y %H:%M:%S",
)


def _clean_field(val: Any) -> Optional[str]:
    if val is None:
        return None
    s = str(val).strip()
    if s.lower() in _SENTINEL_EMPTY:
        return None
    return s


def _parse_int_field(val: Any) -> Optional[int]:
    s = _clean_field(val)
    if s is None:
        return None
    try:
        return int(float(s))
    except (TypeError, ValueError):
        return None


def parse_windows_timestamp_utc(raw_ts: Any) -> Optional[str]:
    """
    Parse a complete Windows timestamp into strict ISO-8601 UTC (`...Z`).
    Returns None for missing, truncated (e.g. '30:32.4'), or unparseable values.
    Never fabricates dates or times.
    """
    if raw_ts is None:
        return None
    s = str(raw_ts).strip()
    if not s or s.lower() in _SENTINEL_EMPTY:
        return None

    iso_candidate = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
    if len(iso_candidate) >= 19 and ("-" in iso_candidate[:10]):
        try:
            dt = datetime.fromisoformat(iso_candidate)
            if dt.year >= 1970:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass

    for fmt in _WINDOWS_TS_FORMATS:
        try:
            dt = datetime.strptime(s, fmt)
            if dt.year >= 1970:
                return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    return None


def resolve_windows_row_timestamp_utc(row: Dict[str, Any]) -> Optional[str]:
    """
    Prefer complete, authoritative Windows event timestamps (`SystemTime`, `TimeCreated`)
    before `UtcTime` / `timestamp`, skipping truncated or invalid fields.
    """
    for col in ("SystemTime", "TimeCreated", "UtcTime", "timestamp"):
        parsed = parse_windows_timestamp_utc(row.get(col))
        if parsed is not None:
            return parsed
    return None


def _parse_iso_utc(raw_ts: Any) -> str:
    parsed = parse_windows_timestamp_utc(raw_ts)
    if parsed is not None:
        return parsed
    if not raw_ts:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(raw_ts).strip()


def adapt_otrf_record_to_windows_normalized(
    rec: Dict[str, Any],
    *,
    capture_id: str,
    dataset_license: str = "GPL-3.0",
) -> Optional[Dict[str, Any]]:
    """
    Converts one OTRF Winlogbeat/Mordor JSON record into a canonical
    `normalized_event_contract_v1` Windows observation (unlabeled mixed capture).
    """
    winlog = rec.get("winlog") if isinstance(rec.get("winlog"), dict) else {}
    ev_data = winlog.get("event_data") if isinstance(winlog.get("event_data"), dict) else (
        rec.get("EventData") if isinstance(rec.get("EventData"), dict) else {}
    )
    channel = str(winlog.get("channel") or rec.get("Channel") or "").strip()
    raw_eid = winlog.get("event_id") or rec.get("EventID")
    if raw_eid is None:
        return None
    try:
        event_id_num = int(raw_eid)
    except (TypeError, ValueError):
        return None

    raw_host = rec.get("host")
    host_from_obj = raw_host.get("name") if isinstance(raw_host, dict) else (raw_host if isinstance(raw_host, str) else None)
    hostname = str(
        host_from_obj
        or rec.get("Hostname")
        or winlog.get("computer_name")
        or "otrf-unknown-host"
    ).strip()
    ts = _parse_iso_utc(rec.get("@timestamp") or rec.get("TimeCreated"))
    src_ip = ev_data.get("IpAddress") or ev_data.get("SourceIp") or rec.get("IpAddress") or rec.get("SourceIp")
    if src_ip in ("-", "", "0.0.0.0", "::"):
        src_ip = None
    username = ev_data.get("TargetUserName") or ev_data.get("User") or rec.get("TargetUserName") or rec.get("SubjectUserName")
    if username == "-":
        username = None

    ch_lower = channel.lower()
    if "sysmon" in ch_lower:
        norm_channel = "Microsoft-Windows-Sysmon/Operational"
        event_type = f"sysmon_event_{event_id_num}"
    elif ch_lower == "system":
        norm_channel = "System"
        event_type = f"windows_system_{event_id_num}"
    else:
        norm_channel = "Security"
        event_type = f"windows_security_{event_id_num}"

    return {
        "event_id": _deterministic_event_id(f"otrf:{capture_id}", rec),
        "timestamp": ts,
        "agent_id": f"public-otrf-{hostname.lower()}",
        "hostname": hostname,
        "os": "windows",
        "channel": norm_channel,
        "event_type": event_type,
        "source_ip": str(src_ip) if src_ip else None,
        "username": str(username) if username else None,
        "severity": "LOW",
        "detection_type": None,
        "confidence": None,
        "evidence": {
            "windows_event_id": event_id_num,
            "channel": norm_channel,
            "logon_type": ev_data.get("LogonType") or rec.get("LogonType"),
            "process_name": ev_data.get("Image") or ev_data.get("NewProcessName") or rec.get("Image") or rec.get("NewProcessName"),
            "parent_process_name": ev_data.get("ParentImage") or ev_data.get("ParentProcessName") or rec.get("ParentImage") or rec.get("ParentProcessName"),
            "command_line": ev_data.get("CommandLine") or rec.get("CommandLine"),
            "query_name": ev_data.get("QueryName") or rec.get("QueryName"),
            "destination_ip": ev_data.get("DestinationIp") or rec.get("DestinationIp"),
            "destination_port": ev_data.get("DestinationPort") or rec.get("DestinationPort"),
            "telemetry_origin": "public_security_dataset",
            "dataset_name": "OTRF_Security_Datasets",
            "dataset_license": dataset_license,
            "capture_id": capture_id,
            "host_kind": "public_dataset_host",
            "label": None,
            "label_provenance": "unlabeled_mixed_adversarial_capture",
        },
    }


def iter_otrf_zip_as_windows_normalized(
    zip_path: Path,
    *,
    capture_id: Optional[str] = None,
) -> Iterator[Dict[str, Any]]:
    cid = capture_id or zip_path.stem
    for rec in iter_otrf_zip_records(zip_path):
        norm = adapt_otrf_record_to_windows_normalized(rec, capture_id=cid)
        if norm is not None:
            yield norm


def _shannon_max_label_entropy(query_name: Optional[str]) -> Optional[float]:
    if not query_name:
        return None
    import math
    cleaned = query_name.strip().lower().rstrip(".")
    if not cleaned:
        return None
    max_ent = 0.0
    for label in (lb for lb in cleaned.split(".") if lb):
        n = len(label)
        counts: Dict[str, int] = {}
        for ch in label:
            counts[ch] = counts.get(ch, 0) + 1
        ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
        if ent > max_ent:
            max_ent = ent
    return round(max_ent, 4)


def adapt_lmd2023_row_to_windows_normalized(
    row: Dict[str, Any],
    *,
    capture_id: str = "lmd2023",
    dataset_license: str = "CC-BY-4.0",
    rejection_counters: Optional[Dict[str, int]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Converts one LMD-2023 Sysmon CSV/JSON row into canonical `normalized_event_contract_v1`.
    Supports all documented LMD-2023 classes:
      - 0 / Normal -> binary 0 (benign)
      - 1 / EoRS (Exploitation of Remote Services) -> binary 1 (malicious)
      - 2 / EoHT (Exploitation of Hashing Techniques) -> binary 1 (malicious)
    Ambiguous or missing values remain `None` (excluded from supervised training).
    Records with irrecoverable/truncated timestamps are excluded and counted.
    """
    raw_eid = row.get("EventID") or row.get("event_id") or row.get("EventId")
    if raw_eid is None:
        if rejection_counters is not None:
            rejection_counters["rejected_invalid_event_id"] = rejection_counters.get("rejected_invalid_event_id", 0) + 1
        return None
    try:
        eid = int(float(str(raw_eid).strip()))
    except (TypeError, ValueError):
        if rejection_counters is not None:
            rejection_counters["rejected_invalid_event_id"] = rejection_counters.get("rejected_invalid_event_id", 0) + 1
        return None

    ts = resolve_windows_row_timestamp_utc(row)
    if ts is None:
        if rejection_counters is not None:
            rejection_counters["rejected_invalid_timestamp"] = rejection_counters.get("rejected_invalid_timestamp", 0) + 1
        return None

    hostname = str(row.get("Computer") or row.get("Hostname") or row.get("host") or "lmd-host-1").strip()
    raw_label = str(row.get("Label") or row.get("label") or "").strip().lower()
    if raw_label in ("0", "0.0", "normal", "benign"):
        label: Optional[int] = 0
        orig_class = "Normal"
        label_prov = "lmd2023_explicit_benign"
    elif raw_label in ("1", "1.0", "eors", "exploitation of remote services"):
        label = 1
        orig_class = "EoRS"
        label_prov = "lmd2023_explicit_attack:eors"
    elif raw_label in ("2", "2.0", "eoht", "exploitation of hashing techniques"):
        label = 1
        orig_class = "EoHT"
        label_prov = "lmd2023_explicit_attack:eoht"
    elif raw_label in ("attack", "malicious", "eots", "anomaly"):
        label = 1
        orig_class = raw_label
        label_prov = "lmd2023_explicit_attack"
    else:
        label = None
        orig_class = raw_label or "unknown"
        label_prov = "lmd2023_ambiguous_or_unlabeled"

    proc_name = _clean_field(row.get("Image"))
    parent_proc_name = _clean_field(row.get("ParentImage"))
    cmd_line = _clean_field(row.get("CommandLine"))
    src_ip = _clean_field(row.get("SourceIp"))
    dst_ip = _clean_field(row.get("DestinationIp"))
    dst_port = _parse_int_field(row.get("DestinationPort"))
    src_port = _parse_int_field(row.get("SourcePort"))
    query_name = _clean_field(row.get("QueryName"))
    query_results = _clean_field(row.get("QueryResults"))
    dns_ent = _shannon_max_label_entropy(query_name) if eid == 22 or query_name else None
    event_record_id = _parse_int_field(row.get("EventRecordID"))

    return {
        "event_id": _deterministic_event_id(f"lmd2023:{capture_id}", row),
        "timestamp": ts,
        "agent_id": f"public-lmd2023-{hostname.lower()}",
        "hostname": hostname,
        "os": "windows",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "event_type": f"sysmon_event_{eid}",
        "source_ip": src_ip,
        "username": _clean_field(row.get("User")),
        "severity": "LOW",
        "detection_type": None,
        "confidence": None,
        "evidence": {
            "windows_event_id": eid,
            "event_record_id": event_record_id,
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "process_name": proc_name,
            "parent_process_name": parent_proc_name,
            "command_line": cmd_line,
            "query_name": query_name,
            "query_results": query_results,
            "dns_max_label_entropy": dns_ent,
            "source_port": src_port,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "telemetry_origin": "public_security_dataset",
            "dataset_name": "LMD-2023",
            "dataset_license": dataset_license,
            "capture_id": capture_id,
            "host_kind": "public_dataset_host",
            "label": label,
            "original_label_class": orig_class,
            "label_provenance": label_prov,
        },
    }


def iter_lmd2023_csv_as_windows_normalized(
    csv_path: Path,
    *,
    capture_id: Optional[str] = None,
    stats: Optional[Dict[str, int]] = None,
) -> Iterator[Dict[str, Any]]:
    cid = capture_id or csv_path.stem
    counters = stats if stats is not None else {}
    counters.setdefault("total_rows", 0)
    counters.setdefault("accepted_rows", 0)
    counters.setdefault("rejected_invalid_timestamp", 0)
    counters.setdefault("rejected_invalid_event_id", 0)
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            counters["total_rows"] += 1
            norm = adapt_lmd2023_row_to_windows_normalized(
                row,
                capture_id=cid,
                rejection_counters=counters,
            )
            if norm is not None:
                counters["accepted_rows"] += 1
                yield norm


def _lmd_sort_key(ev: Dict[str, Any]) -> Tuple[str, str, int, str]:
    ev_inner = ev.get("evidence") or {}
    rec_id = ev_inner.get("event_record_id")
    rec_num = int(rec_id) if isinstance(rec_id, int) else 0
    return (
        str(ev.get("hostname") or ""),
        str(ev.get("timestamp") or ""),
        rec_num,
        str(ev.get("event_id") or ""),
    )


def iter_lmd2023_csv_sorted_by_host_time(
    csv_path: Path,
    *,
    capture_id: Optional[str] = None,
    stats: Optional[Dict[str, Any]] = None,
    chunk_size: int = 100_000,
    temp_dir: Optional[Path] = None,
) -> Iterator[Dict[str, Any]]:
    """
    Memory-efficient external merge-sort of LMD-2023 normalized events by
    `(hostname, timestamp_utc, event_record_id, event_id)` before feature
    extraction, preventing out-of-order `is_late` exclusions.
    """
    counters = stats if stats is not None else {}
    counters["external_sort_applied"] = True
    counters["external_sort_chunk_size"] = int(chunk_size)

    with tempfile.TemporaryDirectory(
        prefix="lmd2023_sort_",
        dir=str(temp_dir) if temp_dir is not None else None,
    ) as tmp_root:
        shard_paths: List[Path] = []
        buf: List[Tuple[Tuple[str, str, int, str], str]] = []
        for ev in iter_lmd2023_csv_as_windows_normalized(
            csv_path, capture_id=capture_id, stats=counters
        ):
            buf.append((_lmd_sort_key(ev), json.dumps(ev, separators=(",", ":"))))
            if len(buf) >= chunk_size:
                buf.sort(key=lambda item: item[0])
                sp = Path(tmp_root) / f"shard_{len(shard_paths):04d}.jsonl"
                with sp.open("w", encoding="utf-8") as sfh:
                    for _, line in buf:
                        sfh.write(line + "\n")
                shard_paths.append(sp)
                buf.clear()

        if buf:
            buf.sort(key=lambda item: item[0])
            sp = Path(tmp_root) / f"shard_{len(shard_paths):04d}.jsonl"
            with sp.open("w", encoding="utf-8") as sfh:
                for _, line in buf:
                    sfh.write(line + "\n")
            shard_paths.append(sp)
            buf.clear()

        counters["external_sort_shards"] = len(shard_paths)

        def _iter_shard(path: Path) -> Iterator[Tuple[Tuple[str, str, int, str], Dict[str, Any]]]:
            with path.open("r", encoding="utf-8") as sfh:
                for line in sfh:
                    s = line.strip()
                    if not s:
                        continue
                    obj = json.loads(s)
                    yield _lmd_sort_key(obj), obj

        iterators = [_iter_shard(sp) for sp in shard_paths]
        for _, ev in heapq.merge(*iterators, key=lambda item: item[0]):
            yield ev


def adapt_ait_auth_line_to_ubuntu_normalized(
    line: str,
    *,
    hostname: str,
    line_no: int,
    year: int = 2022,
    label: Optional[int] = None,
    label_provenance: str = "ait_v2_unlabeled",
    capture_id: str = "ait_v2",
) -> Optional[Dict[str, Any]]:
    """
    Converts one AIT Log Data Set V2.0/V2.1 Linux `auth.log` line into canonical
    `normalized_event_contract_v1` (`os="ubuntu"`, `channel="auth.log"`).
    """
    s = line.strip()
    if not s:
        return None
    parts = s.split(None, 3)
    if len(parts) < 4:
        return None
    mon_day_time = " ".join(parts[:3])
    try:
        dt = datetime.strptime(f"{year} {mon_day_time}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        ts = dt.isoformat().replace("+00:00", "Z")
    except ValueError:
        return None

    user = None
    src_ip = None
    ssh_port: Optional[int] = None
    ev_type = "auth_event"
    subtype = "auth_event"
    proc_name = None
    auth_status = None

    m_fail = _SSH_FAIL_RE.search(s)
    m_ok = _SSH_OK_RE.search(s)
    s_lower = s.lower()
    if m_fail:
        user = m_fail.group("user") or m_fail.group("inv_user")
        src_ip = m_fail.group("ip")
        if m_fail.group("port"):
            ssh_port = int(m_fail.group("port"))
        ev_type = "ssh_login_failure" if m_fail.group("user") else "ssh_invalid_user"
        subtype = ev_type
        proc_name = "sshd"
        auth_status = "failed"
    elif m_ok:
        user = m_ok.group("user")
        src_ip = m_ok.group("ip")
        if m_ok.group("port"):
            ssh_port = int(m_ok.group("port"))
        ev_type = "ssh_login_success"
        subtype = ev_type
        proc_name = "sshd"
        auth_status = "accepted"
    elif "sudo[" in s_lower or "sudo:" in s_lower:
        proc_name = "sudo"
        if "incorrect password" in s_lower or "authentication failure" in s_lower or "not in sudoers" in s_lower:
            ev_type = "sudo_auth_failure"
            subtype = "sudo_auth_failure"
            auth_status = "failed"
        else:
            ev_type = "sudo_command_execution"
            subtype = "sudo_command_execution"
            auth_status = "accepted"
        m_u = re.search(r"sudo(?:\[\d+\])?:\s*(\S+)\s*:", s)
        if m_u:
            user = m_u.group(1)
    elif re.search(r"\bsu(?:\[\d+\])?:", s):
        proc_name = "sudo"
        if "failed su" in s_lower or "authentication failure" in s_lower:
            ev_type = "sudo_auth_failure"
            subtype = "sudo_auth_failure"
            auth_status = "failed"
        elif "successful su" in s_lower or "session opened" in s_lower:
            ev_type = "sudo_command_execution"
            subtype = "sudo_command_execution"
            auth_status = "accepted"
        m_su = re.search(r"(?:Successful|FAILED)\s+su\s+for\s+(\S+)", s, re.IGNORECASE)
        if m_su:
            user = m_su.group(1)

    return {
        "event_id": _deterministic_event_id(f"ait_v2:{capture_id}:{line_no}", s),
        "timestamp": ts,
        "agent_id": f"public-ait-{hostname.lower()}",
        "hostname": hostname,
        "os": "ubuntu",
        "channel": "auth.log",
        "event_type": ev_type,
        "source_ip": src_ip,
        "username": user,
        "severity": "LOW",
        "detection_type": None,
        "confidence": None,
        "evidence": {
            "channel": "auth.log",
            "event_subtype": subtype,
            "process": proc_name,
            "auth_status": auth_status,
            "ssh_port": ssh_port,
            "raw_message": s[:500],
            "telemetry_origin": "public_security_dataset",
            "dataset_name": "AIT_Log_Dataset_V2",
            "dataset_license": "MIT",
            "capture_id": capture_id,
            "host_kind": "public_dataset_host",
            "label": label,
            "label_provenance": label_provenance,
        },
    }


def iter_extract_public_windows_feature_rows(
    events: Iterable[Dict[str, Any]],
    *,
    stats: Optional[Dict[str, Any]] = None,
) -> Iterator[Dict[str, Any]]:
    extractor = WindowsNativeFeatureExtractor()
    ext_rev = get_extractor_revision("windows")
    counters = stats if stats is not None else {}
    counters.setdefault("extracted_rows", 0)
    counters.setdefault("can_predict_true", 0)
    counters.setdefault("can_predict_false", 0)
    counters.setdefault("exclusion_reasons", {})
    for ev in events:
        vec = extractor.process_event(ev)
        ev_inner = ev.get("evidence") or {}
        cp = bool(getattr(vec, "can_predict", True))
        counters["extracted_rows"] += 1
        if cp:
            counters["can_predict_true"] += 1
        else:
            counters["can_predict_false"] += 1
            reasons = getattr(vec, "unavailable_reasons", {}) or {}
            reason_vals = sorted({str(v) for v in reasons.values()}) if reasons else ["LATE_OR_DUPLICATE"]
            key = reason_vals[0]
            counters["exclusion_reasons"][key] = counters["exclusion_reasons"].get(key, 0) + 1
        yield {
            "agent_id": ev["agent_id"],
            "hostname": ev["hostname"],
            "source_event_id": ev["event_id"],
            "observed_at_utc": ev["timestamp"],
            "telemetry_origin": ev_inner.get("telemetry_origin", "public_security_dataset"),
            "host_kind": ev_inner.get("host_kind", "public_dataset_host"),
            "dataset_name": ev_inner.get("dataset_name"),
            "dataset_license": ev_inner.get("dataset_license"),
            "capture_id": ev_inner.get("capture_id"),
            "label": ev_inner.get("label"),
            "original_label_class": ev_inner.get("original_label_class"),
            "label_provenance": ev_inner.get("label_provenance"),
            "feature_schema_version": "windows_native_features_v1",
            "feature_extractor_revision": ext_rev,
            "can_predict": cp,
            "features": vec.to_ordered_feature_dict() if hasattr(vec, "to_ordered_feature_dict") else dict(getattr(vec, "feature_values", {})),
        }


def extract_public_windows_feature_rows(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return list(iter_extract_public_windows_feature_rows(events))


def load_ait_v21_line_labels(labels_path: Path) -> Dict[int, List[str]]:
    """
    Reads an AIT V2.1 JSON-lines label file (`{"line": <1-based int>, "labels": [...]}`)
    and returns `{line_no: [label_names...]}`.
    """
    mapping: Dict[int, List[str]] = {}
    with labels_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            s = raw.strip()
            if not s:
                continue
            obj = json.loads(s)
            line_no = int(obj["line"])
            lbls = [str(x) for x in (obj.get("labels") or [])]
            if lbls:
                existing = mapping.setdefault(line_no, [])
                for l in lbls:
                    if l not in existing:
                        existing.append(l)
    return mapping


def iter_ait_auth_log_as_ubuntu_normalized(
    log_path: Path,
    *,
    hostname: str,
    year: int = 2022,
    capture_id: Optional[str] = None,
    attack_windows: Optional[List[Dict[str, Any]]] = None,
    attack_lines: Optional[set] = None,
    line_label_map: Optional[Dict[int, List[str]]] = None,
    default_label: Optional[int] = None,
    negative_provenance: str = "ait_v21_benchmark_negative",
    stats: Optional[Dict[str, Any]] = None,
) -> Iterator[Dict[str, Any]]:
    """
    Stream AIT Log Data Set V2.0/V2.1 `auth.log` into canonical `normalized_event_contract_v1`,
    applying explicit attack line numbers, AIT V2.1 JSONL `line_label_map`, or UTC
    `[start_utc, end_utc]` annotation windows without fabricating operational benign labels.
    """
    cid = capture_id or log_path.stem
    counters = stats if stats is not None else {}
    counters.setdefault("total_lines", 0)
    counters.setdefault("accepted_rows", 0)
    counters.setdefault("rejected_invalid_timestamp", 0)
    counters.setdefault("positive_rows", 0)
    counters.setdefault("negative_rows", 0)
    counters.setdefault("unlabeled_rows", 0)

    parsed_windows: List[Tuple[str, str, str]] = []
    for win in (attack_windows or []):
        s_utc = str(win.get("start_utc") or "")
        e_utc = str(win.get("end_utc") or "")
        prov = str(win.get("label_provenance") or "ait_v2_attack_window")
        if s_utc and e_utc:
            parsed_windows.append((s_utc, e_utc, prov))

    collected: List[Tuple[Tuple[str, int, str], Dict[str, Any]]] = []
    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            counters["total_lines"] += 1
            ev = adapt_ait_auth_line_to_ubuntu_normalized(
                line,
                hostname=hostname,
                line_no=idx,
                year=year,
                label=default_label,
                label_provenance=(negative_provenance if default_label == 0 else "ait_v2_unlabeled"),
                capture_id=cid,
            )
            if ev is None:
                counters["rejected_invalid_timestamp"] += 1
                continue

            ts = ev["timestamp"]
            assigned_label = default_label
            assigned_prov = ev["evidence"]["label_provenance"]
            orig_cls = "benchmark_negative" if default_label == 0 else "unlabeled"

            if line_label_map and idx in line_label_map:
                assigned_label = 1
                lbl_list = line_label_map[idx]
                orig_cls = "|".join(sorted(lbl_list))
                assigned_prov = f"ait_v21_explicit_line:{orig_cls}"
            elif attack_lines and idx in attack_lines:
                assigned_label = 1
                orig_cls = "attack"
                assigned_prov = "ait_v2_annotated_line"
            elif parsed_windows:
                for s_utc, e_utc, prov in parsed_windows:
                    if s_utc <= ts <= e_utc:
                        assigned_label = 1
                        orig_cls = "attack"
                        assigned_prov = prov
                        break

            ev["evidence"]["label"] = assigned_label
            ev["evidence"]["label_provenance"] = assigned_prov
            ev["evidence"]["original_label_class"] = orig_cls
            counters["accepted_rows"] += 1
            if assigned_label == 1:
                counters["positive_rows"] += 1
            elif assigned_label == 0:
                counters["negative_rows"] += 1
            else:
                counters["unlabeled_rows"] += 1
            collected.append(((ts, idx, ev["event_id"]), ev))

    collected.sort(key=lambda item: item[0])
    for _, ev in collected:
        yield ev


def iter_extract_public_ubuntu_feature_rows(
    events: Iterable[Dict[str, Any]],
    *,
    stats: Optional[Dict[str, Any]] = None,
) -> Iterator[Dict[str, Any]]:
    extractor = UbuntuNativeFeatureExtractor()
    counters = stats if stats is not None else {}
    counters.setdefault("extracted_rows", 0)
    counters.setdefault("can_predict_true", 0)
    counters.setdefault("can_predict_false", 0)
    counters.setdefault("exclusion_reasons", {})
    for ev in events:
        vec = extractor.process_event(ev)
        ev_inner = ev.get("evidence") or {}
        cp = bool(vec.can_predict)
        counters["extracted_rows"] += 1
        if cp:
            counters["can_predict_true"] += 1
        else:
            counters["can_predict_false"] += 1
            reasons = getattr(vec, "unavailable_reasons", {}) or {}
            key = sorted({str(v) for v in reasons.values()})[0] if reasons else "LATE_OR_DUPLICATE"
            counters["exclusion_reasons"][key] = counters["exclusion_reasons"].get(key, 0) + 1
        yield {
            "agent_id": ev["agent_id"],
            "hostname": ev["hostname"],
            "source_event_id": ev["event_id"],
            "observed_at_utc": ev["timestamp"],
            "observed_epoch": vec.observed_epoch,
            "telemetry_origin": ev_inner.get("telemetry_origin", "public_security_dataset"),
            "host_kind": ev_inner.get("host_kind", "public_dataset_host"),
            "dataset_name": ev_inner.get("dataset_name"),
            "dataset_license": ev_inner.get("dataset_license"),
            "capture_id": ev_inner.get("capture_id"),
            "label": ev_inner.get("label"),
            "original_label_class": ev_inner.get("original_label_class"),
            "label_provenance": ev_inner.get("label_provenance"),
            "feature_schema_version": "ubuntu_native_features_v1",
            "feature_extractor_revision": DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
            "can_predict": cp,
            "features": vec.to_ordered_feature_dict(),
        }


def extract_public_ubuntu_feature_rows(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return list(iter_extract_public_ubuntu_feature_rows(events))
