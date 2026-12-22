"""
Phase 3D-1: Native Ubuntu Multi-Source Causal Feature Extractor (`ubuntu_native_features_v1`).

Supports normalized Contract-v1 Ubuntu events across:
- SSH authentication (`ssh_login_failure`, `ssh_invalid_user`, `ssh_login_success`)
- sudo privilege & failure events (`sudo_auth_failure`, `sudo_command_execution`)
- `/proc` process observations (`linux_process_event`)
- `/proc/net/tcp[6]` socket observations (`linux_network_socket`)
- Normalized Ubuntu detection events

Enforces strict [t - W, t) causality, cold-start tracking, credential redaction,
duplicate suppression, source-visibility tracking, and explicit missingness masks.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import re
from typing import Any, Deque, Dict, Mapping, Optional, Tuple

UBUNTU_NATIVE_SCHEMA_VERSION = "ubuntu_native_features_v1"
UBUNTU_NATIVE_EXTRACTOR_VERSION = "1.0.0"

UNAVAILABLE_PROCESS_VISIBILITY = frozenset(
    {
        None,
        "",
        "unavailable",
        "unavailable_permission_denied",
        "permission_restricted",
        "unmatched",
        "ambiguous_shared_inode",
    }
)

_SUSPICIOUS_SOCKET_PORTS = frozenset({4444, 5555, 1337, 31337, 6666, 9001})
_SUSPICIOUS_CMD_PATTERNS = (
    "/dev/tcp/",
    "nc -e ",
    "ncat -e ",
    "bash -i ",
    "| sh",
    "| bash",
    "/tmp/",
    "/dev/shm/",
    "base64 -d",
    "curl ",
    "wget ",
)
_SENSITIVE_ARG_RE = re.compile(
    r"(--?(?:password|token|secret|api[-_]?key|auth|pass|private-key)|-p)"
    r"(?:[\s=]+)([^\s]+)",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(r"(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{6,}", re.IGNORECASE)

UBUNTU_NATIVE_CONTEXT_COLUMNS: Tuple[str, ...] = (
    "event_family_code",
    "is_ssh_failure",
    "is_ssh_success",
    "is_invalid_user",
    "is_sudo_failure",
    "is_sudo_exec",
    "has_valid_remote_ip",
    "has_username",
    "has_proc_visibility",
    "is_outbound_socket",
    "ssh_port",
)

UBUNTU_NATIVE_FEATURE_COLUMNS: Tuple[str, ...] = (
    "ubu_ssh_fail_1m",
    "ubu_ssh_fail_5m",
    "ubu_ssh_fail_15m",
    "ubu_ssh_fail_rate_1m",
    "ubu_ssh_fail_rate_5m",
    "ubu_ssh_succ_5m",
    "ubu_ssh_succ_15m",
    "ubu_distinct_src_ip_15m",
    "ubu_distinct_users_15m",
    "ubu_succ_after_fail_5m",
    "ubu_new_src_ip_for_user_15m",
    "ubu_sudo_fail_5m",
    "ubu_sudo_exec_15m",
    "ubu_proc_exec_5m",
    "ubu_new_proc_15m",
    "ubu_suspicious_cmd_flags",
    "ubu_cmdline_redacted_len",
    "ubu_outbound_conn_5m",
    "ubu_distinct_remote_ip_15m",
    "ubu_suspicious_port_flag",
    "ubu_prior_detections_15m",
)

UBUNTU_NATIVE_AVAILABILITY_COLUMNS: Tuple[str, ...] = tuple(
    f"{col}_available" for col in UBUNTU_NATIVE_FEATURE_COLUMNS
)

UBUNTU_NATIVE_MODEL_INPUT_COLUMNS: Tuple[str, ...] = (
    UBUNTU_NATIVE_CONTEXT_COLUMNS
    + UBUNTU_NATIVE_FEATURE_COLUMNS
    + UBUNTU_NATIVE_AVAILABILITY_COLUMNS
)


def redact_linux_cmdline(text: Optional[str]) -> str:
    """Redact CLI credentials and authorization tokens from Ubuntu command lines."""
    if not text:
        return ""
    cleaned = _SENSITIVE_ARG_RE.sub(r"\1=[REDACTED]", str(text))
    cleaned = _AUTH_HEADER_RE.sub(r"\1 [REDACTED]", cleaned)
    return cleaned


def _parse_utc_timestamp(ts_value: Any) -> Tuple[float, str]:
    if not isinstance(ts_value, str) or not ts_value.strip():
        raise ValueError("Missing or non-string event timestamp")
    raw = ts_value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must be timezone-aware: {ts_value!r}")
    dt_utc = dt.astimezone(timezone.utc)
    return dt_utc.timestamp(), dt_utc.isoformat().replace("+00:00", "Z")


def _validate_remote_ip(raw_ip: Any) -> Optional[str]:
    if raw_ip in (None, "", "-", "0.0.0.0", "::"):
        return None
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
            return None
        return str(ip_obj)
    except ValueError:
        return None


@dataclass(frozen=True)
class _HistoricalUbuntuRecord:
    event_id: str
    ts: float
    family: str
    is_ssh_failure: bool
    is_ssh_success: bool
    is_sudo_failure: bool
    is_sudo_exec: bool
    remote_ip: Optional[str]
    username: Optional[str]
    proc_name: Optional[str]
    is_detection: bool


@dataclass(frozen=True)
class UbuntuNativeFeatureVector:
    """Complete Ubuntu native feature extraction output with strict missingness & provenance."""

    feature_schema_version: str
    agent_id: str
    hostname: str
    source_event_id: str
    detection_event_id: Optional[str]
    channel: str
    channel_epoch: Optional[int]
    observed_at_utc: str
    observed_epoch: float
    event_family: str
    can_predict: bool
    feature_values: Dict[str, Optional[float]]
    availability_flags: Dict[str, int]
    unavailable_reasons: Dict[str, str] = field(default_factory=dict)
    source_visibility: Dict[str, Any] = field(default_factory=dict)

    def to_ordered_feature_dict(self) -> Dict[str, Optional[float]]:
        out: Dict[str, Optional[float]] = {}
        for col in UBUNTU_NATIVE_MODEL_INPUT_COLUMNS:
            if col in self.availability_flags:
                out[col] = float(self.availability_flags[col])
            else:
                val = self.feature_values.get(col)
                out[col] = float(val) if val is not None else None
        return out


class UbuntuNativeFeatureExtractor:
    """
    Stateful causal multi-source extractor for `ubuntu_native_features_v1`.
    Shared identically by offline dataset pipelines, training, and SOC shadow scoring.
    """

    def __init__(
        self,
        max_events_per_host: int = 20000,
        max_dedup_cache: int = 50000,
        retention_seconds: float = 900.0,
    ):
        self.max_events_per_host = int(max_events_per_host)
        self.max_dedup_cache = int(max_dedup_cache)
        self.retention_seconds = float(retention_seconds)
        self._host_history: Dict[str, Deque[_HistoricalUbuntuRecord]] = {}
        self._coverage_start: Dict[str, float] = {}
        self._watermarks: Dict[str, float] = {}
        self._dedup: OrderedDict[Tuple[str, str], float] = OrderedDict()

    def _window_unavailable_reason(
        self, host: str, t: float, window_sec: float, is_duplicate: bool, is_late: bool
    ) -> Optional[str]:
        if is_duplicate:
            return "DUPLICATE_EVENT"
        if is_late:
            return "LATE_OUT_OF_ORDER_EVENT"
        cov = self._coverage_start.get(host)
        if cov is None or (t - cov) < window_sec:
            return "INSUFFICIENT_HISTORICAL_COVERAGE"
        return None

    def process_event(self, event: Dict[str, Any]) -> UbuntuNativeFeatureVector:
        agent_id = str(event.get("agent_id") or "").strip()
        hostname = str(event.get("hostname") or "").strip()
        if not agent_id or not hostname:
            raise ValueError("Ubuntu native feature extraction requires agent_id and hostname")

        ts_epoch, ts_utc = _parse_utc_timestamp(event.get("timestamp"))
        evidence = event.get("evidence") or {}
        source_event_id = str(event.get("source_event_id") or event.get("event_id") or "").strip()
        if not source_event_id:
            raise ValueError("Missing source_event_id / event_id")
        det_event_id = str(event.get("detection_event_id")) if event.get("detection_event_id") else None
        channel = str(evidence.get("channel") or evidence.get("source_name") or evidence.get("source") or "auth.log")
        raw_epoch = evidence.get("channel_epoch")
        channel_epoch = int(raw_epoch) if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) else None

        event_type = str(event.get("event_type") or "")
        subtype = str(evidence.get("event_subtype") or "").lower()
        auth_status = str(evidence.get("auth_status") or "").lower()
        process_field = str(evidence.get("process") or evidence.get("process_name") or "").lower()
        is_detection = event.get("detection_type") is not None

        is_ssh_failure = subtype in ("ssh_login_failure", "ssh_invalid_user") or (
            process_field == "sshd" and auth_status == "failed"
        )
        is_ssh_success = subtype == "ssh_login_success" or (
            process_field == "sshd" and auth_status == "accepted"
        )
        is_invalid_user = subtype == "ssh_invalid_user"
        is_sudo_failure = subtype == "sudo_auth_failure"
        is_sudo_exec = subtype == "sudo_command_execution"

        if is_detection and event_type not in ("linux_auth_event", "linux_process_event", "linux_network_socket"):
            family = "detection"
            family_code = 5.0
        elif event_type == "linux_process_event":
            family = "proc"
            family_code = 3.0
        elif event_type == "linux_network_socket":
            family = "net_socket"
            family_code = 4.0
        elif is_sudo_failure or is_sudo_exec or process_field == "sudo":
            family = "sudo"
            family_code = 2.0
        elif is_ssh_failure or is_ssh_success or process_field == "sshd" or "ssh" in subtype:
            family = "ssh_auth"
            family_code = 1.0
        elif is_detection:
            family = "detection"
            family_code = 5.0
        else:
            family = "other"
            family_code = 0.0

        remote_ip = _validate_remote_ip(
            evidence.get("remote_ip") or event.get("source_ip") or evidence.get("source_ip")
        )
        username = event.get("username") or evidence.get("username")
        username = str(username).strip() if username and str(username).strip() not in ("", "-") else None

        raw_pvis = evidence.get("process_visibility")
        norm_pvis = str(raw_pvis).strip().lower() if isinstance(raw_pvis, str) else None
        proc_vis = (
            bool(evidence.get("exe_accessible"))
            or (norm_pvis is not None and norm_pvis not in UNAVAILABLE_PROCESS_VISIBILITY)
        )
        sock_state = str(evidence.get("state") or "").upper()
        is_outbound_sock = 1.0 if (
            family == "net_socket"
            and sock_state in ("ESTABLISHED", "SYN_SENT")
            and remote_ip is not None
        ) else 0.0

        raw_port = evidence.get("port")
        try:
            ssh_port = float(raw_port) if (family == "ssh_auth" and raw_port is not None) else None
        except (TypeError, ValueError):
            ssh_port = None

        dedup_key = (agent_id, det_event_id or source_event_id)
        is_duplicate = dedup_key in self._dedup
        prev_wm = self._watermarks.get(hostname)
        is_late = prev_wm is not None and ts_epoch < prev_wm
        can_predict = (not is_duplicate) and (not is_late)

        if not is_duplicate:
            if len(self._dedup) >= self.max_dedup_cache:
                self._dedup.popitem(last=False)
            self._dedup[dedup_key] = ts_epoch
            if hostname not in self._coverage_start:
                self._coverage_start[hostname] = ts_epoch
            if prev_wm is None or ts_epoch >= prev_wm:
                self._watermarks[hostname] = ts_epoch

        hist = self._host_history.get(hostname, deque())
        fvals: Dict[str, Optional[float]] = {
            "event_family_code": family_code,
            "is_ssh_failure": 1.0 if is_ssh_failure else 0.0,
            "is_ssh_success": 1.0 if is_ssh_success else 0.0,
            "is_invalid_user": 1.0 if is_invalid_user else 0.0,
            "is_sudo_failure": 1.0 if is_sudo_failure else 0.0,
            "is_sudo_exec": 1.0 if is_sudo_exec else 0.0,
            "has_valid_remote_ip": 1.0 if remote_ip is not None else 0.0,
            "has_username": 1.0 if username is not None else 0.0,
            "has_proc_visibility": 1.0 if proc_vis else 0.0,
            "is_outbound_socket": is_outbound_sock,
            "ssh_port": ssh_port,
        }
        avail: Dict[str, int] = {col: 0 for col in UBUNTU_NATIVE_AVAILABILITY_COLUMNS}
        reasons: Dict[str, str] = {}

        def _set_feature(name: str, value: Optional[float], unavail_reason: Optional[str] = None) -> None:
            fvals[name] = value
            avail[f"{name}_available"] = 1 if value is not None else 0
            if value is None and unavail_reason:
                reasons[name] = unavail_reason

        prior_900 = [r for r in hist if (ts_epoch - 900.0) <= r.ts < ts_epoch]
        prior_300 = [r for r in prior_900 if (ts_epoch - 300.0) <= r.ts < ts_epoch]
        prior_60 = [r for r in prior_300 if (ts_epoch - 60.0) <= r.ts < ts_epoch]

        r_60 = self._window_unavailable_reason(hostname, ts_epoch, 60.0, is_duplicate, is_late)
        r_300 = self._window_unavailable_reason(hostname, ts_epoch, 300.0, is_duplicate, is_late)
        r_900 = self._window_unavailable_reason(hostname, ts_epoch, 900.0, is_duplicate, is_late)

        # SSH Auth rolling features
        if family == "ssh_auth":
            if r_60 is None:
                c1_fail = float(sum(1 for r in prior_60 if r.is_ssh_failure))
                _set_feature("ubu_ssh_fail_1m", c1_fail)
                _set_feature("ubu_ssh_fail_rate_1m", round(c1_fail / 60.0, 6))
            else:
                _set_feature("ubu_ssh_fail_1m", None, r_60)
                _set_feature("ubu_ssh_fail_rate_1m", None, r_60)

            if r_300 is None:
                c5_fail = float(sum(1 for r in prior_300 if r.is_ssh_failure))
                c5_succ = float(sum(1 for r in prior_300 if r.is_ssh_success))
                _set_feature("ubu_ssh_fail_5m", c5_fail)
                _set_feature("ubu_ssh_fail_rate_5m", round(c5_fail / 300.0, 6))
                _set_feature("ubu_ssh_succ_5m", c5_succ)
                if is_ssh_success:
                    match_fails = sum(
                        1
                        for r in prior_300
                        if r.is_ssh_failure
                        and ((remote_ip and r.remote_ip == remote_ip) or (username and r.username == username))
                    )
                    _set_feature("ubu_succ_after_fail_5m", 1.0 if match_fails >= 3 else 0.0)
                else:
                    _set_feature("ubu_succ_after_fail_5m", 0.0)
            else:
                for fn in (
                    "ubu_ssh_fail_5m",
                    "ubu_ssh_fail_rate_5m",
                    "ubu_ssh_succ_5m",
                    "ubu_succ_after_fail_5m",
                ):
                    _set_feature(fn, None, r_300)

            if r_900 is None:
                c15_fail = float(sum(1 for r in prior_900 if r.is_ssh_failure))
                c15_succ = float(sum(1 for r in prior_900 if r.is_ssh_success))
                _set_feature("ubu_ssh_fail_15m", c15_fail)
                _set_feature("ubu_ssh_succ_15m", c15_succ)
                _set_feature(
                    "ubu_distinct_src_ip_15m",
                    float(len({r.remote_ip for r in prior_900 if r.family == "ssh_auth" and r.remote_ip})),
                )
                _set_feature(
                    "ubu_distinct_users_15m",
                    float(len({r.username for r in prior_900 if r.family in ("ssh_auth", "sudo") and r.username})),
                )
                if remote_ip and username:
                    seen_pair = any(
                        r.family == "ssh_auth" and r.remote_ip == remote_ip and r.username == username
                        for r in prior_900
                    )
                    _set_feature("ubu_new_src_ip_for_user_15m", 0.0 if seen_pair else 1.0)
                else:
                    _set_feature("ubu_new_src_ip_for_user_15m", None, "MISSING_IP_OR_USERNAME")
            else:
                for fn in (
                    "ubu_ssh_fail_15m",
                    "ubu_ssh_succ_15m",
                    "ubu_distinct_src_ip_15m",
                    "ubu_distinct_users_15m",
                    "ubu_new_src_ip_for_user_15m",
                ):
                    _set_feature(fn, None, r_900)
        else:
            for fn in (
                "ubu_ssh_fail_1m",
                "ubu_ssh_fail_5m",
                "ubu_ssh_fail_15m",
                "ubu_ssh_fail_rate_1m",
                "ubu_ssh_fail_rate_5m",
                "ubu_ssh_succ_5m",
                "ubu_ssh_succ_15m",
                "ubu_distinct_src_ip_15m",
                "ubu_distinct_users_15m",
                "ubu_succ_after_fail_5m",
                "ubu_new_src_ip_for_user_15m",
            ):
                _set_feature(fn, None, "SOURCE_FAMILY_NOT_SSH_AUTH")

        # Sudo rolling features
        if family in ("sudo", "ssh_auth"):
            _set_feature(
                "ubu_sudo_fail_5m",
                float(sum(1 for r in prior_300 if r.is_sudo_failure)) if r_300 is None else None,
                r_300,
            )
            _set_feature(
                "ubu_sudo_exec_15m",
                float(sum(1 for r in prior_900 if r.is_sudo_exec)) if r_900 is None else None,
                r_900,
            )
        else:
            _set_feature("ubu_sudo_fail_5m", None, "SOURCE_FAMILY_INAPPLICABLE")
            _set_feature("ubu_sudo_exec_15m", None, "SOURCE_FAMILY_INAPPLICABLE")

        # Process (/proc & redacted command metadata)
        proc_name = str(evidence.get("process_name") or evidence.get("process") or "").strip().lower() or None
        raw_cmd = evidence.get("cmdline") or evidence.get("raw_message") or ""
        redacted_cmd = redact_linux_cmdline(raw_cmd)

        if family == "proc":
            _set_feature(
                "ubu_proc_exec_5m",
                float(sum(1 for r in prior_300 if r.family == "proc")) if r_300 is None else None,
                r_300,
            )
            if r_900 is None and proc_name:
                seen_proc = any(r.family == "proc" and r.proc_name == proc_name for r in prior_900)
                _set_feature("ubu_new_proc_15m", 0.0 if seen_proc else 1.0)
            else:
                _set_feature("ubu_new_proc_15m", None, r_900 or "MISSING_PROCESS_NAME")
        else:
            _set_feature("ubu_proc_exec_5m", None, "SOURCE_FAMILY_NOT_PROC")
            _set_feature("ubu_new_proc_15m", None, "SOURCE_FAMILY_NOT_PROC")

        if family in ("proc", "sudo") and not is_duplicate:
            low_haystack = f"{proc_name or ''} {redacted_cmd.lower()}"
            ind_count = float(sum(1 for pat in _SUSPICIOUS_CMD_PATTERNS if pat in low_haystack))
            _set_feature("ubu_suspicious_cmd_flags", ind_count)
            _set_feature("ubu_cmdline_redacted_len", float(len(redacted_cmd)))
        else:
            reason_cmd = "DUPLICATE_EVENT" if is_duplicate else "SOURCE_FAMILY_NOT_PROC_OR_SUDO"
            _set_feature("ubu_suspicious_cmd_flags", None, reason_cmd)
            _set_feature("ubu_cmdline_redacted_len", None, reason_cmd)

        # Socket (/proc/net/tcp[6])
        if family == "net_socket":
            _set_feature(
                "ubu_outbound_conn_5m",
                float(sum(1 for r in prior_300 if r.family == "net_socket" and r.remote_ip)) if r_300 is None else None,
                r_300,
            )
            _set_feature(
                "ubu_distinct_remote_ip_15m",
                float(len({r.remote_ip for r in prior_900 if r.family == "net_socket" and r.remote_ip})) if r_900 is None else None,
                r_900,
            )
            try:
                lp = int(evidence["local_port"]) if evidence.get("local_port") is not None else None
            except (TypeError, ValueError):
                lp = None
            try:
                rp = int(evidence["remote_port"]) if evidence.get("remote_port") is not None else None
            except (TypeError, ValueError):
                rp = None
            susp_port = (rp in _SUSPICIOUS_SOCKET_PORTS) or (lp in _SUSPICIOUS_SOCKET_PORTS and sock_state == "LISTEN")
            _set_feature(
                "ubu_suspicious_port_flag",
                (1.0 if susp_port else 0.0) if not is_duplicate else None,
                "DUPLICATE_EVENT" if is_duplicate else None,
            )
        else:
            for fn in ("ubu_outbound_conn_5m", "ubu_distinct_remote_ip_15m", "ubu_suspicious_port_flag"):
                _set_feature(fn, None, "SOURCE_FAMILY_NOT_NET_SOCKET")

        # Prior normalized detections across host
        _set_feature(
            "ubu_prior_detections_15m",
            float(sum(1 for r in prior_900 if r.is_detection)) if r_900 is None else None,
            r_900,
        )

        if not is_duplicate:
            q = self._host_history.setdefault(hostname, deque())
            q.append(
                _HistoricalUbuntuRecord(
                    event_id=det_event_id or source_event_id,
                    ts=ts_epoch,
                    family=family,
                    is_ssh_failure=is_ssh_failure,
                    is_ssh_success=is_ssh_success,
                    is_sudo_failure=is_sudo_failure,
                    is_sudo_exec=is_sudo_exec,
                    remote_ip=remote_ip,
                    username=username,
                    proc_name=proc_name,
                    is_detection=is_detection,
                )
            )
            wm = self._watermarks.get(hostname, ts_epoch)
            cutoff = wm - self.retention_seconds
            while q and q[0].ts < cutoff:
                q.popleft()
            while len(q) > self.max_events_per_host:
                q.popleft()

        return UbuntuNativeFeatureVector(
            feature_schema_version=UBUNTU_NATIVE_SCHEMA_VERSION,
            agent_id=agent_id,
            hostname=hostname,
            source_event_id=source_event_id,
            detection_event_id=det_event_id,
            channel=channel,
            channel_epoch=channel_epoch,
            observed_at_utc=ts_utc,
            observed_epoch=ts_epoch,
            event_family=family,
            can_predict=can_predict,
            feature_values=fvals,
            availability_flags=avail,
            unavailable_reasons=reasons,
            source_visibility={
                "has_valid_remote_ip": bool(remote_ip is not None),
                "has_username": bool(username is not None),
                "has_proc_visibility": bool(proc_vis),
                "is_outbound_socket": bool(is_outbound_sock),
            },
        )


def build_ubuntu_native_extractor_revision(
    *,
    extractor_version: str = UBUNTU_NATIVE_EXTRACTOR_VERSION,
    retention_seconds: float = 900.0,
    max_events_per_host: int = 20000,
    max_dedup_cache: int = 50000,
) -> str:
    """Computes deterministic SHA-256 revision digest for Ubuntu native feature extraction semantics."""
    manifest = {
        "schema_version": UBUNTU_NATIVE_SCHEMA_VERSION,
        "extractor_version": str(extractor_version),
        "context_columns": list(UBUNTU_NATIVE_CONTEXT_COLUMNS),
        "feature_columns": list(UBUNTU_NATIVE_FEATURE_COLUMNS),
        "availability_columns": list(UBUNTU_NATIVE_AVAILABILITY_COLUMNS),
        "suspicious_socket_ports": sorted(_SUSPICIOUS_SOCKET_PORTS),
        "suspicious_cmd_patterns": list(_SUSPICIOUS_CMD_PATTERNS),
        "unavailable_process_visibility": sorted(x for x in UNAVAILABLE_PROCESS_VISIBILITY if isinstance(x, str)),
        "retention_seconds": float(retention_seconds),
        "max_events_per_host": int(max_events_per_host),
        "max_dedup_cache": int(max_dedup_cache),
    }
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION: str = build_ubuntu_native_extractor_revision()


def compute_ubuntu_observation_id(
    *,
    agent_id: str,
    channel: str,
    source_event_id: str,
    detection_event_id: Optional[str] = None,
    observation_role: str = "routine_source",
) -> str:
    """Deterministic SHA-256 identity separating routine observations from derived detections."""
    payload = {
        "os": "ubuntu",
        "schema_version": UBUNTU_NATIVE_SCHEMA_VERSION,
        "agent_id": str(agent_id).strip(),
        "channel": str(channel).strip(),
        "source_event_id": str(source_event_id).strip(),
        "detection_event_id": str(detection_event_id).strip() if detection_event_id else None,
        "observation_role": str(observation_role).strip(),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_ubuntu_native_feature_types_and_invariants(
    feature_values: Mapping[str, Any],
    availability_flags: Mapping[str, Any],
) -> Tuple[bool, Optional[str]]:
    """
    Validates strict missingness parity and numeric hygiene for `ubuntu_native_features_v1`:
    - Every feature column must have an explicit 0/1 availability flag (never bool-ambiguous or missing).
    - When availability == 0, the feature value MUST be None (never fabricated 0.0).
    - When availability == 1, the feature value MUST be a finite number (genuine 0.0 is valid).
    """
    for col in UBUNTU_NATIVE_FEATURE_COLUMNS:
        avail_key = f"{col}_available"
        if avail_key not in availability_flags:
            return False, f"MISSING_AVAILABILITY_FLAG:{avail_key}"
        flag = availability_flags[avail_key]
        if isinstance(flag, bool) or flag not in (0, 1):
            return False, f"INVALID_AVAILABILITY_FLAG:{avail_key}"
        val = feature_values.get(col)
        if flag == 0:
            if val is not None:
                return False, f"UNAVAILABLE_FEATURE_NON_NULL:{col}"
        else:
            if val is None or isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                return False, f"INVALID_AVAILABLE_FEATURE_VALUE:{col}"
    return True, None
