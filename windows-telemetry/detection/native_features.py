"""
Phase 3D-1: Native Windows Multi-Source Causal Feature Extractor (`windows_native_features_v1`).

Supports normalized Contract-v1 Windows events across:
- Security Authentication (Event IDs 4624, 4625)
- Security Privilege & Account Changes (4672, 4673, 4720, 4722, 4724, 4728, 4732)
- Sysmon Process (1), Network (3), and DNS (22)
- Normalized Windows detection events (preserving prior detection counts)

Enforces strict [t - W, t) causality, cold-start coverage tracking, bounded memory,
sensitive cmdline/credential redaction, duplicate suppression, and explicit masks.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
from typing import Any, Deque, Dict, List, Optional, Tuple

WINDOWS_NATIVE_SCHEMA_VERSION = "windows_native_features_v1"

PRIVILEGE_ACCOUNT_EVENT_IDS = frozenset({4672, 4673, 4720, 4722, 4724, 4728, 4732})
AUTH_EVENT_IDS = frozenset({4624, 4625})

_SENSITIVE_CLI_RE = re.compile(
    r"(--?(?:password|pass|pwd|token|secret|api[-_]?key|auth)|/p(?:ass)?|-p)"
    r"(?:\s*[:=]\s*|\s+)([^\s\"']+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(r"(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{6,}", re.IGNORECASE)

WINDOWS_NATIVE_CONTEXT_COLUMNS: Tuple[str, ...] = (
    "event_family_code",
    "windows_event_id",
    "is_auth_failure",
    "is_auth_success",
    "logon_type",
    "has_valid_remote_source_ip",
    "has_target_account_id",
    "has_process_metadata",
    "has_network_metadata",
)

WINDOWS_NATIVE_FEATURE_COLUMNS: Tuple[str, ...] = (
    "win_fail_1m",
    "win_fail_5m",
    "win_fail_15m",
    "win_fail_rate_1m",
    "win_fail_rate_5m",
    "win_succ_1m",
    "win_succ_5m",
    "win_succ_15m",
    "win_succ_rate_5m",
    "win_distinct_src_ip_15m",
    "win_distinct_dst_acct_15m",
    "win_succ_after_fail_5m",
    "win_new_src_ip_for_acct_15m",
    "win_priv_acct_ops_15m",
    "win_proc_exec_5m",
    "win_new_proc_15m",
    "win_suspicious_proc_meta",
    "win_outbound_conn_5m",
    "win_distinct_dst_ip_15m",
    "win_dns_query_5m",
    "win_dns_max_entropy",
    "win_prior_detections_15m",
)

WINDOWS_NATIVE_AVAILABILITY_COLUMNS: Tuple[str, ...] = tuple(
    f"{col}_available" for col in WINDOWS_NATIVE_FEATURE_COLUMNS
)

WINDOWS_NATIVE_MODEL_INPUT_COLUMNS: Tuple[str, ...] = (
    WINDOWS_NATIVE_CONTEXT_COLUMNS
    + WINDOWS_NATIVE_FEATURE_COLUMNS
    + WINDOWS_NATIVE_AVAILABILITY_COLUMNS
)


def redact_sensitive_cli(cmdline: Optional[str]) -> str:
    """Redact credentials, tokens, and secrets from Windows command lines before metadata checks."""
    if not cmdline:
        return ""
    cleaned = _SENSITIVE_CLI_RE.sub(r"\1=[REDACTED]", str(cmdline))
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
    if raw_ip in (None, "", "-"):
        return None
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
            return None
        return str(ip_obj)
    except ValueError:
        return None


def _count_suspicious_proc_metadata(proc_name: str, parent_name: str, redacted_cmd: str) -> float:
    low_proc = proc_name.lower()
    low_parent = parent_name.lower()
    low_cmd = redacted_cmd.lower()
    score = 0
    if any(tok in low_cmd for tok in ("-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden")):
        score += 1
    if any(tok in low_cmd for tok in ("downloadstring", "frombase64string", "iex ", "invoke-expression")):
        score += 1
    if any(tok in low_cmd for tok in ("\\users\\public\\", "\\temp\\", "\\appdata\\local\\temp\\")):
        score += 1
    if any(p in low_parent for p in ("winword.exe", "excel.exe", "powerpnt.exe", "wmiprvse.exe")) and any(
        c in low_proc for c in ("powershell.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "certutil.exe")
    ):
        score += 1
    return float(score)


@dataclass(frozen=True)
class _HistoricalWinRecord:
    event_id: str
    ts: float
    family: str
    win_event_id: Optional[int]
    source_ip: Optional[str]
    target_account: Optional[str]
    proc_base: Optional[str]
    dst_ip: Optional[str]
    is_detection: bool


@dataclass(frozen=True)
class WindowsNativeFeatureVector:
    """Complete feature extraction output preserving provenance and explicit missingness."""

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
        for col in WINDOWS_NATIVE_MODEL_INPUT_COLUMNS:
            if col in self.availability_flags:
                out[col] = float(self.availability_flags[col])
            else:
                val = self.feature_values.get(col)
                out[col] = float(val) if val is not None else None
        return out


class WindowsNativeFeatureExtractor:
    """
    Stateful causal multi-source extractor for `windows_native_features_v1`.
    Guarantees online/offline feature parity and strict [t - W, t) boundary safety.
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
        self._host_history: Dict[str, Deque[_HistoricalWinRecord]] = {}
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

    def process_event(self, event: Dict[str, Any]) -> WindowsNativeFeatureVector:
        agent_id = str(event.get("agent_id") or "").strip()
        hostname = str(event.get("hostname") or "").strip()
        if not agent_id or not hostname:
            raise ValueError("Windows native feature extraction requires agent_id and hostname")

        ts_epoch, ts_utc = _parse_utc_timestamp(event.get("timestamp"))
        evidence = event.get("evidence") or {}
        source_event_id = str(event.get("source_event_id") or event.get("event_id") or "").strip()
        if not source_event_id:
            raise ValueError("Missing source_event_id / event_id")
        det_event_id = str(event.get("detection_event_id")) if event.get("detection_event_id") else None
        channel = str(evidence.get("log_name") or evidence.get("channel") or "Security")
        raw_epoch = evidence.get("channel_epoch")
        channel_epoch = int(raw_epoch) if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) else None

        raw_wid = evidence.get("windows_event_id") or evidence.get("sysmon_event_id")
        try:
            win_eid = int(raw_wid) if raw_wid is not None else None
        except (TypeError, ValueError):
            win_eid = None

        event_type = str(event.get("event_type") or "")
        is_detection = event.get("detection_type") is not None

        if is_detection and win_eid is None and event_type not in (
            "windows_process_event",
            "windows_network_event",
            "windows_dns_event",
        ):
            family = "detection"
            family_code = 6.0
        elif win_eid in AUTH_EVENT_IDS:
            family = "auth"
            family_code = 1.0
        elif win_eid in PRIVILEGE_ACCOUNT_EVENT_IDS:
            family = "priv_acct"
            family_code = 2.0
        elif event_type == "windows_process_event" or win_eid == 1:
            family = "sysmon_proc"
            family_code = 3.0
        elif event_type == "windows_network_event" or win_eid == 3:
            family = "sysmon_net"
            family_code = 4.0
        elif event_type == "windows_dns_event" or win_eid == 22:
            family = "sysmon_dns"
            family_code = 5.0
        elif is_detection:
            family = "detection"
            family_code = 6.0
        else:
            family = "other"
            family_code = 0.0

        remote_ip = _validate_remote_ip(event.get("source_ip") or evidence.get("source_ip"))
        target_account = evidence.get("target_account_id")
        if not target_account and evidence.get("target_user"):
            dom = evidence.get("target_domain")
            if dom and dom != ".":
                target_account = f"DOMAIN:{str(dom).upper()}\\{str(evidence['target_user']).lower()}"
            elif dom == ".":
                target_account = f"LOCAL_SAM\\{str(evidence['target_user']).lower()}"

        try:
            logon_type = float(evidence["logon_type"]) if evidence.get("logon_type") not in (None, "", "-") else None
        except (TypeError, ValueError):
            logon_type = None

        proc_name = str(evidence.get("process_name") or "").strip()
        proc_base = proc_name.replace("/", "\\").split("\\")[-1].lower() if proc_name else None
        parent_name = str(evidence.get("parent_process_name") or "").strip()
        redacted_cmd = redact_sensitive_cli(evidence.get("command_line"))
        dst_ip = _validate_remote_ip(evidence.get("destination_ip"))
        has_proc_meta = 1.0 if (proc_base or redacted_cmd) else 0.0
        has_net_meta = 1.0 if (dst_ip is not None or evidence.get("destination_port") is not None) else 0.0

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
            "windows_event_id": float(win_eid) if win_eid is not None else None,
            "is_auth_failure": 1.0 if win_eid == 4625 else 0.0,
            "is_auth_success": 1.0 if win_eid == 4624 else 0.0,
            "logon_type": logon_type,
            "has_valid_remote_source_ip": 1.0 if remote_ip is not None else 0.0,
            "has_target_account_id": 1.0 if target_account is not None else 0.0,
            "has_process_metadata": has_proc_meta,
            "has_network_metadata": has_net_meta,
        }
        avail: Dict[str, int] = {col: 0 for col in WINDOWS_NATIVE_AVAILABILITY_COLUMNS}
        reasons: Dict[str, str] = {}

        def _set_feature(name: str, value: Optional[float], unavail_reason: Optional[str] = None) -> None:
            fvals[name] = value
            avail[f"{name}_available"] = 1 if value is not None else 0
            if value is None and unavail_reason:
                reasons[name] = unavail_reason

        # Pre-slice strict [t - W, t) records
        prior_900 = [r for r in hist if (ts_epoch - 900.0) <= r.ts < ts_epoch]
        prior_300 = [r for r in prior_900 if (ts_epoch - 300.0) <= r.ts < ts_epoch]
        prior_60 = [r for r in prior_300 if (ts_epoch - 60.0) <= r.ts < ts_epoch]

        r_60 = self._window_unavailable_reason(hostname, ts_epoch, 60.0, is_duplicate, is_late)
        r_300 = self._window_unavailable_reason(hostname, ts_epoch, 300.0, is_duplicate, is_late)
        r_900 = self._window_unavailable_reason(hostname, ts_epoch, 900.0, is_duplicate, is_late)

        # Auth rolling features (strictly auth-relevant)
        if family == "auth":
            if r_60 is None:
                c1_fail = float(sum(1 for r in prior_60 if r.win_event_id == 4625))
                c1_succ = float(sum(1 for r in prior_60 if r.win_event_id == 4624))
                _set_feature("win_fail_1m", c1_fail)
                _set_feature("win_fail_rate_1m", round(c1_fail / 60.0, 6))
                _set_feature("win_succ_1m", c1_succ)
            else:
                for fn in ("win_fail_1m", "win_fail_rate_1m", "win_succ_1m"):
                    _set_feature(fn, None, r_60)

            if r_300 is None:
                c5_fail = float(sum(1 for r in prior_300 if r.win_event_id == 4625))
                c5_succ = float(sum(1 for r in prior_300 if r.win_event_id == 4624))
                _set_feature("win_fail_5m", c5_fail)
                _set_feature("win_fail_rate_5m", round(c5_fail / 300.0, 6))
                _set_feature("win_succ_5m", c5_succ)
                _set_feature("win_succ_rate_5m", round(c5_succ / 300.0, 6))

                if win_eid == 4624:
                    matching_fails = sum(
                        1
                        for r in prior_300
                        if r.win_event_id == 4625
                        and (
                            (remote_ip and r.source_ip == remote_ip)
                            or (target_account and r.target_account == target_account)
                        )
                    )
                    _set_feature("win_succ_after_fail_5m", 1.0 if matching_fails >= 3 else 0.0)
                else:
                    _set_feature("win_succ_after_fail_5m", 0.0)
            else:
                for fn in (
                    "win_fail_5m",
                    "win_fail_rate_5m",
                    "win_succ_5m",
                    "win_succ_rate_5m",
                    "win_succ_after_fail_5m",
                ):
                    _set_feature(fn, None, r_300)

            if r_900 is None:
                c15_fail = float(sum(1 for r in prior_900 if r.win_event_id == 4625))
                c15_succ = float(sum(1 for r in prior_900 if r.win_event_id == 4624))
                _set_feature("win_fail_15m", c15_fail)
                _set_feature("win_succ_15m", c15_succ)
                _set_feature(
                    "win_distinct_src_ip_15m",
                    float(len({r.source_ip for r in prior_900 if r.source_ip})),
                )
                _set_feature(
                    "win_distinct_dst_acct_15m",
                    float(len({r.target_account for r in prior_900 if r.target_account})),
                )
                if remote_ip and target_account:
                    seen_pair = any(
                        r.source_ip == remote_ip and r.target_account == target_account
                        for r in prior_900
                    )
                    _set_feature("win_new_src_ip_for_acct_15m", 0.0 if seen_pair else 1.0)
                else:
                    _set_feature("win_new_src_ip_for_acct_15m", None, "MISSING_IP_OR_TARGET_ACCOUNT")
            else:
                for fn in (
                    "win_fail_15m",
                    "win_succ_15m",
                    "win_distinct_src_ip_15m",
                    "win_distinct_dst_acct_15m",
                    "win_new_src_ip_for_acct_15m",
                ):
                    _set_feature(fn, None, r_900)
        else:
            for fn in (
                "win_fail_1m",
                "win_fail_5m",
                "win_fail_15m",
                "win_fail_rate_1m",
                "win_fail_rate_5m",
                "win_succ_1m",
                "win_succ_5m",
                "win_succ_15m",
                "win_succ_rate_5m",
                "win_distinct_src_ip_15m",
                "win_distinct_dst_acct_15m",
                "win_succ_after_fail_5m",
                "win_new_src_ip_for_acct_15m",
            ):
                _set_feature(fn, None, "SOURCE_FAMILY_NOT_AUTH")

        # Privilege / account operations in 15m (applicable to auth + priv_acct)
        if family in ("auth", "priv_acct"):
            if r_900 is None:
                _set_feature(
                    "win_priv_acct_ops_15m",
                    float(sum(1 for r in prior_900 if r.family == "priv_acct")),
                )
            else:
                _set_feature("win_priv_acct_ops_15m", None, r_900)
        else:
            _set_feature("win_priv_acct_ops_15m", None, "SOURCE_FAMILY_INAPPLICABLE")

        # Sysmon Process
        if family == "sysmon_proc":
            _set_feature(
                "win_proc_exec_5m",
                float(sum(1 for r in prior_300 if r.family == "sysmon_proc")) if r_300 is None else None,
                r_300,
            )
            if r_900 is None and proc_base:
                seen_proc = any(r.proc_base == proc_base for r in prior_900 if r.proc_base)
                _set_feature("win_new_proc_15m", 0.0 if seen_proc else 1.0)
            else:
                _set_feature(
                    "win_new_proc_15m",
                    None,
                    r_900 or "MISSING_PROCESS_NAME",
                )
            _set_feature(
                "win_suspicious_proc_meta",
                _count_suspicious_proc_metadata(proc_name, parent_name, redacted_cmd) if not is_duplicate else None,
                "DUPLICATE_EVENT" if is_duplicate else None,
            )
        else:
            for fn in ("win_proc_exec_5m", "win_new_proc_15m", "win_suspicious_proc_meta"):
                _set_feature(fn, None, "SOURCE_FAMILY_NOT_SYSMON_PROC")

        # Sysmon Network
        if family == "sysmon_net":
            _set_feature(
                "win_outbound_conn_5m",
                float(sum(1 for r in prior_300 if r.family == "sysmon_net")) if r_300 is None else None,
                r_300,
            )
            _set_feature(
                "win_distinct_dst_ip_15m",
                float(len({r.dst_ip for r in prior_900 if r.dst_ip})) if r_900 is None else None,
                r_900,
            )
        else:
            for fn in ("win_outbound_conn_5m", "win_distinct_dst_ip_15m"):
                _set_feature(fn, None, "SOURCE_FAMILY_NOT_SYSMON_NET")

        # Sysmon DNS
        if family == "sysmon_dns":
            _set_feature(
                "win_dns_query_5m",
                float(sum(1 for r in prior_300 if r.family == "sysmon_dns")) if r_300 is None else None,
                r_300,
            )
            dns_ent = evidence.get("dns_max_label_entropy")
            if dns_ent is None:
                dns_ent = evidence.get("dns_query_entropy")
            _set_feature(
                "win_dns_max_entropy",
                float(dns_ent) if dns_ent is not None and not is_duplicate else None,
                "DUPLICATE_EVENT" if is_duplicate else ("MISSING_DNS_ENTROPY" if dns_ent is None else None),
            )
        else:
            for fn in ("win_dns_query_5m", "win_dns_max_entropy"):
                _set_feature(fn, None, "SOURCE_FAMILY_NOT_SYSMON_DNS")

        # Prior normalized detections across host
        _set_feature(
            "win_prior_detections_15m",
            float(sum(1 for r in prior_900 if r.is_detection)) if r_900 is None else None,
            r_900,
        )

        # Commit ONLY non-duplicate observations AFTER computing features over [t - W, t)
        if not is_duplicate:
            q = self._host_history.setdefault(hostname, deque())
            q.append(
                _HistoricalWinRecord(
                    event_id=det_event_id or source_event_id,
                    ts=ts_epoch,
                    family=family,
                    win_event_id=win_eid,
                    source_ip=remote_ip,
                    target_account=target_account,
                    proc_base=proc_base,
                    dst_ip=dst_ip,
                    is_detection=is_detection,
                )
            )
            wm = self._watermarks.get(hostname, ts_epoch)
            cutoff = wm - self.retention_seconds
            while q and q[0].ts < cutoff:
                q.popleft()
            while len(q) > self.max_events_per_host:
                q.popleft()

        return WindowsNativeFeatureVector(
            feature_schema_version=WINDOWS_NATIVE_SCHEMA_VERSION,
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
                "has_valid_remote_source_ip": bool(remote_ip is not None),
                "has_target_account_id": bool(target_account is not None),
                "has_process_metadata": bool(has_proc_meta),
                "has_network_metadata": bool(has_net_meta),
                "has_dns_metadata": bool(family == "sysmon_dns"),
            },
        )
