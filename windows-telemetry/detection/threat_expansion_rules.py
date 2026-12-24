"""
Evidence-based Windows Threat Expansion Rules for the 18 Approved TGAM-SOC Categories.

Covers: Phishing, Credential Theft, Lateral Movement, Data Exfiltration,
DoS / DDoS, Supply Chain Attack, and Insider Threat without duplicating
existing BruteForce, PowerShell, LOLBins, Recon, DefenseEvasion, LogCleared,
PrivilegeAccountChange, Persistence, DNS, or ProcessRelationship rules.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from typing import Any, Deque, Dict, List, Optional

from .models import DetectionResult


def _base_manifest_fields(name: str, rules_digest_seed: str, thresholds: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "detector_name": name,
        "detector_version": "1.0.0",
        "rules_digest": hashlib.sha256(rules_digest_seed.encode("utf-8")).hexdigest(),
        "thresholds": thresholds,
        "detector_config": cfg,
    }


def _parse_ts(ts: Any) -> Optional[float]:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_external_ip(ip_str: Any) -> bool:
    if not isinstance(ip_str, str) or not ip_str.strip():
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            return False
        if any(ip_obj in net for net in _RFC1918_NETS):
            return False
        return True
    except ValueError:
        return False


class _VersionedExpansionRule:
    def __init__(self, detector_version: str = "1.0.0"):
        self.detector_version = str(detector_version)


def _proc_basename(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    return val.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_process_creation_event(normalized_event: Dict[str, Any]) -> bool:
    etype = str(normalized_event.get("event_type") or "")
    if etype in ("windows_process_event", "process_creation", "process_execution"):
        return True
    ev = normalized_event.get("evidence") or {}
    return etype == "windows_security_event" and (
        str(ev.get("windows_event_id") or "") == "4688" or str(ev.get("sysmon_event_id") or "") == "1"
    )


def _is_process_access_event(normalized_event: Dict[str, Any]) -> bool:
    etype = str(normalized_event.get("event_type") or "")
    ev = normalized_event.get("evidence") or {}
    return (
        etype in ("windows_process_access_event", "process_access")
        or str(ev.get("windows_event_id") or "") == "10"
        or str(ev.get("sysmon_event_id") or "") == "10"
    )


def _is_network_event(normalized_event: Dict[str, Any]) -> bool:
    etype = str(normalized_event.get("event_type") or "")
    if etype in ("windows_network_event", "network_connection", "network_flow"):
        return True
    ev = normalized_event.get("evidence") or {}
    return str(ev.get("sysmon_event_id") or "") == "3"


class WindowsPhishingRule(_VersionedExpansionRule):
    """Detects Office/PDF/Mail/Browser parents spawning script/LOLBin child processes."""

    name = "windows_phishing_indicator"
    detector_name = "windows_phishing_rule"
    threat_category = "Phishing"

    _PHISHING_PARENTS = frozenset({
        "outlook.exe", "olk.exe", "thunderbird.exe", "winword.exe",
        "excel.exe", "powerpnt.exe", "acrord32.exe", "acrobat.exe",
    })
    _SUSPICIOUS_CHILDREN = frozenset({
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    })
    _EXEC_MARKERS = ("http://", "https://", "-enc", "encodedcommand", "\\appdata\\", "\\temp\\", "\\downloads\\", "iex", "downloadstring", ".hta", ".vbs", ".js")

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if not _is_process_creation_event(normalized_event):
            return None
        ev = normalized_event.get("evidence") or {}
        parent = _proc_basename(ev.get("parent_image") or ev.get("parent_process_name"))
        child = _proc_basename(ev.get("image") or ev.get("process_name"))
        cmd = str(ev.get("command_line") or "").lower()
        if parent not in self._PHISHING_PARENTS or child not in self._SUSPICIOUS_CHILDREN:
            return None
        matched = [m for m in self._EXEC_MARKERS if m in cmd]
        if not matched and child not in ("mshta.exe", "wscript.exe", "cscript.exe"):
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.88 if matched else 0.78,
            severity="HIGH",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version=self.detector_version,
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"require_parent_child_match": True},
            detector_config={"parents": len(self._PHISHING_PARENTS), "children": len(self._SUSPICIOUS_CHILDREN)},
            evidence={
                "threat_category": self.threat_category,
                "parent_process": parent,
                "child_process": child,
                "command_line": str(ev.get("command_line") or "")[:512],
                "matched_indicators": matched or [f"office_spawn:{child}"],
                "mitre_technique_id": "T1566",
            },
        )


class WindowsCredentialTheftRule(_VersionedExpansionRule):
    """Detects LSASS dumping, SAM/NTDS hive extraction, and credential-dumping tooling."""

    name = "windows_credential_theft"
    detector_name = "windows_credential_theft_rule"
    threat_category = "Credential Theft"

    _LSASS_ACCESS_MASKS = frozenset({"0x1010", "0x1410", "0x143a", "0x1fffff", "0x1438"})
    _CRED_PATTERNS = (
        ("lsass_comsvcs", ("comsvcs.dll", "minidump")),
        ("lsass_procdump", ("procdump", "lsass")),
        ("reg_sam_dump", ("reg ", "save", "hklm\\sam")),
        ("reg_system_dump", ("reg ", "save", "hklm\\system")),
        ("ntds_extract", ("ntdsutil", "ifm")),
        ("sekurlsa_mimikatz", ("sekurlsa::",)),
    )

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        ev = normalized_event.get("evidence") or {}
        if _is_process_access_event(normalized_event):
            target = _proc_basename(ev.get("target_image") or ev.get("target_process_name"))
            source = _proc_basename(ev.get("source_image") or ev.get("image") or ev.get("process_name"))
            granted = str(ev.get("granted_access") or "").strip().lower()
            if target == "lsass.exe" and source not in ("csrss.exe", "services.exe", "wininit.exe", "lsass.exe", "") and granted in self._LSASS_ACCESS_MASKS:
                return DetectionResult(
                    detected=True,
                    detection_type=self.name,
                    confidence=0.92,
                    severity="CRITICAL",
                    detector_name=self.detector_name,
                    source_event_id=normalized_event.get("event_id"),
                    detector_version=self.detector_version,
                    rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                    thresholds={"lsass_access_masks": sorted(self._LSASS_ACCESS_MASKS)},
                    detector_config={"sysmon_event_10": True},
                    evidence={
                        "threat_category": self.threat_category,
                        "source_process": source,
                        "target_process": target,
                        "granted_access": granted,
                        "mitre_technique_id": "T1003.001",
                    },
                )
            return None

        if not _is_process_creation_event(normalized_event):
            return None
        cmd = str(ev.get("command_line") or "").lower()
        if not cmd:
            return None
        for tag, toks in self._CRED_PATTERNS:
            if all(t in cmd for t in toks):
                return DetectionResult(
                    detected=True,
                    detection_type=self.name,
                    confidence=0.91,
                    severity="HIGH",
                    detector_name=self.detector_name,
                    source_event_id=normalized_event.get("event_id"),
                    detector_version=self.detector_version,
                    rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                    thresholds={"pattern": tag},
                    detector_config={"pattern_count": len(self._CRED_PATTERNS)},
                    evidence={
                        "threat_category": self.threat_category,
                        "pattern": tag,
                        "process_name": _proc_basename(ev.get("image") or ev.get("process_name")),
                        "command_line": str(ev.get("command_line") or "")[:512],
                        "mitre_technique_id": "T1003",
                    },
                )
        return None


class WindowsLateralMovementRule(_VersionedExpansionRule):
    """Detects PsExec, WMIC remote, WinRM/PSRemoting, and remote service/task execution."""

    name = "windows_lateral_movement"
    detector_name = "windows_lateral_movement_rule"
    threat_category = "Lateral Movement"

    _PATTERNS = (
        ("psexec_remote", ("psexec", "\\\\")),
        ("wmic_remote_node", ("wmic", "/node:")),
        ("winrm_psremoting", ("invoke-command", "-computername")),
        ("enter_pssession", ("enter-pssession", "-computername")),
        ("sc_remote_service", ("sc.exe", "\\\\", "create")),
        ("schtasks_remote", ("schtasks", "/s ")),
        ("net_use_admin_share", ("net ", "use", "\\\\", "admin$")),
    )

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if not _is_process_creation_event(normalized_event):
            return None
        ev = normalized_event.get("evidence") or {}
        cmd = str(ev.get("command_line") or "").lower()
        if not cmd:
            return None
        for tag, toks in self._PATTERNS:
            if all(t in cmd for t in toks):
                return DetectionResult(
                    detected=True,
                    detection_type=self.name,
                    confidence=0.86,
                    severity="HIGH",
                    detector_name=self.detector_name,
                    source_event_id=normalized_event.get("event_id"),
                    detector_version=self.detector_version,
                    rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                    thresholds={"pattern": tag},
                    detector_config={"pattern_count": len(self._PATTERNS)},
                    evidence={
                        "threat_category": self.threat_category,
                        "pattern": tag,
                        "process_name": _proc_basename(ev.get("image") or ev.get("process_name")),
                        "command_line": str(ev.get("command_line") or "")[:512],
                        "source_ip": normalized_event.get("source_ip") or ev.get("source_ip"),
                        "mitre_technique_id": "T1021",
                    },
                )
        return None


class WindowsDataExfiltrationRule(_VersionedExpansionRule):
    """Detects CLI-based external uploads and large external egress transfers."""

    name = "windows_data_exfiltration"
    detector_name = "windows_data_exfiltration_rule"
    threat_category = "Data Exfiltration"

    _MIN_BYTES_OUT = 50 * 1024 * 1024  # 50 MiB

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        ev = normalized_event.get("evidence") or {}

        if _is_network_event(normalized_event):
            dst_ip = ev.get("destination_ip") or ev.get("remote_ip")
            raw_bytes = ev.get("bytes_out")
            try:
                bytes_out = int(raw_bytes) if raw_bytes is not None else 0
            except (TypeError, ValueError):
                bytes_out = 0
            if bytes_out >= self._MIN_BYTES_OUT and _is_external_ip(dst_ip):
                return DetectionResult(
                    detected=True,
                    detection_type=self.name,
                    confidence=0.84,
                    severity="HIGH",
                    detector_name=self.detector_name,
                    source_event_id=normalized_event.get("event_id"),
                    detector_version=self.detector_version,
                    rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                    thresholds={"min_bytes_out": self._MIN_BYTES_OUT},
                    detector_config={"require_external_ip": True},
                    evidence={
                        "threat_category": self.threat_category,
                        "destination_ip": dst_ip,
                        "bytes_out": bytes_out,
                        "process_name": _proc_basename(ev.get("image") or ev.get("process_name")),
                        "mitre_technique_id": "T1048",
                    },
                )
            return None

        if _is_process_creation_event(normalized_event):
            cmd = str(ev.get("command_line") or "").lower()
            upload_hits = []
            if "curl" in cmd and (" -t " in cmd or "--upload-file" in cmd or "-f @" in cmd):
                upload_hits.append("curl_upload")
            if "rclone" in cmd and ("copy " in cmd or "sync " in cmd):
                upload_hits.append("rclone_transfer")
            if "invoke-restmethod" in cmd and ("-method post" in cmd or "-infile" in cmd):
                upload_hits.append("powershell_http_upload")
            if upload_hits:
                return DetectionResult(
                    detected=True,
                    detection_type=self.name,
                    confidence=0.82,
                    severity="HIGH",
                    detector_name=self.detector_name,
                    source_event_id=normalized_event.get("event_id"),
                    detector_version=self.detector_version,
                    rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                    thresholds={"upload_patterns": upload_hits},
                    detector_config={"cli_upload_check": True},
                    evidence={
                        "threat_category": self.threat_category,
                        "matched_indicators": upload_hits,
                        "command_line": str(ev.get("command_line") or "")[:512],
                        "mitre_technique_id": "T1567",
                    },
                )
        return None


class WindowsDosFloodRule(_VersionedExpansionRule):
    """Bounded sliding-window detector for DoS / DDoS connection bursts."""

    name = "windows_dos_activity"
    detector_name = "windows_dos_rule"
    threat_category = "DoS / DDoS"

    def __init__(self, threshold: int = 50, window_seconds: float = 10.0, detector_version: str = "1.0.0"):
        super().__init__(detector_version=detector_version)
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._buckets: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def reset_state(self) -> None:
        self._buckets.clear()

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if not _is_network_event(normalized_event):
            return None
        ev = normalized_event.get("evidence") or {}
        ts = _parse_ts(normalized_event.get("timestamp"))
        if ts is None:
            return None
        key = str(ev.get("destination_ip") or ev.get("source_ip") or normalized_event.get("source_ip") or "")
        if not key:
            return None
        dq = self._buckets.get(key)
        if dq is None:
            while len(self._buckets) >= 2048:
                self._buckets.popitem(last=False)
            dq = deque()
            self._buckets[key] = dq
        else:
            self._buckets.move_to_end(key)
        cutoff = ts - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(ts)
        if len(dq) >= self.threshold:
            count = len(dq)
            dq.clear()
            return DetectionResult(
                detected=True,
                detection_type=self.name,
                confidence=0.83,
                severity="HIGH",
                detector_name=self.detector_name,
                source_event_id=normalized_event.get("event_id"),
                detector_version=self.detector_version,
                rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                thresholds={"threshold": self.threshold, "window_seconds": self.window_seconds},
                detector_config={"bounded_keys": 2048},
                evidence={
                    "threat_category": self.threat_category,
                    "target_or_source_ip": key,
                    "connection_count": count,
                    "window_seconds": self.window_seconds,
                    "mitre_technique_id": "T1498",
                },
            )
        return None


class WindowsSupplyChainRule(_VersionedExpansionRule):
    """Detects package/build/installer parents spawning unexpected shells or downloaders."""

    name = "windows_supply_chain_indicator"
    detector_name = "windows_supply_chain_rule"
    threat_category = "Supply Chain Attack"

    _BUILD_PARENTS = frozenset({"pip.exe", "pip3.exe", "npm.exe", "node.exe", "msbuild.exe", "msiexec.exe", "choco.exe"})
    _SUSP_CHILDREN = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe"})
    _INDICATORS = ("-enc", "encodedcommand", "http://", "https://", "iex", "downloadstring", "curl ", "certutil")

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if not _is_process_creation_event(normalized_event):
            return None
        ev = normalized_event.get("evidence") or {}
        parent = _proc_basename(ev.get("parent_image") or ev.get("parent_process_name"))
        child = _proc_basename(ev.get("image") or ev.get("process_name"))
        cmd = str(ev.get("command_line") or "").lower()
        if parent not in self._BUILD_PARENTS or child not in self._SUSP_CHILDREN:
            return None
        hits = [m for m in self._INDICATORS if m in cmd]
        if not hits:
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.80,
            severity="HIGH",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version=self.detector_version,
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"require_build_parent_and_payload": True},
            detector_config={"parents": len(self._BUILD_PARENTS)},
            evidence={
                "threat_category": self.threat_category,
                "parent_process": parent,
                "child_process": child,
                "matched_indicators": hits,
                "command_line": str(ev.get("command_line") or "")[:512],
                "mitre_technique_id": "T1195.002",
            },
        )


class WindowsInsiderThreatRule(_VersionedExpansionRule):
    """Detects policy-violating privileged access with explicit bulk export or off-hours anomaly."""

    name = "windows_insider_threat"
    detector_name = "windows_insider_threat_rule"
    threat_category = "Insider Threat"

    _SENSITIVE_MARKERS = ("\\confidential\\", "\\finance\\", "\\hr\\", "\\secrets\\", ".kdbx", "backup.pst")

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        ev = normalized_event.get("evidence") or {}
        etype = str(normalized_event.get("event_type") or "")
        if not (_is_process_creation_event(normalized_event) or etype in ("file_access", "authentication_success") or (etype == "windows_security_event" and str(ev.get("windows_event_id") or "") == "4624")):
            return None
        cmd = str(ev.get("command_line") or "").lower()
        target_path = str(ev.get("target_filename") or ev.get("file_path") or "").lower()
        combined = f"{cmd} {target_path}"
        off_hours = bool(ev.get("off_hours"))
        bulk_archive = any(a in cmd for a in ("compress-archive", "7z ", "robocopy ", "xcopy "))
        sensitive_hit = any(m in combined for m in self._SENSITIVE_MARKERS)
        if not ((bulk_archive and sensitive_hit) or (off_hours and sensitive_hit)):
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.76,
            severity="MEDIUM",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version=self.detector_version,
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"require_sensitive_marker_and_bulk_or_off_hours": True},
            detector_config={"off_hours_check": True},
            evidence={
                "threat_category": self.threat_category,
                "username": normalized_event.get("username") or ev.get("username"),
                "off_hours": off_hours,
                "bulk_archive": bulk_archive,
                "command_line": str(ev.get("command_line") or "")[:512],
                "mitre_technique_id": "T1078",
            },
        )
