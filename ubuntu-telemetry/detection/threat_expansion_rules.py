"""
Evidence-based Ubuntu/Linux Threat Expansion Rules for the 18 Approved TGAM-SOC Categories.

Covers: Credential Theft, Lateral Movement, Persistence, Defense Evasion,
Data Exfiltration, DoS / DDoS, Supply Chain Attack, and Ransomware indicators
without duplicating existing SSHBruteForce, SuspiciousSudo, SuspiciousProcess,
or SuspiciousNetwork rules.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timezone
import hashlib
import ipaddress
from typing import Any, Deque, Dict, Optional

from .models import DetectionResult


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


def _is_external_ip(ip_str: Any) -> bool:
    if not isinstance(ip_str, str) or not ip_str.strip():
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified)
    except ValueError:
        return False


_LINUX_PROC_EVENT_TYPES = ("linux_process_event", "process_execution", "process_creation", "process_snapshot")
_LINUX_NET_EVENT_TYPES = ("linux_network_socket", "network_connection", "network_snapshot", "network_flow")


def _cmd_and_proc(normalized_event: Dict[str, Any]) -> tuple[str, str, str]:
    ev = normalized_event.get("evidence") or {}
    cmd = str(ev.get("cmdline") or ev.get("command_line") or "").lower()
    proc = str(ev.get("process_name") or "").strip().lower()
    parent = str(ev.get("parent_process_name") or ev.get("parent_comm") or "").strip().lower()
    return cmd, proc, parent


class LinuxCredentialTheftRule:
    """Detects /etc/shadow, SSH private key harvesting, or credential dumpers."""

    name = "linux_credential_theft"
    detector_name = "linux_credential_theft_rule"
    threat_category = "Credential Theft"

    _MARKERS = (
        "/etc/shadow",
        "/etc/gshadow",
        "mimipenguin",
        "lazagne",
        "id_rsa",
        "id_ed25519",
        "/proc/",
    )

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, _ = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        hit = None
        if "/etc/shadow" in cmd or "/etc/gshadow" in cmd:
            if any(t in cmd for t in ("cat ", "cp ", "scp ", "curl ", "tar ", "grep ", "base64 ")):
                hit = "shadow_file_access"
        elif any(tool in cmd for tool in ("mimipenguin", "lazagne")):
            hit = "credential_dumper_tool"
        elif ("id_rsa" in cmd or "id_ed25519" in cmd) and any(t in cmd for t in ("tar ", "cp ", "scp ", "curl ", "cat ")):
            hit = "ssh_private_key_harvest"
        elif "/proc/" in cmd and "/mem" in cmd:
            hit = "proc_memory_read"
        if not hit:
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.90,
            severity="HIGH",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version="1.0.0",
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"indicator": hit},
            detector_config={"process_check": True},
            evidence={
                "threat_category": self.threat_category,
                "indicator": hit,
                "process_name": proc,
                "cmdline": cmd[:512],
                "mitre_technique_id": "T1003.008",
            },
        )


class LinuxLateralMovementRule:
    """Detects automated/unverified SSH/SCP pivoting to internal targets."""

    name = "linux_lateral_movement"
    detector_name = "linux_lateral_movement_rule"
    threat_category = "Lateral Movement"

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, _ = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        if "sshpass" in cmd or ("ssh " in cmd and "stricthostkeychecking=no" in cmd) or ("scp " in cmd and "stricthostkeychecking=no" in cmd):
            return DetectionResult(
                detected=True,
                detection_type=self.name,
                confidence=0.84,
                severity="HIGH",
                detector_name=self.detector_name,
                source_event_id=normalized_event.get("event_id"),
                detector_version="1.0.0",
                rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                thresholds={"ssh_pivoting": True},
                detector_config={"cli_lateral_check": True},
                evidence={
                    "threat_category": self.threat_category,
                    "process_name": proc,
                    "cmdline": cmd[:512],
                    "mitre_technique_id": "T1021.004",
                },
            )
        return None


class LinuxPersistenceRule:
    """Detects cron, systemd service, authorized_keys, and ld.so.preload persistence."""

    name = "linux_persistence"
    detector_name = "linux_persistence_rule"
    threat_category = "Persistence"

    _PERSIST_RULES = (
        ("cron_modification", ("/etc/cron", "crontab ")),
        ("systemd_service_install", ("/etc/systemd/system/", "systemctl enable")),
        ("ssh_authorized_keys", ("authorized_keys",)),
        ("ld_so_preload", ("/etc/ld.so.preload",)),
    )

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, _ = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        # Require write/install context to avoid benign read-only `crontab -l`
        if "crontab -l" in cmd and "|" not in cmd and ">" not in cmd:
            return None
        for tag, markers in self._PERSIST_RULES:
            if any(m in cmd for m in markers) and any(w in cmd for w in (">", "tee ", "cp ", "mv ", "echo ", "enable", "-e", "sed ")):
                return DetectionResult(
                    detected=True,
                    detection_type=self.name,
                    confidence=0.86,
                    severity="HIGH",
                    detector_name=self.detector_name,
                    source_event_id=normalized_event.get("event_id"),
                    detector_version="1.0.0",
                    rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                    thresholds={"pattern": tag},
                    detector_config={"write_context_required": True},
                    evidence={
                        "threat_category": self.threat_category,
                        "pattern": tag,
                        "process_name": proc,
                        "cmdline": cmd[:512],
                        "mitre_technique_id": "T1053.003",
                    },
                )
        return None


class LinuxDefenseEvasionRule:
    """Detects Linux log clearing, history tampering, and firewall disabling."""

    name = "linux_defense_evasion"
    detector_name = "linux_defense_evasion_rule"
    threat_category = "Defense Evasion"

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, _ = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        hit = None
        if any(p in cmd for p in ("/var/log/auth.log", "/var/log/syslog", "/var/log/wtmp")) and any(w in cmd for w in ("rm ", "truncate ", "> ", "shred ")):
            hit = "linux_log_tampering"
        elif "history -c" in cmd or "unset histfile" in cmd or "histsize=0" in cmd:
            hit = "shell_history_clearing"
        elif "ufw disable" in cmd or "iptables -f" in cmd:
            hit = "host_firewall_disabled"
        if not hit:
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.88,
            severity="HIGH",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version="1.0.0",
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"indicator": hit},
            detector_config={"evasion_check": True},
            evidence={
                "threat_category": self.threat_category,
                "indicator": hit,
                "process_name": proc,
                "cmdline": cmd[:512],
                "mitre_technique_id": "T1070.002",
            },
        )


class LinuxDataExfiltrationRule:
    """Detects CLI archive-and-upload or external upload transfers."""

    name = "linux_data_exfiltration"
    detector_name = "linux_data_exfiltration_rule"
    threat_category = "Data Exfiltration"

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, _ = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        hit = None
        if "curl" in cmd and any(f in cmd for f in (" -t ", "--upload-file", "--data-binary @", "-f file=@")):
            hit = "curl_file_exfiltration"
        elif "scp " in cmd and any(s in cmd for s in ("/etc/", "/home/", ".tar", ".gz", ".zip")):
            hit = "scp_sensitive_transfer"
        elif "rclone" in cmd and ("copy " in cmd or "sync " in cmd):
            hit = "rclone_cloud_exfiltration"
        if not hit:
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.83,
            severity="HIGH",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version="1.0.0",
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"indicator": hit},
            detector_config={"exfil_cli_check": True},
            evidence={
                "threat_category": self.threat_category,
                "indicator": hit,
                "process_name": proc,
                "cmdline": cmd[:512],
                "mitre_technique_id": "T1048",
            },
        )


class LinuxDosFloodRule:
    """Bounded sliding-window detector for Linux network connection floods."""

    name = "linux_dos_activity"
    detector_name = "linux_dos_rule"
    threat_category = "DoS / DDoS"

    def __init__(self, threshold: int = 50, window_seconds: float = 10.0):
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._buckets: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def reset_state(self) -> None:
        self._buckets.clear()

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_NET_EVENT_TYPES:
            return None
        ev = normalized_event.get("evidence") or {}
        ts = _parse_ts(normalized_event.get("timestamp"))
        if ts is None:
            return None
        key = str(ev.get("remote_ip") or ev.get("local_port") or normalized_event.get("source_ip") or "")
        if not key or key in ("0.0.0.0", "::"):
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
                confidence=0.82,
                severity="HIGH",
                detector_name=self.detector_name,
                source_event_id=normalized_event.get("event_id"),
                detector_version="1.0.0",
                rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                thresholds={"threshold": self.threshold, "window_seconds": self.window_seconds},
                detector_config={"bounded_keys": 2048},
                evidence={
                    "threat_category": self.threat_category,
                    "target_key": key,
                    "connection_count": count,
                    "window_seconds": self.window_seconds,
                    "mitre_technique_id": "T1498",
                },
            )
        return None


class LinuxSupplyChainRule:
    """Detects package manager / build parents executing remote shell payloads."""

    name = "linux_supply_chain_indicator"
    detector_name = "linux_supply_chain_rule"
    threat_category = "Supply Chain Attack"

    _PKG_PARENTS = frozenset({"pip", "pip3", "npm", "node", "apt", "apt-get", "dpkg"})

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, parent = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        if parent not in self._PKG_PARENTS:
            return None
        if any(p in cmd for p in ("| sh", "| bash", "curl ", "wget ", "/dev/tcp/", "nc -e")):
            return DetectionResult(
                detected=True,
                detection_type=self.name,
                confidence=0.82,
                severity="HIGH",
                detector_name=self.detector_name,
                source_event_id=normalized_event.get("event_id"),
                detector_version="1.0.0",
                rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
                thresholds={"pkg_parent_payload": True},
                detector_config={"pkg_parents": sorted(self._PKG_PARENTS)},
                evidence={
                    "threat_category": self.threat_category,
                    "parent_process": parent,
                    "process_name": proc,
                    "cmdline": cmd[:512],
                    "mitre_technique_id": "T1195.002",
                },
            )
        return None


class LinuxRansomwareRule:
    """Detects explicit Linux bulk encryption / destructive recovery inhibition commands."""

    name = "linux_ransomware_indicator"
    detector_name = "linux_ransomware_rule"
    threat_category = "Ransomware"

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") not in _LINUX_PROC_EVENT_TYPES:
            return None
        cmd, proc, _ = _cmd_and_proc(normalized_event)
        if not cmd:
            return None
        hit = None
        if ("openssl " in cmd and "enc " in cmd and ("find " in cmd or "xargs " in cmd)) or ("gpg " in cmd and "--batch" in cmd and "find " in cmd):
            hit = "bulk_symmetric_encryption"
        elif "readme_decrypt" in cmd or "how_to_decrypt" in cmd:
            hit = "ransom_note_indicator"
        if not hit:
            return None
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.85,
            severity="CRITICAL",
            detector_name=self.detector_name,
            source_event_id=normalized_event.get("event_id"),
            detector_version="1.0.0",
            rules_digest=hashlib.sha256(f"{self.name}:v1".encode()).hexdigest(),
            thresholds={"indicator": hit},
            detector_config={"ransomware_cli_check": True},
            evidence={
                "threat_category": self.threat_category,
                "indicator": hit,
                "process_name": proc,
                "cmdline": cmd[:512],
                "mitre_technique_id": "T1486",
            },
        )
