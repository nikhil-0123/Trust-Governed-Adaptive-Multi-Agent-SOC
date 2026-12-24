"""
Canonical Registry of the 18 Approved TGAM-SOC Cyber Threat Categories.

Maps endpoint rules, ML shadow/hybrid provenance, multi-stage APT correlation,
and AI/ML security guards without fabricating unsupported telemetry coverage.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from app.apt_correlation import evaluate_apt_multi_stage_correlation

APPROVED_THREAT_CATEGORIES: List[Dict[str, Any]] = [
    {
        "id": 1,
        "category": "Phishing",
        "detection_types": ["windows_phishing_indicator", "phishing"],
        "supported_os": ["Windows"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1566"],
        "required_telemetry": "Windows Security 4688 / Sysmon 1 (Office/mail parent-child process creation)",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Ubuntu Desktop lacks email/office attachment telemetry.",
    },
    {
        "id": 2,
        "category": "Malware",
        "detection_types": ["windows_powershell_execution", "windows_lolbin_download", "windows_suspicious_process_relationship", "suspicious_process_execution", "malware"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based", "ml_shadow"],
        "mitre_techniques": ["T1059.001", "T1059.004", "T1105", "T1204"],
        "required_telemetry": "Process creation & command-line telemetry (Sysmon 1 / 4688 / Linux /proc)",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "ML models remain shadow-only until multi-host physical qualification.",
    },
    {
        "id": 3,
        "category": "Ransomware",
        "detection_types": ["windows_defense_evasion", "linux_ransomware_indicator", "ransomware"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1490", "T1486"],
        "required_telemetry": "Process command-line telemetry (vssadmin/recovery inhibition, bulk encryption CLI)",
        "status": "PARTIALLY_SUPPORTED",
        "limitations": "Detects recovery inhibition and bulk encryption CLI; lacks real-time mass file-rename/entropy collector.",
    },
    {
        "id": 4,
        "category": "Brute Force",
        "detection_types": ["windows_bruteforce_rule", "windows_bruteforce", "windows_password_spray", "brute_force", "ssh_brute_force"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based", "ml_shadow"],
        "mitre_techniques": ["T1110", "T1110.003"],
        "required_telemetry": "Windows Security 4625/4624; Ubuntu /var/log/auth.log",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "ML remains shadow-only.",
    },
    {
        "id": 5,
        "category": "Credential Theft",
        "detection_types": ["windows_credential_theft", "linux_credential_theft"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1003", "T1003.001", "T1003.008"],
        "required_telemetry": "Sysmon 10 / Process creation; Linux /proc cmdline",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "LSASS memory-access detection requires Sysmon Event 10 on Windows.",
    },
    {
        "id": 6,
        "category": "Privilege Escalation",
        "detection_types": ["windows_account_privilege_change", "suspicious_sudo_activity"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1098", "T1136.001"],
        "required_telemetry": "Windows Security 4720/4728/4732/4672; Ubuntu auth.log sudo",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Kernel-exploit privilege escalation without sudo/account events is outside current collectors.",
    },
    {
        "id": 7,
        "category": "Lateral Movement",
        "detection_types": ["windows_lateral_movement", "linux_lateral_movement"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1021", "T1021.004"],
        "required_telemetry": "Process creation CLI (PsExec/WMIC/WinRM/sshpass) and network/auth telemetry",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Pure Kerberos/SMB lateral movement without remote-exec CLI requires multi-host network telemetry.",
    },
    {
        "id": 8,
        "category": "Command and Control (C2)",
        "detection_types": ["windows_lolbin_download", "windows_process_network_correlation", "suspicious_network_connection"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based", "correlation_based", "ml_shadow"],
        "mitre_techniques": ["T1105"],
        "required_telemetry": "Sysmon 1/3, Linux /proc/net/tcp & /proc/<pid>",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Encrypted payload inspection (DPI) is not performed.",
    },
    {
        "id": 9,
        "category": "Data Exfiltration",
        "detection_types": ["windows_data_exfiltration", "linux_data_exfiltration"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1048", "T1567"],
        "required_telemetry": "Process CLI uploaders or network flow bytes_out telemetry",
        "status": "PARTIALLY_SUPPORTED",
        "limitations": "Byte-volume egress detection requires flow telemetry carrying bytes_out.",
    },
    {
        "id": 10,
        "category": "Persistence",
        "detection_types": ["windows_persistence_execution", "linux_persistence"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1053.005", "T1543.003", "T1547.001", "T1053.003"],
        "required_telemetry": "Process creation & command-line telemetry",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Registry/cron changes via direct API calls without CLI require file-integrity monitoring.",
    },
    {
        "id": 11,
        "category": "Defense Evasion",
        "detection_types": ["windows_defense_evasion", "windows_log_cleared", "linux_defense_evasion"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1562.001", "T1070.001", "T1070.002"],
        "required_telemetry": "Security 1102/System 104, process CLI, Linux log/firewall tampering CLI",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Kernel rootkit hiding requires external memory forensics.",
    },
    {
        "id": 12,
        "category": "Insider Threat",
        "detection_types": ["windows_insider_threat"],
        "supported_os": ["Windows"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1078"],
        "required_telemetry": "Privileged access + sensitive path/bulk archive or off-hours context",
        "status": "PARTIALLY_SUPPORTED",
        "limitations": "Requires explicit off_hours/sensitive path context; HR/DLP feeds are external.",
    },
    {
        "id": 13,
        "category": "DoS / DDoS",
        "detection_types": ["windows_dos_activity", "linux_dos_activity", "dos"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based", "correlation_based"],
        "mitre_techniques": ["T1498"],
        "required_telemetry": "High-rate network connection/flow telemetry",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Volumetric ISP-level DDoS upstream of the host is outside endpoint scope.",
    },
    {
        "id": 14,
        "category": "Advanced Persistent Threat (APT)",
        "detection_types": ["apt_multi_stage_correlation"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["multi_stage_correlation"],
        "mitre_techniques": ["T1078"],
        "required_telemetry": "Correlated primary detections spanning >= 3 kill-chain stages",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Multi-stage correlation only; never inferred from a single alert.",
    },
    {
        "id": 15,
        "category": "Supply Chain Attack",
        "detection_types": ["windows_supply_chain_indicator", "linux_supply_chain_indicator"],
        "supported_os": ["Windows", "Ubuntu"],
        "mechanisms": ["rule_based"],
        "mitre_techniques": ["T1195.002"],
        "required_telemetry": "Package-manager/build-tool parent-child process creation telemetry",
        "status": "PARTIALLY_SUPPORTED",
        "limitations": "Detects anomalous build/installer child execution; upstream SBOM/code-signing PKI verification is external.",
    },
    {
        "id": 16,
        "category": "Prompt Injection and LLM Jailbreaking",
        "detection_types": ["ai_prompt_injection_detected"],
        "supported_os": ["Central SOC"],
        "mechanisms": ["ai_security_guard"],
        "mitre_techniques": [],
        "required_telemetry": "Reasoning inputs (telemetry fields, threat intel, analyst/query strings)",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Heuristic/regex neutralization protects LangGraph prompts; novel semantic obfuscation remains possible.",
    },
    {
        "id": 17,
        "category": "Data Poisoning",
        "detection_types": ["data_poisoning_indicator"],
        "supported_os": ["Central SOC", "ML Pipeline"],
        "mechanisms": ["ai_security_guard"],
        "mitre_techniques": [],
        "required_telemetry": "Dataset/model SHA-256 manifests and label distribution statistics",
        "status": "PARTIALLY_SUPPORTED",
        "limitations": "Integrity and distribution checks detect tampering and label-shift, but cannot prove absence of stealth/clean-label poisoning.",
    },
    {
        "id": 18,
        "category": "DNS Tunneling",
        "detection_types": ["windows_dns_anomaly", "windows_dns_failure_burst", "dns_tunneling"],
        "supported_os": ["Windows"],
        "mechanisms": ["rule_based", "correlation_based", "ml_shadow"],
        "mitre_techniques": ["T1071.004"],
        "required_telemetry": "Windows Sysmon Event 22 (DNS Query)",
        "status": "IMPLEMENTED_TEST_VERIFIED",
        "limitations": "Ubuntu Desktop has no passive DNS collector (requires Sysmon/DNS-tap).",
    },
]

_DETECTION_TO_CATEGORY: Dict[str, str] = {
    dt: entry["category"]
    for entry in APPROVED_THREAT_CATEGORIES
    for dt in entry["detection_types"]
}


def classify_incident_threat_categories(conn: Any, incident_id: str) -> Dict[str, Any]:
    """Return observed threat categories, APT multi-stage status, and indicator distinctions for an incident."""
    rows = conn.execute(
        """
        SELECT e.detection_event_id, e.data
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()

    categories: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        try:
            payload = json.loads(r["data"]) if r["data"] else {}
        except Exception:
            continue
        dtype = str(payload.get("detection_type") or "").strip().lower()
        ev = payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {}
        cat = ev.get("threat_category") or _DETECTION_TO_CATEGORY.get(dtype) or "Uncategorized"
        is_exp = bool(ev.get("experimental_ml_only") is True or ev.get("authoritative") is False)
        entry = categories.setdefault(
            cat,
            {
                "category": cat,
                "detection_types": [],
                "verified_detection_count": 0,
                "indicator_only_count": 0,
            },
        )
        if dtype and dtype not in entry["detection_types"]:
            entry["detection_types"].append(dtype)
        if is_exp:
            entry["indicator_only_count"] += 1
        else:
            entry["verified_detection_count"] += 1

    apt = evaluate_apt_multi_stage_correlation(conn, incident_id)
    if apt["apt_detected"]:
        categories["Advanced Persistent Threat (APT)"] = {
            "category": "Advanced Persistent Threat (APT)",
            "detection_types": ["apt_multi_stage_correlation"],
            "verified_detection_count": apt["eligible_primary_event_count"],
            "indicator_only_count": 0,
            "stages": apt["distinct_stages"],
        }

    return {
        "incident_id": incident_id,
        "categories": list(categories.values()),
        "apt_correlation": apt,
    }
