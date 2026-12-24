"""
Multi-Stage Advanced Persistent Threat (APT) Correlation (Central SOC).

APT detection strictly requires multi-stage kill-chain correlation across >= 3
distinct tactics/stages and >= 3 distinct primary detection events. A single
detection rule never triggers an APT classification.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Set

_DETECTION_TO_STAGE: Dict[str, str] = {
    "windows_phishing_indicator": "Initial Access",
    "windows_powershell_execution": "Execution",
    "windows_suspicious_process_relationship": "Execution",
    "suspicious_process_execution": "Execution",
    "windows_persistence_execution": "Persistence",
    "linux_persistence": "Persistence",
    "windows_account_privilege_change": "Privilege Escalation",
    "suspicious_sudo_activity": "Privilege Escalation",
    "windows_defense_evasion": "Defense Evasion",
    "windows_log_cleared": "Defense Evasion",
    "linux_defense_evasion": "Defense Evasion",
    "windows_bruteforce_rule": "Credential Access",
    "windows_bruteforce": "Credential Access",
    "windows_password_spray": "Credential Access",
    "windows_credential_theft": "Credential Access",
    "brute_force": "Credential Access",
    "ssh_brute_force": "Credential Access",
    "linux_credential_theft": "Credential Access",
    "windows_reconnaissance": "Discovery",
    "windows_user_discovery": "Discovery",
    "windows_discovery_burst": "Discovery",
    "windows_lateral_movement": "Lateral Movement",
    "linux_lateral_movement": "Lateral Movement",
    "windows_lolbin_download": "Command and Control",
    "windows_dns_anomaly": "Command and Control",
    "windows_dns_failure_burst": "Command and Control",
    "suspicious_network_connection": "Command and Control",
    "windows_data_exfiltration": "Exfiltration",
    "linux_data_exfiltration": "Exfiltration",
    "windows_dos_activity": "Impact",
    "linux_dos_activity": "Impact",
    "linux_ransomware_indicator": "Impact",
}


def evaluate_apt_multi_stage_correlation(conn: Any, incident_id: str) -> Dict[str, Any]:
    """
    Correlate primary detections and authoritative MITRE tactics for an incident.
    Requires >= 3 distinct kill-chain stages AND >= 3 distinct primary detection events.
    """
    rows = conn.execute(
        """
        SELECT e.detection_event_id, e.data
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
          AND COALESCE(ie.classification, 'PRIMARY_DETECTION') = 'PRIMARY_DETECTION'
        """,
        (incident_id,),
    ).fetchall()

    mitre_rows = conn.execute(
        "SELECT DISTINCT tactic, technique_id FROM threat_context WHERE incident_id = ?",
        (incident_id,),
    ).fetchall()

    stages: Set[str] = set()
    stage_evidence: Dict[str, List[str]] = {}
    eligible_events: Set[str] = set()
    excluded_experimental = 0

    for r in rows:
        eid = str(r["detection_event_id"])
        try:
            payload = json.loads(r["data"]) if r["data"] else {}
        except Exception:
            continue
        ev = payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {}
        if ev.get("experimental_ml_only") is True or ev.get("authoritative") is False:
            excluded_experimental += 1
            continue
        eligible_events.add(eid)
        dtype = str(payload.get("detection_type") or "").strip().lower()
        stage = _DETECTION_TO_STAGE.get(dtype)
        if stage:
            stages.add(stage)
            stage_evidence.setdefault(stage, []).append(eid)

    for mr in mitre_rows:
        tactic = str(mr["tactic"] or "").strip()
        if tactic:
            stages.add(tactic)

    apt_detected = len(stages) >= 3 and len(eligible_events) >= 3
    return {
        "incident_id": incident_id,
        "apt_detected": apt_detected,
        "correlation_based": True,
        "single_rule_trigger_allowed": False,
        "distinct_stage_count": len(stages),
        "distinct_stages": sorted(stages),
        "eligible_primary_event_count": len(eligible_events),
        "excluded_experimental_count": excluded_experimental,
        "stage_evidence": {k: sorted(set(v)) for k, v in sorted(stage_evidence.items())},
        "confidence": min(0.95, 0.70 + 0.05 * len(stages)) if apt_detected else 0.0,
    }
