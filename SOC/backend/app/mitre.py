import json
import logging
import os
import re
import uuid
from typing import Dict, Any, Set, Tuple

logger = logging.getLogger(__name__)

ALLOWED_TECHNIQUES_BY_DETECTION_TYPE: Dict[str, Set[str]] = {
    "windows_reconnaissance": {"T1082", "T1033", "T1087", "T1018"},
    "windows_user_discovery": {"T1033", "T1082"},
    "windows_defense_evasion": {"T1562.001", "T1070.001", "T1490"},
    "windows_log_cleared": {"T1070.001"},
    "windows_account_privilege_change": {"T1098", "T1136.001"},
    "windows_persistence_execution": {"T1053.005", "T1543.003", "T1547.001"},
    "windows_password_spray": {"T1110.003"},
    "windows_discovery_burst": {"T1082", "T1033", "T1087", "T1018", "T1016", "T1049", "T1057"},
}

INTENTIONALLY_UNMAPPED_DETECTION_TYPES: Set[str] = {
    "windows_dns_anomaly",
    "windows_auth_failure_success",
    "windows_process_network_correlation",
    "windows_dns_failure_burst",
    "windows_suspicious_process_relationship",
    "windows_ml_anomaly",
    "ubuntu_ml_anomaly",
    "windows_experimental_ml_anomaly",
    "ubuntu_experimental_ml_anomaly",
}

DISCOVERY_CATEGORY_TO_TECHNIQUE: Dict[str, str] = {
    "system_info": "T1082",
    "system_info_discovery": "T1082",
    "user_discovery": "T1033",
    "user_priv_discovery": "T1033",
    "account_discovery": "T1087",
    "local_admin_discovery": "T1087",
    "domain_user_discovery": "T1087",
    "remote_system_discovery": "T1018",
    "domain_trust_discovery": "T1018",
    "network_config": "T1016",
    "network_config_discovery": "T1016",
    "network_connections": "T1049",
    "process_discovery": "T1057",
    "process_service_discovery": "T1057",
}

# Narrowly scoped exception: DefenseEvasionRule emits detection_type 'windows_defense_evasion'
# (default tactic 'Defense Evasion') for vssadmin shadow-copy deletion, whose authoritative
# ATT&CK v15 technique T1490 belongs to tactic 'Impact'.
EXACT_CROSS_TACTIC_EXCEPTIONS: Set[Tuple[str, str, str]] = {
    ("windows_defense_evasion", "T1490", "Impact"),
}

_EXPLICIT_UNIX_SHELL_INDICATORS = {"bash -i ", "| sh", "| bash", "/dev/tcp/"}
_SHELL_INTERPRETER_NAMES = {"sh", "bash", "dash", "zsh"}


def _has_ubuntu_unix_shell_evidence(evidence: Any) -> bool:
    """
    Returns True only when a 'suspicious_process_execution' event provides deterministic
    indicators of Unix shell interpreter activity (T1059.004), keeping generic /tmp/
    or /dev/shm/ observations unmapped.
    """
    if not isinstance(evidence, dict):
        return False

    raw_indicators = evidence.get("matched_indicators")
    if not isinstance(raw_indicators, list) or not raw_indicators:
        return False

    indicators = {str(item).lower() for item in raw_indicators}
    if indicators & _EXPLICIT_UNIX_SHELL_INDICATORS:
        return True

    cmdline = str(evidence.get("cmdline") or "").lower()
    if indicators & {"nc -e ", "ncat -e "}:
        if any(tok in cmdline for tok in ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", " sh ", " bash ")):
            return True

    proc_name = str(evidence.get("process_name") or "").strip().lower()
    if proc_name in _SHELL_INTERPRETER_NAMES:
        return True

    return False


def _has_recovery_inhibition_evidence(evidence: Any) -> bool:
    """
    Requires shadow-copy / recovery-inhibition evidence before applying the
    narrowly scoped (windows_defense_evasion, T1490, Impact) cross-tactic exception.
    """
    if not isinstance(evidence, dict):
        return False
    cmd = str(evidence.get("command_line") or "").lower()
    tamper = str(evidence.get("tamper_action") or "").lower()
    if "vssadmin" in cmd and "delete" in cmd and "shadow" in cmd:
        return True
    if "delete shadow copies" in tamper or "inhibit system recovery" in tamper:
        return True
    return False


def _non_empty_evidence_str(evidence: dict, *keys: str) -> str:
    for k in keys:
        val = evidence.get(k)
        if isinstance(val, str):
            s = val.strip()
            if s and s.lower() not in {"unknown", "missing", "unavailable", "none", "null"}:
                return s
    return ""


def _resolve_w5_evidence_rules(det_type: str, evidence: Any, rules_by_tech: Dict[str, Dict[str, Any]]) -> Tuple[bool, list]:
    """
    Deterministic evidence-predicate gate for W5 detection types.
    Returns (handled_by_w5_gate, list_of_matching_catalog_rules).
    An empty list means explicitly UNMAPPED.
    """
    if det_type in INTENTIONALLY_UNMAPPED_DETECTION_TYPES:
        return True, []

    if not isinstance(evidence, dict):
        if det_type in {
            "windows_log_cleared",
            "windows_account_privilege_change",
            "windows_persistence_execution",
            "windows_password_spray",
            "windows_discovery_burst",
        }:
            return True, []
        return False, []

    if det_type == "windows_log_cleared":
        affected = _non_empty_evidence_str(evidence, "affected_channel", "target_log")
        if not affected:
            return True, []
        rule = rules_by_tech.get("T1070.001")
        return True, ([rule] if rule else [])

    if det_type == "windows_account_privilege_change":
        win_id = evidence.get("windows_event_id")
        cat = str(evidence.get("change_category") or "").strip().lower()
        if win_id == 4672 or cat == "privileged_logon_context":
            return True, []
        if win_id == 4720 or cat == "account_creation":
            dom_status = str(evidence.get("domain_status") or "").strip().upper()
            acct_scope = str(evidence.get("account_scope") or "").strip().lower()
            if dom_status == "UNVERIFIED" or acct_scope == "ambiguous":
                return True, []
            if _non_empty_evidence_str(evidence, "target_sid", "target_user", "target_account_id"):
                rule = rules_by_tech.get("T1136.001")
                return True, ([rule] if rule else [])
            return True, []
        if win_id in (4728, 4732) or cat in ("privileged_group_membership_change", "group_membership_change"):
            has_member = bool(_non_empty_evidence_str(evidence, "member_sid", "member_name"))
            has_group = bool(_non_empty_evidence_str(evidence, "target_sid", "target_group", "target_user", "target_account_id"))
            if has_member and has_group:
                rule = rules_by_tech.get("T1098")
                return True, ([rule] if rule else [])
            return True, []
        return True, []

    if det_type == "windows_persistence_execution":
        mech = str(evidence.get("persistence_mechanism") or "").strip().lower()
        proc = _non_empty_evidence_str(evidence, "process_name")
        cmd = _non_empty_evidence_str(evidence, "command_line")
        if not (proc and cmd):
            return True, []
        cmd_lower = cmd.lower()
        if mech == "registry_run_key":
            if "winlogon" in cmd_lower or ("\\run" not in cmd_lower and "\\runonce" not in cmd_lower):
                return True, []
        mech_map = {
            "scheduled_task": "T1053.005",
            "windows_service": "T1543.003",
            "registry_run_key": "T1547.001",
        }
        tid = mech_map.get(mech)
        if not tid:
            return True, []
        rule = rules_by_tech.get(tid)
        return True, ([rule] if rule else [])

    if det_type == "windows_password_spray":
        src_ip = _non_empty_evidence_str(evidence, "source_ip")
        try:
            distinct_cnt = int(evidence.get("distinct_entity_count") or len(evidence.get("distinct_target_accounts") or []))
            obs_cnt = int(evidence.get("supporting_observation_count") or evidence.get("failure_count") or 0)
        except (TypeError, ValueError):
            return True, []
        if src_ip and distinct_cnt >= 3 and obs_cnt >= 3:
            rule = rules_by_tech.get("T1110.003")
            return True, ([rule] if rule else [])
        return True, []

    if det_type == "windows_discovery_burst":
        raw_cats = evidence.get("distinct_categories") or evidence.get("distinct_discovery_categories")
        if not isinstance(raw_cats, list) or len(raw_cats) < 2:
            return True, []
        if "distinct_entity_count" in evidence:
            try:
                if int(evidence["distinct_entity_count"]) < 2:
                    return True, []
            except (TypeError, ValueError):
                return True, []
        if "supporting_observation_count" in evidence:
            try:
                if int(evidence["supporting_observation_count"]) < 2:
                    return True, []
            except (TypeError, ValueError):
                return True, []
        matched_rules = []
        seen_tids = set()
        for cat in sorted({str(c).strip().lower() for c in raw_cats if isinstance(c, str)}):
            tid = DISCOVERY_CATEGORY_TO_TECHNIQUE.get(cat)
            if tid and tid not in seen_tids:
                r = rules_by_tech.get(tid)
                if r:
                    seen_tids.add(tid)
                    matched_rules.append(r)
        return True, matched_rules

    return False, []


class MitreCatalogError(Exception):
    pass


class MitreEngine:
    def __init__(self, catalog_path: str = None):
        if catalog_path is None:
            catalog_path = os.path.join(os.path.dirname(__file__), "mitre_catalog.json")
        self.catalog_path = catalog_path
        self.catalog_version = "1.0"
        self.mitre_version = ""
        self.rules_by_type: Dict[str, Dict[str, Any]] = {}
        self.rules_by_tech: Dict[str, Dict[str, Any]] = {}
        self._load_and_validate_catalog()

    def _load_and_validate_catalog(self):
        if not os.path.exists(self.catalog_path):
            raise MitreCatalogError(f"Catalog file not found: {self.catalog_path}")

        try:
            with open(self.catalog_path, 'r') as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise MitreCatalogError(f"Invalid JSON in catalog: {e}")

        raw_catalog_ver = data.get("catalog_version", "1.0")
        if not isinstance(raw_catalog_ver, str) or not raw_catalog_ver.strip():
            raise MitreCatalogError("catalog_version is invalid.")
        self.catalog_version = raw_catalog_ver.strip()

        self.mitre_version = data.get("mitre_version")
        if not self.mitre_version or not isinstance(self.mitre_version, str):
            raise MitreCatalogError("mitre_version is missing or invalid.")

        mappings = data.get("mappings")
        if not mappings or not isinstance(mappings, list) or len(mappings) == 0:
            raise MitreCatalogError("mappings list is missing or empty.")

        rule_ids = set()
        tech_id_regex = re.compile(r"^T\d{4}(\.\d{3})?$")

        for rule in mappings:
            rule_id = rule.get("mapping_rule_id")
            det_type = rule.get("detection_type")
            tech_id = rule.get("technique_id")
            tech_name = rule.get("technique_name")
            tactic = rule.get("tactic")

            if not all(isinstance(x, str) and x.strip() for x in (rule_id, det_type, tech_id, tech_name, tactic)):
                raise MitreCatalogError(f"Rule missing required string fields: {rule}")

            if rule_id in rule_ids:
                raise MitreCatalogError(f"Duplicate mapping_rule_id: {rule_id}")
            rule_ids.add(rule_id)

            if not tech_id_regex.match(tech_id):
                raise MitreCatalogError(f"Invalid technique_id format: {tech_id}")

            if det_type in self.rules_by_type:
                existing_tech = self.rules_by_type[det_type]["technique_id"]
                if existing_tech != tech_id:
                    raise MitreCatalogError(
                        f"Duplicate detection_type '{det_type}' maps to different techniques: {existing_tech} vs {tech_id}"
                    )

            self.rules_by_type[det_type] = rule
            self.rules_by_tech[tech_id] = rule

        techniques = data.get("techniques")
        if techniques is not None:
            if not isinstance(techniques, list):
                raise MitreCatalogError("techniques catalog section must be a list when present.")
            for tech in techniques:
                rule_id = tech.get("mapping_rule_id")
                tech_id = tech.get("technique_id")
                tech_name = tech.get("technique_name")
                tactic = tech.get("tactic")
                if not all(isinstance(x, str) and x.strip() for x in (rule_id, tech_id, tech_name, tactic)):
                    raise MitreCatalogError(f"Technique entry missing required string fields: {tech}")
                if rule_id in rule_ids:
                    raise MitreCatalogError(f"Duplicate mapping_rule_id: {rule_id}")
                rule_ids.add(rule_id)
                if not tech_id_regex.match(tech_id):
                    raise MitreCatalogError(f"Invalid technique_id format: {tech_id}")
                if tech_id in self.rules_by_tech:
                    existing = self.rules_by_tech[tech_id]
                    if existing["tactic"] != tactic or existing["technique_name"] != tech_name:
                        raise MitreCatalogError(
                            f"Conflicting technique definition for {tech_id}: {existing} vs {tech}"
                        )
                else:
                    self.rules_by_tech[tech_id] = tech

    def process_event(self, conn, detection_event_id: str) -> str:
        # 1. Fetch detection type from events
        cursor = conn.execute("SELECT data FROM events WHERE detection_event_id = ?", (detection_event_id,))
        row = cursor.fetchone()
        if not row:
            raise ValueError(f"Event {detection_event_id} not found in events table.")

        try:
            event_data = json.loads(row["data"])
            det_type = event_data.get("detection_type")
            evidence = event_data.get("evidence") or {}
        except Exception as e:
            raise ValueError(f"Failed to parse event data: {e}")

        # Evidence gate for broad Ubuntu process rule: only map T1059.004 when
        # explicit Unix shell execution indicators exist.
        if det_type == "suspicious_process_execution" and not _has_ubuntu_unix_shell_evidence(evidence):
            return "UNMAPPED"

        # Evidence-predicate gate for W5 detection types (never relies on detector name/severity/confidence alone,
        # and rejects endpoint overrides for intentionally unmapped or unsupported types).
        w5_handled, w5_rules = _resolve_w5_evidence_rules(det_type or "", evidence, self.rules_by_tech)
        if w5_handled:
            if not w5_rules:
                return "UNMAPPED"
            cursor = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = ?", (detection_event_id,))
            inc_row = cursor.fetchone()
            if not inc_row:
                raise ValueError(f"Event {detection_event_id} is not attached to any incident. Run Evidence Fusion first.")
            incident_id = inc_row["incident_id"]
            for w5_rule in w5_rules:
                technique_id = w5_rule["technique_id"]
                c_row = conn.execute(
                    "SELECT context_id FROM threat_context WHERE incident_id = ? AND technique_id = ?",
                    (incident_id, technique_id),
                ).fetchone()
                if c_row:
                    context_id = c_row["context_id"]
                else:
                    context_id = str(uuid.uuid4())
                    conn.execute(
                        """
                        INSERT INTO threat_context (context_id, incident_id, technique_id, technique_name, tactic, mitre_version, mapping_method)
                        VALUES (?, ?, ?, ?, ?, ?, 'deterministic_rule')
                        """,
                        (context_id, incident_id, technique_id, w5_rule["technique_name"], w5_rule["tactic"], self.mitre_version),
                    )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO threat_context_evidence (context_id, detection_event_id, mapping_rule_id)
                    VALUES (?, ?, ?)
                    """,
                    (context_id, detection_event_id, w5_rule["mapping_rule_id"]),
                )
            return "MAPPED"

        # 2. Check catalog: validate explicit mitre_technique_id override against base detection_type
        default_rule = None
        if isinstance(det_type, str) and det_type:
            default_rule = self.rules_by_type.get(det_type) or self.rules_by_type.get(det_type.strip().lower())
        tech_id_override = evidence.get("mitre_technique_id") if isinstance(evidence, dict) else None
        rule = None

        if tech_id_override and isinstance(tech_id_override, str):
            candidate_rule = self.rules_by_tech.get(tech_id_override)
            if default_rule:
                allowed_techniques = ALLOWED_TECHNIQUES_BY_DETECTION_TYPE.get(
                    det_type, {default_rule["technique_id"]}
                )
                if tech_id_override in allowed_techniques and candidate_rule:
                    if candidate_rule["tactic"] == default_rule["tactic"]:
                        rule = candidate_rule
                    elif (det_type, tech_id_override, candidate_rule["tactic"]) in EXACT_CROSS_TACTIC_EXCEPTIONS:
                        if _has_recovery_inhibition_evidence(evidence):
                            rule = candidate_rule
                        else:
                            logger.warning(
                                f"Cross-tactic override '{tech_id_override}' for '{det_type}' lacks required "
                                f"recovery-inhibition evidence. Falling back to '{default_rule['mapping_rule_id']}'."
                            )
                            rule = default_rule
                    else:
                        logger.warning(
                            f"Technique override '{tech_id_override}' (tactic: {candidate_rule['tactic']}) "
                            f"is incompatible with detection_type '{det_type}' (tactic: {default_rule['tactic']}). "
                            f"Falling back to catalog default rule '{default_rule['mapping_rule_id']}'."
                        )
                        rule = default_rule
                else:
                    logger.warning(
                        f"Technique override '{tech_id_override}' is not in allowed techniques {allowed_techniques} "
                        f"for detection_type '{det_type}'. Falling back to catalog default rule '{default_rule['mapping_rule_id']}'."
                    )
                    rule = default_rule
            else:
                logger.warning(
                    f"Rejecting arbitrary technique override '{tech_id_override}' for unknown detection_type '{det_type}'."
                )
                rule = None
        else:
            rule = default_rule

        if not rule:
            return "UNMAPPED"

        # 3. Find incident_id
        cursor = conn.execute("SELECT incident_id FROM incident_evidence WHERE detection_event_id = ?", (detection_event_id,))
        inc_row = cursor.fetchone()
        if not inc_row:
            raise ValueError(f"Event {detection_event_id} is not attached to any incident. Run Evidence Fusion first.")

        incident_id = inc_row["incident_id"]
        technique_id = rule["technique_id"]

        # 4. Check if technique is already on the incident
        cursor = conn.execute("SELECT context_id FROM threat_context WHERE incident_id = ? AND technique_id = ?", (incident_id, technique_id))
        ctx_row = cursor.fetchone()

        if ctx_row:
            context_id = ctx_row["context_id"]
        else:
            context_id = str(uuid.uuid4())
            conn.execute("""
                INSERT INTO threat_context (context_id, incident_id, technique_id, technique_name, tactic, mitre_version, mapping_method)
                VALUES (?, ?, ?, ?, ?, ?, 'deterministic_rule')
            """, (context_id, incident_id, technique_id, rule["technique_name"], rule["tactic"], self.mitre_version))

        # 5. Insert evidence linkage
        conn.execute("""
            INSERT OR IGNORE INTO threat_context_evidence (context_id, detection_event_id, mapping_rule_id)
            VALUES (?, ?, ?)
        """, (context_id, detection_event_id, rule["mapping_rule_id"]))

        return "MAPPED"
