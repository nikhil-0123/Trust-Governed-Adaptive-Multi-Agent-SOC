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

        # 2. Check catalog: validate explicit mitre_technique_id override against base detection_type
        default_rule = self.rules_by_type.get(det_type) if det_type else None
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
