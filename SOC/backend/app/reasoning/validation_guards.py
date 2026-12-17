"""
Shared deterministic validation guards for W2-B:
- Recommendation type allowlist (aligned with governance_config.json)
- Proposed MITRE ATT&CK catalog validation (advisory-only, never authoritative)
- Shared Verification & Analysis invariants across all LLM providers
"""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, List, Optional, Set, Tuple

from app.mitre import MitreCatalogError, MitreEngine

ALLOWED_RECOMMENDATION_TYPES = frozenset(
    {
        "ISOLATE_HOST",
        "BLOCK_SOURCE",
        "DISABLE_ACCOUNT",
        "KILL_PROCESS",
        "NO_ACTION",
        "COLLECT_MORE_EVIDENCE",
    }
)

CONTAINMENT_RECOMMENDATION_TYPES = frozenset(
    {
        "ISOLATE_HOST",
        "BLOCK_SOURCE",
        "BLOCK_SOURCE_IP",
        "DISABLE_ACCOUNT",
        "KILL_PROCESS",
        "QUARANTINE_FILE",
    }
)

_NON_TARGET_IPS = frozenset({"", "unavailable", "unknown", "none", "null", "0.0.0.0", "::", "::1"})
_SYSTEM_ACCOUNTS = frozenset(
    {"", "unavailable", "unknown", "none", "null", "system", "local service", "network service", "nt authority\\system", "anonymous logon"}
)
_NETWORK_OR_AUTH_KEYWORDS = (
    "network",
    "auth",
    "ssh",
    "rdp",
    "smb",
    "dns",
    "http",
    "firewall",
    "connection",
    "connect",
    "brute",
    "inbound",
    "outbound",
    "lateral",
)

_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_MITRE_ENGINE_LOCK = threading.Lock()
_MITRE_ENGINE_SINGLETON: Optional[MitreEngine] = None


def get_mitre_catalog_techniques() -> Dict[str, Dict[str, Any]]:
    """Return cached read-only mapping of catalog-valid technique_id -> metadata."""
    global _MITRE_ENGINE_SINGLETON
    with _MITRE_ENGINE_LOCK:
        if _MITRE_ENGINE_SINGLETON is None:
            try:
                _MITRE_ENGINE_SINGLETON = MitreEngine()
            except MitreCatalogError:
                return {}
        return dict(_MITRE_ENGINE_SINGLETON.rules_by_tech)


def validate_proposed_mitre_context(
    raw_proposed: Any,
    *,
    allowed_evidence_ids: Set[str],
    eligible_claim_ids: Set[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Validate LLM-proposed MITRE entries against the local ATT&CK catalog and
    verified incident support. Returns (accepted_advisory_list, rejected_list).
    """
    if not isinstance(raw_proposed, list):
        return [], [{"raw": raw_proposed, "reason": "PROPOSED_MITRE_NOT_A_LIST"}]

    catalog = get_mitre_catalog_techniques()
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    seen_tids: Set[str] = set()

    for item in raw_proposed:
        if not isinstance(item, dict):
            rejected.append({"raw": item, "reason": "PROPOSED_MITRE_NOT_OBJECT"})
            continue

        tid = str(item.get("technique_id") or "").strip().upper()
        if not tid or not _TECHNIQUE_ID_RE.match(tid):
            rejected.append({"technique_id": tid or None, "reason": "MALFORMED_TECHNIQUE_ID"})
            continue

        cat_entry = catalog.get(tid)
        if cat_entry is None:
            rejected.append({"technique_id": tid, "reason": "UNKNOWN_CATALOG_TECHNIQUE_ID"})
            continue

        if not eligible_claim_ids:
            rejected.append({"technique_id": tid, "reason": "NO_VERIFIED_CLAIM_SUPPORT"})
            continue

        # Validate optional evidence/claim references on the proposed entry
        ev_refs = item.get("supporting_evidence")
        if ev_refs is not None:
            if not isinstance(ev_refs, list) or any(str(e) not in allowed_evidence_ids for e in ev_refs):
                rejected.append({"technique_id": tid, "reason": "FABRICATED_EVIDENCE_REFERENCE"})
                continue

        cl_refs = item.get("supporting_claims")
        if cl_refs is not None:
            if not isinstance(cl_refs, list) or any(str(c) not in eligible_claim_ids for c in cl_refs):
                rejected.append({"technique_id": tid, "reason": "UNVERIFIED_OR_FABRICATED_CLAIM_REF"})
                continue

        if tid in seen_tids:
            continue
        seen_tids.add(tid)

        accepted.append(
            {
                "technique_id": tid,
                "technique_name": cat_entry.get("technique_name"),
                "tactic": cat_entry.get("tactic"),
                "mitre_version": cat_entry.get("mitre_version"),
                "advisory": True,
                "authoritative": False,
                "source": "llm_proposed",
            }
        )

    return accepted, rejected


def filter_valid_technique_ids(raw_techniques: Any) -> Tuple[List[str], List[str]]:
    """Filter candidate claim `mitre_techniques` to catalog-valid IDs."""
    if not isinstance(raw_techniques, list):
        return [], []
    catalog = get_mitre_catalog_techniques()
    valid: List[str] = []
    invalid: List[str] = []
    for t in raw_techniques:
        tid = str(t or "").strip().upper()
        if tid and _TECHNIQUE_ID_RE.match(tid) and (not catalog or tid in catalog):
            if tid not in valid:
                valid.append(tid)
        elif tid:
            invalid.append(tid)
    return valid, invalid


def dedup_preserve_order(items: List[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _is_valid_target_ip(val: Any) -> bool:
    if not val or not isinstance(val, str):
        return False
    cleaned = val.strip().lower()
    if cleaned in _NON_TARGET_IPS or cleaned.startswith("127."):
        return False
    return True


def validate_recommendation_action_suitability(
    rec_type: str,
    supporting_claim_ids: List[str],
    claims_by_id: Dict[str, Any],
    evidence_by_id: Dict[str, Dict[str, Any]],
) -> Tuple[bool, str]:
    """
    Verify that a containment recommendation's action type matches the actual
    entities and telemetry semantics present in its supporting claims' evidence.
    """
    if rec_type not in CONTAINMENT_RECOMMENDATION_TYPES:
        return True, "NON_CONTAINMENT"

    referenced_events: List[Dict[str, Any]] = []
    for cid in supporting_claim_ids:
        claim = claims_by_id.get(cid)
        if claim is None:
            continue
        ev_ids = getattr(claim, "supporting_evidence", None)
        if ev_ids is None and isinstance(claim, dict):
            ev_ids = claim.get("supporting_evidence") or []
        for eid in (ev_ids or []):
            ev = evidence_by_id.get(str(eid))
            if ev is not None:
                referenced_events.append(ev)

    if not referenced_events:
        return False, "NO_SUPPORTING_EVIDENCE_EVENTS_FOR_CONTAINMENT"

    if rec_type in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP"):
        has_valid_ip = False
        has_network_or_auth = False
        for ev in referenced_events:
            inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
            ev_type = str(ev.get("event_type") or "").lower()
            det_type = str(ev.get("detection_type") or "").lower()
            if any(
                _is_valid_target_ip(cand)
                for cand in (
                    ev.get("source_ip"),
                    inner.get("source_ip"),
                    inner.get("src_ip"),
                    inner.get("remote_ip"),
                    inner.get("destination_ip"),
                )
            ):
                has_valid_ip = True
            if (
                any(kw in ev_type or kw in det_type for kw in _NETWORK_OR_AUTH_KEYWORDS)
                or any(k in inner for k in ("destination_ip", "destination_port", "src_ip", "remote_ip", "failed_attempts"))
            ):
                has_network_or_auth = True
        if not has_valid_ip:
            return False, "BLOCK_SOURCE_MISSING_VALID_TARGET_IP"
        if not has_network_or_auth:
            return False, "BLOCK_SOURCE_REQUIRES_NETWORK_OR_REMOTE_AUTH_EVIDENCE"
        return True, "OK"

    if rec_type == "KILL_PROCESS":
        for ev in referenced_events:
            inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
            ev_type = str(ev.get("event_type") or "").lower()
            if (
                "process" in ev_type
                or any(
                    inner.get(k) not in (None, "", "unavailable")
                    for k in ("process_id", "pid", "process_name", "command_line", "image")
                )
            ):
                return True, "OK"
        return False, "KILL_PROCESS_MISSING_PROCESS_TARGET_EVIDENCE"

    if rec_type == "DISABLE_ACCOUNT":
        for ev in referenced_events:
            inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
            for cand in (ev.get("username"), inner.get("username"), inner.get("target_user")):
                if isinstance(cand, str) and cand.strip().lower() not in _SYSTEM_ACCOUNTS:
                    return True, "OK"
        return False, "DISABLE_ACCOUNT_MISSING_VALID_USERNAME"

    if rec_type == "ISOLATE_HOST":
        for ev in referenced_events:
            for cand in (ev.get("hostname"), ev.get("agent_id")):
                if isinstance(cand, str) and cand.strip().lower() not in ("", "unavailable", "unknown", "none"):
                    return True, "OK"
        return False, "ISOLATE_HOST_MISSING_HOST_IDENTITY"

    if rec_type == "QUARANTINE_FILE":
        for ev in referenced_events:
            inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
            if any(
                inner.get(k) not in (None, "", "unavailable")
                for k in ("file_path", "target_filename", "sha256", "file_hash", "image")
            ):
                return True, "OK"
        return False, "QUARANTINE_FILE_MISSING_FILE_TARGET_EVIDENCE"

    return True, "OK"
