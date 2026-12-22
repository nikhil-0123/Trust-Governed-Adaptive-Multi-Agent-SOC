"""
Shared deterministic validation guards for W2-B:
- Recommendation type allowlist (aligned with governance_config.json)
- Proposed MITRE ATT&CK catalog validation (advisory-only, never authoritative)
- Shared Verification & Analysis invariants across all LLM providers
"""

from __future__ import annotations

import ipaddress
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


# ---------------------------------------------------------------------------
# W9-H.3: Deterministic Semantic Evidence Verification Guards
# ---------------------------------------------------------------------------

_ACTIVE_SOCKET_STATES = frozenset(
    {
        "ESTABLISHED",
        "SYN_SENT",
        "SYN_RECV",
        "FIN_WAIT1",
        "FIN_WAIT2",
        "CLOSE_WAIT",
        "LAST_ACK",
        "CLOSING",
    }
)
_UNSPECIFIED_IPS = frozenset({"", "none", "null", "unknown", "unavailable", "0.0.0.0", "::"})
_NEGATION_RE = re.compile(
    r"(?:\bno\b|\bnot\b|\bwithout\b|\bnever\b|\bcannot\b|\blacks?\b|\babsence of\b|\bno evidence of\b|\bno observed\b|\bnon-)\s*$",
    re.IGNORECASE,
)

_EXTERNAL_CONN_PATTERNS = (
    re.compile(r"\bexternal\s+(?:network\s+)?(?:connection|communication|traffic|peer|host|ip|access|c2|exfiltration|actor)\b", re.IGNORECASE),
    re.compile(r"\bconnected\s+to\s+(?:an?\s+)?external\b", re.IGNORECASE),
    re.compile(r"\binternet[- ]facing\s+connection\b", re.IGNORECASE),
    re.compile(r"\bremote\s+(?:external\s+)?(?:peer|host|ip)\s+(?:connected|established|communicating)\b", re.IGNORECASE),
)
_ESTABLISHED_CONN_PATTERNS = (
    re.compile(r"\bestablished\s+(?:tcp\s+|udp\s+|network\s+)?connection\b", re.IGNORECASE),
    re.compile(r"\bactive\s+(?:tcp\s+|network\s+)?connection\b", re.IGNORECASE),
    re.compile(r"\bconnection\s+was\s+established\b", re.IGNORECASE),
)
_DIRECTIONAL_TRAFFIC_PATTERNS = (
    re.compile(r"\boutbound\s+(?:external\s+)?(?:connection|traffic|beaconing|communication|exfiltration)\b", re.IGNORECASE),
    re.compile(r"\bdata\s+exfiltration\s+to\b", re.IGNORECASE),
    re.compile(r"\bexfiltrat(?:ed|ing)\s+data\s+to\b", re.IGNORECASE),
)
_SPECIFIC_PID_RE = re.compile(r"\bpid\s*[:=#]?\s*(\d+)\b", re.IGNORECASE)
_SPECIFIC_PROC_ACTION_RE = re.compile(
    r"\b(nc|netcat|ncat|bash|sh|zsh|dash|python3?|curl|wget|powershell|cmd\.exe|sshd|socat)\b\s+(?:is\s+|was\s+)?(?:listening|running|executing|connected|bound|spawned)\b",
    re.IGNORECASE,
)
_FAILURE_COUNT_CLAIM_RE = re.compile(
    r"\b(\d+)\s+(?:failed|login|auth(?:entication)?|password)\s+(?:attempts?|failures?|events?|logins?)\b|\bfailure[_\s]+count\s*(?:of|is|=|:)\s*(\d+)\b",
    re.IGNORECASE,
)
_PORT_CLAIM_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)


def _has_affirmative_match(patterns: Tuple[re.Pattern, ...], text: str) -> Optional[str]:
    """Return the matched substring if any pattern matches without immediate preceding negation."""
    for pat in patterns:
        for match in pat.finditer(text):
            prefix = text[max(0, match.start() - 32):match.start()]
            if not _NEGATION_RE.search(prefix):
                return match.group(0)
    return None


def _classify_ip(raw_ip: Any) -> str:
    """Classify an IP string as 'unspecified', 'loopback', 'private', 'public', or 'invalid'."""
    if raw_ip is None:
        return "unspecified"
    cleaned = str(raw_ip).strip().lower()
    if cleaned in _UNSPECIFIED_IPS:
        return "unspecified"
    if cleaned == "localhost":
        return "loopback"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return "invalid"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private or addr.is_link_local:
        return "private"
    return "public"


def _parse_int_port(val: Any) -> Optional[int]:
    if isinstance(val, bool) or val is None:
        return None
    try:
        p = int(val)
        return p if 0 <= p <= 65535 else None
    except (TypeError, ValueError):
        return None


def validate_claim_semantics(
    claim: Any,
    evidence_list: List[Dict[str, Any]],
) -> Tuple[bool, Optional[str], List[str], str]:
    """
    Deterministically check whether a claim's factual assertions are contradicted by
    its referenced supporting evidence fields.

    Returns (is_consistent, reason_code, contradictory_event_ids, explanation).
    Does NOT declare a claim VERIFIED; it only catches semantic contradictions so an
    LLM cannot mark unsupported/contradictory claims as VERIFIED or PARTIALLY_VERIFIED.
    """
    claim_ev_ids = [
        str(eid) for eid in (getattr(claim, "supporting_evidence", None) or (claim.get("supporting_evidence") if isinstance(claim, dict) else []) or [])
        if eid
    ]
    if not claim_ev_ids:
        return True, None, [], ""

    ev_by_id = {
        str(ev.get("detection_event_id")): ev
        for ev in (evidence_list or [])
        if isinstance(ev, dict) and ev.get("detection_event_id")
    }
    ref_events: List[Tuple[str, Dict[str, Any]]] = [
        (eid, ev_by_id[eid]) for eid in claim_ev_ids if eid in ev_by_id
    ]
    if not ref_events:
        return True, None, [], ""

    statement = str(getattr(claim, "statement", None) or (claim.get("statement") if isinstance(claim, dict) else "") or "")
    reasoning = str(getattr(claim, "reasoning_summary", None) or (claim.get("reasoning_summary") if isinstance(claim, dict) else "") or "")
    combined_text = f"{statement} {reasoning}".strip()
    if not combined_text:
        return True, None, [], ""

    # Classify socket / network facts across referenced events
    socket_events: List[Tuple[str, Dict[str, Any]]] = []
    has_observed_remote_peer = False
    has_active_conn_state = False
    has_non_loopback_ip = False
    all_listen_only = True
    all_missing_process = True
    observed_failure_counts: Set[int] = set()
    observed_ports: Set[int] = set()
    has_any_port_field = False

    for eid, ev in ref_events:
        inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
        ev_type = str(ev.get("event_type") or "").lower()
        det_type = str(ev.get("detection_type") or "").lower()
        state = str(inner.get("state") or "").strip().upper()
        is_socket = bool(state) or "socket" in ev_type or det_type == "suspicious_network_connection"

        pid_val = inner.get("pid")
        if pid_val is None:
            pid_val = inner.get("process_id")
        pname = str(inner.get("process_name") or inner.get("image") or "").strip().lower()
        if pid_val is not None or (pname and pname not in ("unknown", "unavailable", "none", "null")):
            all_missing_process = False

        if isinstance(inner.get("failure_count"), int) and not isinstance(inner.get("failure_count"), bool):
            observed_failure_counts.add(inner["failure_count"])

        for pk in ("local_port", "remote_port", "port", "destination_port", "source_port"):
            if pk in inner:
                has_any_port_field = True
                pval = _parse_int_port(inner.get(pk))
                if pval is not None and pval > 0:
                    observed_ports.add(pval)

        if is_socket:
            socket_events.append((eid, inner))
            if state != "LISTEN":
                all_listen_only = False
            if state in _ACTIVE_SOCKET_STATES:
                has_active_conn_state = True
            local_cls = _classify_ip(inner.get("local_ip"))
            remote_cls = _classify_ip(inner.get("remote_ip"))
            remote_port = _parse_int_port(inner.get("remote_port"))
            if remote_cls not in ("unspecified", "invalid") and (remote_port is not None and remote_port > 0):
                has_observed_remote_peer = True
            if local_cls in ("private", "public") or remote_cls in ("private", "public"):
                has_non_loopback_ip = True
        else:
            src_cls = _classify_ip(ev.get("source_ip") or inner.get("source_ip") or inner.get("remote_ip"))
            if src_cls in ("private", "public"):
                has_non_loopback_ip = True

    ref_ids = dedup_preserve_order([eid for eid, _ in ref_events])
    socket_ids = dedup_preserve_order([eid for eid, _ in socket_events])

    # Predicate A: Socket / Network semantics
    if socket_events:
        ext_match = _has_affirmative_match(_EXTERNAL_CONN_PATTERNS, combined_text)
        if ext_match and all_listen_only and not has_observed_remote_peer:
            return (
                False,
                "EXTERNAL_OR_ESTABLISHED_CONNECTION_ON_LISTEN_SOCKET",
                socket_ids,
                f"Claim asserts '{ext_match}' but supporting socket evidence is LISTEN-only with no observed remote peer.",
            )
        if ext_match and not has_non_loopback_ip:
            return (
                False,
                "EXTERNAL_CLAIM_ON_LOOPBACK_ONLY_EVIDENCE",
                socket_ids,
                f"Claim asserts '{ext_match}' but supporting evidence contains only loopback or unspecified IP addresses.",
            )

        est_match = _has_affirmative_match(_ESTABLISHED_CONN_PATTERNS, combined_text)
        if est_match and all_listen_only and not has_active_conn_state:
            return (
                False,
                "ESTABLISHED_CONNECTION_ON_LISTEN_SOCKET",
                socket_ids,
                f"Claim asserts '{est_match}' but supporting socket evidence is strictly in LISTEN state.",
            )

        dir_match = _has_affirmative_match(_DIRECTIONAL_TRAFFIC_PATTERNS, combined_text)
        if dir_match and all_listen_only and not has_observed_remote_peer:
            return (
                False,
                "DIRECTIONAL_TRAFFIC_ON_LISTEN_SOCKET",
                socket_ids,
                f"Claim asserts '{dir_match}' but supporting socket evidence is LISTEN-only with no remote peer.",
            )

    # Predicate B: Process attribution when pid and process_name are both unavailable
    if all_missing_process:
        for pid_m in _SPECIFIC_PID_RE.finditer(combined_text):
            prefix = combined_text[max(0, pid_m.start() - 32):pid_m.start()]
            if not _NEGATION_RE.search(prefix):
                return (
                    False,
                    "UNSUPPORTED_PROCESS_ATTRIBUTION",
                    ref_ids,
                    f"Claim asserts PID {pid_m.group(1)} but process attribution (pid/process_name) is unavailable in supporting evidence.",
                )
        for proc_m in _SPECIFIC_PROC_ACTION_RE.finditer(combined_text):
            prefix = combined_text[max(0, proc_m.start() - 32):proc_m.start()]
            if not _NEGATION_RE.search(prefix):
                return (
                    False,
                    "UNSUPPORTED_PROCESS_ATTRIBUTION",
                    ref_ids,
                    f"Claim attributes activity to process '{proc_m.group(1)}' but process attribution is unavailable in supporting evidence.",
                )

    # Predicate C1: Explicit failure count mismatch against structured failure_count
    if observed_failure_counts:
        for cnt_m in _FAILURE_COUNT_CLAIM_RE.finditer(combined_text):
            raw_num = cnt_m.group(1) or cnt_m.group(2)
            if not raw_num:
                continue
            prefix = combined_text[max(0, cnt_m.start() - 32):cnt_m.start()]
            if _NEGATION_RE.search(prefix):
                continue
            claimed_count = int(raw_num)
            if claimed_count not in observed_failure_counts and claimed_count != len(ref_events):
                return (
                    False,
                    "CONTRADICTED_EVENT_COUNT",
                    ref_ids,
                    f"Claim asserts {claimed_count} failures, which conflicts with observed failure_count={sorted(observed_failure_counts)}.",
                )

    # Predicate C2: Explicit port number mismatch when port fields are populated
    if has_any_port_field and observed_ports:
        for port_m in _PORT_CLAIM_RE.finditer(combined_text):
            prefix = combined_text[max(0, port_m.start() - 32):port_m.start()]
            if _NEGATION_RE.search(prefix):
                continue
            claimed_port = int(port_m.group(1))
            if claimed_port > 0 and claimed_port not in observed_ports:
                return (
                    False,
                    "CONTRADICTED_PORT_NUMBER",
                    ref_ids,
                    f"Claim references port {claimed_port}, which conflicts with observed port(s) {sorted(observed_ports)}.",
                )

    return True, None, [], ""
