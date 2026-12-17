"""
Evidence-preserving context compaction, conservative token-budget enforcement,
and untrusted-telemetry boundary framing for W2-A.2.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

CHAT_TEMPLATE_OVERHEAD_TOKENS = 128
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PRESERVED_INNER_EVIDENCE_KEYS = (
    "channel",
    "windows_event_id",
    "event_id",
    "process_name",
    "command_line",
    "parent_process_name",
    "detector_name",
    "rule_name",
    "technique_id",
    "is_contradicted",
    "contradicts_event_id",
    "source_ip",
    "destination_ip",
    "destination_port",
    "target_user",
    "username",
    "query_name",
    "failed_attempts",
    "window_seconds",
    "correlation_schema_version",
    "correlation_id",
    "anchor_event_id",
    "related_source_event_ids",
    "supporting_observation_count",
    "distinct_entity_count",
    "correlation_entity",
    "coverage_status",
    "channel_epochs",
    "affected_channel",
    "persistence_mechanism",
    "observation_note",
    "note",
    "raw_message",
)


def estimate_tokens(text: str) -> int:
    """
    Conservative token estimate for JSON/UUID/timestamp-heavy SOC payloads.
    Uses ceil(chars / 3.0) rather than 4.0 to avoid underestimating dense identifiers.
    """
    if not text:
        return 0
    return int(math.ceil(len(text) / 3.0))


def sanitize_telemetry_value(val: Any, *, max_str_len: int = 512) -> Any:
    """Strip control characters and bound oversized individual telemetry strings."""
    if isinstance(val, str):
        cleaned = _CONTROL_CHARS_RE.sub(" ", val)
        if len(cleaned) > max_str_len:
            return cleaned[: max_str_len - 12] + "...[TRUNCATED]"
        return cleaned
    if isinstance(val, dict):
        return {str(k): sanitize_telemetry_value(v, max_str_len=max_str_len) for k, v in val.items()}
    if isinstance(val, list):
        return [sanitize_telemetry_value(v, max_str_len=max_str_len) for v in val[:32]]
    return val


def is_potentially_contradictory_event(ev: Dict[str, Any]) -> bool:
    """Identify events that may contradict or audit other detections."""
    if not isinstance(ev, dict):
        return False
    inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
    if ev.get("is_contradicted") is True or inner.get("is_contradicted") is True:
        return True
    if inner.get("contradicts_event_id"):
        return True
    blob = " ".join(
        str(x or "").lower()
        for x in (
            ev.get("event_type"),
            ev.get("detection_type"),
            ev.get("detector_name"),
            inner.get("detector_name"),
            inner.get("note"),
        )
    )
    if "contradict" in blob:
        return True
    if str(ev.get("severity") or "").upper() == "LOW" and ("audit" in blob or "benign" in blob):
        return True
    return False


def compact_event_record(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Produce a compact, evidence-preserving representation of one detection event."""
    inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
    compact_inner: Dict[str, Any] = {}
    for key in _PRESERVED_INNER_EVIDENCE_KEYS:
        if key in inner and inner[key] is not None:
            limit = 280 if key == "command_line" else 200
            compact_inner[key] = sanitize_telemetry_value(inner[key], max_str_len=limit)
    if not compact_inner and inner:
        for idx, (k, v) in enumerate(inner.items()):
            if idx >= 8:
                break
            if v is not None:
                compact_inner[str(k)] = sanitize_telemetry_value(v, max_str_len=256)

    rec: Dict[str, Any] = {
        "detection_event_id": ev.get("detection_event_id"),
        "timestamp": ev.get("timestamp"),
        "event_type": ev.get("event_type"),
        "detection_type": ev.get("detection_type"),
        "severity": ev.get("severity"),
        "confidence": ev.get("confidence"),
    }
    if ev.get("hostname"):
        rec["hostname"] = sanitize_telemetry_value(ev.get("hostname"), max_str_len=128)
    if ev.get("agent_id"):
        rec["agent_id"] = sanitize_telemetry_value(ev.get("agent_id"), max_str_len=64)
    if ev.get("source_ip"):
        rec["source_ip"] = sanitize_telemetry_value(ev.get("source_ip"), max_str_len=64)
    if ev.get("username"):
        rec["username"] = sanitize_telemetry_value(ev.get("username"), max_str_len=128)
    if compact_inner:
        rec["evidence"] = compact_inner
    return rec


_BATCH_TOKEN_RE = re.compile(r"\b(batch|ok|iter|seq)_\d+\b", re.IGNORECASE)


def _normalize_cmd_template(cmd: Any) -> str:
    """
    Normalize only explicit benign batch/sequence counters (e.g. batch_0, ok_1).
    Never normalize IP addresses, ports, PIDs, paths, or general numeric arguments.
    """
    if not isinstance(cmd, str) or not cmd.strip():
        return ""
    return _BATCH_TOKEN_RE.sub(r"\1_<N>", cmd.strip())


def _event_burst_signature(ev: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    """
    Return a strict behavioral grouping key for homogeneous burst compaction.
    Returns None for contradictory events so they are never merged.
    """
    if not isinstance(ev, dict) or is_potentially_contradictory_event(ev):
        return None
    inner = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else {}
    return (
        str(ev.get("agent_id") or ""),
        str(ev.get("hostname") or ""),
        str(ev.get("os") or ""),
        str(ev.get("event_type") or ""),
        str(ev.get("detection_type") or ""),
        str(ev.get("severity") or ""),
        str(ev.get("source_ip") or ""),
        str(ev.get("username") or ""),
        str(inner.get("channel") or ""),
        str(inner.get("windows_event_id") or ""),
        str(inner.get("process_name") or ""),
        str(inner.get("parent_process_name") or ""),
        str(inner.get("destination_ip") or ""),
        str(inner.get("destination_port") or ""),
        str(inner.get("query_name") or ""),
        _normalize_cmd_template(inner.get("command_line")),
    )


def compact_event_bursts(
    events: Sequence[Dict[str, Any]],
    *,
    min_group_size: int = 3,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Deterministically group >= min_group_size homogeneous events into evidence-preserving
    burst summaries while keeping singletons, outliers, and contradictory events unmerged.
    """
    if len(events) < min_group_size:
        return [compact_event_record(ev) for ev in events], {"burst_groups_count": 0, "events_in_bursts": 0}

    grouped_indices: Dict[Tuple[Any, ...], List[int]] = {}
    sigs: List[Optional[Tuple[Any, ...]]] = []
    for idx, ev in enumerate(events):
        sig = _event_burst_signature(ev)
        sigs.append(sig)
        if sig is not None:
            grouped_indices.setdefault(sig, []).append(idx)

    emitted_sigs: set[Tuple[Any, ...]] = set()
    out_records: List[Dict[str, Any]] = []
    burst_groups = 0
    events_in_bursts = 0

    for idx, ev in enumerate(events):
        sig = sigs[idx]
        if sig is None or len(grouped_indices.get(sig, [])) < min_group_size:
            out_records.append(compact_event_record(ev))
            continue
        if sig in emitted_sigs:
            continue
        emitted_sigs.add(sig)
        idxs = grouped_indices[sig]
        group = [events[i] for i in idxs]
        burst_groups += 1
        events_in_bursts += len(group)

        first_comp = compact_event_record(group[0])
        ev_ids = [str(e.get("detection_event_id") or "") for e in group if e.get("detection_event_id")]
        timestamps = sorted(str(e.get("timestamp") or "") for e in group if e.get("timestamp"))
        confs = [float(e["confidence"]) for e in group if isinstance(e.get("confidence"), (int, float))]
        cmds: List[str] = []
        for e in group:
            inner = e.get("evidence") if isinstance(e.get("evidence"), dict) else {}
            cl = inner.get("command_line")
            if isinstance(cl, str) and cl not in cmds and len(cmds) < 2:
                cmds.append(str(sanitize_telemetry_value(cl, max_str_len=240)))

        summary_rec: Dict[str, Any] = {
            "record_type": "event_burst_summary",
            "representative_event_id": ev_ids[0] if ev_ids else None,
            "detection_event_ids": ev_ids,
            "event_count": len(group),
            "earliest_timestamp": timestamps[0] if timestamps else None,
            "latest_timestamp": timestamps[-1] if timestamps else None,
            "event_type": first_comp.get("event_type"),
            "detection_type": first_comp.get("detection_type"),
            "severity": first_comp.get("severity"),
            "confidence_min": min(confs) if confs else None,
            "confidence_max": max(confs) if confs else None,
        }
        for k in ("agent_id", "hostname", "source_ip", "username"):
            if first_comp.get(k):
                summary_rec[k] = first_comp[k]
        if first_comp.get("evidence"):
            ev_inner = dict(first_comp["evidence"])
            if cmds:
                ev_inner["sample_command_lines"] = cmds
                ev_inner.pop("command_line", None)
            summary_rec["evidence"] = ev_inner
        out_records.append(summary_rec)

    return out_records, {"burst_groups_count": burst_groups, "events_in_bursts": events_in_bursts}


def compact_assessment_snapshot(snap: Dict[str, Any]) -> Dict[str, Any]:
    """Preserve authoritative Trust/Risk scores and versions while omitting bulky raw arrays."""
    if not isinstance(snap, dict):
        return {}
    return {
        "assessment_id": snap.get("assessment_id"),
        "incident_id": snap.get("incident_id"),
        "trust_score": snap.get("trust_score"),
        "risk_score": snap.get("risk_score"),
        "status": snap.get("status"),
        "formula_version": snap.get("formula_version"),
        "config_version": snap.get("config_version"),
        "created_at": snap.get("created_at"),
    }


def compute_user_token_budget(
    *,
    num_ctx: int,
    max_tokens: int,
    system_prompt: str,
    schema_obj: Optional[Dict[str, Any]],
    max_prompt_chars: int,
) -> Tuple[int, int, Dict[str, int]]:
    """Return (available_user_tokens, available_user_chars, breakdown_dict)."""
    sys_tok = estimate_tokens(system_prompt)
    schema_tok = estimate_tokens(json.dumps(schema_obj, separators=(",", ":"))) if schema_obj else 0
    avail_tokens = max(256, int(num_ctx) - int(max_tokens) - sys_tok - schema_tok - CHAT_TEMPLATE_OVERHEAD_TOKENS)
    avail_chars = max(1024, int(max_prompt_chars) - len(system_prompt) - 128)
    return avail_tokens, avail_chars, {
        "num_ctx": int(num_ctx),
        "output_reserve_tokens": int(max_tokens),
        "chat_template_overhead_tokens": CHAT_TEMPLATE_OVERHEAD_TOKENS,
        "system_tokens_est": sys_tok,
        "schema_tokens_est": schema_tok,
        "available_user_tokens_est": avail_tokens,
    }


def _record_event_ids(rec: Dict[str, Any]) -> List[str]:
    if rec.get("record_type") == "event_burst_summary":
        return [str(eid) for eid in (rec.get("detection_event_ids") or []) if eid]
    eid = rec.get("detection_event_id")
    return [str(eid)] if eid else []


def _pack_events_within_budget(
    base_payload: Dict[str, Any],
    candidate_events: Sequence[Dict[str, Any]],
    *,
    avail_tokens: int,
    avail_chars: int,
    event_key: str = "evidence",
    already_compacted: bool = False,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Deterministically pack compacted events into base_payload without exceeding token/char budgets."""
    included_events: List[Dict[str, Any]] = []
    included_ids: List[str] = []
    omitted_ids: List[str] = []

    all_candidate_ids: List[str] = []
    for ev in candidate_events:
        all_candidate_ids.extend(_record_event_ids(ev))

    base_copy = dict(base_payload)
    base_copy["_data_boundary"] = "UNTRUSTED_TELEMETRY_PASSIVE_DATA_ONLY"
    base_copy[event_key] = []
    base_copy["context_coverage"] = {
        "complete": False,
        "included_count": len(all_candidate_ids),
        "omitted_count": len(all_candidate_ids),
        "omitted_evidence_ids": all_candidate_ids[:25],
    }
    overhead_chars = len(json.dumps(base_copy, separators=(",", ":")))
    running_chars = overhead_chars

    for ev in candidate_events:
        comp = ev if already_compacted else compact_event_record(ev)
        ev_ids = _record_event_ids(comp)
        ev_json = json.dumps(comp, separators=(",", ":"))
        projected_chars = running_chars + len(ev_json) + 2
        if included_events and (
            projected_chars > avail_chars or estimate_tokens("x" * projected_chars) > avail_tokens
        ):
            omitted_ids.extend(ev_ids)
            continue
        included_events.append(comp)
        included_ids.extend(ev_ids)
        running_chars += len(ev_json) + 1

    final_payload = dict(base_payload)
    final_payload["_data_boundary"] = "UNTRUSTED_TELEMETRY_PASSIVE_DATA_ONLY"
    final_payload[event_key] = included_events
    final_payload["context_coverage"] = {
        "complete": len(omitted_ids) == 0,
        "included_count": len(included_ids),
        "omitted_count": len(omitted_ids),
        "omitted_evidence_ids": omitted_ids[:25],
    }
    # Final safety trim if omitted_evidence_ids expansion pushed slightly past budget
    while len(included_events) > 1:
        encoded = json.dumps(final_payload, separators=(",", ":"))
        if len(encoded) <= avail_chars and estimate_tokens(encoded) <= avail_tokens:
            break
        popped = included_events.pop()
        popped_ids = _record_event_ids(popped)
        if popped_ids:
            for _ in popped_ids:
                if included_ids:
                    included_ids.pop()
            omitted_ids = popped_ids + omitted_ids
        final_payload["context_coverage"] = {
            "complete": False,
            "included_count": len(included_ids),
            "omitted_count": len(omitted_ids),
            "omitted_evidence_ids": omitted_ids[:25],
        }
    return final_payload, included_ids, omitted_ids


def build_budgeted_analysis_payload(
    *,
    incident_id: str,
    assessment_id: str,
    incident_summary: Dict[str, Any],
    evidence: Sequence[Dict[str, Any]],
    authoritative_mitre_context: Sequence[Dict[str, Any]],
    assessment_snapshot: Dict[str, Any],
    avail_tokens: int,
    avail_chars: int,
) -> Tuple[str, Dict[str, Any]]:
    base = {
        "incident_id": incident_id,
        "assessment_id": assessment_id,
        "incident_summary": sanitize_telemetry_value(incident_summary, max_str_len=256),
        "authoritative_mitre_context": list(authoritative_mitre_context),
        "assessment_snapshot": compact_assessment_snapshot(assessment_snapshot),
    }
    compacted_events, burst_meta = compact_event_bursts(evidence)
    payload, inc_ids, omit_ids = _pack_events_within_budget(
        base, compacted_events, avail_tokens=avail_tokens, avail_chars=avail_chars, already_compacted=True
    )
    omit_set = set(omit_ids)
    contradictory_omitted = any(
        str(ev.get("detection_event_id") or "") in omit_set and is_potentially_contradictory_event(ev)
        for ev in evidence
    )
    payload_str = json.dumps(payload, separators=(",", ":"))
    return payload_str, {
        "included_evidence_ids": inc_ids,
        "omitted_evidence_ids": omit_ids,
        "context_coverage_complete": len(omit_ids) == 0,
        "contradictory_evidence_omitted": contradictory_omitted,
        "burst_compaction": burst_meta,
        "estimated_user_tokens": estimate_tokens(payload_str),
        "user_chars": len(payload_str),
    }


def build_budgeted_verification_payload(
    *,
    incident_id: str,
    assessment_id: str,
    claim_dict: Dict[str, Any],
    evidence: Sequence[Dict[str, Any]],
    authoritative_mitre_context: Sequence[Dict[str, Any]],
    assessment_snapshot: Dict[str, Any],
    avail_tokens: int,
    avail_chars: int,
) -> Tuple[str, Dict[str, Any]]:
    """
    Prioritize (1) claim supporting_evidence, (2) potentially contradictory events,
    then (3) remaining incident context within budget.
    """
    claim_ev_ids = set(claim_dict.get("supporting_evidence") or [])
    p1: List[Dict[str, Any]] = []
    p2: List[Dict[str, Any]] = []
    p3: List[Dict[str, Any]] = []
    for ev in evidence:
        eid = str(ev.get("detection_event_id") or "")
        if eid in claim_ev_ids:
            p1.append(ev)
        elif is_potentially_contradictory_event(ev):
            p2.append(ev)
        else:
            p3.append(ev)

    p3_compacted, burst_meta = compact_event_bursts(p3)
    ordered = [compact_event_record(e) for e in p1] + [compact_event_record(e) for e in p2] + p3_compacted
    base = {
        "incident_id": incident_id,
        "assessment_id": assessment_id,
        "claim": sanitize_telemetry_value(claim_dict, max_str_len=512),
        "authoritative_mitre_context": list(authoritative_mitre_context),
        "assessment_snapshot": compact_assessment_snapshot(assessment_snapshot),
    }
    payload, inc_ids, omit_ids = _pack_events_within_budget(
        base, ordered, avail_tokens=avail_tokens, avail_chars=avail_chars, already_compacted=True
    )
    omit_set = set(omit_ids)
    supporting_omitted = bool(claim_ev_ids & omit_set)
    contradictory_omitted = any(
        str(ev.get("detection_event_id") or "") in omit_set and is_potentially_contradictory_event(ev)
        for ev in evidence
    )
    payload_str = json.dumps(payload, separators=(",", ":"))
    return payload_str, {
        "included_evidence_ids": inc_ids,
        "omitted_evidence_ids": omit_ids,
        "context_coverage_complete": len(omit_ids) == 0,
        "supporting_evidence_omitted": supporting_omitted,
        "contradictory_evidence_omitted": contradictory_omitted,
        "burst_compaction": burst_meta,
        "estimated_user_tokens": estimate_tokens(payload_str),
        "user_chars": len(payload_str),
    }


def build_budgeted_synthesis_payload(
    *,
    analysis_id: str,
    incident_id: str,
    assessment_id: str,
    incident_context: Dict[str, Any],
    evidence: Sequence[Dict[str, Any]],
    candidate_claims: Sequence[Dict[str, Any]],
    rejected_claims: Sequence[Dict[str, Any]],
    verification_results: Sequence[Dict[str, Any]],
    authoritative_mitre_context: Sequence[Dict[str, Any]],
    assessment_snapshot: Dict[str, Any],
    avail_tokens: int,
    avail_chars: int,
) -> Tuple[str, Dict[str, Any]]:
    """Prioritize claim-referenced and contradictory events for compact SynthesisInput."""
    referenced_ids = set()
    for c in candidate_claims:
        referenced_ids.update(c.get("supporting_evidence") or [])
    p1: List[Dict[str, Any]] = []
    p2: List[Dict[str, Any]] = []
    p3: List[Dict[str, Any]] = []
    for ev in evidence:
        eid = str(ev.get("detection_event_id") or "")
        if eid in referenced_ids:
            p1.append(ev)
        elif is_potentially_contradictory_event(ev):
            p2.append(ev)
        else:
            p3.append(ev)

    p3_compacted, burst_meta = compact_event_bursts(p3)
    ordered = [compact_event_record(e) for e in p1] + [compact_event_record(e) for e in p2] + p3_compacted
    base = {
        "analysis_id": analysis_id,
        "incident_id": incident_id,
        "assessment_id": assessment_id,
        "incident_context": sanitize_telemetry_value(incident_context, max_str_len=256),
        "candidate_claims": [sanitize_telemetry_value(c, max_str_len=160) for c in candidate_claims],
        "rejected_claims": [sanitize_telemetry_value(c, max_str_len=160) for c in rejected_claims],
        "verification_results": [sanitize_telemetry_value(v, max_str_len=160) for v in verification_results],
        "authoritative_mitre_context": list(authoritative_mitre_context),
        "assessment_snapshot": compact_assessment_snapshot(assessment_snapshot),
    }
    payload, inc_ids, omit_ids = _pack_events_within_budget(
        base, ordered, avail_tokens=avail_tokens, avail_chars=avail_chars, already_compacted=True
    )
    omit_set = set(omit_ids)
    contradictory_omitted = any(
        str(ev.get("detection_event_id") or "") in omit_set and is_potentially_contradictory_event(ev)
        for ev in evidence
    )
    payload_str = json.dumps(payload, separators=(",", ":"))
    return payload_str, {
        "included_evidence_ids": inc_ids,
        "omitted_evidence_ids": omit_ids,
        "context_coverage_complete": len(omit_ids) == 0,
        "contradictory_evidence_omitted": contradictory_omitted,
        "burst_compaction": burst_meta,
        "estimated_user_tokens": estimate_tokens(payload_str),
        "user_chars": len(payload_str),
    }


def wrap_untrusted_telemetry(payload_json: str) -> str:
    """Return JSON-valid passive-data telemetry payload (preserving `_data_boundary` marker)."""
    return payload_json
