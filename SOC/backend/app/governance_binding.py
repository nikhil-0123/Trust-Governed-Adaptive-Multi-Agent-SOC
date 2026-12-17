import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.canonical import compute_payload_hash


def parse_utc_iso(raw_ts: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    s = raw_ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_approval_expired(expires_at: Any, now_dt: Optional[datetime] = None) -> bool:
    """Return True when an approval deadline is present and now >= expires_at."""
    exp_dt = parse_utc_iso(expires_at)
    if exp_dt is None:
        return False
    ref_dt = now_dt or datetime.now(timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    return ref_dt.astimezone(timezone.utc) >= exp_dt


def compute_policy_fingerprint(
    config: Dict[str, Any],
    adaptive_trust_config: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute a deterministic TGAM-RCC-v1 fingerprint over all effective governance policy sections."""
    effective: Dict[str, Any] = {
        "policy_version": config.get("policy_version"),
        "config_version": config.get("config_version"),
        "environment": config.get("environment"),
        "trust_policy": config.get("trust_policy"),
        "risk_policy": config.get("risk_policy"),
        "confidence_threshold": config.get("confidence_threshold"),
        "severity_policy": config.get("severity_policy"),
        "verification_policy": config.get("verification_policy"),
        "autonomous_action_allowlist": sorted(config.get("autonomous_action_allowlist") or []),
        "mitre_restrictions": config.get("mitre_restrictions"),
        "approval_timeout_seconds": config.get("approval_timeout_seconds"),
    }
    if isinstance(adaptive_trust_config, dict):
        effective["adaptive_trust_policy"] = {
            "config_version": adaptive_trust_config.get("config_version"),
            "formula_version": adaptive_trust_config.get("formula_version"),
            "governance_mode": adaptive_trust_config.get("governance_mode"),
            "demotion_min_reliability": adaptive_trust_config.get("demotion_min_reliability"),
        }
    return compute_payload_hash({"schema": "governance_policy_fingerprint_v1", "policy": effective})


def compute_incident_evidence_revision(conn, incident_id: str) -> str:
    """
    Compute a deterministic TGAM-RCC-v1 SHA-256 fingerprint binding both
    evidence membership and mutable/content attributes (classification,
    channel_epoch, quarantine_status, and event payload content hash).
    """
    try:
        rows = conn.execute(
            """
            SELECT ie.detection_event_id,
                   COALESCE(ie.classification, 'PRIMARY_DETECTION') AS classification,
                   e.channel_epoch,
                   COALESCE(e.quarantine_status, '') AS quarantine_status,
                   COALESCE(e.data, '') AS data
            FROM incident_evidence ie
            JOIN events e ON ie.detection_event_id = e.detection_event_id
            WHERE ie.incident_id = ?
            ORDER BY ie.detection_event_id ASC, classification ASC
            """,
            (incident_id,),
        ).fetchall()
    except Exception:
        rows = []

    evidence_entries: List[Dict[str, Any]] = []
    for r in rows:
        evidence_entries.append(
            {
                "detection_event_id": str(r["detection_event_id"]),
                "classification": str(r["classification"]),
                "channel_epoch": r["channel_epoch"] if r["channel_epoch"] is not None else None,
                "quarantine_status": str(r["quarantine_status"]),
                "content_sha256": compute_payload_hash({"raw_data": str(r["data"])}),
            }
        )

    try:
        tc_rows = conn.execute(
            """
            SELECT technique_id, COALESCE(mapping_method, '') AS mapping_method
            FROM threat_context
            WHERE incident_id = ?
            ORDER BY technique_id ASC, mapping_method ASC
            """,
            (incident_id,),
        ).fetchall()
    except Exception:
        tc_rows = []

    mitre_entries = [
        {
            "technique_id": str(tr["technique_id"]),
            "mapping_method": str(tr["mapping_method"]),
        }
        for tr in tc_rows
    ]

    return compute_payload_hash(
        {
            "schema": "incident_evidence_revision_v2",
            "incident_id": str(incident_id),
            "evidence": evidence_entries,
            "mitre_context": mitre_entries,
        }
    )


def extract_target_key(action_type: str, params: Dict[str, Any], agent_id: str) -> str:
    """Extract a canonical target key scoping an action lease to its exact target."""
    atype = str(action_type or "").strip().upper()
    if atype in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP"):
        return f"ip:{str(params.get('ip') or params.get('target_ip') or '').strip()}"
    if atype == "KILL_PROCESS":
        pid = str(params.get("process_id") or params.get("target_pid") or params.get("pid") or "").strip()
        pname = str(params.get("process_name") or params.get("target_process_name") or "").strip().lower()
        return f"pid:{pid}|proc:{pname}"
    if atype == "DISABLE_ACCOUNT":
        acct = str(params.get("target_account_id") or params.get("username") or params.get("target_user") or "").strip().lower()
        return f"acct:{acct}"
    if atype == "ISOLATE_HOST":
        return f"host:{str(agent_id).strip()}"
    return f"agent:{str(agent_id).strip()}"


def compute_action_fingerprint(
    action_type: str,
    agent_id: str,
    target_key: str,
    params: Dict[str, Any],
) -> str:
    """Compute a deterministic TGAM-RCC-v1 fingerprint for a governed action & target."""
    canonical_params = {
        k: params[k]
        for k in sorted(params.keys())
        if k not in ("reason", "approved_by", "incident_id", "dispatched_at")
    }
    return compute_payload_hash(
        {
            "schema": "governed_action_v1",
            "action_type": str(action_type).strip().upper(),
            "agent_id": str(agent_id).strip(),
            "target_key": str(target_key),
            "params": canonical_params,
        }
    )


def build_authorized_action_set(
    conn,
    incident_id: str,
    recommendations: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Resolve and bind the immutable authorized action set before approval/dispatch.
    Captures recommendation_id, action_type, target_agent_id, channel_epoch,
    target_key, canonical_params, and action_fingerprint.
    """
    from app.response_bridge import (
        SUPPORTED_RESPONSE_ACTIONS,
        _select_process_target,
        build_endpoint_command_params,
        get_incident_endpoint_targets,
    )

    targets = get_incident_endpoint_targets(conn, incident_id)
    target_agent_ids = targets["agent_ids"]

    epoch_rows = conn.execute(
        """
        SELECT DISTINCT e.agent_id, e.channel, e.channel_epoch
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()
    agent_epochs: Dict[str, List[int]] = {}
    for er in epoch_rows:
        aid = str(er["agent_id"] or "").strip()
        if aid and er["channel_epoch"] is not None:
            agent_epochs.setdefault(aid, [])
            if int(er["channel_epoch"]) not in agent_epochs[aid]:
                agent_epochs[aid].append(int(er["channel_epoch"]))
    for aid in agent_epochs:
        agent_epochs[aid].sort()

    bound_actions: List[Dict[str, Any]] = []
    for idx, rec in enumerate(recommendations or []):
        if not isinstance(rec, dict):
            continue
        cmd_type = str(rec.get("type") or "").strip().upper()
        if cmd_type not in SUPPORTED_RESPONSE_ACTIONS:
            continue
        rec_id = str(rec.get("recommendation_id") or f"rec-{idx + 1}")
        rec_custom = rec.get("target_params") if isinstance(rec.get("target_params"), dict) else None

        if cmd_type == "DISABLE_ACCOUNT":
            try:
                params = build_endpoint_command_params(cmd_type, targets, "binding", incident_id, rec_custom)
            except Exception:
                continue
            if params.get("status") == "ESCALATION_REQUIRED":
                continue
            target_agent = str(params.get("target_agent_id") or "").strip()
            if not target_agent:
                continue
            target_key = extract_target_key(cmd_type, params, target_agent)
            canonical_params = {
                k: params[k]
                for k in sorted(params.keys())
                if k not in ("reason", "approved_by", "incident_id", "dispatched_at")
            }
            bound_actions.append(
                {
                    "recommendation_id": rec_id,
                    "action_type": cmd_type,
                    "target_agent_id": target_agent,
                    "channel_epochs": agent_epochs.get(target_agent, []),
                    "target_key": target_key,
                    "canonical_params": canonical_params,
                    "action_fingerprint": compute_action_fingerprint(cmd_type, target_agent, target_key, params),
                }
            )
        else:
            process_scoped_agents = target_agent_ids
            if cmd_type == "KILL_PROCESS" and len(target_agent_ids) > 1 and not (
                rec_custom and (rec_custom.get("process_id") is not None or rec_custom.get("pid") is not None or rec_custom.get("process_name"))
            ):
                eligible_proc_agents = [
                    aid for aid in target_agent_ids
                    if any(_select_process_target(targets, target_agent_id=aid))
                ]
                if eligible_proc_agents:
                    process_scoped_agents = eligible_proc_agents

            for aid in process_scoped_agents:
                try:
                    params = build_endpoint_command_params(
                        cmd_type, targets, "binding", incident_id, rec_custom, target_agent_id=aid
                    )
                except Exception:
                    continue
                target_key = extract_target_key(cmd_type, params, aid)
                canonical_params = {
                    k: params[k]
                    for k in sorted(params.keys())
                    if k not in ("reason", "approved_by", "incident_id", "dispatched_at")
                }
                bound_actions.append(
                    {
                        "recommendation_id": rec_id,
                        "action_type": cmd_type,
                        "target_agent_id": aid,
                        "channel_epochs": agent_epochs.get(aid, []),
                        "target_key": target_key,
                        "canonical_params": canonical_params,
                        "action_fingerprint": compute_action_fingerprint(cmd_type, aid, target_key, params),
                    }
                )

    return bound_actions
