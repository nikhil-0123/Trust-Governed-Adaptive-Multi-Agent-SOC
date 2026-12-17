import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.canonical import compute_payload_hash
from app.governance_binding import (
    compute_action_fingerprint,
    compute_incident_evidence_revision,
    compute_policy_fingerprint,
    parse_utc_iso,
)

COMMAND_CONTRACT_VERSION = "w4_command_v1"
ROLLBACK_CONTRACT_VERSION = "w4_rollback_v1"
VERIFICATION_SCHEMA_VERSION = "w4_verification_v1"
W4_ENDPOINT_CAPABILITY = "COMMAND_CONTRACT_W4_V1"
READ_ONLY_DIAGNOSTIC_COMMANDS = frozenset({"PING", "GET_HEALTH", "GET_STATUS"})
VALID_EXECUTION_MODES = frozenset({"PRODUCTION", "DEMONSTRATION", "SIMULATION", "TEST", "EVALUATION"})
VALID_VERIFICATION_STATUSES = frozenset({"PASSED", "FAILED", "PARTIAL", "UNAVAILABLE", "SIMULATED", "SKIPPED"})

ROLLBACK_ACTION_MAP: Dict[str, str] = {
    "BLOCK_SOURCE": "UNBLOCK_SOURCE",
    "BLOCK_SOURCE_IP": "UNBLOCK_SOURCE",
    "ISOLATE_HOST": "RESTORE_HOST",
    "DISABLE_ACCOUNT": "ENABLE_ACCOUNT",
}
IRREVERSIBLE_RESPONSE_ACTIONS = frozenset({"KILL_PROCESS"})

NON_TERMINAL_COMMAND_STATUSES = frozenset({"PENDING", "SENT", "ACKED", "EXECUTING"})
TERMINAL_COMMAND_STATUSES = frozenset(
    {
        "EXECUTED",
        "SIMULATED",
        "FAILED",
        "REJECTED",
        "EXPIRED",
        "REVOKED",
        "CANCELLED",
        "OUTCOME_UNKNOWN",
        "VERIFICATION_FAILED",
        "PARTIAL_SUCCESS",
    }
)
RESULT_REPORTABLE_OUTCOMES = frozenset(
    {
        "EXECUTED",
        "SIMULATED",
        "FAILED",
        "REJECTED",
        "VERIFICATION_FAILED",
        "PARTIAL_SUCCESS",
        "OUTCOME_UNKNOWN",
    }
)

ALLOWED_COMMAND_TRANSITIONS: Dict[str, frozenset] = {
    "PENDING": frozenset({"SENT", "EXPIRED", "REVOKED", "CANCELLED"}),
    "SENT": frozenset(
        {
            "ACKED",
            "EXECUTED",
            "SIMULATED",
            "FAILED",
            "REJECTED",
            "EXPIRED",
            "REVOKED",
            "CANCELLED",
            "OUTCOME_UNKNOWN",
        }
    ),
    "ACKED": frozenset(
        {
            "EXECUTING",
            "FAILED",
            "REJECTED",
            "EXPIRED",
            "REVOKED",
            "CANCELLED",
            "OUTCOME_UNKNOWN",
        }
    ),
    "EXECUTING": frozenset(
        {
            "EXECUTED",
            "SIMULATED",
            "FAILED",
            "REJECTED",
            "VERIFICATION_FAILED",
            "PARTIAL_SUCCESS",
            "OUTCOME_UNKNOWN",
        }
    ),
}

DEFAULT_COMMAND_TTL_SECONDS = 900
DEFAULT_DELIVERY_LEASE_SECONDS = 60
DEFAULT_EXECUTION_LEASE_SECONDS = 30


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


def resolve_server_execution_mode() -> str:
    """
    Resolve and validate the server's execution mode.
    Defaults to TEST when unset; fails closed on invalid or conflicting env values.
    """
    primary = os.getenv("EXECUTION_MODE")
    alias = os.getenv("SOC_EXECUTION_MODE")
    if primary is not None and primary.strip() and alias is not None and alias.strip():
        if primary.strip().upper() != alias.strip().upper():
            raise ValueError("Conflicting EXECUTION_MODE and SOC_EXECUTION_MODE values")
    raw = (primary if primary and primary.strip() else alias) or "TEST"
    mode = raw.strip().upper()
    if mode not in VALID_EXECUTION_MODES:
        raise ValueError(f"Unsupported execution mode '{mode}'")
    return mode


def is_real_containment_enabled() -> bool:
    """
    Real endpoint containment remains disabled in W4-A unless explicitly enabled
    AND running in PRODUCTION mode.
    """
    raw_flag = (os.getenv("SOC_REAL_CONTAINMENT_ENABLED") or "false").strip().lower()
    if raw_flag not in ("true", "1", "yes"):
        return False
    return resolve_server_execution_mode() == "PRODUCTION"


def get_allowed_real_actions() -> frozenset:
    """
    Default-deny action-specific real execution allowlist.
    Even when SOC_REAL_CONTAINMENT_ENABLED=true in PRODUCTION, only actions
    explicitly listed in SOC_REAL_EXECUTION_ALLOWED_ACTIONS may execute non-simulated.
    """
    raw = os.getenv("SOC_REAL_EXECUTION_ALLOWED_ACTIONS") or ""
    return frozenset(item.strip().upper() for item in raw.split(",") if item.strip())


def is_real_action_allowed(action_type: str) -> bool:
    if not is_real_containment_enabled():
        return False
    norm = str(action_type or "").strip().upper()
    return norm in get_allowed_real_actions()


def _parse_positive_int_env(name: str, default: int, minimum: int = 1, maximum: int = 86400) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: '{raw}'") from exc
    if val < minimum or val > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {val}")
    return val


def get_command_ttl_seconds() -> int:
    return _parse_positive_int_env("SOC_COMMAND_TTL_SECONDS", DEFAULT_COMMAND_TTL_SECONDS, minimum=1, maximum=86400)


def get_delivery_lease_seconds() -> int:
    return _parse_positive_int_env("SOC_COMMAND_DELIVERY_LEASE_SECONDS", DEFAULT_DELIVERY_LEASE_SECONDS, minimum=1, maximum=3600)


def get_execution_lease_seconds() -> int:
    return _parse_positive_int_env("SOC_COMMAND_EXECUTION_LEASE_SECONDS", DEFAULT_EXECUTION_LEASE_SECONDS, minimum=1, maximum=600)


def build_governed_command_envelope(
    *,
    command_id: str,
    incident_id: str,
    decision_id: str,
    assessment_id: str,
    analysis_id: str,
    recommendation_id: str,
    agent_id: str,
    channel_epochs: List[int],
    action_type: str,
    canonical_params: Dict[str, Any],
    target_key: str,
    action_fingerprint: str,
    evidence_revision: str,
    policy_fingerprint: str,
    created_at: str,
    expires_at: str,
    execution_mode: str,
    simulation_only: bool,
    contract_version: str = COMMAND_CONTRACT_VERSION,
) -> Dict[str, Any]:
    """Build the versioned governed command envelope with all immutable W4-A fields."""
    norm_mode = str(execution_mode or "").strip().upper()
    if norm_mode not in VALID_EXECUTION_MODES:
        raise ValueError(f"Invalid execution_mode '{execution_mode}'")
    sim_only = bool(simulation_only) or (norm_mode != "PRODUCTION")
    clean_epochs = sorted({int(e) for e in (channel_epochs or []) if isinstance(e, int) and not isinstance(e, bool) and e >= 1})

    envelope = {
        "contract_version": contract_version,
        "command_id": str(command_id),
        "incident_id": str(incident_id),
        "decision_id": str(decision_id),
        "assessment_id": str(assessment_id),
        "analysis_id": str(analysis_id),
        "recommendation_id": str(recommendation_id),
        "agent_id": str(agent_id),
        "channel_epochs": clean_epochs,
        "action_type": str(action_type).strip().upper(),
        "canonical_params": canonical_params,
        "target_key": str(target_key),
        "action_fingerprint": str(action_fingerprint),
        "evidence_revision": str(evidence_revision),
        "policy_fingerprint": str(policy_fingerprint),
        "created_at": str(created_at),
        "expires_at": str(expires_at),
        "execution_mode": norm_mode,
        "simulation_only": sim_only,
    }
    return envelope


def compute_command_envelope_digest(envelope: Dict[str, Any]) -> str:
    """Compute canonical TGAM-RCC-v1 SHA-256 digest over the governed command envelope."""
    return compute_payload_hash({"schema": "governed_command_envelope_v1", "envelope": envelope})


def _extract_canonical_params(params: Dict[str, Any]) -> Dict[str, Any]:
    return {
        k: params[k]
        for k in sorted(params.keys())
        if k not in ("reason", "approved_by", "incident_id", "dispatched_at")
    }


def build_envelope_from_row(cmd_row: sqlite3.Row) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Reconstruct and verify the governed command envelope from a persisted endpoint_commands row."""
    required_strs = (
        "command_id",
        "incident_id",
        "decision_id",
        "assessment_id",
        "analysis_id",
        "recommendation_id",
        "agent_id",
        "command_type",
        "target_key",
        "action_fingerprint",
        "evidence_revision",
        "policy_fingerprint",
        "created_at",
        "expires_at",
        "execution_mode",
        "envelope_digest",
    )
    keys = set(cmd_row.keys())
    for col in required_strs:
        if col not in keys or not cmd_row[col] or not isinstance(cmd_row[col], str):
            return None, f"Missing or invalid command authorization field '{col}'"

    if cmd_row["contract_version"] != COMMAND_CONTRACT_VERSION:
        return None, f"Unsupported command contract version '{cmd_row['contract_version']}'"

    exec_mode = cmd_row["execution_mode"].strip().upper()
    if exec_mode not in VALID_EXECUTION_MODES:
        return None, f"Unsupported execution_mode '{cmd_row['execution_mode']}'"

    raw_sim = cmd_row["simulation_only"] if "simulation_only" in keys else None
    if raw_sim not in (0, 1):
        return None, f"Missing or invalid simulation_only flag '{raw_sim}'"
    sim_only = bool(raw_sim)
    if exec_mode != "PRODUCTION" and not sim_only:
        return None, f"Non-production execution_mode '{exec_mode}' cannot have simulation_only=False"

    try:
        params = json.loads(cmd_row["parameters"]) if cmd_row["parameters"] else {}
        if not isinstance(params, dict):
            return None, "Command parameters must be a JSON object"
    except Exception:
        return None, "Malformed command parameters JSON"

    try:
        epochs = json.loads(cmd_row["channel_epochs"]) if cmd_row["channel_epochs"] else []
        if not isinstance(epochs, list) or any(isinstance(e, bool) or not isinstance(e, int) or e < 1 for e in epochs):
            return None, "Malformed channel_epochs JSON"
    except Exception:
        return None, "Malformed channel_epochs JSON"

    canonical_params = _extract_canonical_params(params)
    expected_action_fp = compute_action_fingerprint(
        cmd_row["command_type"], cmd_row["agent_id"], cmd_row["target_key"], params
    )
    if expected_action_fp != cmd_row["action_fingerprint"]:
        return None, "Stored command parameters deviate from action_fingerprint"

    envelope = build_governed_command_envelope(
        command_id=cmd_row["command_id"],
        incident_id=cmd_row["incident_id"],
        decision_id=cmd_row["decision_id"],
        assessment_id=cmd_row["assessment_id"],
        analysis_id=cmd_row["analysis_id"],
        recommendation_id=cmd_row["recommendation_id"],
        agent_id=cmd_row["agent_id"],
        channel_epochs=epochs,
        action_type=cmd_row["command_type"],
        canonical_params=canonical_params,
        target_key=cmd_row["target_key"],
        action_fingerprint=cmd_row["action_fingerprint"],
        evidence_revision=cmd_row["evidence_revision"],
        policy_fingerprint=cmd_row["policy_fingerprint"],
        created_at=cmd_row["created_at"],
        expires_at=cmd_row["expires_at"],
        execution_mode=exec_mode,
        simulation_only=sim_only,
        contract_version=cmd_row["contract_version"],
    )
    actual_digest = compute_command_envelope_digest(envelope)
    if actual_digest != cmd_row["envelope_digest"]:
        return None, "Command envelope_digest integrity verification failed"
    envelope["envelope_digest"] = actual_digest
    return envelope, None


def is_command_expired(expires_at: Any, now_dt: Optional[datetime] = None) -> bool:
    """Return True when expires_at is missing/invalid or now >= expires_at."""
    exp_dt = parse_utc_iso(expires_at)
    if exp_dt is None:
        return True
    ref = now_dt or utc_now()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(timezone.utc) >= exp_dt


def record_command_audit(
    conn: sqlite3.Connection,
    command_id: str,
    agent_id: str,
    event_type: str,
    from_status: Optional[str],
    to_status: Optional[str],
    actor: str,
    reason: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    now_iso: Optional[str] = None,
) -> None:
    ts = now_iso or utc_now().isoformat()
    conn.execute(
        """
        INSERT INTO endpoint_command_audit (
            audit_id, command_id, agent_id, event_type, from_status, to_status, actor, reason, details, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid.uuid4()),
            command_id,
            agent_id,
            event_type,
            from_status,
            to_status,
            actor,
            reason,
            json.dumps(details, sort_keys=True) if details is not None else None,
            ts,
        ),
    )


def transition_command_status_cas(
    conn: sqlite3.Connection,
    command_id: str,
    agent_id: str,
    expected_from_statuses: Iterable[str],
    to_status: str,
    actor: str,
    event_type: str,
    reason: Optional[str] = None,
    extra_sets: Optional[Dict[str, Any]] = None,
    details: Optional[Dict[str, Any]] = None,
    now_iso: Optional[str] = None,
    allow_diagnostic_pending: bool = False,
) -> bool:
    """Atomically transition endpoint_commands.status via CAS and write an audit record."""
    allowed_from = [
        s
        for s in expected_from_statuses
        if to_status in ALLOWED_COMMAND_TRANSITIONS.get(s, frozenset())
        or (allow_diagnostic_pending and s == "PENDING" and to_status in RESULT_REPORTABLE_OUTCOMES)
    ]
    if not allowed_from:
        return False
    ts = now_iso or utc_now().isoformat()
    current_row = conn.execute(
        "SELECT status FROM endpoint_commands WHERE command_id = ? AND agent_id = ?",
        (command_id, agent_id),
    ).fetchone()
    if not current_row:
        return False
    from_status = current_row["status"] if isinstance(current_row, sqlite3.Row) else current_row[0]
    if from_status not in allowed_from:
        return False

    set_clauses = ["status = ?", "updated_at = ?"]
    params: List[Any] = [to_status, ts]
    if reason is not None:
        set_clauses.append("revocation_reason = ?")
        params.append(reason)
    if extra_sets:
        for col, val in extra_sets.items():
            set_clauses.append(f"{col} = ?")
            params.append(val)

    placeholders = ",".join("?" for _ in allowed_from)
    sql = f"UPDATE endpoint_commands SET {', '.join(set_clauses)} WHERE command_id = ? AND agent_id = ? AND status IN ({placeholders})"
    params.extend([command_id, agent_id, *allowed_from])
    cur = conn.execute(sql, params)
    if cur.rowcount == 0:
        return False

    record_command_audit(
        conn,
        command_id=command_id,
        agent_id=agent_id,
        event_type=event_type,
        from_status=from_status,
        to_status=to_status,
        actor=actor,
        reason=reason,
        details=details,
        now_iso=ts,
    )
    return True


def _get_incident_agent_epochs(conn: sqlite3.Connection, incident_id: str, agent_id: str) -> List[int]:
    rows = conn.execute(
        """
        SELECT DISTINCT e.channel_epoch
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ? AND e.agent_id = ? AND e.channel_epoch IS NOT NULL
        """,
        (incident_id, agent_id),
    ).fetchall()
    return sorted({int(r["channel_epoch"]) for r in rows if isinstance(r["channel_epoch"], int) and not isinstance(r["channel_epoch"], bool)})


def revalidate_governed_command(
    conn: sqlite3.Connection,
    cmd_row: sqlite3.Row,
    *,
    governance_worker: Any = None,
    now_dt: Optional[datetime] = None,
) -> Tuple[bool, Optional[str], Optional[str], Optional[Dict[str, Any]]]:
    """
    Revalidate all W4-A authorization invariants before offering or starting a governed command.
    Returns (is_valid, failure_status, failure_reason, envelope).
    """
    from app.response_bridge import check_incident_evidence_eligibility

    ref_dt = now_dt or utc_now()
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)

    # 1. Envelope integrity & execution-mode consistency
    envelope, env_err = build_envelope_from_row(cmd_row)
    if envelope is None:
        return False, "REVOKED", env_err or "Invalid command authorization envelope", None

    # 2. Execution deadline check
    if is_command_expired(envelope["expires_at"], now_dt=ref_dt):
        return False, "EXPIRED", "Command execution deadline has expired", None

    # 2b. Real-containment disablement, action-specific policy & active policy validity check
    if not envelope["simulation_only"] and not is_real_action_allowed(envelope["action_type"]):
        return False, "REVOKED", f"Real endpoint execution is not permitted for action '{envelope['action_type']}'", None

    if governance_worker is not None and not getattr(governance_worker, "is_valid", False):
        return False, "REVOKED", "Active governance policy is invalid or unavailable", None

    # 3. Endpoint eligibility check (not RETIRED or QUARANTINED)
    ep = conn.execute(
        "SELECT agent_id, eligibility_status FROM endpoints WHERE agent_id = ?",
        (envelope["agent_id"],),
    ).fetchone()
    if not ep:
        return False, "REVOKED", f"Endpoint '{envelope['agent_id']}' is not registered", None
    elig = str(ep["eligibility_status"] or "ACTIVE").strip().upper()
    if elig != "ACTIVE":
        return False, "REVOKED", f"Endpoint '{envelope['agent_id']}' eligibility is '{elig}'", None

    # 4. Incident & assessment/analysis pointer checks
    inc_id = envelope["incident_id"]
    inc = conn.execute(
        "SELECT incident_id, latest_assessment_id, latest_analysis_id FROM incidents WHERE incident_id = ?",
        (inc_id,),
    ).fetchone()
    if not inc:
        return False, "REVOKED", f"Incident '{inc_id}' not found", None
    if inc["latest_assessment_id"] != envelope["assessment_id"] or inc["latest_analysis_id"] != envelope["analysis_id"]:
        return False, "REVOKED", "Governance decision superseded by newer assessment or analysis", None

    # 5. Governance state & decision identity checks
    gs = conn.execute("SELECT * FROM governance_state WHERE incident_id = ?", (inc_id,)).fetchone()
    if not gs or gs["status"] != "DECIDED":
        return False, "REVOKED", "Incident governance state is not DECIDED", None
    if gs["decision_id"] != envelope["decision_id"]:
        return False, "REVOKED", "Governance decision superseded by newer decision", None
    if gs["approval_status"] not in ("APPROVED", "AUTO_APPROVED"):
        return False, "REVOKED", f"Governance approval_status is '{gs['approval_status']}', not active", None

    gd = conn.execute(
        "SELECT decision, input_snapshot, policy_version, config_version, policy_fingerprint, evidence_revision, authorized_actions_digest FROM governance_decisions WHERE decision_id = ?",
        (envelope["decision_id"],),
    ).fetchone()
    if not gd or str(gd["decision"]).upper() not in ("HUMAN_APPROVAL", "AUTO_APPROVE"):
        return False, "REVOKED", "Governance decision is missing or not an actionable approval", None

    # 6. Evidence revision & live channel/epoch eligibility
    current_ev_rev = compute_incident_evidence_revision(conn, inc_id)
    if current_ev_rev != envelope["evidence_revision"]:
        return False, "REVOKED", "Incident evidence revision changed since authorization", None

    ev_ok, ev_reason = check_incident_evidence_eligibility(conn, inc_id)
    if not ev_ok:
        return False, "REVOKED", f"Evidence/channel no longer eligible: {ev_reason}", None

    # 7. Effective policy fingerprint check (if active worker present)
    if (
        governance_worker is not None
        and getattr(governance_worker, "is_valid", False)
        and getattr(governance_worker, "engine", None) is not None
    ):
        active_fp = compute_policy_fingerprint(
            governance_worker.engine.config,
            getattr(governance_worker, "adaptive_trust_config", None),
        )
        if active_fp != envelope["policy_fingerprint"]:
            return False, "REVOKED", "Effective governance policy fingerprint drifted", None

    # 8. Immutable authorized action set membership & channel epoch match
    try:
        snap = json.loads(gd["input_snapshot"]) if gd["input_snapshot"] else {}
    except Exception:
        snap = {}
    bound_actions = snap.get("authorized_actions") if isinstance(snap, dict) else None
    if not isinstance(bound_actions, list):
        return False, "REVOKED", "Governance decision lacks immutable authorized_actions", None

    matched = [
        b
        for b in bound_actions
        if isinstance(b, dict)
        and b.get("action_fingerprint") == envelope["action_fingerprint"]
        and b.get("target_agent_id") == envelope["agent_id"]
    ]
    if not matched:
        return False, "REVOKED", "Command action_fingerprint is not in immutable authorized_actions", None

    current_epochs = _get_incident_agent_epochs(conn, inc_id, envelope["agent_id"])
    if current_epochs != envelope["channel_epochs"] or (matched[0].get("channel_epochs") or []) != envelope["channel_epochs"]:
        return False, "REVOKED", "Endpoint channel epochs changed since authorization", None

    return True, None, None, envelope


def sweep_expired_and_stale_commands(
    conn: sqlite3.Connection,
    now_dt: Optional[datetime] = None,
    actor: str = "LIFECYCLE_SWEEP",
) -> Dict[str, int]:
    """
    Transition expired PENDING/SENT/ACKED commands to EXPIRED and timed-out SENT/EXECUTING
    leases to OUTCOME_UNKNOWN without extending deadlines or repeating OS actions.
    """
    ref_dt = now_dt or utc_now()
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    now_iso = ref_dt.isoformat()

    counts = {"expired": 0, "outcome_unknown": 0}
    rows = conn.execute(
        """
        SELECT command_id, agent_id, status, expires_at, delivery_lease_expires_at, execution_lease_expires_at
        FROM endpoint_commands
        WHERE status IN ('PENDING', 'SENT', 'ACKED', 'EXECUTING')
        """
    ).fetchall()

    for r in rows:
        st = r["status"]
        cmd_id = r["command_id"]
        aid = r["agent_id"]
        if st in ("PENDING", "SENT", "ACKED") and r["expires_at"] and is_command_expired(r["expires_at"], now_dt=ref_dt):
            if transition_command_status_cas(
                conn,
                cmd_id,
                aid,
                (st,),
                "EXPIRED",
                actor=actor,
                event_type="COMMAND_EXPIRED",
                reason="Command execution deadline elapsed before execution start",
                now_iso=now_iso,
            ):
                counts["expired"] += 1
            continue

        if st == "SENT" and r["delivery_lease_expires_at"] and is_command_expired(r["delivery_lease_expires_at"], now_dt=ref_dt):
            if transition_command_status_cas(
                conn,
                cmd_id,
                aid,
                ("SENT",),
                "OUTCOME_UNKNOWN",
                actor=actor,
                event_type="DELIVERY_LEASE_EXPIRED_UNCERTAIN",
                reason="Delivery lease elapsed without receipt ACK; containment not auto-redelivered",
                now_iso=now_iso,
            ):
                counts["outcome_unknown"] += 1
            continue

        if st == "EXECUTING" and r["execution_lease_expires_at"] and is_command_expired(r["execution_lease_expires_at"], now_dt=ref_dt):
            if transition_command_status_cas(
                conn,
                cmd_id,
                aid,
                ("EXECUTING",),
                "OUTCOME_UNKNOWN",
                actor=actor,
                event_type="EXECUTION_LEASE_EXPIRED_UNCERTAIN",
                reason="Execution lease elapsed without terminal result",
                now_iso=now_iso,
            ):
                counts["outcome_unknown"] += 1

    return counts


def build_governed_rollback_envelope(
    *,
    command_id: str,
    parent_command_id: str,
    rollback_auth_id: str,
    incident_id: str,
    decision_id: str,
    agent_id: str,
    channel_epochs: List[int],
    action_type: str,
    canonical_params: Dict[str, Any],
    target_key: str,
    action_fingerprint: str,
    pre_action_state_digest: str,
    policy_fingerprint: str,
    created_at: str,
    expires_at: str,
    execution_mode: str,
    simulation_only: bool,
    contract_version: str = ROLLBACK_CONTRACT_VERSION,
) -> Dict[str, Any]:
    """Build versioned governed rollback envelope (w4_rollback_v1)."""
    norm_mode = str(execution_mode or "").strip().upper()
    if norm_mode not in VALID_EXECUTION_MODES:
        raise ValueError(f"Invalid execution_mode '{execution_mode}'")
    sim_only = bool(simulation_only) or (norm_mode != "PRODUCTION")
    clean_epochs = sorted({int(e) for e in (channel_epochs or []) if isinstance(e, int) and not isinstance(e, bool) and e >= 1})
    return {
        "contract_version": contract_version,
        "command_id": str(command_id),
        "parent_command_id": str(parent_command_id),
        "rollback_auth_id": str(rollback_auth_id),
        "incident_id": str(incident_id),
        "decision_id": str(decision_id),
        "agent_id": str(agent_id),
        "channel_epochs": clean_epochs,
        "action_type": str(action_type).strip().upper(),
        "canonical_params": canonical_params,
        "target_key": str(target_key),
        "action_fingerprint": str(action_fingerprint),
        "pre_action_state_digest": str(pre_action_state_digest),
        "policy_fingerprint": str(policy_fingerprint),
        "created_at": str(created_at),
        "expires_at": str(expires_at),
        "execution_mode": norm_mode,
        "simulation_only": sim_only,
    }


def compute_rollback_envelope_digest(envelope: Dict[str, Any]) -> str:
    clean = {k: v for k, v in envelope.items() if k != "envelope_digest"}
    return compute_payload_hash({"schema": "governed_rollback_envelope_v1", "envelope": clean})


def build_rollback_envelope_from_row(cmd_row: sqlite3.Row) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    keys = set(cmd_row.keys())
    for col in (
        "command_id", "parent_command_id", "rollback_authorization_id", "incident_id",
        "decision_id", "agent_id", "command_type", "target_key", "action_fingerprint",
        "pre_action_state_digest", "policy_fingerprint", "created_at", "expires_at",
        "execution_mode", "envelope_digest",
    ):
        if col not in keys or not cmd_row[col] or not isinstance(cmd_row[col], str):
            return None, f"Missing or invalid rollback field '{col}'"
    if cmd_row["contract_version"] != ROLLBACK_CONTRACT_VERSION:
        return None, f"Unsupported rollback contract version '{cmd_row['contract_version']}'"
    exec_mode = cmd_row["execution_mode"].strip().upper()
    if exec_mode not in VALID_EXECUTION_MODES:
        return None, f"Unsupported execution_mode '{exec_mode}'"
    raw_sim = cmd_row["simulation_only"]
    if raw_sim not in (0, 1):
        return None, f"Invalid simulation_only '{raw_sim}'"
    sim_only = bool(raw_sim)
    if exec_mode != "PRODUCTION" and not sim_only:
        return None, f"Non-production execution_mode '{exec_mode}' cannot have simulation_only=False"
    try:
        params = json.loads(cmd_row["parameters"]) if cmd_row["parameters"] else {}
        epochs = json.loads(cmd_row["channel_epochs"]) if cmd_row["channel_epochs"] else []
    except Exception:
        return None, "Malformed rollback parameters or channel_epochs JSON"
    if not isinstance(params, dict) or not isinstance(epochs, list):
        return None, "Rollback parameters must be dict and channel_epochs must be list"
    expected_fp = compute_action_fingerprint(cmd_row["command_type"], cmd_row["agent_id"], cmd_row["target_key"], params)
    if expected_fp != cmd_row["action_fingerprint"]:
        return None, "Rollback parameters deviate from action_fingerprint"
    envelope = build_governed_rollback_envelope(
        command_id=cmd_row["command_id"],
        parent_command_id=cmd_row["parent_command_id"],
        rollback_auth_id=cmd_row["rollback_authorization_id"],
        incident_id=cmd_row["incident_id"],
        decision_id=cmd_row["decision_id"],
        agent_id=cmd_row["agent_id"],
        channel_epochs=epochs,
        action_type=cmd_row["command_type"],
        canonical_params=_extract_canonical_params(params),
        target_key=cmd_row["target_key"],
        action_fingerprint=cmd_row["action_fingerprint"],
        pre_action_state_digest=cmd_row["pre_action_state_digest"],
        policy_fingerprint=cmd_row["policy_fingerprint"],
        created_at=cmd_row["created_at"],
        expires_at=cmd_row["expires_at"],
        execution_mode=exec_mode,
        simulation_only=sim_only,
    )
    digest = compute_rollback_envelope_digest(envelope)
    if digest != cmd_row["envelope_digest"]:
        return None, "Rollback envelope_digest verification failed"
    envelope["envelope_digest"] = digest
    return envelope, None


def revalidate_rollback_command(
    conn: sqlite3.Connection,
    cmd_row: sqlite3.Row,
    *,
    governance_worker: Any = None,
    now_dt: Optional[datetime] = None,
) -> Tuple[bool, Optional[str], Optional[str], Optional[Dict[str, Any]]]:
    """Revalidate governed rollback authorization before delivery or execution start."""
    ref_dt = now_dt or utc_now()
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    envelope, env_err = build_rollback_envelope_from_row(cmd_row)
    if envelope is None:
        return False, "REVOKED", env_err or "Invalid rollback envelope", None
    if is_command_expired(envelope["expires_at"], now_dt=ref_dt):
        return False, "EXPIRED", "Rollback command execution deadline has expired", None
    if not envelope["simulation_only"] and not is_real_action_allowed(envelope["action_type"]):
        return False, "REVOKED", f"Real endpoint recovery is not permitted for action '{envelope['action_type']}'", None
    if governance_worker is not None and not getattr(governance_worker, "is_valid", False):
        return False, "REVOKED", "Active governance policy is invalid or unavailable", None

    ep = conn.execute("SELECT agent_id, eligibility_status FROM endpoints WHERE agent_id = ?", (envelope["agent_id"],)).fetchone()
    if not ep or str(ep["eligibility_status"] or "ACTIVE").strip().upper() != "ACTIVE":
        return False, "REVOKED", f"Endpoint '{envelope['agent_id']}' is not ACTIVE", None

    rb_auth = conn.execute(
        "SELECT * FROM rollback_authorizations WHERE rollback_auth_id = ?",
        (envelope["rollback_auth_id"],),
    ).fetchone()
    if not rb_auth:
        return False, "REVOKED", "Rollback authorization record missing", None
    if rb_auth["status"] not in ("AUTHORIZED", "DISPATCHED"):
        return False, "REVOKED", f"Rollback authorization status is '{rb_auth['status']}'", None
    if is_command_expired(rb_auth["expires_at"], now_dt=ref_dt):
        return False, "EXPIRED", "Rollback authorization has expired", None
    if (
        rb_auth["parent_command_id"] != envelope["parent_command_id"]
        or rb_auth["agent_id"] != envelope["agent_id"]
        or rb_auth["recovery_action_fingerprint"] != envelope["action_fingerprint"]
        or rb_auth["pre_action_state_digest"] != envelope["pre_action_state_digest"]
    ):
        return False, "REVOKED", "Rollback authorization binding mismatch", None

    if (
        governance_worker is not None
        and getattr(governance_worker, "is_valid", False)
        and getattr(governance_worker, "engine", None) is not None
    ):
        active_fp = compute_policy_fingerprint(
            governance_worker.engine.config,
            getattr(governance_worker, "adaptive_trust_config", None),
        )
        if active_fp != envelope["policy_fingerprint"]:
            return False, "REVOKED", "Recovery policy fingerprint drifted", None

    return True, None, None, envelope


def validate_verification_payload(
    cmd_row: Dict[str, Any],
    outcome: str,
    verification: Optional[Dict[str, Any]],
    *,
    is_governed: bool,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate w4_verification_v1 post-action / post-rollback verification evidence.
    Returns (is_valid, verification_status, error_reason).
    Note: Endpoint-reported verification is an authenticated endpoint assertion, not
    independent proof of truthfulness if the endpoint itself is compromised.
    """
    if not is_governed:
        if verification is None:
            return True, None, None
    if verification is None:
        if is_governed and outcome == "EXECUTED":
            return False, None, "Real EXECUTED outcome requires w4_verification_v1 verification evidence"
        return True, None, None

    if not isinstance(verification, dict):
        return False, None, "Verification payload must be a JSON object"
    if verification.get("verification_schema_version") != VERIFICATION_SCHEMA_VERSION:
        return False, None, f"Unsupported verification_schema_version: {verification.get('verification_schema_version')!r}"

    if str(verification.get("command_id") or "") != str(cmd_row.get("command_id") or ""):
        return False, None, "Verification command_id does not match command"
    if str(verification.get("agent_id") or "") != str(cmd_row.get("agent_id") or ""):
        return False, None, "Verification agent_id does not match command"
    if cmd_row.get("action_fingerprint") and verification.get("action_fingerprint") != cmd_row["action_fingerprint"]:
        return False, None, "Verification action_fingerprint does not match command"
    if cmd_row.get("envelope_digest") and verification.get("envelope_digest") != cmd_row["envelope_digest"]:
        return False, None, "Verification envelope_digest does not match command"
    if cmd_row.get("parent_command_id") and verification.get("parent_command_id") != cmd_row["parent_command_id"]:
        return False, None, "Verification parent_command_id does not match command"

    v_status = str(verification.get("verification_status") or "").strip().upper()
    if v_status not in VALID_VERIFICATION_STATUSES:
        return False, None, f"Invalid verification_status: {v_status!r}"

    synth = verification.get("synthetic_observation")
    if not isinstance(synth, bool):
        return False, None, "Verification synthetic_observation must be a boolean"

    if cmd_row.get("simulation_only") == 1 and not synth:
        return False, None, "Simulation-only command cannot claim non-synthetic verification observation"

    if outcome == "EXECUTED":
        if v_status != "PASSED":
            return False, None, f"EXECUTED outcome requires verification_status='PASSED', got '{v_status}'"
        if synth:
            return False, None, "EXECUTED outcome cannot rely on synthetic verification observation"

    if "observed_post_action_state" in verification and "observed_resource_state_digest" in verification:
        expected_obs_digest = compute_payload_hash(verification["observed_post_action_state"])
        if verification["observed_resource_state_digest"] != expected_obs_digest:
            return False, None, "Verification observed_resource_state_digest mismatch"

    if "verification_digest" in verification:
        clean = {k: v for k, v in verification.items() if k != "verification_digest"}
        expected_v_digest = compute_payload_hash({"schema": VERIFICATION_SCHEMA_VERSION, "record": clean})
        if verification["verification_digest"] != expected_v_digest:
            return False, None, "Verification verification_digest mismatch"

    return True, v_status, None
