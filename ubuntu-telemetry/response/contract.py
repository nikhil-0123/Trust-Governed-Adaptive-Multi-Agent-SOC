"""
Ubuntu/Linux endpoint governed command contract (`w4_command_v1`, `w4_rollback_v1`,
`w4_verification_v1`) enforcing TGAM-RCC-v1 envelope digest parity, expiration,
identity binding, target validation, and simulation safety (W12).
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from canonical import canonicalize_tgam_rcc_v1

COMMAND_CONTRACT_VERSION = "w4_command_v1"
ROLLBACK_CONTRACT_VERSION = "w4_rollback_v1"
VERIFICATION_SCHEMA_VERSION = "w4_verification_v1"
W4_ENDPOINT_CAPABILITY = "COMMAND_CONTRACT_W4_V1"
READ_ONLY_DIAGNOSTIC_COMMANDS = frozenset({"PING", "GET_HEALTH", "GET_STATUS"})
SUPPORTED_LINUX_RESPONSE_ACTIONS = frozenset(
    {
        "BLOCK_SOURCE",
        "BLOCK_SOURCE_IP",
        "UNBLOCK_SOURCE",
        "KILL_PROCESS",
        "ISOLATE_HOST",
        "RESTORE_HOST",
        "DISABLE_ACCOUNT",
        "ENABLE_ACCOUNT",
    }
)


def compute_payload_hash(payload: Any) -> str:
    return hashlib.sha256(canonicalize_tgam_rcc_v1(payload)).hexdigest()


def parse_utc_iso(raw_ts: Any) -> Optional[datetime]:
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


def is_deadline_elapsed(deadline_iso: Any, now_dt: Optional[datetime] = None) -> bool:
    dl = parse_utc_iso(deadline_iso)
    if dl is None:
        return True
    ref = now_dt or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(timezone.utc) >= dl


def extract_target_key(action_type: str, params: Dict[str, Any], agent_id: str) -> str:
    atype = str(action_type or "").strip().upper()
    if atype in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP", "UNBLOCK_SOURCE"):
        return f"ip:{str(params.get('ip') or params.get('target_ip') or '').strip()}"
    if atype == "KILL_PROCESS":
        pid = str(params.get("process_id") or params.get("target_pid") or params.get("pid") or "").strip()
        pname = str(params.get("process_name") or params.get("target_process_name") or "").strip().lower()
        return f"pid:{pid}|proc:{pname}"
    if atype in ("DISABLE_ACCOUNT", "ENABLE_ACCOUNT"):
        acct = str(params.get("target_account_id") or params.get("username") or params.get("target_user") or "").strip().lower()
        return f"acct:{acct}"
    if atype in ("ISOLATE_HOST", "RESTORE_HOST"):
        return f"host:{str(agent_id).strip()}"
    return f"agent:{str(agent_id).strip()}"


def compute_command_envelope_digest(envelope: Dict[str, Any]) -> str:
    clean = {k: v for k, v in envelope.items() if k != "envelope_digest"}
    return compute_payload_hash({"schema": "governed_command_envelope_v1", "envelope": clean})


def compute_rollback_envelope_digest(envelope: Dict[str, Any]) -> str:
    clean = {k: v for k, v in envelope.items() if k != "envelope_digest"}
    return compute_payload_hash({"schema": "governed_rollback_envelope_v1", "envelope": clean})


def validate_governed_command_envelope(
    cmd: Dict[str, Any],
    *,
    local_agent_id: str,
    local_execution_mode: str,
    now_dt: Optional[datetime] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Validates a governed `w4_command_v1` or `w4_rollback_v1` envelope on Ubuntu/Linux endpoints:
    - Contract version check
    - Agent identity binding
    - Action allowlist
    - Expiration deadline check
    - Canonical TGAM-RCC-v1 `envelope_digest` verification
    - Simulation/real containment boundary
    """
    if not isinstance(cmd, dict):
        return None, "Command payload must be a JSON object"

    cmd_type = str(cmd.get("command_type") or "").strip().upper()
    if cmd_type not in SUPPORTED_LINUX_RESPONSE_ACTIONS:
        return None, f"Unsupported Linux response action: {cmd_type!r}"

    envelope = cmd.get("envelope")
    if not isinstance(envelope, dict):
        return None, "Missing governed command envelope"

    version = envelope.get("contract_version")
    if version == COMMAND_CONTRACT_VERSION:
        expected_digest = compute_command_envelope_digest(envelope)
    elif version == ROLLBACK_CONTRACT_VERSION:
        expected_digest = compute_rollback_envelope_digest(envelope)
    else:
        return None, f"Unsupported contract_version: {version!r}"

    supplied_digest = str(envelope.get("envelope_digest") or "").strip().lower()
    if not supplied_digest or supplied_digest != expected_digest:
        return None, "Envelope digest verification failed"

    target_agent = str(envelope.get("agent_id") or "").strip()
    if target_agent != str(local_agent_id).strip():
        return None, f"Agent identity mismatch: expected {local_agent_id!r}, got {target_agent!r}"

    deadline = envelope.get("expires_at") or envelope.get("expiration")
    if deadline is not None and is_deadline_elapsed(deadline, now_dt=now_dt):
        return None, "Command envelope has expired"

    mode = str(local_execution_mode or "DEMONSTRATION").strip().upper()
    sim_only = bool(envelope.get("simulation_only", True)) or (mode != "PRODUCTION")
    return {
        "contract_version": version,
        "command_type": cmd_type,
        "agent_id": target_agent,
        "envelope_digest": supplied_digest,
        "simulation_only": sim_only,
    }, None


def build_verification_record(
    *,
    command_id: str,
    action_type: str,
    status: str,
    simulated: bool,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Builds a structured `w4_verification_v1` post-action or post-rollback verification object."""
    return {
        "schema_version": VERIFICATION_SCHEMA_VERSION,
        "command_id": str(command_id),
        "action_type": str(action_type).upper(),
        "status": "SIMULATED" if simulated else str(status).upper(),
        "synthetic_observation": bool(simulated),
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "details": dict(details or {}),
    }
