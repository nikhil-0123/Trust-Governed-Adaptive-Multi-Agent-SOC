import hashlib
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from canonical import canonicalize_tgam_rcc_v1

COMMAND_CONTRACT_VERSION = "w4_command_v1"
ROLLBACK_CONTRACT_VERSION = "w4_rollback_v1"
VERIFICATION_SCHEMA_VERSION = "w4_verification_v1"
W4_ENDPOINT_CAPABILITY = "COMMAND_CONTRACT_W4_V1"
READ_ONLY_DIAGNOSTIC_COMMANDS = frozenset({"PING", "GET_HEALTH", "GET_STATUS"})
VALID_EXECUTION_MODES = frozenset({"PRODUCTION", "DEMONSTRATION", "SIMULATION", "TEST", "EVALUATION"})
VALID_VERIFICATION_STATUSES = frozenset({"PASSED", "FAILED", "PARTIAL", "UNAVAILABLE", "SIMULATED", "SKIPPED"})


def compute_payload_hash(payload: Any) -> str:
    """Compute canonical TGAM-RCC-v1 SHA-256 hex digest matching SOC backend."""
    return hashlib.sha256(canonicalize_tgam_rcc_v1(payload)).hexdigest()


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


def is_deadline_elapsed(deadline_iso: Any, now_dt: Optional[datetime] = None) -> bool:
    """Return True when deadline is missing/invalid or now >= deadline."""
    dl = parse_utc_iso(deadline_iso)
    if dl is None:
        return True
    ref = now_dt or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(timezone.utc) >= dl


def extract_target_key(action_type: str, params: Dict[str, Any], agent_id: str) -> str:
    """Extract canonical target key matching SOC/backend/app/governance_binding.py."""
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


def extract_canonical_params(params: Dict[str, Any]) -> Dict[str, Any]:
    return {
        k: params[k]
        for k in sorted(params.keys())
        if k not in ("reason", "approved_by", "incident_id", "dispatched_at")
    }


def compute_action_fingerprint(
    action_type: str,
    agent_id: str,
    target_key: str,
    params: Dict[str, Any],
) -> str:
    """Compute canonical governed_action_v1 SHA-256 matching SOC backend."""
    canonical_params = extract_canonical_params(params)
    return compute_payload_hash(
        {
            "schema": "governed_action_v1",
            "action_type": str(action_type).strip().upper(),
            "agent_id": str(agent_id).strip(),
            "target_key": str(target_key),
            "params": canonical_params,
        }
    )


def compute_command_envelope_digest(envelope: Dict[str, Any]) -> str:
    """Compute canonical governed_command_envelope_v1 SHA-256 matching SOC backend."""
    clean = {k: v for k, v in envelope.items() if k != "envelope_digest"}
    return compute_payload_hash({"schema": "governed_command_envelope_v1", "envelope": clean})


def compute_rollback_envelope_digest(envelope: Dict[str, Any]) -> str:
    """Compute canonical governed_rollback_envelope_v1 SHA-256 matching SOC backend."""
    clean = {k: v for k, v in envelope.items() if k != "envelope_digest"}
    return compute_payload_hash({"schema": "governed_rollback_envelope_v1", "envelope": clean})


def validate_governed_rollback_envelope(
    cmd: Dict[str, Any],
    *,
    local_agent_id: str,
    local_execution_mode: str,
    now_dt: Optional[datetime] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate an incoming governed rollback payload & w4_rollback_v1 envelope."""
    if not isinstance(cmd, dict):
        return None, "Command payload must be a JSON object"
    envelope = cmd.get("envelope")
    if not isinstance(envelope, dict):
        return None, "Missing governed rollback envelope"
    if envelope.get("contract_version") != ROLLBACK_CONTRACT_VERSION:
        return None, f"Unsupported rollback contract version: {envelope.get('contract_version')!r}"
    for field in (
        "command_id", "parent_command_id", "rollback_auth_id", "incident_id", "decision_id",
        "agent_id", "action_type", "target_key", "action_fingerprint", "pre_action_state_digest",
        "policy_fingerprint", "created_at", "expires_at", "execution_mode", "envelope_digest",
    ):
        val = envelope.get(field)
        if not isinstance(val, str) or not val.strip():
            return None, f"Missing or invalid rollback envelope field '{field}'"
    if cmd.get("command_id") != envelope["command_id"]:
        return None, "Outer command_id does not match rollback envelope command_id"
    if envelope["agent_id"].strip() != str(local_agent_id).strip():
        return None, f"Rollback agent_id '{envelope['agent_id']}' does not match local agent '{local_agent_id}'"
    if not isinstance(cmd.get("delivery_lease_id"), str) or not cmd["delivery_lease_id"].strip():
        return None, "Missing delivery_lease_id"
    if is_deadline_elapsed(cmd.get("delivery_lease_expires_at"), now_dt=now_dt):
        return None, "Delivery lease missing or already expired"
    if is_deadline_elapsed(envelope["expires_at"], now_dt=now_dt):
        return None, "Rollback command execution deadline already expired"
    exec_mode = envelope["execution_mode"].strip().upper()
    if exec_mode not in VALID_EXECUTION_MODES:
        return None, f"Unsupported execution_mode '{exec_mode}'"
    sim_only = envelope.get("simulation_only")
    if not isinstance(sim_only, bool):
        return None, "Rollback simulation_only must be boolean"
    if exec_mode != "PRODUCTION" and not sim_only:
        return None, f"Non-production execution_mode '{exec_mode}' requires simulation_only=True"
    local_mode = str(local_execution_mode or "").strip().upper()
    if local_mode != "PRODUCTION" and not sim_only:
        return None, f"Local execution_mode '{local_mode}' cannot accept simulation_only=False rollback"
    raw_params = cmd.get("parameters") or {}
    if not isinstance(raw_params, dict) or extract_canonical_params(raw_params) != envelope.get("canonical_params"):
        return None, "Rollback parameters deviate from envelope canonical_params"
    expected_fp = compute_action_fingerprint(envelope["action_type"], envelope["agent_id"], envelope["target_key"], raw_params)
    if expected_fp != envelope["action_fingerprint"]:
        return None, "Rollback action_fingerprint verification failed"
    if compute_rollback_envelope_digest(envelope) != envelope["envelope_digest"]:
        return None, "Rollback envelope_digest verification failed"
    return envelope, None


def is_local_real_containment_enabled(local_execution_mode: str) -> bool:
    """Real endpoint containment remains disabled in W4-B unless explicitly enabled in PRODUCTION."""
    if str(local_execution_mode or "").strip().upper() != "PRODUCTION":
        return False
    raw = (os.getenv("WINDOWS_REAL_CONTAINMENT_ENABLED") or os.getenv("SOC_REAL_CONTAINMENT_ENABLED") or "false").strip().lower()
    return raw in ("true", "1", "yes")


def get_local_allowed_real_actions() -> frozenset:
    """Default-deny action-specific real execution allowlist on the Windows endpoint."""
    raw = os.getenv("WINDOWS_REAL_EXECUTION_ALLOWED_ACTIONS") or ""
    return frozenset(item.strip().upper() for item in raw.split(",") if item.strip())


def is_local_real_action_allowed(local_execution_mode: str, action_type: str) -> bool:
    if not is_local_real_containment_enabled(local_execution_mode):
        return False
    norm = str(action_type or "").strip().upper()
    return norm in get_local_allowed_real_actions()


def validate_governed_command_envelope(
    cmd: Dict[str, Any],
    *,
    local_agent_id: str,
    local_execution_mode: str,
    local_channel_epochs: Optional[Dict[str, int]] = None,
    now_dt: Optional[datetime] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Validate an incoming governed command payload & w4_command_v1 envelope.
    Returns (validated_envelope, error_reason). Fails closed on any mismatch.
    """
    if not isinstance(cmd, dict):
        return None, "Command payload must be a JSON object"

    envelope = cmd.get("envelope")
    if not isinstance(envelope, dict):
        return None, "Missing governed command envelope"

    if envelope.get("contract_version") != COMMAND_CONTRACT_VERSION:
        return None, f"Unsupported command contract version: {envelope.get('contract_version')!r}"

    required_str_fields = (
        "command_id",
        "incident_id",
        "decision_id",
        "assessment_id",
        "analysis_id",
        "recommendation_id",
        "agent_id",
        "action_type",
        "target_key",
        "action_fingerprint",
        "evidence_revision",
        "policy_fingerprint",
        "created_at",
        "expires_at",
        "execution_mode",
        "envelope_digest",
    )
    for field in required_str_fields:
        val = envelope.get(field)
        if not isinstance(val, str) or not val.strip():
            return None, f"Missing or invalid envelope field '{field}'"

    if cmd.get("command_id") != envelope["command_id"]:
        return None, "Outer command_id does not match envelope command_id"

    if envelope["agent_id"].strip() != str(local_agent_id).strip():
        return None, f"Command agent_id '{envelope['agent_id']}' does not match local agent '{local_agent_id}'"

    if not isinstance(cmd.get("delivery_lease_id"), str) or not cmd["delivery_lease_id"].strip():
        return None, "Missing delivery_lease_id"
    if is_deadline_elapsed(cmd.get("delivery_lease_expires_at"), now_dt=now_dt):
        return None, "Delivery lease missing or already expired"
    if is_deadline_elapsed(envelope["expires_at"], now_dt=now_dt):
        return None, "Command execution deadline already expired"

    exec_mode = envelope["execution_mode"].strip().upper()
    if exec_mode not in VALID_EXECUTION_MODES:
        return None, f"Unsupported envelope execution_mode '{exec_mode}'"

    sim_only = envelope.get("simulation_only")
    if not isinstance(sim_only, bool):
        return None, "Envelope simulation_only must be a boolean"
    if exec_mode != "PRODUCTION" and not sim_only:
        return None, f"Non-production execution_mode '{exec_mode}' requires simulation_only=True"

    local_mode = str(local_execution_mode or "").strip().upper()
    if local_mode != "PRODUCTION" and not sim_only:
        # Local non-production endpoint must never accept real-only execution
        return None, f"Local execution_mode '{local_mode}' cannot accept simulation_only=False command"

    epochs = envelope.get("channel_epochs")
    if not isinstance(epochs, list) or any(isinstance(e, bool) or not isinstance(e, int) or e < 1 for e in epochs):
        return None, "Invalid envelope channel_epochs"

    if local_channel_epochs:
        max_local_epoch = max(local_channel_epochs.values()) if local_channel_epochs else 0
        if any(ep > max_local_epoch for ep in epochs):
            return None, f"Envelope channel_epochs {epochs} exceed local channel epoch {max_local_epoch}"

    raw_params = cmd.get("parameters") or {}
    if not isinstance(raw_params, dict):
        return None, "Command parameters must be a JSON object"
    canonical_params = envelope.get("canonical_params")
    if not isinstance(canonical_params, dict):
        return None, "Envelope canonical_params must be a JSON object"

    if extract_canonical_params(raw_params) != canonical_params:
        return None, "Command parameters deviate from envelope canonical_params"

    expected_target_key = extract_target_key(envelope["action_type"], raw_params, envelope["agent_id"])
    if expected_target_key != envelope["target_key"]:
        return None, "Envelope target_key mismatch"

    expected_action_fp = compute_action_fingerprint(
        envelope["action_type"], envelope["agent_id"], envelope["target_key"], raw_params
    )
    if expected_action_fp != envelope["action_fingerprint"]:
        return None, "Command action_fingerprint verification failed"

    expected_digest = compute_command_envelope_digest(envelope)
    if expected_digest != envelope["envelope_digest"]:
        return None, "Command envelope_digest verification failed"

    return envelope, None


def compute_verification_digest(record: Dict[str, Any]) -> str:
    """Compute canonical w4_verification_v1 SHA-256 hex digest."""
    clean = {k: v for k, v in record.items() if k != "verification_digest"}
    return compute_payload_hash({"schema": VERIFICATION_SCHEMA_VERSION, "record": clean})


def build_verification_record(
    *,
    command_id: str,
    action_type: str,
    action_fingerprint: str,
    envelope_digest: str,
    pre_action_state_digest: Optional[str],
    parent_command_id: Optional[str],
    agent_id: str,
    affected_resource: str,
    expected_post_action_state: Dict[str, Any],
    observed_post_action_state: Dict[str, Any],
    verification_method: str,
    verification_status: str,
    verification_failure_reason: Optional[str],
    synthetic_observation: bool,
    os_operation_succeeded: bool,
    mitigation_effectiveness: str,
    verified_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a canonical w4_verification_v1 post-action or post-rollback verification record."""
    norm_status = str(verification_status or "").strip().upper()
    if norm_status not in VALID_VERIFICATION_STATUSES:
        raise ValueError(f"Invalid verification_status: {verification_status!r}")
    obs_digest = compute_payload_hash(observed_post_action_state)
    ts = verified_at or datetime.now(timezone.utc).isoformat()
    record: Dict[str, Any] = {
        "verification_schema_version": VERIFICATION_SCHEMA_VERSION,
        "command_id": str(command_id),
        "action_type": str(action_type).strip().upper(),
        "action_fingerprint": str(action_fingerprint),
        "envelope_digest": str(envelope_digest),
        "pre_action_state_digest": str(pre_action_state_digest) if pre_action_state_digest else None,
        "parent_command_id": str(parent_command_id) if parent_command_id else None,
        "agent_id": str(agent_id),
        "affected_resource": str(affected_resource),
        "expected_post_action_state": expected_post_action_state,
        "observed_post_action_state": observed_post_action_state,
        "verification_method": str(verification_method),
        "verified_at": ts,
        "verification_status": norm_status,
        "verification_failure_reason": str(verification_failure_reason) if verification_failure_reason else None,
        "observed_resource_state_digest": obs_digest,
        "synthetic_observation": bool(synthetic_observation),
        "os_operation_succeeded": bool(os_operation_succeeded),
        "mitigation_effectiveness": str(mitigation_effectiveness),
    }
    record["verification_digest"] = compute_verification_digest(record)
    return record
