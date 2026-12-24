import asyncio
from contextlib import asynccontextmanager
import hmac
import json
import logging
from fastapi import FastAPI, Depends, HTTPException, Header, status, Request, Query
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, ConfigDict, field_validator
from typing import Dict, Any, Optional, List, Tuple
import sqlite3
import os
import uuid
from datetime import datetime, timedelta, timezone

from app.canonical import parse_raw_json, compute_payload_hash, DuplicateKeyError, TGAMCanonicalizationError
from app.governance_binding import compute_action_fingerprint, compute_policy_fingerprint, extract_target_key, parse_utc_iso
from app.command_lifecycle import (
    IRREVERSIBLE_RESPONSE_ACTIONS,
    READ_ONLY_DIAGNOSTIC_COMMANDS,
    RESULT_REPORTABLE_OUTCOMES,
    ROLLBACK_ACTION_MAP,
    ROLLBACK_CONTRACT_VERSION,
    TERMINAL_COMMAND_STATUSES,
    W4_ENDPOINT_CAPABILITY,
    _extract_canonical_params,
    build_governed_rollback_envelope,
    compute_rollback_envelope_digest,
    get_command_ttl_seconds,
    get_delivery_lease_seconds,
    get_execution_lease_seconds,
    is_command_expired,
    is_real_action_allowed,
    is_real_containment_enabled,
    record_command_audit,
    resolve_server_execution_mode,
    revalidate_governed_command,
    revalidate_rollback_command,
    sweep_expired_and_stale_commands,
    transition_command_status_cas,
    validate_verification_payload,
)
from app.epoch_governance import (
    ingest_event_transactional,
    process_channel_transition,
    resolve_epoch_gap,
    allocate_recovery_epoch,
    get_conflicts_query
)
from app.ml_ingestion import (
    enforce_ml_transport_security,
    ingest_ml_batch_transactional,
    load_ml_ingestion_limits,
    ml_ingestion_rate_limiter,
    read_bounded_request_body,
)
from app.models import MLVectorBatchResponseV1

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    startup_event()
    try:
        yield
    finally:
        shutdown_event()


app = FastAPI(title="TGAM-SOC Central Ingestion", lifespan=lifespan)

DEFAULT_DEMO_CORS_ORIGINS = (
    "http://127.0.0.1:5173",
    "http://localhost:5173",
)
KNOWN_DEV_DEFAULT_TOKENS = {"dev-token-123"}


def get_allowed_cors_origins() -> List[str]:
    """Build explicit CORS origin allowlist without wildcards or open regex matching."""
    base_raw = os.getenv("SOC_CORS_ORIGINS", ",".join(DEFAULT_DEMO_CORS_ORIGINS))
    extra_raw = os.getenv("SOC_EXTRA_CORS_ORIGINS", "")
    candidates = [*base_raw.split(","), *extra_raw.split(",")]
    allowed: List[str] = []
    seen = set()
    for item in candidates:
        origin = item.strip().rstrip("/")
        if not origin or origin == "*":
            continue
        if not (origin.startswith("http://") or origin.startswith("https://")):
            continue
        if origin not in seen:
            seen.add(origin)
            allowed.append(origin)
    return allowed or list(DEFAULT_DEMO_CORS_ORIGINS)


def is_demonstration_mode() -> bool:
    """Return True when the backend runs under explicit DEMONSTRATION hardening."""
    raw_mode = os.getenv("EXECUTION_MODE") or os.getenv("SOC_EXECUTION_MODE") or ""
    return raw_mode.strip().upper() == "DEMONSTRATION"


def _tokens_equal(a: Optional[str], b: Optional[str]) -> bool:
    """Constant-time credential string comparison."""
    if not isinstance(a, str) or not isinstance(b, str) or not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _parse_agent_tokens_map(strict_non_empty: bool = False) -> Dict[str, str]:
    """
    Parse and validate SOC_AGENT_API_TOKENS JSON mapping (agent_id -> token).
    Raises ValueError on malformed JSON, empty entries, or duplicate token values
    mapped to different agent IDs so callers always fail closed.
    """
    raw = os.getenv("SOC_AGENT_API_TOKENS")
    if not raw or not raw.strip():
        if strict_non_empty:
            raise ValueError("Per-agent credential mapping (SOC_AGENT_API_TOKENS) is not configured")
        return {}
    try:
        parsed = json.loads(raw)
    except Exception as exc:
        raise ValueError("SOC_AGENT_API_TOKENS is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("SOC_AGENT_API_TOKENS must be a JSON object mapping agent_id to token")
    if strict_non_empty and not parsed:
        raise ValueError("SOC_AGENT_API_TOKENS must be a non-empty JSON object")

    cleaned: Dict[str, str] = {}
    seen_tokens: Dict[str, str] = {}
    for aid, atok in parsed.items():
        clean_aid = str(aid or "").strip() if isinstance(aid, str) else ""
        clean_tok = atok.strip() if isinstance(atok, str) else ""
        if not clean_aid or not clean_tok:
            raise ValueError("Each entry in SOC_AGENT_API_TOKENS must map non-empty agent_id to non-empty token")
        if clean_tok in seen_tokens and seen_tokens[clean_tok] != clean_aid:
            raise ValueError("SOC_AGENT_API_TOKENS maps the same token to multiple agent identities")
        seen_tokens[clean_tok] = clean_aid
        cleaned[clean_aid] = clean_tok
    return cleaned


def _find_agent_for_token(token: str, tokens_map: Dict[str, str]) -> Optional[str]:
    """Return matching agent_id for token using constant-time comparisons across all entries."""
    matched: Optional[str] = None
    for aid, atok in tokens_map.items():
        if _tokens_equal(token, atok):
            matched = aid
    return matched


def validate_demonstration_security_config() -> Dict[str, Any]:
    """
    Validate non-default credentials, scoped per-agent tokens, and isolated DB state
    before accepting demonstration requests or starting background workers.
    """
    api_tok = (os.getenv("SOC_API_TOKEN") or "").strip()
    if not api_tok or api_tok in KNOWN_DEV_DEFAULT_TOKENS:
        raise ValueError(
            "DEMONSTRATION mode requires a non-default SOC_API_TOKEN; default dev credentials are prohibited"
        )

    admin_tok = (os.getenv("SOC_ADMIN_API_TOKEN") or os.getenv("SOC_ADMIN_TOKEN") or "").strip()
    if not admin_tok or admin_tok in KNOWN_DEV_DEFAULT_TOKENS:
        raise ValueError(
            "DEMONSTRATION mode requires a non-default SOC_ADMIN_API_TOKEN"
        )
    if _tokens_equal(admin_tok, api_tok):
        raise ValueError("DEMONSTRATION mode requires distinct SOC_ADMIN_API_TOKEN and SOC_API_TOKEN")

    agent_map = _parse_agent_tokens_map(strict_non_empty=True)
    for clean_aid, clean_tok in agent_map.items():
        if clean_tok in KNOWN_DEV_DEFAULT_TOKENS or _tokens_equal(clean_tok, api_tok) or _tokens_equal(clean_tok, admin_tok):
            raise ValueError(
                f"Agent credential for '{clean_aid}' must be distinct from SOC_API_TOKEN, SOC_ADMIN_API_TOKEN, and dev defaults"
            )

    db_override = (os.getenv("SOC_DB_PATH") or "").strip()
    if not db_override:
        raise ValueError("DEMONSTRATION mode requires explicit isolated SOC_DB_PATH")
    default_prod_db = os.path.abspath(
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "soc_central.db")
    )
    if os.path.abspath(os.path.expanduser(db_override)) == default_prod_db:
        raise ValueError("DEMONSTRATION mode cannot reuse default production soc_central.db")

    return {
        "api_token": api_tok,
        "admin_token": admin_tok,
        "agent_tokens": agent_map,
        "soc_db_path": db_override,
    }


cors_origins = get_allowed_cors_origins()

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_TOKEN = os.getenv("SOC_API_TOKEN", "dev-token-123")
from app.models import (
    DetectionEvent, Incident, IncidentEntity, ThreatContext,
    Assessment, Analysis, GovernanceDecision, ProvenanceHistory, AnalystOverrideRequest,
    EndpointHeartbeat, EndpointCommandCreate, EndpointCommand, EndpointCommandAckRequest, EndpointCommandExecuteAuthRequest, EndpointCommandResult, EndpointInfo, GovernanceRollbackRequest,
    AuthorizedGovernanceAction, GovernanceApprovalRequest, GovernanceRejectionRequest, IncidentGovernanceStatus,
    GovernancePolicyResponse
)
from app import database
from app.worker import FusionWorker
from app.mitre_worker import MitreWorker
from app.assessment_worker import AssessmentWorker
from app.reasoning_worker import ReasoningWorker
from app.governance_worker import GovernanceWorker
from app.ml_shadow import ShadowMLWorker, compute_soc_drift_summary, record_analyst_feedback

fusion_worker = None
mitre_worker = None
assessment_worker = None
reasoning_worker = None
governance_worker = None
shadow_ml_worker = None
soc_manager = None


def _load_soc_manager_cls():
    import importlib.util
    from pathlib import Path
    orch_path = Path(__file__).resolve().parents[2] / "manager" / "orchestrator.py"
    spec = importlib.util.spec_from_file_location("tgam_soc_manager_orchestrator", str(orch_path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.SOCManagerOrchestrator


def startup_event():
    if is_demonstration_mode():
        validate_demonstration_security_config()
    database.init_db()
    try:
        from app.threat_intel import ensure_threat_intel_schema
        from app.threat_memory import ensure_threat_memory_schema
        ti_conn = database.open_connection()
        try:
            ensure_threat_intel_schema(ti_conn)
            ensure_threat_memory_schema(ti_conn)
            ti_conn.commit()
        finally:
            ti_conn.close()
    except Exception as exc:
        logger.warning(f"Threat intel/memory schema init skipped: {exc}")

    if os.getenv("DISABLE_STARTUP_WORKERS") == "1":
        return
    global fusion_worker, mitre_worker, assessment_worker, reasoning_worker, governance_worker, shadow_ml_worker, soc_manager
    fusion_worker = FusionWorker()
    mitre_worker = MitreWorker()
    assessment_worker = AssessmentWorker()
    reasoning_worker = ReasoningWorker()
    governance_worker = GovernanceWorker()
    shadow_ml_worker = ShadowMLWorker()

    manager_cls = _load_soc_manager_cls()
    if manager_cls is not None:
        soc_manager = manager_cls(
            workers=[
                ("fusion", fusion_worker),
                ("mitre", mitre_worker),
                ("assessment", assessment_worker),
                ("reasoning", reasoning_worker),
                ("governance", governance_worker),
                ("ml_shadow", shadow_ml_worker),
            ],
            logger=logger,
        )
        soc_manager.start_all()
    else:
        for w in (fusion_worker, mitre_worker, assessment_worker, reasoning_worker, governance_worker, shadow_ml_worker):
            w.start()


def shutdown_event():
    global fusion_worker, mitre_worker, assessment_worker, reasoning_worker, governance_worker, shadow_ml_worker, soc_manager
    if soc_manager is not None:
        soc_manager.stop_all()
        soc_manager = None
    for w in (fusion_worker, mitre_worker, assessment_worker, reasoning_worker, governance_worker, shadow_ml_worker):
        if w is not None:
            if hasattr(w, "join"):
                w.join(timeout=5.0)

def get_db():
    conn = database.open_connection()
    try:
        yield conn
    finally:
        conn.close()

def extract_bearer_token(authorization: Optional[str]) -> str:
    """
    Hardened Bearer token parser.
    Validates the Bearer scheme and extracts a non-empty token.
    Rejects missing, empty, whitespace-only, and malformed authorization headers with HTTP 401.
    """
    if not authorization or not isinstance(authorization, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header"
        )
    parts = authorization.strip().split()
    if len(parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed Authorization header; expected 'Bearer <token>'"
        )
    scheme, token = parts[0], parts[1]
    if scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization scheme; expected 'Bearer'"
        )
    token = token.strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty Bearer token"
        )
    return token

def _resolve_endpoint_token() -> str:
    """Resolve SOC endpoint bearer token, failing closed on defaults in DEMONSTRATION mode."""
    if is_demonstration_mode():
        try:
            cfg = validate_demonstration_security_config()
            return cfg["api_token"]
        except ValueError as exc:
            logger.error("Invalid DEMONSTRATION security configuration: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Demonstration security configuration is invalid",
            ) from exc
    endpoint_token = os.getenv("SOC_API_TOKEN", "dev-token-123")
    if not endpoint_token or not endpoint_token.strip():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Endpoint credentials not configured; failing closed"
        )
    return endpoint_token.strip()


def _load_agent_tokens_or_fail() -> Dict[str, str]:
    try:
        return _parse_agent_tokens_map(strict_non_empty=False)
    except ValueError as exc:
        logger.error("Malformed SOC_AGENT_API_TOKENS configuration: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Per-agent credential mapping (SOC_AGENT_API_TOKENS) is invalid or unavailable",
        ) from exc


def verify_token(authorization: Optional[str] = Header(None)) -> str:
    """
    Endpoint authentication dependency.
    Accepts configured SOC_API_TOKEN or a valid per-agent token from SOC_AGENT_API_TOKENS.
    Fails closed for missing, default-demo, malformed, or invalid credentials.
    """
    endpoint_token = _resolve_endpoint_token()
    tokens_map = _load_agent_tokens_or_fail()
    token = extract_bearer_token(authorization)
    if _tokens_equal(token, endpoint_token):
        return token
    if _find_agent_for_token(token, tokens_map) is not None:
        return token

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized"
    )


def verify_endpoint_identity(authorization: Optional[str] = Header(None)) -> Tuple[Optional[str], str]:
    """
    Endpoint telemetry authentication dependency.
    Returns (authenticated_agent_id, token) when authenticated via SOC_AGENT_API_TOKENS,
    or (None, token) when authenticated via shared SOC_API_TOKEN (legacy/dev workflow).
    """
    endpoint_token = _resolve_endpoint_token()
    tokens_map = _load_agent_tokens_or_fail()
    token = extract_bearer_token(authorization)

    matched_agent = _find_agent_for_token(token, tokens_map)
    if matched_agent is not None and not _tokens_equal(token, endpoint_token):
        return matched_agent, token

    if _tokens_equal(token, endpoint_token):
        return None, token

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized"
    )


def verify_operator_or_admin_token(authorization: Optional[str] = Header(None)) -> str:
    """
    Operator/Administrator authentication dependency for console-only routes.
    Accepts configured operator (SOC_API_TOKEN) or admin (SOC_ADMIN_API_TOKEN / SOC_ADMIN_TOKEN) credentials.
    Explicitly rejects per-agent endpoint credentials (SOC_AGENT_API_TOKENS) with HTTP 403.
    Fails closed with HTTP 401/503 for missing, malformed, or unrecognized credentials.
    """
    endpoint_token = _resolve_endpoint_token()
    tokens_map = _load_agent_tokens_or_fail()
    token = extract_bearer_token(authorization)

    # Reject endpoint-agent credentials before granting operator/admin access
    if _find_agent_for_token(token, tokens_map) is not None and not _tokens_equal(token, endpoint_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Endpoint agent credentials cannot access operator or governance routes"
        )

    if _tokens_equal(token, endpoint_token):
        return "SOC_OPERATOR"

    if is_demonstration_mode():
        try:
            cfg = validate_demonstration_security_config()
            admin_token = cfg["admin_token"]
        except ValueError as exc:
            logger.error("Invalid DEMONSTRATION security configuration: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Demonstration security configuration is invalid",
            ) from exc
    else:
        admin_token = (os.getenv("SOC_ADMIN_API_TOKEN") or os.getenv("SOC_ADMIN_TOKEN") or "").strip()

    if admin_token and _tokens_equal(token, admin_token) and _find_agent_for_token(token, tokens_map) is None:
        return "SOC_ADMIN"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized"
    )

def derive_authenticated_agent(authorization: Optional[str]) -> Tuple[str, str]:
    """
    Derives authenticated agent identity from trusted server-side per-agent credentials.
    Returns (authenticated_agent_id, token).
    Fails closed:
    - Raises 401 if authorization header is missing, malformed, or presents an unknown/invalid token.
    - Raises 403 if caller presents the generic shared endpoint token (SOC_API_TOKEN), which cannot prove endpoint identity.
    - Raises 503 if SOC_AGENT_API_TOKENS is missing, empty, or malformed on the server.
    """
    if is_demonstration_mode():
        try:
            validate_demonstration_security_config()
        except ValueError as exc:
            logger.error("Invalid DEMONSTRATION security configuration: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Demonstration security configuration is invalid",
            ) from exc

    token = extract_bearer_token(authorization)

    # Check server-side per-agent credential registry (SOC_AGENT_API_TOKENS)
    try:
        tokens_map = _parse_agent_tokens_map(strict_non_empty=True)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc) if "not configured" in str(exc) else "Per-agent credential mapping (SOC_AGENT_API_TOKENS) is malformed"
        ) from exc

    # Reject generic shared endpoint token from proving specific agent identity
    endpoint_token = os.getenv("SOC_API_TOKEN", "dev-token-123").strip()
    if endpoint_token and _tokens_equal(token, endpoint_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Shared endpoint token cannot be treated as proof of agent identity; per-agent credentials required"
        )

    matched_agent = _find_agent_for_token(token, tokens_map)
    if not matched_agent:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or unmapped agent credentials"
        )

    return matched_agent, token

def verify_admin_token(authorization: Optional[str] = Header(None)) -> str:
    """
    Dedicated administrative authorization dependency (WP-1E.4S).
    Derives trusted server-side administrator identity.
    Fails closed if administrative credentials are missing, unconfigured, or identical to endpoint credentials.
    Explicitly rejects endpoint agent credentials from performing admin actions.
    """
    if is_demonstration_mode():
        try:
            cfg = validate_demonstration_security_config()
            admin_token = cfg["admin_token"]
            endpoint_token = cfg["api_token"]
            tokens_map = cfg["agent_tokens"]
        except ValueError as exc:
            logger.error("Invalid DEMONSTRATION security configuration: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Demonstration security configuration is invalid",
            ) from exc
    else:
        admin_token = (os.getenv("SOC_ADMIN_API_TOKEN") or os.getenv("SOC_ADMIN_TOKEN") or "").strip()
        endpoint_token = os.getenv("SOC_API_TOKEN", "dev-token-123").strip()
        tokens_map = _load_agent_tokens_or_fail()

    if not admin_token:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Administrative credentials not configured; failing closed"
        )
    if not endpoint_token:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Endpoint credentials not configured; failing closed"
        )
    if _tokens_equal(admin_token, endpoint_token):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Administrative credentials cannot be identical to endpoint credentials; failing closed"
        )

    token = extract_bearer_token(authorization)

    # Reject endpoint credentials (shared or per-agent) from performing administrative operations
    if _tokens_equal(token, endpoint_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Endpoint credentials cannot perform administrative operations"
        )

    if _find_agent_for_token(token, tokens_map) is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Endpoint credentials cannot perform administrative operations"
        )

    if not _tokens_equal(token, admin_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator credentials"
        )
    return "SOC_ADMIN"

async def _extract_body_bytes(request: Any) -> bytes:
    if isinstance(request, (bytes, bytearray)):
        return bytes(request)
    if isinstance(request, str):
        return request.encode("utf-8")
    if hasattr(request, "model_dump_json"):
        return request.model_dump_json().encode("utf-8")
    if isinstance(request, dict):
        return json.dumps(request).encode("utf-8")
    if hasattr(request, "body"):
        body = request.body
        if callable(body):
            res = body()
            if asyncio.iscoroutine(res):
                return await res
            return res
        return body
    return b""

@app.post("/api/v1/detection-events", status_code=status.HTTP_201_CREATED)
async def ingest_event(
    request: Request,
    auth_ctx: Tuple[Optional[str], str] = Depends(verify_endpoint_identity),
    db: sqlite3.Connection = Depends(get_db),
):
    auth_agent_id = auth_ctx[0] if isinstance(auth_ctx, tuple) else None
    try:
        raw_bytes = await _extract_body_bytes(request)
    except Exception:
        raise HTTPException(status_code=400, detail="Failed to read request body")

    status_code, resp_data = await asyncio.to_thread(
        ingest_event_transactional, db, raw_bytes, expected_agent_id=auth_agent_id
    )
    return JSONResponse(status_code=status_code, content=resp_data)

SUPPORTED_TRANSITION_TYPES = {
    "EPOCH_ADVANCE",
    "LOG_CLEARED_SECURITY_REMOTE",
    "LOG_CLEARED_SYSTEM",
    "ADMINISTRATIVE_GAP_RESOLUTION",
    "RECOVERY",
    "RECOVERY_RELEASE",
    "GAP_RESOLUTION",
}

class ChannelTransitionRequest(BaseModel):
    transition_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    source_channel: str = Field(..., min_length=1)
    target_channel: Optional[str] = None
    target_epoch: int = Field(..., ge=1)
    transition_type: str = "EPOCH_ADVANCE"
    witness_payload: Optional[Dict[str, Any]] = None
    identity_manifest: Optional[Dict[str, Any]] = None
    recovery_request_id: Optional[str] = None
    resolution_reason: Optional[str] = None
    authorized_by: Optional[str] = None
    status: Optional[str] = None
    payload: Optional[Any] = None

    model_config = ConfigDict(extra="allow")

    @field_validator("transition_id", "agent_id", "source_channel")
    @classmethod
    def validate_non_empty_strings(cls, v):
        if not isinstance(v, str) or not v.strip():
            raise ValueError("Field must be a non-empty string")
        return v.strip()

    @field_validator("transition_type")
    @classmethod
    def validate_transition_type(cls, v):
        if not isinstance(v, str) or not v.strip():
            raise ValueError("'transition_type' must be a non-empty string")
        val_upper = v.strip().upper()
        if val_upper not in SUPPORTED_TRANSITION_TYPES:
            raise ValueError(f"Unsupported transition_type '{v}'. Allowed types: {sorted(SUPPORTED_TRANSITION_TYPES)}")
        return val_upper

@app.post("/api/v1/events/transition")
async def receive_channel_transition(
    request: Request,
    transition: ChannelTransitionRequest,
    authorization: Optional[str] = Header(None),
    db: sqlite3.Connection = Depends(get_db)
):
    transition_dict = transition.model_dump()
    try:
        raw_bytes = await _extract_body_bytes(request)
        if raw_bytes:
            extra_dict = parse_raw_json(raw_bytes)
            if not isinstance(extra_dict, dict):
                return JSONResponse(status_code=400, content={"detail": "JSON body must be an object"})
            for k, v in extra_dict.items():
                if k not in transition_dict or transition_dict[k] is None:
                    transition_dict[k] = v
    except DuplicateKeyError as e:
        return JSONResponse(status_code=400, content={"detail": f"Duplicate key rejected: {e}"})
    except (TGAMCanonicalizationError, json.JSONDecodeError, UnicodeDecodeError):
        return JSONResponse(status_code=400, content={"detail": "Invalid JSON body"})

    ttype = transition.transition_type
    from app.response_bridge import AUTHORIZED_RECOVERY_TRANSITION_TYPES

    # If submitting an administrative recovery transition, require admin authentication
    if ttype in AUTHORIZED_RECOVERY_TRANSITION_TYPES:
        try:
            admin_principal = verify_admin_token(authorization)
        except HTTPException as he:
            return JSONResponse(status_code=he.status_code, content={"detail": he.detail})
        # Server derives authenticated actor; caller-supplied actor/status cannot establish authorization
        status_code, resp_data = await asyncio.to_thread(
            process_channel_transition, db, transition_dict, authenticated_actor=admin_principal
        )
    else:
        # Normal sequential advancement by endpoint agents
        claimed_agent_id = transition.agent_id

        try:
            auth_agent, token = derive_authenticated_agent(authorization)
        except HTTPException as he:
            return JSONResponse(status_code=he.status_code, content={"detail": he.detail})

        # Strict identity matching: authenticated identity MUST match claimed agent_id
        if auth_agent != claimed_agent_id:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": f"Authenticated endpoint identity '{auth_agent}' does not match transition agent '{claimed_agent_id}'"}
            )

        status_code, resp_data = await asyncio.to_thread(
            process_channel_transition, db, transition_dict, authenticated_actor=auth_agent
        )

    return JSONResponse(status_code=status_code, content=resp_data)

@app.post("/api/v1/agents/{agent_id}/channels/{channel}/allocate_epoch")
async def allocate_epoch_endpoint(
    agent_id: str,
    channel: str,
    request: Request,
    authorization: Optional[str] = Header(None),
    db: sqlite3.Connection = Depends(get_db)
):
    if is_demonstration_mode():
        try:
            cfg = validate_demonstration_security_config()
            admin_token = cfg["admin_token"]
            endpoint_token = cfg["api_token"]
            tokens_map = cfg["agent_tokens"]
        except ValueError as exc:
            logger.error("Invalid DEMONSTRATION security configuration: %s", exc)
            return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content={"detail": "Demonstration security configuration is invalid"})
    else:
        admin_token = (os.getenv("SOC_ADMIN_API_TOKEN") or os.getenv("SOC_ADMIN_TOKEN") or "").strip()
        endpoint_token = _resolve_endpoint_token()
        tokens_map = _load_agent_tokens_or_fail()

    is_admin = False
    if (
        admin_token
        and not _tokens_equal(admin_token, endpoint_token)
        and _find_agent_for_token(admin_token, tokens_map) is None
    ):
        try:
            tok = extract_bearer_token(authorization)
            if _tokens_equal(tok, admin_token):
                is_admin = True
        except HTTPException:
            pass

    if not is_admin:
        try:
            auth_agent, token = derive_authenticated_agent(authorization)
        except HTTPException as he:
            return JSONResponse(status_code=he.status_code, content={"detail": he.detail})

        if auth_agent != agent_id:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": f"Authenticated endpoint identity '{auth_agent}' does not match path agent '{agent_id}'"}
            )

    raw_bytes = await _extract_body_bytes(request)
    try:
        body = parse_raw_json(raw_bytes)
    except DuplicateKeyError as e:
        return JSONResponse(status_code=400, content={"detail": f"Duplicate key rejected: {e}"})
    except (TGAMCanonicalizationError, json.JSONDecodeError, UnicodeDecodeError):
        return JSONResponse(status_code=400, content={"detail": "Invalid JSON body"})
    if not isinstance(body, dict):
        return JSONResponse(status_code=400, content={"detail": "JSON body must be an object"})

    req_id = body.get("recovery_request_id")
    reason = body.get("recovery_reason")
    status_code, resp_data = await asyncio.to_thread(allocate_recovery_epoch, db, req_id, agent_id, channel, reason)
    return JSONResponse(status_code=status_code, content=resp_data)

@app.post("/api/v1/agents/{agent_id}/channels/{channel}/resolve_gap")
async def resolve_gap_endpoint(
    agent_id: str,
    channel: str,
    request: Request,
    admin_principal: str = Depends(verify_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    raw_bytes = await _extract_body_bytes(request)
    try:
        body = parse_raw_json(raw_bytes)
    except DuplicateKeyError as e:
        return JSONResponse(status_code=400, content={"detail": f"Duplicate key rejected: {e}"})
    except (TGAMCanonicalizationError, json.JSONDecodeError, UnicodeDecodeError):
        return JSONResponse(status_code=400, content={"detail": "Invalid JSON body"})
    if not isinstance(body, dict):
        return JSONResponse(status_code=400, content={"detail": "JSON body must be an object"})

    target_epoch = body.get("target_epoch")
    raw_reason = body.get("resolution_reason")
    reason = "Administrative gap override" if raw_reason is None else raw_reason
    rec_req_id = body.get("recovery_request_id")
    # Derived from server authentication context (admin_principal), NEVER from caller JSON!
    status_code, resp_data = await asyncio.to_thread(
        resolve_epoch_gap,
        db, agent_id, channel, target_epoch, reason,
        authorized_by=admin_principal,
        recovery_request_id=rec_req_id
    )
    return JSONResponse(status_code=status_code, content=resp_data)

@app.get("/api/v1/conflicts")
def get_all_conflicts_endpoint(
    incident_id: Optional[str] = Query(None, min_length=1),
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    return get_conflicts_query(db, incident_id=incident_id)

@app.get("/api/v1/conflicts/{event_id}")
def get_event_conflicts_endpoint(
    event_id: str,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    return get_conflicts_query(db, event_id=event_id)

@app.get("/api/v1/incidents", response_model=List[Incident])
def get_incidents(token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("""
        SELECT i.*, 
               gs.approval_status,
               gd.decision as governance_decision
        FROM incidents i
        LEFT JOIN governance_state gs ON i.incident_id = gs.incident_id
        LEFT JOIN governance_decisions gd ON gs.decision_id = gd.decision_id
        ORDER BY i.updated_at DESC LIMIT 100
    """)
    rows = cursor.fetchall()
    if not rows:
        return []

    inc_ids = {row["incident_id"] for row in rows}
    cmd_types_by_incident: Dict[str, List[str]] = {inc_id: [] for inc_id in inc_ids}
    cmd_rows = db.execute(
        "SELECT command_type, parameters FROM endpoint_commands WHERE parameters IS NOT NULL"
    ).fetchall()
    for c in cmd_rows:
        raw_params = c["parameters"]
        matched_inc = None
        if isinstance(raw_params, str):
            try:
                parsed_params = json.loads(raw_params)
                if isinstance(parsed_params, dict):
                    cand = parsed_params.get("incident_id")
                    if cand in cmd_types_by_incident:
                        matched_inc = cand
            except Exception:
                for inc_id in inc_ids:
                    if f'"{inc_id}"' in raw_params:
                        matched_inc = inc_id
                        break
        if matched_inc is not None:
            cmd_types_by_incident[matched_inc].append(c["command_type"].upper())

    incidents = []
    for row in rows:
        d = dict(row)
        inc_id = d["incident_id"]
        matched_cmds = cmd_types_by_incident.get(inc_id, [])
        d["mitigation_dispatched_count"] = len(matched_cmds)
        d["dispatched_command_types"] = matched_cmds
        incidents.append(Incident(**d))
    return incidents

@app.get("/api/v1/incidents/{incident_id}", response_model=Incident)
def get_incident(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("""
        SELECT i.*, 
               gs.approval_status,
               gd.decision as governance_decision
        FROM incidents i
        LEFT JOIN governance_state gs ON i.incident_id = gs.incident_id
        LEFT JOIN governance_decisions gd ON gs.decision_id = gd.decision_id
        WHERE i.incident_id = ?
    """, (incident_id,))
    row = cursor.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    d = dict(row)
    cmds = db.execute("SELECT command_type FROM endpoint_commands WHERE parameters LIKE ?", (f'%"{incident_id}"%',)).fetchall()
    d["mitigation_dispatched_count"] = len(cmds)
    d["dispatched_command_types"] = [c["command_type"].upper() for c in cmds]
    return Incident(**d)

@app.get("/api/v1/incidents/{incident_id}/evidence", response_model=List[DetectionEvent])
def get_incident_evidence(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("""
        SELECT e.data FROM events e
        JOIN incident_evidence ie ON e.detection_event_id = ie.detection_event_id
        WHERE ie.incident_id = ?
    """, (incident_id,))
    events = []
    for row in cursor.fetchall():
        try:
            events.append(DetectionEvent.model_validate_json(row["data"]))
        except Exception:
            pass
    return events

@app.get("/api/v1/incidents/{incident_id}/entities", response_model=List[IncidentEntity])
def get_incident_entities(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("SELECT * FROM incident_entities WHERE incident_id = ?", (incident_id,))
    return [IncidentEntity(**dict(row)) for row in cursor.fetchall()]

@app.get("/api/v1/incidents/{incident_id}/mitre", response_model=List[ThreatContext])
def get_incident_mitre(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("SELECT * FROM threat_context WHERE incident_id = ?", (incident_id,))
    return [ThreatContext(**dict(row)) for row in cursor.fetchall()]

@app.get("/api/v1/mitre/matrix")
def get_mitre_matrix(token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("""
        SELECT tc.technique_id, tc.technique_name, tc.tactic, tc.mitre_version,
               COUNT(DISTINCT tc.incident_id) as incident_count,
               COUNT(tce.detection_event_id) as event_count,
               GROUP_CONCAT(DISTINCT tc.incident_id) as incident_ids
        FROM threat_context tc
        LEFT JOIN threat_context_evidence tce ON tc.context_id = tce.context_id
        GROUP BY tc.technique_id, tc.technique_name, tc.tactic, tc.mitre_version
    """)
    matrix = []
    for row in cursor.fetchall():
        d = dict(row)
        d["incident_ids"] = [i.strip() for i in d["incident_ids"].split(",") if i.strip()] if d.get("incident_ids") else []
        matrix.append(d)
    return matrix

@app.get("/api/v1/incidents/{incident_id}/assessment", response_model=Assessment)

def get_incident_assessment(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("SELECT latest_assessment_id FROM incidents WHERE incident_id = ?", (incident_id,))
    row = cursor.fetchone()
    if not row or not row["latest_assessment_id"]:
        raise HTTPException(status_code=404, detail="Assessment not found")

    a_cursor = db.execute("SELECT * FROM assessments WHERE assessment_id = ?", (row["latest_assessment_id"],))
    a_row = a_cursor.fetchone()
    if not a_row:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return Assessment(**dict(a_row))

@app.get("/api/v1/incidents/{incident_id}/analysis", response_model=Analysis)
def get_incident_analysis(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("SELECT latest_analysis_id FROM incidents WHERE incident_id = ?", (incident_id,))
    row = cursor.fetchone()
    if not row or not row["latest_analysis_id"]:
        raise HTTPException(status_code=404, detail="Analysis not found")

    an_cursor = db.execute("SELECT * FROM analyses WHERE analysis_id = ?", (row["latest_analysis_id"],))
    an_row = an_cursor.fetchone()
    if not an_row:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return Analysis(**dict(an_row))

@app.get("/api/v1/incidents/{incident_id}/decision", response_model=GovernanceDecision)
def get_incident_decision(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.execute("SELECT decision_id FROM governance_state WHERE incident_id = ? AND status = 'DECIDED'", (incident_id,))
    row = cursor.fetchone()
    if not row or not row["decision_id"]:
        raise HTTPException(status_code=404, detail="Decision not found")

    gd_cursor = db.execute("SELECT * FROM governance_decisions WHERE decision_id = ?", (row["decision_id"],))
    gd_row = gd_cursor.fetchone()
    if not gd_row:
        raise HTTPException(status_code=404, detail="Decision not found")
    return GovernanceDecision(**dict(gd_row))

@app.get("/api/v1/incidents/{incident_id}/history", response_model=ProvenanceHistory)
def get_incident_history(incident_id: str, token: str = Depends(verify_operator_or_admin_token), db: sqlite3.Connection = Depends(get_db)):
    inc_cursor = db.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    inc_row = inc_cursor.fetchone()
    if not inc_row:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident = Incident(**dict(inc_row))
    assessment = None
    if incident.latest_assessment_id:
        a_row = db.execute("SELECT * FROM assessments WHERE assessment_id = ?", (incident.latest_assessment_id,)).fetchone()
        if a_row: assessment = Assessment(**dict(a_row))

    analysis = None
    if incident.latest_analysis_id:
        an_row = db.execute("SELECT * FROM analyses WHERE analysis_id = ?", (incident.latest_analysis_id,)).fetchone()
        if an_row: analysis = Analysis(**dict(an_row))

    decision = None
    gs_row = db.execute("SELECT decision_id FROM governance_state WHERE incident_id = ? AND status = 'DECIDED'", (incident_id,)).fetchone()
    if gs_row and gs_row["decision_id"]:
        gd_row = db.execute("SELECT * FROM governance_decisions WHERE decision_id = ?", (gs_row["decision_id"],)).fetchone()
        if gd_row: decision = GovernanceDecision(**dict(gd_row))

    historical_decisions = []
    gd_cursor = db.execute("SELECT * FROM governance_decisions WHERE incident_id = ? ORDER BY created_at DESC", (incident_id,))
    for row in gd_cursor.fetchall():
        historical_decisions.append(GovernanceDecision(**dict(row)))

    return ProvenanceHistory(
        incident=incident,
        assessment=assessment,
        analysis=analysis,
        decision=decision,
        historical_decisions=historical_decisions
    )


@app.get("/api/v1/reasoning/health")
def get_reasoning_health(token: str = Depends(verify_operator_or_admin_token)):
    """Read-only status of configured LangGraph reasoning workflow and local Ollama daemon."""
    from app.reasoning_provider import OllamaLLMProvider, load_prompt_cached

    cfg_path = os.path.join(os.path.dirname(__file__), "reasoning_config.json")
    cfg = {}
    if os.path.exists(cfg_path):
        try:
            cfg = json.loads(load_prompt_cached(cfg_path))
        except Exception:
            cfg = {}
    provider_name = (os.getenv("TGAM_REASONING_PROVIDER") or cfg.get("provider") or "mock").strip().lower()
    ollama_cfg = dict(cfg.get("ollama") or {})
    base_url = (os.getenv("OLLAMA_BASE_URL") or ollama_cfg.get("base_url") or "http://127.0.0.1:11434").strip()
    model = (os.getenv("OLLAMA_MODEL") or ollama_cfg.get("preferred_model") or cfg.get("model") or "qwen3:4b").strip()
    prov = None
    try:
        prov = OllamaLLMProvider(base_url=base_url)
        ollama_status = prov.check_health(model=model, timeout_seconds=1.0)
    except Exception as exc:
        logger.warning("Reasoning health check failed: %s", exc)
        ollama_status = {"reachable": False, "base_url": base_url, "models": [], "requested_model_present": False, "detail": "Reasoning provider unreachable"}
    finally:
        if prov is not None:
            prov.close()
    lg_cfg = dict(cfg.get("langgraph") or {})
    return {
        "langgraph_enabled": bool(lg_cfg.get("enabled", True)),
        "graph_version": lg_cfg.get("graph_version", "langgraph_v1"),
        "configured_provider": provider_name,
        "preferred_model": model,
        "ollama_health": ollama_status,
    }

def _extract_allowlisted_governance_policy(raw_cfg: Dict[str, Any], source: str) -> GovernancePolicyResponse:
    """Validate and project only explicitly allowlisted, non-sensitive governance policy metadata."""
    if not isinstance(raw_cfg, dict):
        raise ValueError("Governance policy configuration must be a JSON object")

    required_keys = (
        "policy_version",
        "config_version",
        "environment",
        "trust_policy",
        "risk_policy",
        "confidence_threshold",
        "severity_policy",
        "verification_policy",
        "autonomous_action_allowlist",
        "mitre_restrictions",
        "approval_timeout_seconds",
    )
    for key in required_keys:
        if key not in raw_cfg:
            raise ValueError(f"Missing required governance policy section: {key}")

    def _validate_unit_float_map(section_name: str, expected_keys: Tuple[str, ...]) -> Dict[str, float]:
        section = raw_cfg.get(section_name)
        if not isinstance(section, dict) or not section:
            raise ValueError(f"Invalid {section_name} section")
        cleaned: Dict[str, float] = {}
        for k in expected_keys:
            if k not in section:
                raise ValueError(f"Missing key {k} in {section_name}")
            val = section[k]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not (0.0 <= float(val) <= 1.0):
                raise ValueError(f"Policy threshold {section_name}.{k} out of range [0.0, 1.0]")
            cleaned[k] = float(val)
        return cleaned

    trust_policy = _validate_unit_float_map(
        "trust_policy", ("global_reject_max_trust_threshold", "auto_approve_min_trust")
    )
    risk_policy = _validate_unit_float_map(
        "risk_policy", ("auto_approve_max_risk",)
    )
    if "global_reject_min_risk_threshold" in raw_cfg.get("risk_policy", {}):
        legacy_risk_val = raw_cfg["risk_policy"]["global_reject_min_risk_threshold"]
        if (
            isinstance(legacy_risk_val, bool)
            or not isinstance(legacy_risk_val, (int, float))
            or not (0.0 <= float(legacy_risk_val) <= 1.0)
        ):
            raise ValueError("Policy threshold risk_policy.global_reject_min_risk_threshold out of range [0.0, 1.0]")
        risk_policy["global_reject_min_risk_threshold"] = float(legacy_risk_val)
    confidence_threshold = _validate_unit_float_map(
        "confidence_threshold", ("auto_approve_min_confidence",)
    )

    severity_raw = raw_cfg.get("severity_policy")
    if not isinstance(severity_raw, dict) or not severity_raw:
        raise ValueError("Invalid severity_policy section")
    severity_policy = {
        str(k): str(v) for k, v in severity_raw.items() if isinstance(k, str) and isinstance(v, str)
    }
    if not severity_policy:
        raise ValueError("Empty severity_policy section")

    verification_raw = raw_cfg.get("verification_policy")
    if not isinstance(verification_raw, dict) or not verification_raw:
        raise ValueError("Invalid verification_policy section")
    verification_policy = {
        str(k): str(v) for k, v in verification_raw.items() if isinstance(k, str) and isinstance(v, str)
    }
    if not verification_policy:
        raise ValueError("Empty verification_policy section")

    allowlist_raw = raw_cfg.get("autonomous_action_allowlist")
    if not isinstance(allowlist_raw, list):
        raise ValueError("autonomous_action_allowlist must be a list")
    autonomous_action_allowlist = [str(item) for item in allowlist_raw if isinstance(item, str) and item.strip()]

    mitre_raw = raw_cfg.get("mitre_restrictions")
    if not isinstance(mitre_raw, dict):
        raise ValueError("mitre_restrictions must be a dictionary")
    mitre_restrictions = {
        str(tactic): [str(act) for act in actions if isinstance(act, str)]
        for tactic, actions in mitre_raw.items()
        if isinstance(tactic, str) and isinstance(actions, list)
    }

    timeout_raw = raw_cfg.get("approval_timeout_seconds")
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, int) or timeout_raw <= 0:
        raise ValueError("approval_timeout_seconds must be a positive integer")

    return GovernancePolicyResponse(
        policy_version=str(raw_cfg["policy_version"]),
        config_version=str(raw_cfg["config_version"]),
        environment=str(raw_cfg["environment"]),
        source=source,
        precedence_order=["REJECT", "HOLD", "HUMAN_APPROVAL", "AUTO_APPROVE"],
        trust_policy=trust_policy,
        risk_policy=risk_policy,
        confidence_threshold=confidence_threshold,
        severity_policy=severity_policy,
        verification_policy=verification_policy,
        autonomous_action_allowlist=autonomous_action_allowlist,
        mitre_restrictions=mitre_restrictions,
        approval_timeout_seconds=timeout_raw,
    )


@app.get("/api/v1/governance/policy", response_model=GovernancePolicyResponse)
def get_governance_policy(principal: str = Depends(verify_operator_or_admin_token)):
    """Return read-only, allowlisted governance policy metadata from the active policy engine or config."""
    if (
        governance_worker is not None
        and getattr(governance_worker, "is_valid", False)
        and getattr(governance_worker, "engine", None) is not None
        and isinstance(getattr(governance_worker.engine, "config", None), dict)
    ):
        try:
            return _extract_allowlisted_governance_policy(governance_worker.engine.config, "effective_worker")
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Effective governance policy configuration is invalid: {exc}",
            ) from exc

    cfg_path = os.path.join(os.path.dirname(__file__), "governance_config.json")
    if not os.path.exists(cfg_path):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Governance policy configuration is unavailable",
        )
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            raw_cfg = json.load(f)
        return _extract_allowlisted_governance_policy(raw_cfg, "config_file")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Governance policy configuration is unavailable or invalid",
        ) from exc


@app.post("/api/v1/incidents/{incident_id}/governance/override", status_code=status.HTTP_501_NOT_IMPLEMENTED)
def override_decision(incident_id: str, req: AnalystOverrideRequest, token: str = Depends(verify_operator_or_admin_token)):
    raise HTTPException(
        status_code=501,
        detail="Current architecture enforces unique (incident, assessment, analysis) decisions and does not support append-only analyst overrides."
    )

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@app.get("/api/v1/incidents/{incident_id}/governance", response_model=IncidentGovernanceStatus)
def get_incident_governance_status(
    incident_id: str,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    inc = db.execute(
        "SELECT incident_id, latest_assessment_id, latest_analysis_id FROM incidents WHERE incident_id = ?",
        (incident_id,),
    ).fetchone()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    gs = db.execute("SELECT * FROM governance_state WHERE incident_id = ?", (incident_id,)).fetchone()
    if not gs:
        raise HTTPException(status_code=404, detail="Governance state not found for incident")

    from app.canonical import compute_payload_hash
    from app.governance_binding import compute_incident_evidence_revision, is_approval_expired

    decision = None
    reason = None
    gd_policy_ver = None
    gd_config_ver = None
    gd_ev_rev = None
    gd_expires = None
    gd_input_snapshot = None
    gd_actions_digest = None
    if gs["decision_id"]:
        gd = db.execute(
            """
            SELECT decision, reason, policy_version, config_version, evidence_revision,
                   expires_at, input_snapshot, authorized_actions_digest
            FROM governance_decisions WHERE decision_id = ?
            """,
            (gs["decision_id"],)
        ).fetchone()
        if gd:
            decision = gd["decision"]
            reason = gd["reason"]
            gd_policy_ver = gd["policy_version"]
            gd_config_ver = gd["config_version"]
            gd_ev_rev = gd["evidence_revision"]
            gd_expires = gd["expires_at"]
            gd_input_snapshot = gd["input_snapshot"] if "input_snapshot" in gd.keys() else None
            gd_actions_digest = gd["authorized_actions_digest"] if "authorized_actions_digest" in gd.keys() else None

    effective_expires = gs["expires_at"] if "expires_at" in gs.keys() and gs["expires_at"] else gd_expires
    effective_ev_rev = gs["evidence_revision"] if "evidence_revision" in gs.keys() and gs["evidence_revision"] else gd_ev_rev
    effective_approval_status = gs["approval_status"]
    if effective_approval_status == "PENDING" and is_approval_expired(effective_expires, now_dt=_utc_now()):
        effective_approval_status = "EXPIRED"
    elif effective_approval_status == "PENDING":
        stale_pointer = (
            (inc["latest_assessment_id"] and gs["assessment_id"] != inc["latest_assessment_id"])
            or (inc["latest_analysis_id"] and gs["analysis_id"] != inc["latest_analysis_id"])
        )
        stale_evidence = bool(effective_ev_rev and compute_incident_evidence_revision(db, incident_id) != effective_ev_rev)
        if stale_pointer or stale_evidence:
            effective_approval_status = "SUPERSEDED"

    # Extract frozen authoritative target bindings from governance_decisions.input_snapshot
    authorized_actions: List[AuthorizedGovernanceAction] = []
    gd_snap: Dict[str, Any] = {}
    if gd_input_snapshot:
        try:
            parsed_snap = json.loads(gd_input_snapshot)
            if isinstance(parsed_snap, dict):
                gd_snap = parsed_snap
        except Exception:
            gd_snap = {}
    expected_digest = (
        gs["authorized_actions_digest"]
        if "authorized_actions_digest" in gs.keys() and gs["authorized_actions_digest"]
        else (gd_actions_digest or gd_snap.get("authorized_actions_digest"))
    )
    raw_bound_actions = gd_snap.get("authorized_actions")
    exposed_digest: Optional[str] = None
    if isinstance(raw_bound_actions, list):
        digest_ok = True
        if expected_digest is not None:
            digest_ok = compute_payload_hash({"authorized_actions": raw_bound_actions}) == expected_digest
        if digest_ok:
            exposed_digest = expected_digest
            for item in raw_bound_actions:
                if not isinstance(item, dict):
                    continue
                rec_id = str(item.get("recommendation_id") or "").strip()
                act_type = str(item.get("action_type") or "").strip().upper()
                tgt_agent = str(item.get("target_agent_id") or "").strip()
                tgt_key = str(item.get("target_key") or "").strip()
                act_fp = str(item.get("action_fingerprint") or "").strip()
                canon_params = item.get("canonical_params")
                ch_epochs_raw = item.get("channel_epochs") if isinstance(item.get("channel_epochs"), list) else []
                valid_target_key = bool(tgt_key) and tgt_key != "pid:|proc:" and not (tgt_key.endswith(":") and "|" not in tgt_key)
                if not (
                    rec_id
                    and act_type
                    and tgt_agent
                    and valid_target_key
                    and act_fp
                    and isinstance(canon_params, dict)
                ):
                    continue
                safe_epochs: List[int] = []
                epochs_valid = True
                for ep in ch_epochs_raw:
                    if ep is None:
                        continue
                    if isinstance(ep, bool) or not isinstance(ep, int):
                        epochs_valid = False
                        break
                    safe_epochs.append(ep)
                if not epochs_valid:
                    continue
                authorized_actions.append(
                    AuthorizedGovernanceAction(
                        recommendation_id=rec_id,
                        action_type=act_type,
                        target_agent_id=tgt_agent,
                        channel_epochs=safe_epochs,
                        target_key=tgt_key,
                        canonical_params=canon_params,
                        action_fingerprint=act_fp,
                    )
                )

    # Recommendations from the governed analysis (never substitute a newer ungoverned analysis)
    recs = []
    target_analysis_id = gs["analysis_id"] or inc["latest_analysis_id"]
    if target_analysis_id:
        an_row = db.execute("SELECT analysis_output FROM analyses WHERE analysis_id = ?", (target_analysis_id,)).fetchone()
        if an_row:
            try:
                an_data = json.loads(an_row["analysis_output"])
                recs = an_data.get("recommendations", [])
            except Exception:
                pass

    # Dispatched commands associated with this incident via structured incident_id column
    cmds = []
    cmd_cursor = db.execute("""
        SELECT * FROM endpoint_commands
        WHERE incident_id = ?
        ORDER BY created_at DESC
    """, (incident_id,))
    for row in cmd_cursor.fetchall():
        d = dict(row)
        if d.get("parameters"):
            try:
                d["parameters"] = json.loads(d["parameters"])
            except Exception:
                pass
        if d.get("result"):
            try:
                d["result"] = json.loads(d["result"])
            except Exception:
                pass
        cmds.append(EndpointCommand(**d))

    return IncidentGovernanceStatus(
        incident_id=incident_id,
        decision_id=gs["decision_id"],
        decision=decision,
        approval_status=effective_approval_status,
        reason=reason,
        expires_at=effective_expires,
        evidence_revision=(gs["evidence_revision"] if "evidence_revision" in gs.keys() and gs["evidence_revision"] else gd_ev_rev),
        policy_version=(gs["policy_version"] if "policy_version" in gs.keys() and gs["policy_version"] else gd_policy_ver),
        config_version=(gs["config_version"] if "config_version" in gs.keys() and gs["config_version"] else gd_config_ver),
        recommendations=recs,
        authorized_actions=authorized_actions,
        authorized_actions_digest=exposed_digest,
        dispatched_commands=cmds,
        updated_at=gs["updated_at"]
    )


def _validate_client_binding_fields(
    req: Any,
    gs: sqlite3.Row,
    gd: Optional[sqlite3.Row],
) -> Optional[str]:
    if getattr(req, "decision_id", None) is not None and req.decision_id != gs["decision_id"]:
        return f"Client decision_id '{req.decision_id}' does not match current decision '{gs['decision_id']}'"
    if getattr(req, "assessment_id", None) is not None and req.assessment_id != gs["assessment_id"]:
        return f"Client assessment_id '{req.assessment_id}' does not match governed assessment '{gs['assessment_id']}'"
    if getattr(req, "analysis_id", None) is not None and req.analysis_id != gs["analysis_id"]:
        return f"Client analysis_id '{req.analysis_id}' does not match governed analysis '{gs['analysis_id']}'"
    gs_ev = gs["evidence_revision"] if "evidence_revision" in gs.keys() and gs["evidence_revision"] else (gd["evidence_revision"] if gd and "evidence_revision" in gd.keys() else None)
    if getattr(req, "evidence_revision", None) is not None and req.evidence_revision != gs_ev:
        return f"Client evidence_revision '{req.evidence_revision}' does not match governed revision '{gs_ev}'"
    gs_pol = gs["policy_version"] if "policy_version" in gs.keys() and gs["policy_version"] else (gd["policy_version"] if gd else None)
    if getattr(req, "policy_version", None) is not None and req.policy_version != gs_pol:
        return f"Client policy_version '{req.policy_version}' does not match governed policy_version '{gs_pol}'"
    gs_cfg = gs["config_version"] if "config_version" in gs.keys() and gs["config_version"] else (gd["config_version"] if gd else None)
    if getattr(req, "config_version", None) is not None and req.config_version != gs_cfg:
        return f"Client config_version '{req.config_version}' does not match governed config_version '{gs_cfg}'"
    return None


@app.post("/api/v1/incidents/{incident_id}/governance/approve")
def approve_governance_mitigation(
    incident_id: str,
    req: GovernanceApprovalRequest,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    from app.canonical import compute_payload_hash
    from app.governance_binding import (
        build_authorized_action_set,
        compute_action_fingerprint,
        compute_incident_evidence_revision,
        compute_policy_fingerprint,
        extract_target_key,
        is_approval_expired,
    )
    from app.response_bridge import (
        SUPPORTED_RESPONSE_ACTIONS,
        IneligibleEvidenceError,
        build_endpoint_command_params,
        dispatch_governed_response,
        get_incident_endpoint_targets,
    )

    now_dt = _utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_iso = now_dt.astimezone(timezone.utc).isoformat()

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        inc = db.execute(
            "SELECT incident_id, max_severity, latest_assessment_id, latest_analysis_id FROM incidents WHERE incident_id = ?",
            (incident_id,)
        ).fetchone()
        if not inc:
            db.rollback()
            raise HTTPException(status_code=404, detail="Incident not found")

        gs = db.execute("SELECT * FROM governance_state WHERE incident_id = ?", (incident_id,)).fetchone()
        if not gs or gs["status"] != "DECIDED":
            db.rollback()
            raise HTTPException(status_code=400, detail="Incident has not completed governance evaluation")

        gd = db.execute(
            """
            SELECT decision, input_snapshot, policy_version, config_version,
                   evidence_revision, expires_at, policy_fingerprint, authorized_actions_digest
            FROM governance_decisions WHERE decision_id = ?
            """,
            (gs["decision_id"],)
        ).fetchone() if gs["decision_id"] else None
        gd_decision = str(gd["decision"]).upper() if gd and gd["decision"] else None
        if gd_decision != "HUMAN_APPROVAL":
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Mitigation approval is only permitted for HUMAN_APPROVAL decisions (current decision: '{gd_decision or 'UNKNOWN'}')"
            )

        if gs["approval_status"] in ("REJECTED", "EXPIRED", "SUPERSEDED", "APPROVING"):
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Mitigation cannot be approved when approval_status is '{gs['approval_status']}'"
            )

        # Enforce explicit client binding fields before any mutation
        binding_err = _validate_client_binding_fields(req, gs, gd)
        if binding_err:
            db.rollback()
            raise HTTPException(status_code=409, detail=binding_err)

        # Enforce approval_timeout_seconds expiry deadline
        effective_expires = gs["expires_at"] if "expires_at" in gs.keys() and gs["expires_at"] else (gd["expires_at"] if gd and "expires_at" in gd.keys() else None)
        if gs["approval_status"] == "PENDING" and is_approval_expired(effective_expires, now_dt=now_dt):
            db.execute(
                "UPDATE governance_state SET approval_status = 'EXPIRED', updated_at = ? WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'",
                (now_iso, incident_id, gs["decision_id"]),
            )
            db.commit()
            raise HTTPException(status_code=409, detail="Governance approval window has expired")

        # Enforce stale pointer checks against latest assessment/analysis
        if (
            (inc["latest_assessment_id"] and gs["assessment_id"] != inc["latest_assessment_id"])
            or (inc["latest_analysis_id"] and gs["analysis_id"] != inc["latest_analysis_id"])
        ):
            if gs["approval_status"] == "PENDING":
                db.execute(
                    "UPDATE governance_state SET approval_status = 'SUPERSEDED', updated_at = ? WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'",
                    (now_iso, incident_id, gs["decision_id"]),
                )
                db.commit()
            else:
                db.rollback()
            raise HTTPException(status_code=409, detail="Governance decision is superseded by newer assessment or analysis")

        # Enforce immutable evidence revision & authorized action set (reject unbound legacy PENDING approvals)
        expected_ev_rev = gs["evidence_revision"] if "evidence_revision" in gs.keys() and gs["evidence_revision"] else (gd["evidence_revision"] if gd and "evidence_revision" in gd.keys() else None)
        gd_snap: Dict[str, Any] = {}
        if gd and gd["input_snapshot"]:
            try:
                parsed_snap = json.loads(gd["input_snapshot"])
                if isinstance(parsed_snap, dict):
                    gd_snap = parsed_snap
            except Exception:
                gd_snap = {}
        bound_actions = gd_snap.get("authorized_actions")

        if expected_ev_rev is None or not isinstance(bound_actions, list):
            if gs["approval_status"] == "PENDING":
                db.execute(
                    "UPDATE governance_state SET approval_status = 'SUPERSEDED', updated_at = ? WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'",
                    (now_iso, incident_id, gs["decision_id"]),
                )
                db.commit()
            else:
                db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Governance decision lacks immutable authorization binding; a new governed decision is required",
            )

        expected_digest = (
            gs["authorized_actions_digest"]
            if "authorized_actions_digest" in gs.keys() and gs["authorized_actions_digest"]
            else (gd["authorized_actions_digest"] if gd and "authorized_actions_digest" in gd.keys() else gd_snap.get("authorized_actions_digest"))
        )
        if expected_digest is not None:
            actual_digest = compute_payload_hash({"authorized_actions": bound_actions})
            if actual_digest != expected_digest:
                db.rollback()
                raise HTTPException(status_code=409, detail="Stored authorized action set integrity check failed")

        current_ev_rev = compute_incident_evidence_revision(db, incident_id)
        if current_ev_rev != expected_ev_rev:
            if gs["approval_status"] == "PENDING":
                db.execute(
                    "UPDATE governance_state SET approval_status = 'SUPERSEDED', updated_at = ? WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'",
                    (now_iso, incident_id, gs["decision_id"]),
                )
                db.commit()
            else:
                db.rollback()
            raise HTTPException(status_code=409, detail="Incident evidence changed since governance decision; decision superseded")

        # Enforce effective policy/config version & policy_fingerprint match
        if (
            governance_worker is not None
            and getattr(governance_worker, "is_valid", False)
            and getattr(governance_worker, "engine", None) is not None
        ):
            active_pol = governance_worker.engine.policy_version
            active_cfg = governance_worker.engine.config_version
            active_fp = compute_policy_fingerprint(
                governance_worker.engine.config,
                getattr(governance_worker, "adaptive_trust_config", None),
            )
            gs_pol = gs["policy_version"] if "policy_version" in gs.keys() and gs["policy_version"] else gd["policy_version"]
            gs_cfg = gs["config_version"] if "config_version" in gs.keys() and gs["config_version"] else gd["config_version"]
            gs_fp = (
                gs["policy_fingerprint"]
                if "policy_fingerprint" in gs.keys() and gs["policy_fingerprint"]
                else (gd["policy_fingerprint"] if gd and "policy_fingerprint" in gd.keys() else gd_snap.get("policy_fingerprint"))
            )
            if (gs_pol and gs_pol != active_pol) or (gs_cfg and gs_cfg != active_cfg) or (gs_fp and gs_fp != active_fp):
                if gs["approval_status"] == "PENDING":
                    db.execute(
                        "UPDATE governance_state SET approval_status = 'SUPERSEDED', updated_at = ? WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'",
                        (now_iso, incident_id, gs["decision_id"]),
                    )
                    db.commit()
                else:
                    db.rollback()
                raise HTTPException(status_code=409, detail="Effective governance policy or configuration changed; decision superseded")

        # Idempotent check for already-dispatched action or full approval
        if req.action:
            cmds = db.execute(
                "SELECT command_type FROM endpoint_commands WHERE incident_id = ? AND decision_id = ?",
                (incident_id, gs["decision_id"])
            ).fetchall()
            dispatched_types = [c["command_type"].upper() for c in cmds]
            if req.action.strip().upper() in dispatched_types:
                db.rollback()
                return {
                    "acknowledged": True,
                    "incident_id": incident_id,
                    "decision_id": gs["decision_id"],
                    "approval_status": gs["approval_status"],
                    "message": f"Action '{req.action}' already dispatched for this decision",
                    "dispatched_count": 0,
                    "dispatched_commands": []
                }
        elif gs["approval_status"] == "APPROVED":
            db.rollback()
            return {
                "acknowledged": True,
                "incident_id": incident_id,
                "decision_id": gs["decision_id"],
                "approval_status": "APPROVED",
                "message": "Mitigation already approved",
                "dispatched_count": 0,
                "dispatched_commands": []
            }

        # Always load recommendations from the governed analysis_id (never latest_analysis_id)
        recommendations = []
        an_data = {}
        if gs["analysis_id"]:
            an_row = db.execute("SELECT status, analysis_output FROM analyses WHERE analysis_id = ?", (gs["analysis_id"],)).fetchone()
            if an_row:
                try:
                    an_data = json.loads(an_row["analysis_output"])
                    recommendations = an_data.get("recommendations", [])
                except Exception:
                    an_data = {}
                    recommendations = []

        # Revalidate governance eligibility when assessment row is present
        ass_row = db.execute(
            "SELECT status, trust_score, risk_score, input_snapshot FROM assessments WHERE assessment_id = ?",
            (gs["assessment_id"],)
        ).fetchone()
        if ass_row and an_data and governance_worker is not None and getattr(governance_worker, "engine", None) is not None:
            reval_dec = governance_worker.engine.evaluate(
                an_data,
                dict(ass_row),
                inc["max_severity"],
                adaptive_reliability=gd_snap.get("adaptive_reliability_snapshot"),
            )
            if reval_dec.decision in ("HOLD", "REJECT"):
                db.rollback()
                raise HTTPException(status_code=409, detail=f"Revalidation blocked approval ({reval_dec.decision}): {reval_dec.reason}")

        target_action = req.action.strip().upper() if isinstance(req.action, str) and req.action.strip() else None
        if req.action is not None and target_action is None:
            db.rollback()
            raise HTTPException(status_code=422, detail="Action must not be blank")
        if target_action is not None:
            if target_action not in SUPPORTED_RESPONSE_ACTIONS:
                db.rollback()
                raise HTTPException(status_code=422, detail=f"Unsupported response action '{target_action}'")
            rec_types = {str(r.get("type", "")).strip().upper() for r in recommendations if isinstance(r, dict)}
            if target_action not in rec_types:
                db.rollback()
                raise HTTPException(
                    status_code=409,
                    detail=f"Action '{target_action}' is not in governance-eligible recommendations for this decision"
                )

        if req.recommendation_id is not None:
            matching_recs = [
                r
                for idx, r in enumerate(recommendations)
                if isinstance(r, dict) and str(r.get("recommendation_id") or f"rec-{idx + 1}") == req.recommendation_id
            ]
            if not matching_recs:
                db.rollback()
                raise HTTPException(status_code=409, detail=f"recommendation_id '{req.recommendation_id}' not found in governed analysis")
            recommendations = matching_recs

        # Enforce optional target_agent_id / expected_channel_epoch / expected_target_key binding
        if req.target_agent_id is not None or req.expected_channel_epoch is not None or req.expected_target_key is not None:
            targets = get_incident_endpoint_targets(db, incident_id)
            if req.target_agent_id is not None and req.target_agent_id not in targets["agent_ids"]:
                db.rollback()
                raise HTTPException(status_code=409, detail=f"Target agent '{req.target_agent_id}' is not bound to incident")
            if req.expected_channel_epoch is not None:
                ev_epochs = db.execute(
                    """
                    SELECT DISTINCT e.channel_epoch FROM incident_evidence ie
                    JOIN events e ON ie.detection_event_id = e.detection_event_id
                    WHERE ie.incident_id = ?
                    """,
                    (incident_id,),
                ).fetchall()
                epochs = {r["channel_epoch"] for r in ev_epochs if r["channel_epoch"] is not None}
                if req.expected_channel_epoch not in epochs:
                    db.rollback()
                    raise HTTPException(status_code=409, detail=f"Expected channel epoch {req.expected_channel_epoch} does not match incident evidence")
            if req.expected_target_key is not None and target_action is not None:
                agent_for_key = req.target_agent_id or (targets["agent_ids"][0] if targets["agent_ids"] else "")
                try:
                    preview_params = build_endpoint_command_params(
                        target_action, targets, "binding-check", incident_id, req.custom_params, target_agent_id=agent_for_key
                    )
                except ValueError as err:
                    db.rollback()
                    raise HTTPException(status_code=409, detail=str(err)) from err
                actual_key = extract_target_key(target_action, preview_params, agent_for_key)
                if actual_key != req.expected_target_key:
                    db.rollback()
                    raise HTTPException(status_code=409, detail=f"Expected target key '{req.expected_target_key}' does not match resolved '{actual_key}'")

        # Verify every action to be dispatched matches the pre-bound immutable authorized action set
        bound_fps = {str(b.get("action_fingerprint")) for b in bound_actions if isinstance(b, dict) and b.get("action_fingerprint")}
        if req.custom_params is not None and target_action is not None:
            targets_now = get_incident_endpoint_targets(db, incident_id)
            agent_for_fp = req.target_agent_id or (targets_now["agent_ids"][0] if targets_now["agent_ids"] else "")
            try:
                cand_params = build_endpoint_command_params(
                    target_action, targets_now, "binding-check", incident_id, req.custom_params, target_agent_id=agent_for_fp
                )
            except ValueError as err:
                db.rollback()
                raise HTTPException(status_code=409, detail=str(err)) from err
            cand_key = extract_target_key(target_action, cand_params, agent_for_fp)
            cand_fp = compute_action_fingerprint(target_action, agent_for_fp, cand_key, cand_params)
            if cand_fp not in bound_fps:
                db.rollback()
                raise HTTPException(status_code=409, detail="Requested action parameters deviate from bound authorized action fingerprint")
        else:
            current_actions = build_authorized_action_set(db, incident_id, recommendations)
            for ca in current_actions:
                if target_action is not None and ca["action_type"] != target_action:
                    continue
                if ca["action_fingerprint"] not in bound_fps:
                    db.rollback()
                    raise HTTPException(status_code=409, detail="Current action parameters or target drifted from bound authorized action set")
                matching_bound = [b for b in bound_actions if isinstance(b, dict) and b.get("action_fingerprint") == ca["action_fingerprint"]]
                if not matching_bound or matching_bound[0].get("channel_epochs") != ca.get("channel_epochs"):
                    db.rollback()
                    raise HTTPException(status_code=409, detail="Endpoint channel epoch drifted from bound authorized action set")

        # Atomic CAS transition on governance_state when transitioning from PENDING
        if gs["approval_status"] == "PENDING":
            cas = db.execute(
                """
                UPDATE governance_state
                SET approval_status = 'APPROVING', updated_at = ?
                WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'
                """,
                (now_iso, incident_id, gs["decision_id"]),
            )
            if cas.rowcount == 0:
                db.rollback()
                raise HTTPException(status_code=409, detail="Concurrent approval state transition detected")

        try:
            dispatched = dispatch_governed_response(
                db,
                incident_id,
                recommendations=recommendations,
                approved_by=req.analyst_name or "soc_analyst",
                target_action=target_action,
                custom_params=req.custom_params,
                commit=False,
                decision_id=gs["decision_id"],
            )
        except IneligibleEvidenceError as err:
            db.rollback()
            raise HTTPException(status_code=409, detail=str(err)) from err
        except ValueError as err:
            db.rollback()
            raise HTTPException(status_code=422, detail=str(err)) from err

        # Verify queued commands match the pre-bound immutable action fingerprints before committing
        queued_rows = db.execute(
            "SELECT action_fingerprint FROM endpoint_commands WHERE incident_id = ? AND decision_id = ?",
            (incident_id, gs["decision_id"]),
        ).fetchall()
        for qr in queued_rows:
            if qr["action_fingerprint"] not in bound_fps:
                db.rollback()
                raise HTTPException(status_code=409, detail="Queued command fingerprint does not match bound authorized action set")

        db.execute("""
            UPDATE governance_state
            SET approval_status = 'APPROVED',
                approved_by = ?,
                decided_at = COALESCE(decided_at, ?),
                updated_at = ?
            WHERE incident_id = ? AND decision_id = ?
        """, (req.analyst_name or "soc_analyst", now_iso, now_iso, incident_id, gs["decision_id"]))
        db.commit()

        return {
            "acknowledged": True,
            "incident_id": incident_id,
            "decision_id": gs["decision_id"],
            "approval_status": "APPROVED",
            "approved_by": req.analyst_name or "soc_analyst",
            "dispatched_count": len(dispatched),
            "dispatched_commands": dispatched
        }
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise


@app.post("/api/v1/incidents/{incident_id}/governance/reject")
def reject_governance_mitigation(
    incident_id: str,
    req: GovernanceRejectionRequest,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    from app.governance_binding import is_approval_expired

    now_dt = _utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_iso = now_dt.astimezone(timezone.utc).isoformat()

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        inc = db.execute("SELECT incident_id FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        if not inc:
            db.rollback()
            raise HTTPException(status_code=404, detail="Incident not found")

        gs = db.execute("SELECT * FROM governance_state WHERE incident_id = ?", (incident_id,)).fetchone()
        if not gs or gs["status"] != "DECIDED":
            db.rollback()
            raise HTTPException(status_code=400, detail="Incident has not completed governance evaluation")

        gd = db.execute(
            """
            SELECT decision, input_snapshot, policy_version, config_version,
                   evidence_revision, expires_at, policy_fingerprint, authorized_actions_digest
            FROM governance_decisions WHERE decision_id = ?
            """,
            (gs["decision_id"],)
        ).fetchone() if gs["decision_id"] else None
        gd_decision = str(gd["decision"]).upper() if gd and gd["decision"] else None
        if gd_decision != "HUMAN_APPROVAL":
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Mitigation rejection is only permitted for HUMAN_APPROVAL decisions (current decision: '{gd_decision or 'UNKNOWN'}')"
            )

        binding_err = _validate_client_binding_fields(req, gs, gd)
        if binding_err:
            db.rollback()
            raise HTTPException(status_code=409, detail=binding_err)

        if gs["approval_status"] in ("APPROVED", "AUTO_APPROVED", "APPROVING", "EXPIRED", "SUPERSEDED"):
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Cannot reject mitigation when approval_status is '{gs['approval_status']}'"
            )

        effective_expires = gs["expires_at"] if "expires_at" in gs.keys() and gs["expires_at"] else (gd["expires_at"] if gd and "expires_at" in gd.keys() else None)
        if gs["approval_status"] == "PENDING" and is_approval_expired(effective_expires, now_dt=now_dt):
            db.execute(
                "UPDATE governance_state SET approval_status = 'EXPIRED', updated_at = ? WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'",
                (now_iso, incident_id, gs["decision_id"]),
            )
            db.commit()
            raise HTTPException(status_code=409, detail="Governance approval window has expired")

        if gs["approval_status"] == "REJECTED":
            db.rollback()
            return {
                "acknowledged": True,
                "incident_id": incident_id,
                "decision_id": gs["decision_id"],
                "approval_status": "REJECTED",
                "rejected_by": req.analyst_name or "soc_analyst",
                "reason": req.reason
            }

        cas = db.execute("""
            UPDATE governance_state
            SET approval_status = 'REJECTED',
                approved_by = ?,
                decided_at = ?,
                updated_at = ?
            WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'
        """, (req.analyst_name or "soc_analyst", now_iso, now_iso, incident_id, gs["decision_id"]))
        if cas.rowcount == 0:
            db.rollback()
            raise HTTPException(status_code=409, detail="Concurrent approval/rejection state transition detected")
        db.commit()

        return {
            "acknowledged": True,
            "incident_id": incident_id,
            "decision_id": gs["decision_id"],
            "approval_status": "REJECTED",
            "rejected_by": req.analyst_name or "soc_analyst",
            "reason": req.reason
        }
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise


@app.post("/api/v1/incidents/{incident_id}/governance/rollback")
def request_governed_rollback(
    incident_id: str,
    req: GovernanceRollbackRequest,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    now_dt = _utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_iso = now_dt.astimezone(timezone.utc).isoformat()

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        parent = db.execute(
            "SELECT * FROM endpoint_commands WHERE command_id = ? AND incident_id = ?",
            (req.parent_command_id, incident_id),
        ).fetchone()
        if not parent:
            db.rollback()
            raise HTTPException(status_code=404, detail="Parent command not found for this incident")

        orig_action = str(parent["command_type"] or "").strip().upper()
        if orig_action in IRREVERSIBLE_RESPONSE_ACTIONS:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"ROLLBACK_NOT_SUPPORTED: '{orig_action}' is irreversible")

        recovery_action = ROLLBACK_ACTION_MAP.get(orig_action)
        if not recovery_action:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Action '{orig_action}' has no governed rollback mapping")

        if parent["parent_command_id"] is not None:
            db.rollback()
            raise HTTPException(status_code=409, detail="Cannot roll back a rollback command")

        if parent["status"] not in ("EXECUTED", "PARTIAL_SUCCESS", "SIMULATED"):
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Parent command status '{parent['status']}' is not eligible for rollback",
            )

        pre_digest = parent["pre_action_state_digest"]
        rb_meta: Dict[str, Any] = {}
        if parent["rollback_metadata"]:
            try:
                rb_meta = json.loads(parent["rollback_metadata"])
            except Exception:
                rb_meta = {}
        if not pre_digest or rb_meta.get("rollback_eligible") is not True:
            db.rollback()
            raise HTTPException(status_code=409, detail="Parent command lacks verified pre-action state / rollback eligibility")

        if req.expected_pre_action_state_digest and req.expected_pre_action_state_digest != pre_digest:
            db.rollback()
            raise HTTPException(status_code=409, detail="Pre-action state digest mismatch")

        affected_resource = str(rb_meta.get("affected_resource") or parent["target_key"] or "")
        if req.expected_affected_resource and req.expected_affected_resource != affected_resource:
            db.rollback()
            raise HTTPException(status_code=409, detail="Affected resource identity mismatch")

        ep = db.execute("SELECT eligibility_status FROM endpoints WHERE agent_id = ?", (parent["agent_id"],)).fetchone()
        if not ep or str(ep["eligibility_status"] or "ACTIVE").strip().upper() != "ACTIVE":
            db.rollback()
            raise HTTPException(status_code=409, detail="Target endpoint is not ACTIVE")

        if parent["rollback_status"] in ("ROLLBACK_PENDING", "ROLLBACK_AUTHORIZED", "ROLLBACK_EXECUTING", "ROLLED_BACK"):
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Rollback already in state '{parent['rollback_status']}'")

        exec_mode = resolve_server_execution_mode()
        parent_sim_only = bool(parent["simulation_only"]) if parent["simulation_only"] in (0, 1) else True
        is_synthetic = bool(rb_meta.get("synthetic_state", False)) or parent["status"] == "SIMULATED"
        sim_only = parent_sim_only or is_synthetic or (not is_real_action_allowed(recovery_action))

        try:
            orig_params = json.loads(parent["parameters"]) if parent["parameters"] else {}
        except Exception:
            orig_params = {}
        recovery_params: Dict[str, Any] = {
            "incident_id": incident_id,
            "parent_command_id": parent["command_id"],
            "pre_action_state_digest": pre_digest,
            "reason": req.reason,
            "approved_by": req.analyst_name or "soc_analyst",
            "dispatched_at": now_iso,
        }
        if recovery_action == "UNBLOCK_SOURCE":
            recovery_params["ip"] = orig_params.get("ip")
            recovery_params["expected_rule_name"] = rb_meta.get("rule_name") or f"TGAM-SOC-Block-{orig_params.get('ip')}-{parent['command_id'][:8]}"
        elif recovery_action == "ENABLE_ACCOUNT":
            recovery_params["username"] = orig_params.get("username")
            recovery_params["domain"] = orig_params.get("domain")
            recovery_params["target_account_id"] = orig_params.get("target_account_id")
            recovery_params["target_agent_id"] = parent["agent_id"]
            recovery_params["target_hostname"] = orig_params.get("target_hostname")
            if rb_meta.get("account_sid"):
                recovery_params["account_sid"] = rb_meta["account_sid"]
        elif recovery_action == "RESTORE_HOST":
            recovery_params["expected_rule_names"] = rb_meta.get("rule_names") or []

        target_key = extract_target_key(recovery_action, recovery_params, parent["agent_id"])
        recovery_fp = compute_action_fingerprint(recovery_action, parent["agent_id"], target_key, recovery_params)

        if (
            governance_worker is not None
            and getattr(governance_worker, "is_valid", False)
            and getattr(governance_worker, "engine", None) is not None
        ):
            rec_pol_fp = compute_policy_fingerprint(
                governance_worker.engine.config,
                getattr(governance_worker, "adaptive_trust_config", None),
            )
        else:
            rec_pol_fp = parent["policy_fingerprint"] or compute_policy_fingerprint({"policy_version": "v2.0", "config_version": "v2.0"})

        expires_at_iso = (now_dt + timedelta(seconds=get_command_ttl_seconds())).isoformat()
        rb_auth_id = str(uuid.uuid4())
        rb_cmd_id = str(uuid.uuid4())

        try:
            epochs = json.loads(parent["channel_epochs"]) if parent["channel_epochs"] else []
        except Exception:
            epochs = []

        envelope = build_governed_rollback_envelope(
            command_id=rb_cmd_id,
            parent_command_id=parent["command_id"],
            rollback_auth_id=rb_auth_id,
            incident_id=incident_id,
            decision_id=parent["decision_id"] or "rollback-decision",
            agent_id=parent["agent_id"],
            channel_epochs=epochs,
            action_type=recovery_action,
            canonical_params=_extract_canonical_params(recovery_params),
            target_key=target_key,
            action_fingerprint=recovery_fp,
            pre_action_state_digest=pre_digest,
            policy_fingerprint=rec_pol_fp,
            created_at=now_iso,
            expires_at=expires_at_iso,
            execution_mode=exec_mode,
            simulation_only=sim_only,
        )
        env_digest = compute_rollback_envelope_digest(envelope)

        try:
            db.execute(
                """
                INSERT INTO rollback_authorizations (
                    rollback_auth_id, incident_id, parent_command_id, rollback_command_id, agent_id,
                    original_action_type, recovery_action_type, affected_resource, pre_action_state_digest,
                    recovery_params_json, recovery_action_fingerprint, recovery_policy_fingerprint,
                    authorized_by, reason, status, expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'AUTHORIZED', ?, ?, ?)
                """,
                (
                    rb_auth_id, incident_id, parent["command_id"], rb_cmd_id, parent["agent_id"],
                    orig_action, recovery_action, affected_resource, pre_digest,
                    json.dumps(recovery_params, sort_keys=True), recovery_fp, rec_pol_fp,
                    req.analyst_name or "soc_analyst", req.reason, expires_at_iso, now_iso, now_iso,
                ),
            )
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Concurrent or duplicate rollback authorization for parent command") from exc

        db.execute(
            """
            INSERT INTO endpoint_commands (
                command_id, agent_id, command_type, parameters, status, result,
                incident_id, decision_id, action_fingerprint, contract_version,
                channel_epochs, target_key, policy_fingerprint, envelope_digest,
                execution_mode, simulation_only, expires_at,
                parent_command_id, rollback_authorization_id, pre_action_state_digest,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'PENDING', NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rb_cmd_id, parent["agent_id"], recovery_action, json.dumps(recovery_params),
                incident_id, parent["decision_id"] or "rollback-decision", recovery_fp, ROLLBACK_CONTRACT_VERSION,
                json.dumps(epochs), target_key, rec_pol_fp, env_digest,
                exec_mode, 1 if sim_only else 0, expires_at_iso,
                parent["command_id"], rb_auth_id, pre_digest, now_iso, now_iso,
            ),
        )
        db.execute(
            """
            UPDATE endpoint_commands
            SET rollback_status = 'ROLLBACK_PENDING',
                rollback_command_id = ?,
                rollback_authorization_id = ?,
                updated_at = ?
            WHERE command_id = ?
            """,
            (rb_cmd_id, rb_auth_id, now_iso, parent["command_id"]),
        )
        record_command_audit(
            db,
            command_id=rb_cmd_id,
            agent_id=parent["agent_id"],
            event_type="ROLLBACK_COMMAND_CREATED",
            from_status=None,
            to_status="PENDING",
            actor=req.analyst_name or "soc_analyst",
            reason=req.reason,
            details={"parent_command_id": parent["command_id"], "rollback_auth_id": rb_auth_id, "simulation_only": sim_only},
            now_iso=now_iso,
        )
        db.commit()
        return {
            "acknowledged": True,
            "rollback_auth_id": rb_auth_id,
            "rollback_command_id": rb_cmd_id,
            "parent_command_id": parent["command_id"],
            "recovery_action_type": recovery_action,
            "simulation_only": sim_only,
            "status": "PENDING",
        }
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise


# ---------------------------------------------------------
# Telemetry Device Management & Remote Commands
# ---------------------------------------------------------

@app.post("/api/v1/endpoints/heartbeat")
def receive_heartbeat(
    payload: EndpointHeartbeat,
    request: Request = None,
    auth_ctx: Tuple[Optional[str], str] = Depends(verify_endpoint_identity),
    db: sqlite3.Connection = Depends(get_db)
):
    auth_agent_id = auth_ctx[0] if isinstance(auth_ctx, tuple) else None
    if auth_agent_id is not None and auth_agent_id != payload.agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Authenticated endpoint identity '{auth_agent_id}' does not match heartbeat agent '{payload.agent_id}'"
        )
    now_dt = _utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_str = now_dt.astimezone(timezone.utc).isoformat()
    caps_list = list(payload.capabilities or [])
    caps_json = json.dumps(caps_list)

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        # Upsert endpoint registry while preserving administrative eligibility_status (ACTIVE/QUARANTINED/RETIRED)
        db.execute("""
            INSERT INTO endpoints (agent_id, hostname, os, ip_address, status, last_heartbeat, agent_version, capabilities)
            VALUES (?, ?, ?, ?, 'ONLINE', ?, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
                hostname = excluded.hostname,
                os = excluded.os,
                ip_address = excluded.ip_address,
                status = 'ONLINE',
                last_heartbeat = excluded.last_heartbeat,
                agent_version = excluded.agent_version,
                capabilities = excluded.capabilities
        """, (payload.agent_id, payload.hostname, payload.os, payload.ip_address, now_str, payload.agent_version, caps_json))

        # Expire overdue commands and stale leases before selecting deliverables
        sweep_expired_and_stale_commands(db, now_dt=now_dt, actor="HEARTBEAT_SWEEP")

        # Retrieve pending commands for this agent
        cursor = db.execute("""
            SELECT * FROM endpoint_commands
            WHERE agent_id = ? AND status = 'PENDING'
            ORDER BY created_at ASC
        """, (payload.agent_id,))

        pending_commands = []
        supports_w4_contract = W4_ENDPOINT_CAPABILITY in caps_list
        delivery_lease_ttl = get_delivery_lease_seconds()

        for row in cursor.fetchall():
            cmd_type = str(row["command_type"] or "").strip().upper()
            is_diagnostic = (cmd_type in READ_ONLY_DIAGNOSTIC_COMMANDS) and (row["incident_id"] is None)

            if is_diagnostic:
                # Safe read-only diagnostic commands remain deliverable
                if transition_command_status_cas(
                    db,
                    row["command_id"],
                    payload.agent_id,
                    ("PENDING",),
                    "SENT",
                    actor="HEARTBEAT_DIAGNOSTIC",
                    event_type="DIAGNOSTIC_DELIVERED",
                    extra_sets={"sent_at": now_str, "attempt_count": int(row["attempt_count"] or 0) + 1},
                    now_iso=now_str,
                ):
                    d = dict(row)
                    d["status"] = "SENT"
                    if d.get("parameters"):
                        try:
                            d["parameters"] = json.loads(d["parameters"])
                        except Exception:
                            pass
                    if d.get("result"):
                        try:
                            d["result"] = json.loads(d["result"])
                        except Exception:
                            pass
                    pending_commands.append(d)
                continue

            # Governed containment command: strict per-agent auth, capability gate, and full W4-A revalidation
            if auth_agent_id is None:
                record_command_audit(
                    db,
                    command_id=row["command_id"],
                    agent_id=payload.agent_id,
                    event_type="DELIVERY_BLOCKED_SHARED_TOKEN",
                    from_status="PENDING",
                    to_status="PENDING",
                    actor="HEARTBEAT_AUTH",
                    reason="Shared SOC_API_TOKEN cannot authorize governed command delivery",
                    now_iso=now_str,
                )
                continue

            if not supports_w4_contract:
                record_command_audit(
                    db,
                    command_id=row["command_id"],
                    agent_id=payload.agent_id,
                    event_type="DELIVERY_BLOCKED_INCOMPATIBLE_ENDPOINT",
                    from_status="PENDING",
                    to_status="PENDING",
                    actor="HEARTBEAT_CAPABILITY_GATE",
                    reason=f"Endpoint lacks required '{W4_ENDPOINT_CAPABILITY}' capability",
                    now_iso=now_str,
                )
                continue

            if request is not None and hasattr(request, "url"):
                enforce_ml_transport_security(request)

            if row["contract_version"] == ROLLBACK_CONTRACT_VERSION:
                is_valid, fail_status, fail_reason, envelope = revalidate_rollback_command(
                    db, row, governance_worker=governance_worker, now_dt=now_dt
                )
            else:
                is_valid, fail_status, fail_reason, envelope = revalidate_governed_command(
                    db, row, governance_worker=governance_worker, now_dt=now_dt
                )
            if not is_valid or envelope is None:
                transition_command_status_cas(
                    db,
                    row["command_id"],
                    payload.agent_id,
                    ("PENDING",),
                    fail_status or "REVOKED",
                    actor="HEARTBEAT_REVALIDATION",
                    event_type="COMMAND_REVALIDATION_FAILED",
                    reason=fail_reason or "Delivery-time revalidation failed",
                    now_iso=now_str,
                )
                continue

            delivery_lease_id = str(uuid.uuid4())
            delivery_lease_exp = (now_dt + timedelta(seconds=delivery_lease_ttl)).isoformat()
            new_attempts = int(row["attempt_count"] or 0) + 1
            if not transition_command_status_cas(
                db,
                row["command_id"],
                payload.agent_id,
                ("PENDING",),
                "SENT",
                actor=f"agent:{auth_agent_id}",
                event_type="COMMAND_DELIVERED",
                extra_sets={
                    "sent_at": now_str,
                    "delivery_lease_id": delivery_lease_id,
                    "delivery_lease_expires_at": delivery_lease_exp,
                    "attempt_count": new_attempts,
                },
                details={"delivery_lease_id": delivery_lease_id, "attempt_count": new_attempts},
                now_iso=now_str,
            ):
                continue

            d = dict(row)
            d["status"] = "SENT"
            d["sent_at"] = now_str
            d["delivery_lease_id"] = delivery_lease_id
            d["delivery_lease_expires_at"] = delivery_lease_exp
            d["attempt_count"] = new_attempts
            d["envelope"] = envelope
            d["simulation_only"] = bool(envelope["simulation_only"])
            if d.get("parameters"):
                try:
                    d["parameters"] = json.loads(d["parameters"])
                except Exception:
                    pass
            if d.get("result"):
                try:
                    d["result"] = json.loads(d["result"])
                except Exception:
                    pass
            pending_commands.append(d)

        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"acknowledged": True, "agent_id": payload.agent_id, "commands": pending_commands}


@app.get("/api/v1/endpoints", response_model=List[EndpointInfo])
def list_endpoints(
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    cursor = db.execute("SELECT * FROM endpoints ORDER BY last_heartbeat DESC")
    endpoints = []
    now = datetime.now(timezone.utc)
    for row in cursor.fetchall():
        d = dict(row)
        try:
            d["capabilities"] = json.loads(d["capabilities"]) if d.get("capabilities") else []
        except Exception:
            d["capabilities"] = []

        try:
            hb_str = d["last_heartbeat"].replace("Z", "+00:00")
            hb_time = datetime.fromisoformat(hb_str)
            if hb_time.tzinfo is None:
                hb_time = hb_time.replace(tzinfo=timezone.utc)
            delta_sec = (now - hb_time).total_seconds()
            if delta_sec > 60:
                d["status"] = "OFFLINE"
            else:
                d["status"] = "ONLINE"
        except Exception:
            d["status"] = "OFFLINE"

        endpoints.append(EndpointInfo(**d))
    return endpoints


@app.delete("/api/v1/endpoints/{agent_id}")
def delete_endpoint(
    agent_id: str,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        ep = db.execute("SELECT 1 FROM endpoints WHERE agent_id = ?", (agent_id,)).fetchone()
        if not ep:
            db.rollback()
            raise HTTPException(status_code=404, detail="Endpoint agent not found")

        # Clean up associated commands first to satisfy foreign keys atomically
        db.execute("DELETE FROM endpoint_commands WHERE agent_id = ?", (agent_id,))
        cursor = db.execute("DELETE FROM endpoints WHERE agent_id = ?", (agent_id,))
        if cursor.rowcount == 0:
            db.rollback()
            raise HTTPException(status_code=404, detail="Endpoint agent not found")
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise
    return {"acknowledged": True, "agent_id": agent_id, "deleted": True}


READ_ONLY_DIAGNOSTIC_COMMANDS = {"PING", "GET_HEALTH", "GET_STATUS"}

@app.post("/api/v1/endpoints/{agent_id}/commands", response_model=EndpointCommand, status_code=status.HTTP_201_CREATED)
def dispatch_command(
    agent_id: str,
    cmd_in: EndpointCommandCreate,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    norm_cmd = cmd_in.command_type.strip().upper()
    if norm_cmd not in READ_ONLY_DIAGNOSTIC_COMMANDS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Disruptive manual command dispatch is disabled; use the governed analyst-approved response workflow",
        )

    cmd_id = str(uuid.uuid4())
    now_str = datetime.now(timezone.utc).isoformat()
    params_json = json.dumps(cmd_in.parameters or {})

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        ep = db.execute("SELECT 1 FROM endpoints WHERE agent_id = ?", (agent_id,)).fetchone()
        if not ep:
            db.rollback()
            raise HTTPException(status_code=404, detail="Endpoint agent not found")

        db.execute("""
            INSERT INTO endpoint_commands (command_id, agent_id, command_type, parameters, status, result, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'PENDING', NULL, ?, ?)
        """, (cmd_id, agent_id, norm_cmd, params_json, now_str, now_str))
        db.commit()
    except HTTPException:
        raise
    except sqlite3.IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail="Endpoint agent not found") from exc
    except Exception:
        db.rollback()
        raise

    return EndpointCommand(
        command_id=cmd_id,
        agent_id=agent_id,
        command_type=norm_cmd,
        parameters=cmd_in.parameters,
        status="PENDING",
        result=None,
        created_at=now_str,
        updated_at=now_str
    )


@app.post("/api/v1/endpoints/{agent_id}/commands/{command_id}/ack")
def acknowledge_endpoint_command(
    agent_id: str,
    command_id: str,
    req: EndpointCommandAckRequest,
    request: Request,
    authorization: Optional[str] = Header(None),
    db: sqlite3.Connection = Depends(get_db),
):
    enforce_ml_transport_security(request)
    auth_agent_id, _ = derive_authenticated_agent(authorization)
    if auth_agent_id != agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Authenticated endpoint identity '{auth_agent_id}' does not match path agent '{agent_id}'",
        )

    now_dt = _utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_str = now_dt.astimezone(timezone.utc).isoformat()

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        cur = db.execute(
            "SELECT * FROM endpoint_commands WHERE command_id = ? AND agent_id = ?",
            (command_id, agent_id),
        )
        raw_row = cur.fetchone()
        if not raw_row:
            db.rollback()
            raise HTTPException(status_code=404, detail="Command not found for this agent")
        cmd_row = dict(raw_row) if isinstance(raw_row, sqlite3.Row) else dict(zip([d[0] for d in cur.description], raw_row))

        if (
            cmd_row["delivery_lease_id"] != req.delivery_lease_id
            or cmd_row["action_fingerprint"] != req.action_fingerprint
            or cmd_row["envelope_digest"] != req.envelope_digest
        ):
            db.rollback()
            raise HTTPException(status_code=409, detail="Command acknowledgement binding mismatch")

        if cmd_row["status"] == "ACKED":
            if is_command_expired(cmd_row["expires_at"], now_dt=now_dt):
                transition_command_status_cas(
                    db, command_id, agent_id, ("ACKED",), "EXPIRED",
                    actor=f"agent:{auth_agent_id}", event_type="COMMAND_EXPIRED",
                    reason="Command expired before execution start", now_iso=now_str,
                )
                db.commit()
                raise HTTPException(status_code=409, detail="Command execution deadline expired")
            db.rollback()
            return {"acknowledged": True, "command_id": command_id, "status": "ACKED", "idempotent_duplicate": True}

        if cmd_row["status"] != "SENT":
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Cannot acknowledge command in status '{cmd_row['status']}'")

        if is_command_expired(cmd_row["expires_at"], now_dt=now_dt) or is_command_expired(cmd_row["delivery_lease_expires_at"], now_dt=now_dt):
            target_st = "EXPIRED" if is_command_expired(cmd_row["expires_at"], now_dt=now_dt) else "OUTCOME_UNKNOWN"
            transition_command_status_cas(
                db, command_id, agent_id, ("SENT",), target_st,
                actor=f"agent:{auth_agent_id}",
                event_type="ACK_REJECTED_EXPIRED",
                reason="Command or delivery lease expired before receipt ACK",
                now_iso=now_str,
            )
            db.commit()
            raise HTTPException(status_code=409, detail=f"Command or delivery lease expired (status={target_st})")

        if not transition_command_status_cas(
            db,
            command_id,
            agent_id,
            ("SENT",),
            "ACKED",
            actor=f"agent:{auth_agent_id}",
            event_type="COMMAND_ACKED",
            extra_sets={"acked_at": now_str},
            details={"delivery_lease_id": req.delivery_lease_id},
            now_iso=now_str,
        ):
            db.rollback()
            raise HTTPException(status_code=409, detail="Concurrent command state transition detected")

        db.commit()
        return {"acknowledged": True, "command_id": command_id, "status": "ACKED", "idempotent_duplicate": False}
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise


@app.post("/api/v1/endpoints/{agent_id}/commands/{command_id}/authorize-execution")
def authorize_command_execution(
    agent_id: str,
    command_id: str,
    req: EndpointCommandExecuteAuthRequest,
    request: Request,
    authorization: Optional[str] = Header(None),
    db: sqlite3.Connection = Depends(get_db),
):
    enforce_ml_transport_security(request)
    auth_agent_id, _ = derive_authenticated_agent(authorization)
    if auth_agent_id != agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Authenticated endpoint identity '{auth_agent_id}' does not match path agent '{agent_id}'",
        )

    now_dt = _utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_str = now_dt.astimezone(timezone.utc).isoformat()

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        cur = db.execute(
            "SELECT * FROM endpoint_commands WHERE command_id = ? AND agent_id = ?",
            (command_id, agent_id),
        )
        raw_row = cur.fetchone()
        if not raw_row:
            db.rollback()
            raise HTTPException(status_code=404, detail="Command not found for this agent")
        cmd_row = dict(raw_row) if isinstance(raw_row, sqlite3.Row) else dict(zip([d[0] for d in cur.description], raw_row))

        if (
            cmd_row["delivery_lease_id"] != req.delivery_lease_id
            or cmd_row["action_fingerprint"] != req.action_fingerprint
            or cmd_row["envelope_digest"] != req.envelope_digest
        ):
            db.rollback()
            raise HTTPException(status_code=409, detail="Execution-start binding mismatch")

        if cmd_row["status"] != "ACKED":
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Execution-start requires ACKED status (current status: '{cmd_row['status']}')",
            )

        if cmd_row["contract_version"] == ROLLBACK_CONTRACT_VERSION:
            is_valid, fail_status, fail_reason, envelope = revalidate_rollback_command(
                db, cmd_row, governance_worker=governance_worker, now_dt=now_dt
            )
        else:
            is_valid, fail_status, fail_reason, envelope = revalidate_governed_command(
                db, cmd_row, governance_worker=governance_worker, now_dt=now_dt
            )
        if not is_valid or envelope is None:
            transition_command_status_cas(
                db,
                command_id,
                agent_id,
                ("ACKED",),
                fail_status or "REVOKED",
                actor=f"agent:{auth_agent_id}",
                event_type="EXECUTION_START_DENIED",
                reason=fail_reason or "Revalidation failed at execution start",
                now_iso=now_str,
            )
            db.commit()
            raise HTTPException(status_code=409, detail=fail_reason or "Command authorization no longer valid")

        cmd_exp_dt = parse_utc_iso(cmd_row["expires_at"])
        raw_exec_exp = now_dt + timedelta(seconds=get_execution_lease_seconds())
        exec_lease_dt = min(cmd_exp_dt, raw_exec_exp) if cmd_exp_dt is not None else raw_exec_exp
        exec_lease_id = str(uuid.uuid4())
        exec_lease_exp = exec_lease_dt.isoformat()
        if not transition_command_status_cas(
            db,
            command_id,
            agent_id,
            ("ACKED",),
            "EXECUTING",
            actor=f"agent:{auth_agent_id}",
            event_type="EXECUTION_AUTHORIZED",
            extra_sets={
                "execution_started_at": now_str,
                "execution_lease_id": exec_lease_id,
                "execution_lease_expires_at": exec_lease_exp,
            },
            details={"execution_lease_id": exec_lease_id, "execution_lease_expires_at": exec_lease_exp},
            now_iso=now_str,
        ):
            db.rollback()
            raise HTTPException(status_code=409, detail="Concurrent command state transition detected")

        if cmd_row["parent_command_id"]:
            db.execute(
                "UPDATE endpoint_commands SET rollback_status = 'ROLLBACK_EXECUTING', updated_at = ? WHERE command_id = ?",
                (now_str, cmd_row["parent_command_id"]),
            )
        db.commit()
        return {
            "authorized": True,
            "command_id": command_id,
            "status": "EXECUTING",
            "execution_lease_id": exec_lease_id,
            "execution_lease_expires_at": exec_lease_exp,
            "execution_mode": envelope["execution_mode"],
            "simulation_only": bool(envelope["simulation_only"]),
        }
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise


@app.post("/api/v1/endpoints/{agent_id}/commands/{command_id}/result")
def submit_command_result(
    agent_id: str,
    command_id: str,
    res: EndpointCommandResult,
    request: Request = None,
    token: Any = Depends(verify_endpoint_identity),
    db: sqlite3.Connection = Depends(get_db)
):
    auth_agent_id = token[0] if isinstance(token, tuple) else None
    if auth_agent_id is not None and auth_agent_id != agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Authenticated endpoint identity '{auth_agent_id}' does not match path agent '{agent_id}'"
        )

    now_str = _utc_now().astimezone(timezone.utc).isoformat()
    outcome = res.status.strip().upper()
    if outcome not in RESULT_REPORTABLE_OUTCOMES:
        raise HTTPException(status_code=422, detail="A valid terminal endpoint outcome is required")
    if outcome == "EXECUTED" and res.result.get("simulated") is True:
        outcome = "SIMULATED"

    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        cur = db.execute(
            "SELECT * FROM endpoint_commands WHERE command_id = ? AND agent_id = ?",
            (command_id, agent_id),
        )
        raw_row = cur.fetchone()
        if not raw_row:
            db.rollback()
            raise HTTPException(status_code=404, detail="Command not found for this agent")
        cmd_row = dict(raw_row) if isinstance(raw_row, sqlite3.Row) else dict(zip([d[0] for d in cur.description], raw_row))

        is_governed = (cmd_row["incident_id"] is not None) or (
            str(cmd_row["command_type"] or "").strip().upper() not in READ_ONLY_DIAGNOSTIC_COMMANDS
        )
        if is_governed and auth_agent_id is None:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Shared SOC_API_TOKEN cannot submit governed command execution results",
            )
        if is_governed and request is not None and hasattr(request, "url"):
            if request is not None and hasattr(request, "url"):
                enforce_ml_transport_security(request)

        if is_governed and res.action_fingerprint is not None and cmd_row["action_fingerprint"] != res.action_fingerprint:
            db.rollback()
            raise HTTPException(status_code=409, detail="Submitted action_fingerprint does not match command")

        if is_governed and res.execution_lease_id is not None and cmd_row["execution_lease_id"] != res.execution_lease_id:
            db.rollback()
            raise HTTPException(status_code=409, detail="Submitted execution_lease_id does not match command")

        if is_governed and cmd_row["simulation_only"] == 1 and outcome in ("EXECUTED", "PARTIAL_SUCCESS", "VERIFICATION_FAILED") and res.result.get("simulated") is not True:
            record_command_audit(
                db,
                command_id=command_id,
                agent_id=agent_id,
                event_type="SIMULATION_MODE_VIOLATION",
                from_status=cmd_row["status"],
                to_status=cmd_row["status"],
                actor=f"agent:{auth_agent_id}",
                reason=f"Real '{outcome}' outcome rejected for simulation_only command",
                details={"reported_status": outcome, "result": res.result or {}},
                now_iso=now_str,
            )
            db.commit()
            raise HTTPException(status_code=409, detail=f"Simulation-only command cannot be accepted as real '{outcome}'")

        result_payload = res.result or {}
        verification_obj = (
            res.verification
            if res.verification is not None
            else (result_payload.get("verification") if isinstance(result_payload, dict) else None)
        )
        v_ok, v_status, v_err = validate_verification_payload(
            cmd_row, outcome, verification_obj, is_governed=is_governed
        )
        if not v_ok:
            record_command_audit(
                db,
                command_id=command_id,
                agent_id=agent_id,
                event_type="VERIFICATION_CONTRACT_VIOLATION",
                from_status=cmd_row["status"],
                to_status=cmd_row["status"],
                actor=f"agent:{auth_agent_id}" if auth_agent_id else "shared_token",
                reason=v_err or "Invalid verification evidence",
                details={"reported_status": outcome, "verification": verification_obj},
                now_iso=now_str,
            )
            db.commit()
            raise HTTPException(status_code=409, detail=v_err or "Invalid verification evidence")

        result_json = json.dumps(result_payload)
        verification_json_str = json.dumps(verification_obj, sort_keys=True) if verification_obj is not None else None
        res_hash = compute_payload_hash({"status": outcome, "result": result_payload})
        current_status = cmd_row["status"]

        if current_status in TERMINAL_COMMAND_STATUSES:
            stored_hash = cmd_row["result_hash"]
            if not stored_hash and cmd_row["result"] is not None:
                try:
                    stored_hash = compute_payload_hash({"status": current_status, "result": json.loads(cmd_row["result"])})
                except Exception:
                    stored_hash = None
            if current_status == outcome and stored_hash == res_hash:
                db.rollback()
                return {
                    "acknowledged": True,
                    "command_id": command_id,
                    "status": outcome,
                    "idempotent_duplicate": True,
                }

            audit_event = (
                "LATE_EXECUTION_EVIDENCE"
                if current_status in ("EXPIRED", "REVOKED", "OUTCOME_UNKNOWN")
                else "CONFLICTING_RESULT"
            )
            record_command_audit(
                db,
                command_id=command_id,
                agent_id=agent_id,
                event_type=audit_event,
                from_status=current_status,
                to_status=current_status,
                actor=f"agent:{auth_agent_id}" if auth_agent_id else "shared_token",
                reason=f"Result '{outcome}' arrived while command already in terminal state '{current_status}'",
                details={"reported_status": outcome, "result": result_payload, "result_hash": res_hash},
                now_iso=now_str,
            )
            db.commit()
            raise HTTPException(
                status_code=409,
                detail=f"Cannot overwrite terminal command status '{current_status}' with '{outcome}'",
            )

        if is_governed:
            if outcome in ("REJECTED", "FAILED"):
                allowed_from = ("SENT", "ACKED", "EXECUTING")
            else:
                allowed_from = ("EXECUTING",)
        else:
            allowed_from = ("PENDING", "SENT", "EXECUTING")

        if current_status not in allowed_from:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Invalid result transition from '{current_status}' to '{outcome}'",
            )

        if not transition_command_status_cas(
            db,
            command_id,
            agent_id,
            allowed_from,
            outcome,
            actor=f"agent:{auth_agent_id}" if auth_agent_id else "shared_token",
            event_type="COMMAND_RESULT_RECORDED",
            extra_sets={
                "result": result_json,
                "result_hash": res_hash,
                "verification_status": v_status,
                "verification_json": verification_json_str,
            },
            details={"result_hash": res_hash, "verification_status": v_status},
            now_iso=now_str,
            allow_diagnostic_pending=(not is_governed),
        ):
            db.rollback()
            raise HTTPException(status_code=409, detail="Concurrent command state transition detected")

        if is_governed:
            if cmd_row["parent_command_id"]:
                rb_st = (
                    "ROLLED_BACK"
                    if outcome in ("EXECUTED", "SIMULATED")
                    else (
                        "ROLLBACK_PARTIAL"
                        if outcome == "PARTIAL_SUCCESS"
                        else ("ROLLBACK_OUTCOME_UNKNOWN" if outcome in ("OUTCOME_UNKNOWN", "VERIFICATION_FAILED") else "ROLLBACK_FAILED")
                    )
                )
                db.execute(
                    "UPDATE endpoint_commands SET rollback_status = ?, updated_at = ? WHERE command_id = ?",
                    (rb_st, now_str, cmd_row["parent_command_id"]),
                )
                if cmd_row["rollback_authorization_id"]:
                    db.execute(
                        "UPDATE rollback_authorizations SET status = ?, updated_at = ? WHERE rollback_auth_id = ?",
                        (rb_st, now_str, cmd_row["rollback_authorization_id"]),
                    )
            else:
                cmd_t = str(cmd_row["command_type"] or "").strip().upper()
                if cmd_t in IRREVERSIBLE_RESPONSE_ACTIONS:
                    db.execute(
                        "UPDATE endpoint_commands SET rollback_status = 'ROLLBACK_NOT_SUPPORTED', updated_at = ? WHERE command_id = ?",
                        (now_str, command_id),
                    )
                elif outcome in ("EXECUTED", "SIMULATED", "PARTIAL_SUCCESS"):
                    pre_dig = result_payload.get("pre_action_state_digest")
                    rb_meta = result_payload.get("rollback_metadata")
                    rb_eligible = bool(pre_dig) and isinstance(rb_meta, dict) and rb_meta.get("rollback_eligible") is True
                    db.execute(
                        """
                        UPDATE endpoint_commands
                        SET rollback_status = ?,
                            pre_action_state_digest = COALESCE(pre_action_state_digest, ?),
                            rollback_metadata = COALESCE(rollback_metadata, ?),
                            updated_at = ?
                        WHERE command_id = ?
                        """,
                        (
                            "ELIGIBLE" if rb_eligible else "NOT_ELIGIBLE",
                            pre_dig,
                            json.dumps(rb_meta, sort_keys=True) if isinstance(rb_meta, dict) else None,
                            now_str,
                            command_id,
                        ),
                    )

        db.commit()
        return {
            "acknowledged": True,
            "command_id": command_id,
            "status": outcome,
            "idempotent_duplicate": False,
        }
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise


@app.get("/api/v1/endpoints/{agent_id}/commands", response_model=List[EndpointCommand])
def get_endpoint_commands(
    agent_id: str,
    limit: int = Query(20, ge=1, le=1000),
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db)
):
    cursor = db.execute("""
        SELECT * FROM endpoint_commands
        WHERE agent_id = ?
        ORDER BY created_at DESC
        LIMIT ?
    """, (agent_id, limit))

    commands = []
    for row in cursor.fetchall():
        d = dict(row)
        if d.get("parameters"):
            try:
                d["parameters"] = json.loads(d["parameters"])
            except Exception:
                pass
        if d.get("result"):
            try:
                d["result"] = json.loads(d["result"])
            except Exception:
                pass
        if d.get("verification_json"):
            try:
                d["verification"] = json.loads(d["verification_json"])
            except Exception:
                pass
        commands.append(EndpointCommand(**d))
    return commands


class AnalystFeedbackRequest(BaseModel):
    detection_event_id: str = Field(..., min_length=1)
    confirmed_label: int = Field(0, ge=-1, le=1)
    analyst_id: str = Field(..., min_length=1)
    source_ref: str = Field(..., min_length=1)
    incident_id: Optional[str] = None
    notes: Optional[str] = None
    model_revision: Optional[str] = None
    supersedes_feedback_id: Optional[str] = None
    revoke: bool = False
    idempotency_key: Optional[str] = None
    related_feedback_id: Optional[str] = None


@app.post("/api/v1/ml/observations", response_model=MLVectorBatchResponseV1)
async def ingest_ml_observations(
    request: Request,
    authorization: Optional[str] = Header(None),
    db: sqlite3.Connection = Depends(get_db),
):
    auth_agent_id, _ = derive_authenticated_agent(authorization)
    enforce_ml_transport_security(request)

    limits = load_ml_ingestion_limits()
    allowed, retry_after, rate_reason = ml_ingestion_rate_limiter.check_and_record(
        auth_agent_id,
        agent_limit=limits.agent_rpm,
        global_limit=limits.global_rpm,
        max_tracked_agents=limits.rate_limit_max_agents,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=rate_reason,
            headers={"Retry-After": str(retry_after)},
        )

    raw_bytes = await read_bounded_request_body(request)
    status_code, resp_data = await asyncio.to_thread(
        ingest_ml_batch_transactional,
        db,
        raw_bytes,
        authenticated_agent_id=auth_agent_id,
        limits=limits,
    )
    return JSONResponse(status_code=status_code, content=resp_data)


@app.get("/api/v1/ml/shadow-scores")
def get_ml_shadow_scores(
    os_name: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    query = "SELECT * FROM ml_shadow_scores WHERE 1=1"
    params: List[Any] = []
    if os_name:
        query += " AND os = ?"
        params.append(os_name.strip().lower())
    if agent_id:
        query += " AND agent_id = ?"
        params.append(agent_id.strip())
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    rows = [dict(r) for r in db.execute(query, params).fetchall()]
    for r in rows:
        for jcol in ("missing_features_json", "feature_contributions_json"):
            if isinstance(r.get(jcol), str):
                try:
                    r[jcol] = json.loads(r[jcol])
                except Exception:
                    pass
    return {"shadow_scores": rows, "count": len(rows)}


@app.get("/api/v1/ml/drift-summary")
def get_ml_drift_summary(
    os_name: Optional[str] = None,
    agent_id: Optional[str] = None,
    feature_family: Optional[str] = None,
    window_hours: float = 24.0,
    max_observations: int = 2000,
    min_samples: int = 30,
    baseline_id: Optional[str] = None,
    token: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        return compute_soc_drift_summary(
            db,
            os_name=os_name,
            agent_id=agent_id,
            feature_family=feature_family,
            window_hours=window_hours,
            max_observations=max_observations,
            min_samples=min_samples,
            baseline_id=baseline_id,
        )
    except ValueError as ve:
        raise HTTPException(status_code=422, detail=str(ve))


def _get_configured_ml_registry():
    reg_dir = os.getenv("SOC_ML_REGISTRY_DIR", "").strip()
    if not reg_dir:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SOC_ML_REGISTRY_DIR is not configured",
        )
    from pathlib import Path
    from app.ml_shadow import _ensure_repo_ml_on_path
    _ensure_repo_ml_on_path()
    from ml.native_ml.registry import NativeModelRegistry
    return NativeModelRegistry(Path(reg_dir))


class ModelCompareRequest(BaseModel):
    candidate_key: str = Field(..., min_length=1)
    incumbent_key: Optional[str] = None
    drift_status: Optional[str] = None


class ModelPromoteRequest(BaseModel):
    model_id: str = Field(..., min_length=1)
    model_version: str = Field(..., min_length=1)
    target_state: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    evidence_ref: str = Field(..., min_length=1)
    expected_current_state: Optional[str] = None
    expected_artifact_hash: Optional[str] = None
    expected_extractor_revision: Optional[str] = None
    comparison_hash: Optional[str] = None
    operation_id: Optional[str] = None
    activate_operational: bool = False


class ModelRollbackRequest(BaseModel):
    os_name: str = Field(..., min_length=1)
    current_model_key: str = Field(..., min_length=1)
    rollback_target_key: Optional[str] = None
    reason: str = Field(..., min_length=1)
    evidence_ref: str = Field(..., min_length=1)
    operation_id: Optional[str] = None
    fallback_to_rules_on_ineligible: bool = False


@app.get("/api/v1/ml/registry/models")
def get_ml_registry_models(
    token: str = Depends(verify_operator_or_admin_token),
):
    reg = _get_configured_ml_registry()
    return reg.list_models()


@app.get("/api/v1/ml/registry/audit")
def get_ml_registry_audit(
    limit: int = Query(100, ge=1, le=1000),
    token: str = Depends(verify_operator_or_admin_token),
):
    reg = _get_configured_ml_registry()
    return {"audit": reg.get_audit_history(limit=limit)}


@app.post("/api/v1/ml/registry/compare")
def post_ml_registry_compare(
    payload: ModelCompareRequest,
    token: str = Depends(verify_operator_or_admin_token),
):
    reg = _get_configured_ml_registry()
    try:
        return reg.compare_candidate_with_incumbent(
            payload.candidate_key,
            incumbent_key=payload.incumbent_key,
            drift_status=payload.drift_status,
        )
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post("/api/v1/ml/registry/promote")
def post_ml_registry_promote(
    payload: ModelPromoteRequest,
    admin_principal: str = Depends(verify_admin_token),
):
    from app.ml_shadow import _ensure_repo_ml_on_path
    _ensure_repo_ml_on_path()
    from ml.native_ml.registry import LifecycleState
    reg = _get_configured_ml_registry()
    try:
        from pathlib import Path
        from app.ai_security import inspect_ml_data_poisoning
        for mrec in reg.list_models():
            if (
                str(mrec.get("model_id") or "") == payload.model_id
                and str(mrec.get("model_version") or "") == payload.model_version
                and mrec.get("manifest_path")
            ):
                dp_res = inspect_ml_data_poisoning(manifest_path=Path(str(mrec["manifest_path"])))
                if dp_res.get("poisoning_indicator_detected"):
                    raise HTTPException(
                        status_code=422,
                        detail=f"Data poisoning / manifest integrity guard blocked promotion: {dp_res.get('anomalies')}",
                    )
        t_state = LifecycleState(payload.target_state.strip().upper())
        exp_state = (
            LifecycleState(payload.expected_current_state.strip().upper())
            if payload.expected_current_state
            else None
        )
        return reg.promote_model(
            payload.model_id,
            payload.model_version,
            t_state,
            approved_by=admin_principal,
            reason=payload.reason,
            evidence_ref=payload.evidence_ref,
            expected_current_state=exp_state,
            expected_artifact_hash=payload.expected_artifact_hash,
            expected_extractor_revision=payload.expected_extractor_revision,
            comparison_hash=payload.comparison_hash,
            operation_id=payload.operation_id,
            activate_operational=payload.activate_operational,
        )
    except HTTPException:
        raise
    except Exception as exc:
        msg = str(exc)
        if "Stale" in msg or "Duplicate" in msg or "Conflicting" in msg:
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=422, detail=msg)


@app.post("/api/v1/ml/registry/rollback")
def post_ml_registry_rollback(
    payload: ModelRollbackRequest,
    admin_principal: str = Depends(verify_admin_token),
):
    reg = _get_configured_ml_registry()
    try:
        return reg.rollback_model(
            payload.os_name,
            payload.current_model_key,
            payload.rollback_target_key,
            approved_by=admin_principal,
            reason=payload.reason,
            evidence_ref=payload.evidence_ref,
            operation_id=payload.operation_id,
            fallback_to_rules_on_ineligible=payload.fallback_to_rules_on_ineligible,
        )
    except Exception as exc:
        msg = str(exc)
        if "Stale" in msg or "Duplicate" in msg or "Conflicting" in msg:
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=422, detail=msg)


@app.post("/api/v1/ml/feedback", status_code=status.HTTP_201_CREATED)
def post_ml_analyst_feedback(
    payload: AnalystFeedbackRequest,
    admin_principal: str = Depends(verify_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        return record_analyst_feedback(
            db,
            detection_event_id=payload.detection_event_id,
            confirmed_label=payload.confirmed_label,
            analyst_id=payload.analyst_id,
            source_ref=payload.source_ref,
            incident_id=payload.incident_id,
            notes=payload.notes,
            authorized_principal=admin_principal,
            model_revision=payload.model_revision,
            supersedes_feedback_id=payload.supersedes_feedback_id,
            revoke=payload.revoke,
            idempotency_key=payload.idempotency_key,
            related_feedback_id=payload.related_feedback_id,
        )
    except ValueError as ve:
        msg = str(ve)
        if "Conflicting feedback" in msg or "rate limit" in msg.lower():
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=422, detail=msg)


class DetectorFeedbackRequest(BaseModel):
    incident_id: str = Field(..., min_length=1)
    detection_event_id: str = Field(..., min_length=1)
    outcome: str = Field(..., min_length=1)
    analyst_id: str = Field(..., min_length=1)
    justification: str = Field(..., min_length=1)
    observed_at: Optional[str] = None
    supersedes_feedback_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    related_feedback_id: Optional[str] = None


@app.post("/api/v1/governance/detector-feedback", status_code=status.HTTP_201_CREATED)
def post_detector_feedback(
    payload: DetectorFeedbackRequest,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.adaptive_trust import record_detector_feedback

    try:
        return record_detector_feedback(
            db,
            incident_id=payload.incident_id,
            detection_event_id=payload.detection_event_id,
            outcome=payload.outcome,
            analyst_id=payload.analyst_id,
            authorized_principal=principal,
            justification=payload.justification,
            observed_at=payload.observed_at,
            supersedes_feedback_id=payload.supersedes_feedback_id,
            idempotency_key=payload.idempotency_key,
            related_feedback_id=payload.related_feedback_id,
            now_dt=_utc_now(),
        )
    except ValueError as ve:
        msg = str(ve)
        if "Conflicting feedback" in msg or "rate limit" in msg.lower():
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=422, detail=msg)


@app.get("/api/v1/governance/detector-reliability")
def get_detector_reliability(
    detector_key: Optional[str] = None,
    include_calibration: bool = False,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.adaptive_trust import (
        compute_detector_calibration,
        compute_detector_reliability,
        load_adaptive_trust_config,
    )

    cfg = load_adaptive_trust_config()
    now_dt = _utc_now()
    if detector_key:
        rows = db.execute(
            "SELECT DISTINCT os, detector_id, detector_revision, model_identity, detection_source FROM detector_feedback WHERE detector_key = ? LIMIT 1",
            (detector_key,),
        ).fetchall()
        est = compute_detector_reliability(db, detector_key, eval_dt=now_dt, config=cfg)
        if include_calibration:
            est["calibration"] = compute_detector_calibration(db, detector_key, eval_dt=now_dt, config=cfg)
        if rows:
            est["identity"] = dict(rows[0])
        return {"config": cfg, "detectors": [est]}

    keys = db.execute(
        "SELECT DISTINCT detector_key, os, detector_id, detector_revision, model_identity, detection_source FROM detector_feedback ORDER BY detector_id ASC"
    ).fetchall()
    detectors = []
    for k in keys:
        est = compute_detector_reliability(db, k["detector_key"], eval_dt=now_dt, config=cfg)
        if include_calibration:
            est["calibration"] = compute_detector_calibration(db, k["detector_key"], eval_dt=now_dt, config=cfg)
        est["identity"] = {
            "os": k["os"],
            "detector_id": k["detector_id"],
            "detector_revision": k["detector_revision"],
            "model_identity": k["model_identity"],
            "detection_source": k["detection_source"],
        }
        detectors.append(est)
    return {"config": cfg, "detectors": detectors}


@app.get("/api/v1/endpoints/{agent_id}/stats")
def get_endpoint_stats(
    agent_id: str,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    ep_row = db.execute(
        "SELECT agent_id, hostname, os, status, last_heartbeat, agent_version, capabilities FROM endpoints WHERE agent_id = ?",
        (agent_id,),
    ).fetchone()
    if not ep_row:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    ep = dict(ep_row)
    ev_count = int(
        db.execute("SELECT COUNT(*) FROM events WHERE agent_id = ?", (agent_id,)).fetchone()[0]
    )
    inc_count = int(
        db.execute(
            """
            SELECT COUNT(DISTINCT ie.incident_id)
            FROM incident_evidence ie
            JOIN events e ON ie.detection_event_id = e.detection_event_id
            WHERE e.agent_id = ?
            """,
            (agent_id,),
        ).fetchone()[0]
    )
    try:
        caps = json.loads(ep["capabilities"]) if isinstance(ep.get("capabilities"), str) else (ep.get("capabilities") or [])
    except Exception:
        caps = []
    return {
        "agent_id": ep["agent_id"],
        "hostname": ep["hostname"],
        "os": ep["os"],
        "status": ep["status"],
        "agent_version": ep["agent_version"],
        "last_heartbeat": ep["last_heartbeat"],
        "capabilities": caps,
        "event_count": ev_count,
        "incident_count": inc_count,
    }


@app.get("/api/v1/threat-intel/iocs")
def list_threat_intel_iocs(
    ioc_type: Optional[str] = None,
    limit: int = 200,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_intel import ensure_threat_intel_schema

    ensure_threat_intel_schema(db)
    safe_limit = max(1, min(int(limit), 1000))
    if ioc_type:
        rows = db.execute(
            "SELECT * FROM threat_intel_iocs WHERE ioc_type = ? ORDER BY ingested_at DESC LIMIT ?",
            (ioc_type.strip().lower(), safe_limit),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM threat_intel_iocs ORDER BY ingested_at DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return {"iocs": [dict(r) for r in rows]}


@app.post("/api/v1/threat-intel/stix-bundle")
def ingest_threat_intel_stix_bundle(
    bundle: Dict[str, Any],
    source: str = "stix_bundle",
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_intel import ingest_stix_bundle

    try:
        result = ingest_stix_bundle(db, bundle, source=source)
        db.commit()
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/api/v1/incidents/{incident_id}/threat-intel")
def get_incident_threat_intel_matches(
    incident_id: str,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_intel import get_persisted_incident_ioc_matches, match_event_against_iocs

    all_matches: List[Dict[str, Any]] = []
    seen_pairs = set()
    for persisted in get_persisted_incident_ioc_matches(db, incident_id):
        key = (persisted["detection_event_id"], persisted["ioc_id"])
        if key not in seen_pairs:
            seen_pairs.add(key)
            all_matches.append(persisted)

    rows = db.execute(
        """
        SELECT e.detection_event_id, e.data
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()
    for r in rows:
        try:
            ev_data = json.loads(r["data"]) if isinstance(r["data"], str) else {}
        except Exception:
            continue
        for m in match_event_against_iocs(db, ev_data):
            key = (r["detection_event_id"], m["ioc_id"])
            if key not in seen_pairs:
                seen_pairs.add(key)
                all_matches.append({"detection_event_id": r["detection_event_id"], **m})
    return {
        "incident_id": incident_id,
        "advisory_only": True,
        "overrides_governance": False,
        "matches": all_matches,
    }


@app.post("/api/v1/threat-intel/refresh")
def trigger_threat_intel_refresh(
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_intel import refresh_taxii_feed

    try:
        res = refresh_taxii_feed(db)
        db.commit()
        return res
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"TAXII refresh failed: {exc}")


@app.get("/api/v1/manager/health")
def get_soc_manager_health(
    principal: str = Depends(verify_operator_or_admin_token),
):
    if soc_manager is None:
        return {"status": "STOPPED", "worker_count": 0, "healthy_count": 0, "workers": {}}
    return soc_manager.get_health_summary()


@app.get("/api/v1/threat-memory")
def list_threat_memory_entries(
    status: str = "ACTIVE",
    limit: int = 100,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_memory import ensure_threat_memory_schema

    ensure_threat_memory_schema(db)
    safe_limit = max(1, min(int(limit), 500))
    rows = db.execute(
        """
        SELECT memory_id, fingerprint, version, status, source_incident_id,
               detection_types_json, mitre_techniques_json, summary,
               trust_score, verification_status, invalidation_reason,
               advisory_only, authorizes_response, created_at, updated_at
        FROM threat_memory_entries
        WHERE status = ?
        ORDER BY updated_at DESC
        LIMIT ?
        """,
        (status.strip().upper(), safe_limit),
    ).fetchall()
    return {"entries": [dict(r) for r in rows], "advisory_only": True, "authorizes_response": False}


@app.get("/api/v1/incidents/{incident_id}/threat-memory")
def get_incident_similar_memories(
    incident_id: str,
    top_k: int = 5,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_memory import retrieve_similar_memories

    ev_rows = db.execute(
        """
        SELECT e.data FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()
    det_types_set = set()
    for r in ev_rows:
        try:
            ev_obj = json.loads(r["data"]) if isinstance(r["data"], str) else (r["data"] or {})
            dt = ev_obj.get("detection_type") if isinstance(ev_obj, dict) else None
            if dt:
                det_types_set.add(str(dt))
        except Exception:
            continue
    det_types = sorted(det_types_set)
    mitre_rows = db.execute("SELECT technique_id FROM threat_context WHERE incident_id = ?", (incident_id,)).fetchall()
    mitre_ids = sorted({str(r["technique_id"]) for r in mitre_rows if r["technique_id"]})
    matches = retrieve_similar_memories(
        db,
        query_text=" ".join(det_types + mitre_ids),
        detection_types=det_types,
        mitre_techniques=mitre_ids,
        exclude_incident_id=incident_id,
        top_k=top_k,
    )
    return {"incident_id": incident_id, "advisory_only": True, "authorizes_response": False, "matches": matches}


@app.post("/api/v1/threat-memory/{memory_id}/invalidate")
def invalidate_threat_memory_endpoint(
    memory_id: str,
    payload: Optional[Dict[str, Any]] = None,
    principal: str = Depends(verify_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_memory import invalidate_memory_entry

    reason = str((payload or {}).get("reason") or "analyst_invalidation")
    ok = invalidate_memory_entry(db, memory_id, reason)
    db.commit()
    if not ok:
        raise HTTPException(status_code=404, detail="Active memory entry not found")
    return {"memory_id": memory_id, "status": "INVALIDATED", "reason": reason}


@app.get("/api/v1/incidents/{incident_id}/graph")
def get_incident_threat_graph_endpoint(
    incident_id: str,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_graph import build_incident_threat_graph

    return build_incident_threat_graph(db, incident_id)


@app.get("/api/v1/threat-graph/summary")
def get_threat_graph_summary_endpoint(
    limit: int = 25,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_graph import build_global_threat_graph_summary

    return build_global_threat_graph_summary(db, limit=limit)


@app.get("/api/v1/system/storage-info")
def get_system_storage_info(
    principal: str = Depends(verify_operator_or_admin_token),
):
    from app.db_compat import get_storage_backend_info
    from app.threat_memory import get_embedding_backend_info

    return {
        "storage": get_storage_backend_info(),
        "embeddings": get_embedding_backend_info(),
    }


@app.get("/api/v1/incidents/{incident_id}/hybrid-status")
def get_incident_hybrid_status(
    incident_id: str,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.ml_shadow import fuse_rule_and_ml_detection

    rows = db.execute(
        """
        SELECT e.detection_event_id, e.data
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()
    fused: List[Dict[str, Any]] = []
    for r in rows:
        ev_id = str(r["detection_event_id"])
        ml_row = db.execute(
            """
            SELECT model_id, model_version, model_score, predicted_anomaly,
                   feature_schema_version, qualification_state, lifecycle_state
            FROM ml_shadow_scores
            WHERE detection_event_id = ?
            ORDER BY created_at DESC LIMIT 1
            """,
            (ev_id,),
        ).fetchone()
        ev_data: Dict[str, Any] = {}
        try:
            ev_data = json.loads(r["data"]) if r["data"] else {}
        except Exception:
            ev_data = {}
        ev_payload = ev_data.get("evidence") if isinstance(ev_data.get("evidence"), dict) else {}
        fused.append(
            fuse_rule_and_ml_detection(
                {
                    "detection_event_id": ev_id,
                    "detection_type": ev_data.get("detection_type"),
                    "os": ev_data.get("os"),
                    "evidence": ev_payload,
                },
                dict(ml_row) if ml_row else None,
            )
        )
    return {"incident_id": incident_id, "fused_detections": fused}


@app.get("/api/v1/threat-categories")
def list_approved_threat_categories(
    principal: str = Depends(verify_operator_or_admin_token),
):
    from app.threat_categories import APPROVED_THREAT_CATEGORIES
    return {"total": len(APPROVED_THREAT_CATEGORIES), "categories": APPROVED_THREAT_CATEGORIES}


@app.get("/api/v1/incidents/{incident_id}/threat-categories")
def get_incident_threat_categories(
    incident_id: str,
    principal: str = Depends(verify_operator_or_admin_token),
    db: sqlite3.Connection = Depends(get_db),
):
    from app.threat_categories import classify_incident_threat_categories
    return classify_incident_threat_categories(db, incident_id)
