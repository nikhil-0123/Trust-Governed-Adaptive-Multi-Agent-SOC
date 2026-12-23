from datetime import datetime, timezone
import importlib.util
import math
from pathlib import Path
import sys
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _load_win_native_features_mod():
    alias = "tgam_win_native_features"
    if alias in sys.modules:
        return sys.modules[alias]
    fpath = (
        Path(__file__).resolve().parents[3]
        / "windows-telemetry"
        / "detection"
        / "native_features.py"
    )
    spec = importlib.util.spec_from_file_location(alias, str(fpath))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load windows native_features module from {fpath}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod

class DetectionEvent(BaseModel):
    detection_event_id: str = Field(..., min_length=1)
    timestamp: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    hostname: str = Field(..., min_length=1)
    os: str = Field(..., min_length=1)
    source_event_id: Optional[str] = None
    detection_type: str = Field(..., min_length=1)
    confidence: float = Field(..., ge=0.0, le=1.0)
    severity: str = Field(..., min_length=1)
    detector_name: str = Field(..., min_length=1)
    detector_version: Optional[str] = "1.0.0"
    evidence: Dict[str, Any]

    @field_validator(
        "detection_event_id", "timestamp", "agent_id", "hostname",
        "os", "detection_type", "severity", "detector_name",
    )
    @classmethod
    def validate_non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Field must not be blank")
        return v

class IncidentEvidence(BaseModel):
    incident_id: str
    detection_event_id: str

class IncidentEntity(BaseModel):
    incident_id: str
    entity_type: str
    entity_value: str

class Incident(BaseModel):
    incident_id: str
    created_at: datetime
    updated_at: datetime
    first_seen: datetime
    last_seen: datetime
    max_severity: str
    status: str
    latest_assessment_id: Optional[str] = None
    latest_analysis_id: Optional[str] = None
    # Enriched Governance & Response Status for real-time dashboard presentation
    governance_decision: Optional[str] = None
    approval_status: Optional[str] = None
    mitigation_dispatched_count: Optional[int] = 0
    dispatched_command_types: Optional[List[str]] = Field(default_factory=list)

class ThreatContext(BaseModel):
    context_id: str
    incident_id: str
    technique_id: str
    technique_name: str
    tactic: str
    mitre_version: str
    mapping_method: str

class Assessment(BaseModel):
    assessment_id: str
    incident_id: str
    trust_score: Optional[float]
    risk_score: Optional[float]
    status: str
    formula_version: str
    config_version: str
    input_snapshot: str
    trust_explanation: Optional[str]
    risk_explanation: Optional[str]
    created_at: str

class Analysis(BaseModel):
    analysis_id: str
    incident_id: str
    assessment_id: str
    status: str
    model_provenance: str
    analysis_output: str
    created_at: str

class GovernanceDecision(BaseModel):
    decision_id: str
    incident_id: str
    assessment_id: str
    analysis_id: str
    decision: str
    reason: str
    policy_version: str
    config_version: str
    created_at: str

class ProvenanceHistory(BaseModel):
    incident: Incident
    assessment: Optional[Assessment] = None
    analysis: Optional[Analysis] = None
    decision: Optional[GovernanceDecision] = None
    historical_decisions: List[GovernanceDecision] = []

class AnalystOverrideRequest(BaseModel):
    action: str
    reason: str

class EndpointHeartbeat(BaseModel):
    agent_id: str = Field(..., min_length=1)
    hostname: str = Field(..., min_length=1)
    os: str = Field(..., min_length=1)
    ip_address: Optional[str] = None
    agent_version: Optional[str] = "1.0.0"
    capabilities: Optional[List[str]] = Field(default_factory=list)

    @field_validator("agent_id", "hostname", "os")
    @classmethod
    def validate_heartbeat_non_blank(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field must not be blank")
        return cleaned

class EndpointCommandCreate(BaseModel):
    command_type: str = Field(..., min_length=1)  # PING, GET_HEALTH, GET_STATUS
    parameters: Optional[Dict[str, Any]] = Field(default_factory=dict)

    @field_validator("command_type")
    @classmethod
    def validate_command_type_non_blank(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("command_type must not be blank")
        return cleaned

class EndpointCommand(BaseModel):
    command_id: str
    agent_id: str
    command_type: str
    parameters: Optional[Dict[str, Any]] = None
    status: str  # PENDING, SENT, ACKED, EXECUTING, EXECUTED, SIMULATED, FAILED, REJECTED, EXPIRED, REVOKED, CANCELLED, OUTCOME_UNKNOWN, VERIFICATION_FAILED, PARTIAL_SUCCESS
    result: Optional[Dict[str, Any]] = None
    incident_id: Optional[str] = None
    decision_id: Optional[str] = None
    action_fingerprint: Optional[str] = None
    contract_version: Optional[str] = None
    execution_mode: Optional[str] = None
    simulation_only: Optional[bool] = None
    expires_at: Optional[str] = None
    revocation_reason: Optional[str] = None
    envelope_digest: Optional[str] = None
    parent_command_id: Optional[str] = None
    rollback_status: Optional[str] = None
    rollback_command_id: Optional[str] = None
    pre_action_state_digest: Optional[str] = None
    verification_status: Optional[str] = None
    verification: Optional[Dict[str, Any]] = None
    created_at: str
    updated_at: str

class GovernanceRollbackRequest(BaseModel):
    parent_command_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=3)
    analyst_name: Optional[str] = "soc_analyst"
    expected_affected_resource: Optional[str] = None
    expected_pre_action_state_digest: Optional[str] = None

class EndpointCommandAckRequest(BaseModel):
    delivery_lease_id: str = Field(..., min_length=1)
    action_fingerprint: str = Field(..., min_length=1)
    envelope_digest: str = Field(..., min_length=1)

class EndpointCommandExecuteAuthRequest(BaseModel):
    delivery_lease_id: str = Field(..., min_length=1)
    action_fingerprint: str = Field(..., min_length=1)
    envelope_digest: str = Field(..., min_length=1)

class EndpointCommandResult(BaseModel):
    status: str  # Terminal endpoint acknowledgment
    result: Dict[str, Any] = Field(default_factory=dict)
    verification: Optional[Dict[str, Any]] = None
    action_fingerprint: Optional[str] = None
    execution_lease_id: Optional[str] = None
    delivery_lease_id: Optional[str] = None

class EndpointInfo(BaseModel):
    agent_id: str
    hostname: str
    os: str
    ip_address: Optional[str] = None
    status: str  # ONLINE, OFFLINE
    last_heartbeat: str
    agent_version: Optional[str] = None
    capabilities: List[str] = Field(default_factory=list)

class GovernanceApprovalRequest(BaseModel):
    decision_id: str = Field(..., min_length=1)
    action: Optional[str] = None  # Specific action to approve (e.g. ISOLATE_HOST or BLOCK_SOURCE), or None for all
    analyst_name: Optional[str] = "soc_analyst"
    reason: Optional[str] = "Analyst approved recommended mitigation"
    custom_params: Optional[Dict[str, Any]] = None
    assessment_id: Optional[str] = None
    analysis_id: Optional[str] = None
    evidence_revision: Optional[str] = None
    policy_version: Optional[str] = None
    config_version: Optional[str] = None
    recommendation_id: Optional[str] = None
    target_agent_id: Optional[str] = None
    expected_channel_epoch: Optional[int] = None
    expected_target_key: Optional[str] = None

    @field_validator("decision_id")
    @classmethod
    def validate_decision_id_non_blank(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("decision_id must not be blank")
        return cleaned

class GovernanceRejectionRequest(BaseModel):
    decision_id: str = Field(..., min_length=1)
    analyst_name: Optional[str] = "soc_analyst"
    reason: str = Field(default="Analyst rejected recommended mitigation", min_length=1)
    assessment_id: Optional[str] = None
    analysis_id: Optional[str] = None
    evidence_revision: Optional[str] = None
    policy_version: Optional[str] = None
    config_version: Optional[str] = None

    @field_validator("decision_id")
    @classmethod
    def validate_reject_decision_id_non_blank(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("decision_id must not be blank")
        return cleaned

    @field_validator("reason")
    @classmethod
    def validate_reason_non_blank(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned

class AuthorizedGovernanceAction(BaseModel):
    recommendation_id: str
    action_type: str
    target_agent_id: str
    channel_epochs: List[int] = Field(default_factory=list)
    target_key: str
    canonical_params: Dict[str, Any] = Field(default_factory=dict)
    action_fingerprint: str


class IncidentGovernanceStatus(BaseModel):
    incident_id: str
    decision_id: Optional[str] = None
    decision: Optional[str] = None
    approval_status: str  # PENDING, AUTO_APPROVED, APPROVED, REJECTED, EXPIRED, SUPERSEDED, NOT_REQUIRED
    reason: Optional[str] = None
    expires_at: Optional[str] = None
    evidence_revision: Optional[str] = None
    policy_version: Optional[str] = None
    config_version: Optional[str] = None
    recommendations: List[Dict[str, Any]] = Field(default_factory=list)
    authorized_actions: List[AuthorizedGovernanceAction] = Field(default_factory=list)
    authorized_actions_digest: Optional[str] = None
    dispatched_commands: List[EndpointCommand] = Field(default_factory=list)
    updated_at: Optional[str] = None


class GovernancePolicyResponse(BaseModel):
    policy_version: str
    config_version: str
    environment: str
    source: str
    precedence_order: List[str] = Field(default_factory=lambda: ["REJECT", "HOLD", "HUMAN_APPROVAL", "AUTO_APPROVE"])
    trust_policy: Dict[str, float]
    risk_policy: Dict[str, float]
    confidence_threshold: Dict[str, float]
    severity_policy: Dict[str, str]
    verification_policy: Dict[str, str]
    autonomous_action_allowlist: List[str]
    mitre_restrictions: Dict[str, List[str]]
    approval_timeout_seconds: int


_HEX64_CHARS = frozenset("0123456789abcdefABCDEF")


def _validate_non_blank_bounded(val: Any, field_name: str, max_len: int = 128) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    cleaned = val.strip()
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} exceeds maximum length {max_len}")
    return cleaned


def _validate_hex64(val: Any, field_name: str) -> str:
    cleaned = _validate_non_blank_bounded(val, field_name, max_len=64)
    if len(cleaned) != 64 or not all(ch in _HEX64_CHARS for ch in cleaned):
        raise ValueError(f"{field_name} must be a 64-character hex SHA-256 digest")
    return cleaned.lower()


def _parse_utc_iso_epoch(val: Any, field_name: str) -> float:
    cleaned = _validate_non_blank_bounded(val, field_name, max_len=64)
    raw = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return dt.astimezone(timezone.utc).timestamp()


class MLGapEventV1(BaseModel):
    """Strict transport gap / collection loss notification record."""

    model_config = ConfigDict(extra="forbid")

    gap_id: str = Field(..., min_length=1, max_length=128)
    channel: str = Field(..., min_length=1, max_length=128)
    gap_kind: Literal[
        "source_collection_gap",
        "ml_transport_queue_eviction",
        "ml_transport_rejected",
        "restart_recovery",
        "state_truncation",
    ]
    gap_start_utc: Optional[str] = Field(default=None, max_length=64)
    gap_end_utc: Optional[str] = Field(default=None, max_length=64)
    dropped_count: int = Field(default=0, ge=0)
    reason: str = Field(..., min_length=1, max_length=256)

    @field_validator("gap_id", "channel", "reason")
    @classmethod
    def _clean_text(cls, v: str, info) -> str:
        max_len = 256 if info.field_name == "reason" else 128
        return _validate_non_blank_bounded(v, info.field_name, max_len=max_len)

    @field_validator("dropped_count", mode="before")
    @classmethod
    def _reject_bool_count(cls, v: Any) -> int:
        if isinstance(v, bool):
            raise ValueError("dropped_count cannot be a boolean")
        return v

    @model_validator(mode="after")
    def _validate_gap_window(self) -> "MLGapEventV1":
        start_ep = _parse_utc_iso_epoch(self.gap_start_utc, "gap_start_utc") if self.gap_start_utc else None
        end_ep = _parse_utc_iso_epoch(self.gap_end_utc, "gap_end_utc") if self.gap_end_utc else None
        if start_ep is not None and end_ep is not None and end_ep < start_ep:
            raise ValueError("gap_end_utc cannot precede gap_start_utc")
        return self


class MLVectorObservationV1(BaseModel):
    """Strict 53-feature Windows native vector observation payload (Option B)."""

    model_config = ConfigDict(extra="forbid")

    observation_id: str
    source_event_id: str = Field(..., min_length=1, max_length=128)
    observation_kind: Literal["routine_source", "derived_detection"]
    detection_event_id: Optional[str] = Field(default=None, max_length=128)
    channel: Literal[
        "Security",
        "System",
        "Microsoft-Windows-Sysmon/Operational",
        "auth.log",
        "proc",
        "proc_snapshot",
        "net_proc",
    ]
    channel_epoch: Optional[int] = Field(default=None, ge=1)
    observed_at_utc: str = Field(..., min_length=1, max_length=64)
    observed_epoch: float
    event_family: Literal[
        "auth",
        "priv_acct",
        "sysmon_proc",
        "sysmon_net",
        "sysmon_dns",
        "ssh_auth",
        "sudo",
        "proc",
        "net_socket",
        "detection",
        "other",
    ]
    feature_schema_version: Literal["windows_native_features_v1", "ubuntu_native_features_v1"]
    feature_extractor_revision: str
    can_predict: bool
    rule_triggered: bool = False
    rule_detection_types: List[str] = Field(default_factory=list, max_length=10)
    feature_values: Dict[str, Optional[float]]
    availability_flags: Dict[str, int]
    unavailable_reasons: Dict[str, str] = Field(default_factory=dict)
    # Note: payload_hash checks transport byte integrity only; it does NOT authenticate source provenance.
    payload_hash: str

    @field_validator("observation_id", "feature_extractor_revision", "payload_hash")
    @classmethod
    def _check_digests(cls, v: Any, info) -> str:
        return _validate_hex64(v, info.field_name)

    @field_validator("source_event_id")
    @classmethod
    def _check_src_id(cls, v: str) -> str:
        return _validate_non_blank_bounded(v, "source_event_id", max_len=128)

    @field_validator("channel_epoch", mode="before")
    @classmethod
    def _reject_bool_epoch(cls, v: Any) -> Optional[int]:
        if isinstance(v, bool):
            raise ValueError("channel_epoch cannot be a boolean")
        return v

    @field_validator("observed_epoch", mode="before")
    @classmethod
    def _check_finite_epoch(cls, v: Any) -> float:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError("observed_epoch must be a finite number")
        fv = float(v)
        if not math.isfinite(fv):
            raise ValueError("observed_epoch must be finite")
        return fv

    @field_validator("rule_detection_types")
    @classmethod
    def _check_rule_types(cls, v: List[str]) -> List[str]:
        return [_validate_non_blank_bounded(item, "rule_detection_types[]", max_len=64) for item in v]

    @model_validator(mode="after")
    def _check_contract_invariants(self) -> "MLVectorObservationV1":
        if self.observation_kind == "derived_detection":
            if not self.detection_event_id or not self.detection_event_id.strip():
                raise ValueError("derived_detection observation requires non-empty detection_event_id")
            self.detection_event_id = _validate_non_blank_bounded(
                self.detection_event_id, "detection_event_id", max_len=128
            )
        elif self.detection_event_id is not None:
            raise ValueError("routine_source observation cannot specify detection_event_id")

        parsed_ep = _parse_utc_iso_epoch(self.observed_at_utc, "observed_at_utc")
        if abs(parsed_ep - float(self.observed_epoch)) > 0.01:
            raise ValueError("observed_epoch disagrees with observed_at_utc")

        if self.feature_schema_version == "windows_native_features_v1":
            if self.channel not in ("Security", "System", "Microsoft-Windows-Sysmon/Operational"):
                raise ValueError(f"Channel '{self.channel}' is incompatible with windows_native_features_v1")
            nf_mod = _load_win_native_features_mod()
            nf_mod.validate_native_feature_types_and_invariants(
                self.feature_values,
                self.availability_flags,
                self.unavailable_reasons,
            )
            family_to_code = {
                "other": 0,
                "auth": 1,
                "priv_acct": 2,
                "sysmon_proc": 3,
                "sysmon_net": 4,
                "sysmon_dns": 5,
                "detection": 6,
            }
        else:
            if self.channel not in ("auth.log", "proc", "proc_snapshot", "net_proc"):
                raise ValueError(f"Channel '{self.channel}' is incompatible with ubuntu_native_features_v1")
            from ml.native_ml.features import validate_ubuntu_native_feature_types_and_invariants
            ok, ubu_err = validate_ubuntu_native_feature_types_and_invariants(
                self.feature_values,
                self.availability_flags,
            )
            if not ok:
                raise ValueError(f"Invalid ubuntu_native_features_v1 payload: {ubu_err}")
            family_to_code = {
                "other": 0,
                "ssh_auth": 1,
                "sudo": 2,
                "proc": 3,
                "net_socket": 4,
                "detection": 5,
            }
        if self.event_family not in family_to_code:
            raise ValueError(f"event_family '{self.event_family}' is incompatible with {self.feature_schema_version}")
        if int(self.feature_values["event_family_code"]) != family_to_code[self.event_family]:
            raise ValueError(
                f"event_family '{self.event_family}' disagrees with event_family_code "
                f"{self.feature_values['event_family_code']}"
            )
        return self


class MLVectorBatchRequestV1(BaseModel):
    """
    Bounded batch transport envelope (`tgam_ml_vector_batch_v1`).
    `telemetry_origin` and `execution_mode` are unverified client assertions; authenticated agent
    identity is always derived server-side from per-agent credentials and compared to `agent_id`.
    """

    model_config = ConfigDict(extra="forbid")

    contract_version: Literal["tgam_ml_vector_batch_v1"]
    batch_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=128)
    telemetry_origin: Literal[
        "genuine_windows",
        "authorized_controlled_test",
        "simulated_test_fixture",
    ]
    execution_mode: Literal[
        "PRODUCTION",
        "DEMONSTRATION",
        "TEST",
        "SIMULATION",
        "EVALUATION",
    ]
    sent_at_utc: str = Field(..., min_length=1, max_length=64)
    observations: List[MLVectorObservationV1] = Field(default_factory=list, max_length=100)
    gap_events: List[MLGapEventV1] = Field(default_factory=list, max_length=50)

    @field_validator("batch_id", "agent_id")
    @classmethod
    def _clean_ids(cls, v: str, info) -> str:
        return _validate_non_blank_bounded(v, info.field_name, max_len=128)

    @model_validator(mode="after")
    def _check_batch_consistency(self) -> "MLVectorBatchRequestV1":
        _parse_utc_iso_epoch(self.sent_at_utc, "sent_at_utc")
        if not self.observations and not self.gap_events:
            raise ValueError("Batch must contain at least one observation or gap_event")

        nf_mod = _load_win_native_features_mod()
        for obs in self.observations:
            expected_obs_id = nf_mod.compute_windows_observation_id(
                self.agent_id,
                obs.source_event_id,
                detection_event_id=obs.detection_event_id,
            )
            if obs.observation_id != expected_obs_id:
                raise ValueError(
                    f"observation_id mismatch for source_event_id '{obs.source_event_id}': "
                    f"expected canonical {expected_obs_id}"
                )
        return self


class MLVectorItemAckV1(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: str
    payload_hash: str
    status: Literal["INGESTED", "DUPLICATE", "CONFLICT", "REJECTED"]


class MLGapItemAckV1(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gap_id: str
    status: Literal["RECORDED", "DUPLICATE", "REJECTED"]


class MLVectorBatchResponseV1(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: bool
    batch_id: str
    agent_id: str
    total_received: int
    ingested_count: int
    duplicate_count: int
    conflict_count: int
    rejected_count: int
    gaps_recorded: int
    results: List[MLVectorItemAckV1]
    gap_results: List[MLGapItemAckV1] = Field(default_factory=list)
