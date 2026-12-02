"""
Offline Windows Authentication Feature Extraction Engine.

Subclasses the frozen `AuthenticationFeatureExtractor` from
`windows-telemetry/detection/features.py` without modifying Phase 2 files,
implementing the complete f1-f7 point-in-time feature vector contract with strict
preceding windowing [t - W, t), identity verification, continuity, and gap guards.
"""

from collections import deque
import hashlib
from pathlib import Path
import sys
from typing import Any, Dict, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WIN_TELEMETRY_ROOT = str(_REPO_ROOT / "windows-telemetry")
if _WIN_TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _WIN_TELEMETRY_ROOT)

from detection.features import (  # noqa: E402
    AuthenticationFeatureExtractor,
    BusinessHoursConfig,
    CanonicalAuthEvent,
    Clock,
    DeterministicSimClock,
    ExtractedFeatures,
    FeatureMeasurement,
    IdentityRole,
    IPValidationStatus,
    LogonTypeQualitySummary,
    SUPPORTED_WINDOWS_LOGON_TYPES,
    canonical_auth_from_contract_v1,
)


def adapt_raw_security_event_to_contract_v1(
    raw_event: Dict[str, Any],
    default_agent_id: str = "offline-collector",
    default_hostname: str = "UNKNOWN-HOST",
) -> Dict[str, Any]:
    """
    Adapts either an already-normalized Contract v1 dictionary or a raw Security
    collector dictionary into a canonical Contract v1 event dictionary.
    Does not invent missing domain/user/IP values.
    """
    if (
        isinstance(raw_event.get("evidence"), dict)
        and "windows_event_id" in raw_event["evidence"]
        and "event_id" in raw_event
    ):
        return raw_event

    win_eid = raw_event.get("windows_event_id") or raw_event.get("event_id")
    record_id = raw_event.get("record_id")
    hostname = raw_event.get("hostname") or raw_event.get("computer") or default_hostname
    agent_id = raw_event.get("agent_id") or default_agent_id
    log_name = raw_event.get("channel") or raw_event.get("log_name") or "Security"
    target_user = raw_event.get("target_user")
    target_domain = raw_event.get("target_domain")
    username = target_user or raw_event.get("username")

    chan_epoch = raw_event.get("channel_epoch") or 1
    raw_identity = f"{agent_id}|{hostname}|{log_name}|{chan_epoch}|{record_id}"
    synthetic_event_id = (
        raw_event.get("source_event_id")
        or raw_event.get("canonical_event_id")
        or hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()
    )

    evidence: Dict[str, Any] = {
        "windows_event_id": win_eid,
        "record_id": record_id,
        "log_name": log_name,
        "logon_type": raw_event.get("logon_type"),
        "target_user": target_user,
        "target_domain": target_domain,
        "caller_user": raw_event.get("subject_user") or raw_event.get("caller_user"),
        "workstation_name": raw_event.get("workstation_name"),
        "status": raw_event.get("status"),
        "sub_status": raw_event.get("sub_status"),
    }
    if "domain_status" in raw_event:
        evidence["domain_status"] = raw_event["domain_status"]
    if "domain_namespace" in raw_event:
        evidence["domain_namespace"] = raw_event["domain_namespace"]
    if "target_account_id" in raw_event:
        evidence["target_account_id"] = raw_event["target_account_id"]

    return {
        "event_id": str(synthetic_event_id),
        "timestamp": raw_event.get("timestamp"),
        "agent_id": str(agent_id),
        "hostname": str(hostname),
        "os": raw_event.get("os", "Windows"),
        "event_type": "windows_security_event",
        "source_ip": raw_event.get("source_ip"),
        "username": username,
        "severity": raw_event.get("severity", "low"),
        "detection_type": None,
        "confidence": None,
        "evidence": evidence,
    }


class OfflineAuthFeatureExtractor(AuthenticationFeatureExtractor):
    """
    Offline point-in-time feature extractor inheriting the canonical
    f1-f7 causal extraction engine directly from AuthenticationFeatureExtractor
    to guarantee runtime/offline bit-level parity with zero duplicated logic.
    """

    pass
