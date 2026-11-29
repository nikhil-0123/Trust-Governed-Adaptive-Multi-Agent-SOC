"""
TGAM-RCC-v1: Restricted Canonicalization & Identity Validators for Ubuntu Telemetry
===================================================================================

Provides deterministic TGAM-RCC-v1 serialization, epoch/record validation, and
outbox conflict ID generation aligned with Central SOC epoch governance.
"""

import hashlib
import json
import math
from typing import Any, Dict, List, Optional, Tuple, Union

SAFE_INT_MIN = -9007199254740991  # -(2^53 - 1)
SAFE_INT_MAX = 9007199254740991   # 2^53 - 1


class TGAMCanonicalizationError(Exception):
    """Raised when data violates TGAM-RCC-v1 canonicalization rules."""


class DuplicateKeyError(TGAMCanonicalizationError):
    """Raised when duplicate keys are encountered in raw JSON input."""


def validate_epoch(epoch: Any) -> int:
    """Validates that epoch is a genuine Python int >= 1 (never bool)."""
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        raise TypeError(
            f"Authoritative epoch must be a genuine Python integer >= 1, got {type(epoch).__name__} ({epoch!r})"
        )
    if epoch < 1:
        raise ValueError(f"Authoritative epoch must be >= 1, got {epoch!r}")
    return epoch


def validate_record_id(record_id: Any) -> int:
    """Validates non-negative safe integer record IDs."""
    if isinstance(record_id, bool):
        raise TypeError(f"record_id must not be a boolean, got {record_id!r}")
    if isinstance(record_id, float):
        raise TypeError(f"record_id must not be a float, got {record_id!r}")
    if isinstance(record_id, int):
        if record_id < 0 or record_id > SAFE_INT_MAX:
            raise ValueError(f"record_id out of safe range [0, {SAFE_INT_MAX}]: {record_id}")
        return record_id
    if isinstance(record_id, str):
        s = record_id.strip()
        if not s or not s.isascii() or not s.isdigit():
            raise ValueError(f"record_id string must be a non-negative decimal integer, got {record_id!r}")
        val = int(s)
        if val > SAFE_INT_MAX:
            raise ValueError(f"record_id exceeds safe integer maximum ({SAFE_INT_MAX}): {val}")
        return val
    raise TypeError(f"record_id must be int or decimal string, got {type(record_id).__name__}")


def _reject_duplicate_keys_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    keys = set()
    result: Dict[str, Any] = {}
    for k, v in pairs:
        if k in keys:
            raise DuplicateKeyError(f"Duplicate key rejected: {k}")
        keys.add(k)
        result[k] = v
    return result


def parse_raw_json(raw_bytes: bytes) -> Any:
    """Parses raw UTF-8 JSON bytes while rejecting duplicate keys."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise TypeError("Input must be bytes or bytearray")
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TGAMCanonicalizationError(f"Invalid UTF-8 sequence: {exc}") from exc
    return json.loads(decoded, object_pairs_hook=_reject_duplicate_keys_hook)


def _serialize_string(s: str) -> str:
    if not isinstance(s, str):
        raise TypeError(f"Expected str, got {type(s).__name__}")
    out = ['"']
    for char in s:
        cp = ord(char)
        if 0xD800 <= cp <= 0xDFFF:
            raise TGAMCanonicalizationError(f"Lone surrogate character detected: U+{cp:04X}")
        if char == '"':
            out.append(r'\"')
        elif char == '\\':
            out.append(r'\\')
        elif char == '\b':
            out.append(r'\b')
        elif char == '\f':
            out.append(r'\f')
        elif char == '\n':
            out.append(r'\n')
        elif char == '\r':
            out.append(r'\r')
        elif char == '\t':
            out.append(r'\t')
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _serialize_number(n: Union[int, float]) -> str:
    if isinstance(n, bool):
        raise TypeError("Boolean passed to _serialize_number")
    if isinstance(n, int):
        if n < SAFE_INT_MIN or n > SAFE_INT_MAX:
            raise TGAMCanonicalizationError(f"Integer {n} outside safe range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]")
        return str(n)
    if isinstance(n, float):
        if math.isnan(n) or math.isinf(n):
            raise TGAMCanonicalizationError("Non-finite float values are rejected")
        return "0" if n == 0.0 else repr(n)
    raise TypeError(f"Unsupported number type: {type(n).__name__}")


def serialize_value(val: Any) -> str:
    """Recursively serializes JSON-compatible Python data per TGAM-RCC-v1."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return _serialize_number(val)
    if isinstance(val, str):
        return _serialize_string(val)
    if isinstance(val, (list, tuple)):
        return "[" + ",".join(serialize_value(item) for item in val) + "]"
    if isinstance(val, dict):
        for k in val.keys():
            if not isinstance(k, str):
                raise TGAMCanonicalizationError(f"Dictionary keys must be strings, got {type(k).__name__}")
        sorted_keys = sorted(val.keys(), key=lambda k: k.encode("utf-16-be"))
        items = [_serialize_string(k) + ":" + serialize_value(val[k]) for k in sorted_keys]
        return "{" + ",".join(items) + "}"
    raise TGAMCanonicalizationError(f"Unsupported data type for canonicalization: {type(val).__name__}")


def canonicalize_tgam_rcc_v1(val: Any) -> bytes:
    """Converts Python data into TGAM-RCC-v1 canonical UTF-8 bytes."""
    return serialize_value(val).encode("utf-8")


def build_outbox_conflict_manifest(event_id: str, hash_min: str, hash_max: str) -> Dict[str, Any]:
    """Builds the authoritative TGAM-RCC-v1 outbox conflict manifest."""
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("event_id must be a non-empty string")
    if not isinstance(hash_min, str) or not hash_min.strip():
        raise ValueError("hash_min must be a non-empty string")
    if not isinstance(hash_max, str) or not hash_max.strip():
        raise ValueError("hash_max must be a non-empty string")
    return {
        "conflict_type": "outbox_payload_collision",
        "event_id": event_id.strip(),
        "hash_max": hash_max.strip(),
        "hash_min": hash_min.strip(),
    }


def generate_outbox_conflict_id(event_id: str, hash_min: str, hash_max: str) -> str:
    """Generates deterministic SHA-256 conflict_id from canonical conflict manifest."""
    manifest = build_outbox_conflict_manifest(event_id, hash_min, hash_max)
    return hashlib.sha256(canonicalize_tgam_rcc_v1(manifest)).hexdigest()


def build_source_identity_manifest_v2(
    agent_id: str,
    channel: str,
    epoch: Any,
    hostname: str,
    record_id: Any,
) -> Dict[str, Any]:
    """Builds the authoritative TGAM-RCC-v1 V2 Source Identity manifest."""
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("agent_id must be a non-empty string")
    if not isinstance(channel, str) or not channel.strip():
        raise ValueError("channel must be a non-empty string")
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("hostname must be a non-empty string")
    valid_epoch = validate_epoch(epoch)
    valid_record_id = validate_record_id(record_id)
    return {
        "agent_id": agent_id.strip(),
        "channel": channel.strip(),
        "epoch": valid_epoch,
        "hostname": hostname.strip(),
        "identity_type": "source",
        "record_id": valid_record_id,
        "schema_version": "2.0",
    }


def generate_source_event_id_v2(
    agent_id: str,
    channel: str,
    epoch: Any,
    hostname: str,
    record_id: Any,
) -> str:
    """Generates epoch-scoped SHA-256 source_event_id using TGAM-RCC-v1."""
    manifest = build_source_identity_manifest_v2(
        agent_id=agent_id,
        channel=channel,
        epoch=epoch,
        hostname=hostname,
        record_id=record_id,
    )
    return hashlib.sha256(canonicalize_tgam_rcc_v1(manifest)).hexdigest()


def build_detector_revision_manifest(
    detector_name: str,
    detector_version: str = "1.0.0",
    rules_digest: str = "",
    thresholds: Optional[Dict[str, Any]] = None,
    detector_config: Optional[Dict[str, Any]] = None,
    model_artifact_digest: str = "",
) -> Dict[str, Any]:
    """Builds deterministic detector revision manifest for TGAM-RCC-v1."""
    clean_name = str(detector_name).strip() if detector_name else "unknown_detector"
    clean_ver = str(detector_version).strip() if detector_version else "1.0.0"
    clean_rules = str(rules_digest).strip() if rules_digest else hashlib.sha256(clean_name.encode("utf-8")).hexdigest()
    return {
        "detector_config": dict(detector_config) if isinstance(detector_config, dict) else {},
        "detector_name": clean_name,
        "detector_version": clean_ver,
        "model_artifact_digest": str(model_artifact_digest).strip() if model_artifact_digest else "",
        "rules_digest": clean_rules,
        "thresholds": dict(thresholds) if isinstance(thresholds, dict) else {},
    }


def compute_detector_revision_hash(manifest: Dict[str, Any]) -> str:
    """Returns lowercase SHA-256 hex digest of the canonical detector manifest."""
    return hashlib.sha256(canonicalize_tgam_rcc_v1(manifest)).hexdigest()
