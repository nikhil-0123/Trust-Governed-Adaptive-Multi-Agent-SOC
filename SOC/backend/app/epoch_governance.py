"""
TGAM-SOC Central SOC Idempotency and Epoch Governance Engine
============================================================

Implements:
1. Transaction-safe, payload-aware event ingestion idempotency.
2. Canonical TGAM-RCC-v1 conflict manifest generation and durable conflict logging.
3. Strict duplicate JSON key rejection before model validation.
4. Channel-scoped sequential epoch transition governance ($E_{incoming} == E_{active} + 1$).
5. Epoch gap freeze and quarantine (`EPOCH_GAP_QUARANTINED` / `GAP_QUARANTINED`).
6. Authoritative gap resolution (Path A replayed sequential transitions and Path B admin override).
7. Scoped epoch allocation ledger with recovery_request_id idempotency and scope verification.
"""

import json
import sqlite3
import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple, List

from app.canonical import (
    compute_payload_hash,
    parse_raw_json,
    generate_outbox_conflict_id,
    validate_epoch,
    DuplicateKeyError,
    TGAMCanonicalizationError,
)
from pydantic import ValidationError
from app.models import DetectionEvent

logger = logging.getLogger(__name__)

MAX_INGEST_PAYLOAD_BYTES = 262144
VALID_CORRELATION_COVERAGE_STATUSES = frozenset(
    {
        "COMPLETE_WINDOW",
        "PARTIAL_EVICTION_OCCURRED",
        "PARTIAL_COLD_START",
        "PARTIAL_GAP_OCCURRED",
    }
)
W5_CORRELATION_DETECTION_TYPES = frozenset(
    {
        "windows_password_spray",
        "windows_auth_failure_success",
        "windows_process_network_correlation",
        "windows_discovery_burst",
        "windows_dns_failure_burst",
    }
)


def _parse_iso_utc(val: Any) -> Optional[datetime]:
    if not isinstance(val, str) or not val.strip():
        return None
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def validate_correlation_evidence_contract(
    parsed_dict: Dict[str, Any],
    *,
    resolved_channel: Optional[str] = None,
    resolved_epoch: Optional[int] = None,
) -> Optional[str]:
    """
    Validate `w5_correlation_v1` payloads at central ingestion.
    Returns an error detail string when invalid, or None when valid / not applicable.
    """
    det_type = str(parsed_dict.get("detection_type") or "").strip()
    evidence = parsed_dict.get("evidence")
    if not isinstance(evidence, dict):
        if det_type in W5_CORRELATION_DETECTION_TYPES:
            return "Correlation detection missing object 'evidence'"
        return None

    has_corr_marker = (
        "correlation_schema_version" in evidence
        or "correlation_id" in evidence
        or det_type in W5_CORRELATION_DETECTION_TYPES
    )
    if not has_corr_marker:
        return None

    if evidence.get("correlation_schema_version") != "w5_correlation_v1":
        return f"Unsupported or missing correlation_schema_version: {evidence.get('correlation_schema_version')!r}"

    corr_id = evidence.get("correlation_id")
    if not isinstance(corr_id, str) or not corr_id.strip() or len(corr_id.strip()) > 128:
        return "Missing or invalid correlation_id"

    det_rev = evidence.get("detector_revision") or parsed_dict.get("detector_revision")
    if not isinstance(det_rev, str) or not det_rev.strip():
        return "Missing or invalid detector_revision in correlation evidence"

    source_event_id = str(parsed_dict.get("source_event_id") or "").strip()
    anchor_event_id = evidence.get("anchor_event_id")
    if not isinstance(anchor_event_id, str) or not anchor_event_id.strip():
        return "Missing or invalid anchor_event_id"
    if source_event_id and anchor_event_id.strip() != source_event_id:
        return f"anchor_event_id '{anchor_event_id}' does not match source_event_id '{source_event_id}'"

    related = evidence.get("related_source_event_ids")
    if not isinstance(related, list) or len(related) == 0 or len(related) > 64:
        return "related_source_event_ids must be a non-empty list of at most 64 IDs"
    cleaned_related: List[str] = []
    for item in related:
        if not isinstance(item, str) or not item.strip():
            return "related_source_event_ids contains empty or non-string ID"
        cleaned_related.append(item.strip())
    if len(set(cleaned_related)) != len(cleaned_related):
        return "related_source_event_ids must contain unique source event IDs"
    if anchor_event_id.strip() not in cleaned_related:
        return "anchor_event_id must be present in related_source_event_ids"

    sup_count = evidence.get("supporting_observation_count")
    if isinstance(sup_count, bool) or not isinstance(sup_count, int) or sup_count < 1:
        return "supporting_observation_count must be a positive integer"
    if sup_count < len(cleaned_related) or (sup_count <= 64 and sup_count != len(cleaned_related)):
        return (
            f"supporting_observation_count ({sup_count}) is inconsistent with "
            f"related_source_event_ids length ({len(cleaned_related)})"
        )

    dist_count = evidence.get("distinct_entity_count")
    if isinstance(dist_count, bool) or not isinstance(dist_count, int) or dist_count < 1:
        return "distinct_entity_count must be a positive integer"
    if dist_count > sup_count:
        return f"distinct_entity_count ({dist_count}) cannot exceed supporting_observation_count ({sup_count})"

    min_requirements = {
        "windows_password_spray": (3, 3),
        "windows_auth_failure_success": (1, 4),
        "windows_process_network_correlation": (1, 2),
        "windows_discovery_burst": (3, 3),
        "windows_dns_failure_burst": (5, 5),
    }
    if det_type in min_requirements:
        min_dist, min_sup = min_requirements[det_type]
        if dist_count < min_dist or sup_count < min_sup:
            return (
                f"Detector '{det_type}' requires distinct_entity_count>={min_dist} and "
                f"supporting_observation_count>={min_sup} (got {dist_count}, {sup_count})"
            )
    if det_type == "windows_discovery_burst":
        cats = evidence.get("distinct_discovery_categories") or evidence.get("distinct_categories")
        if cats is not None and (not isinstance(cats, list) or len(cats) < 3):
            return "Detector 'windows_discovery_burst' requires at least 3 distinct discovery categories"
    if det_type == "windows_dns_failure_burst":
        d_queries = evidence.get("distinct_queries")
        if d_queries is not None:
            if not isinstance(d_queries, list) or len(d_queries) < 5:
                return "Detector 'windows_dns_failure_burst' requires at least 5 distinct failed DNS queries"
            cleaned_q = [str(q).strip().lower() for q in d_queries if isinstance(q, str) and q.strip()]
            if len(cleaned_q) != len(d_queries) or len(set(cleaned_q)) != len(cleaned_q):
                return "Detector 'windows_dns_failure_burst' distinct_queries must contain unique non-empty strings"
            if dist_count <= 32 and len(cleaned_q) != dist_count:
                return (
                    f"Detector 'windows_dns_failure_burst' distinct_queries length ({len(cleaned_q)}) "
                    f"contradicts distinct_entity_count ({dist_count})"
                )
            if dist_count > 32 and len(cleaned_q) < 32:
                return "Detector 'windows_dns_failure_burst' distinct_queries is truncated below expected 32-item cap"

    corr_entity = evidence.get("correlation_entity")
    if not isinstance(corr_entity, str) or not corr_entity.strip() or len(corr_entity.strip()) > 512:
        return "Missing or invalid correlation_entity"

    w_start = _parse_iso_utc(evidence.get("window_start_utc"))
    w_end = _parse_iso_utc(evidence.get("window_end_utc"))
    if w_start is None or w_end is None:
        return "window_start_utc and window_end_utc must be valid timezone-aware ISO-8601 timestamps"
    if w_start > w_end:
        return "window_start_utc must not be after window_end_utc"

    ch_epochs = evidence.get("channel_epochs")
    if not isinstance(ch_epochs, dict) or not ch_epochs:
        return "channel_epochs must be a non-empty dictionary"
    for ch_name, ch_ep in ch_epochs.items():
        if not isinstance(ch_name, str) or not ch_name.strip():
            return "channel_epochs contains invalid channel key"
        if isinstance(ch_ep, bool) or not isinstance(ch_ep, int) or ch_ep < 1:
            return f"channel_epochs['{ch_name}'] must be a positive integer"
    if resolved_channel and resolved_epoch is not None and resolved_channel in ch_epochs:
        if ch_epochs[resolved_channel] != resolved_epoch:
            return (
                f"channel_epochs['{resolved_channel}']={ch_epochs[resolved_channel]} "
                f"conflicts with event epoch {resolved_epoch}"
            )

    cov_status = evidence.get("coverage_status")
    if not isinstance(cov_status, str) or cov_status not in VALID_CORRELATION_COVERAGE_STATUSES:
        return f"Invalid coverage_status: {cov_status!r}"
    if sup_count > len(cleaned_related) and cov_status == "COMPLETE_WINDOW":
        return "Truncated related_source_event_ids cannot be marked COMPLETE_WINDOW"

    det_name = str(parsed_dict.get("detector_name") or "").strip()
    if sup_count == len(cleaned_related) and det_name:
        expected_corr_id = compute_payload_hash(
            {
                "anchor_event_id": anchor_event_id.strip(),
                "correlation_schema_version": "w5_correlation_v1",
                "detector_name": det_name,
                "entity_key": corr_entity.strip(),
                "related_source_event_ids": sorted(cleaned_related),
                "window_end_utc": str(evidence.get("window_end_utc")),
                "window_start_utc": str(evidence.get("window_start_utc")),
            }
        )
        if corr_id.strip() != expected_corr_id:
            return f"correlation_id mismatch: expected canonical {expected_corr_id}"

    return None


def ingest_event_transactional(
    conn: sqlite3.Connection,
    raw_bytes: bytes,
    expected_agent_id: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    """
    Ingests a raw JSON detection event with strict payload idempotency and epoch governance.
    Returns (status_code, response_data).
    """
    # Step 1: Parse raw bytes with duplicate key detection
    if len(raw_bytes) > MAX_INGEST_PAYLOAD_BYTES:
        return 422, {"detail": f"Event payload exceeds maximum allowed size ({MAX_INGEST_PAYLOAD_BYTES} bytes)"}

    try:
        parsed_dict = parse_raw_json(raw_bytes)
    except DuplicateKeyError as e:
        return 400, {"detail": f"Duplicate key rejected: {e}"}
    except (TGAMCanonicalizationError, json.JSONDecodeError, UnicodeDecodeError) as e:
        return 400, {"detail": f"Malformed JSON: {e}"}

    if not isinstance(parsed_dict, dict):
        return 400, {"detail": "JSON body must be an object"}

    # Step 2: Validate complete DetectionEvent contract
    if isinstance(parsed_dict.get("confidence"), bool):
        return 422, {"detail": "Missing or invalid required field 'confidence': booleans are not allowed"}

    try:
        validated_event = DetectionEvent(**parsed_dict)
    except ValidationError as e:
        return 422, {"detail": f"Schema validation error: {e}"}

    event_id = validated_event.detection_event_id
    if not event_id or not event_id.strip():
        return 422, {"detail": "Missing or invalid required field 'detection_event_id'"}

    agent_id = validated_event.agent_id
    if not agent_id or not agent_id.strip():
        return 422, {"detail": "Missing or invalid required field 'agent_id'"}

    if expected_agent_id is not None and agent_id.strip() != expected_agent_id:
        return 403, {
            "detail": f"Authenticated endpoint identity '{expected_agent_id}' does not match event agent '{agent_id}'"
        }

    source_event_id = getattr(validated_event, "source_event_id", None) or parsed_dict.get("source_event_id")
    if not source_event_id or not str(source_event_id).strip():
        return 422, {"detail": "Missing or invalid required field 'source_event_id'"}

    # Step 3: Compute canonical payload hash
    incoming_hash = compute_payload_hash(parsed_dict)

    # Step 4: Extract routing & epoch metadata with strict precedence & validation
    evidence = parsed_dict.get("evidence") or {}
    if not isinstance(evidence, dict):
        evidence = {}

    source_manifest = evidence.get("source_manifest") or parsed_dict.get("source_manifest") or {}
    if not isinstance(source_manifest, dict):
        source_manifest = {}

    # 4A. Candidate epoch sources in documented precedence order:
    # 1. parsed_dict['channel_epoch']
    # 2. parsed_dict['epoch']
    # 3. evidence['channel_epoch']
    # 4. source_manifest['epoch']
    candidate_epochs: List[Tuple[str, Any]] = []
    if "channel_epoch" in parsed_dict:
        candidate_epochs.append(("parsed_dict['channel_epoch']", parsed_dict["channel_epoch"]))
    if "epoch" in parsed_dict:
        candidate_epochs.append(("parsed_dict['epoch']", parsed_dict["epoch"]))
    if "channel_epoch" in evidence:
        candidate_epochs.append(("evidence['channel_epoch']", evidence["channel_epoch"]))
    if "epoch" in source_manifest:
        candidate_epochs.append(("source_manifest['epoch']", source_manifest["epoch"]))

    event_epoch: Optional[int] = None
    if candidate_epochs:
        validated_epochs: List[Tuple[str, int]] = []
        for field_name, raw_val in candidate_epochs:
            try:
                val = validate_epoch(raw_val)
                validated_epochs.append((field_name, val))
            except (TypeError, ValueError) as e:
                # Never silently substitute another field when a field is explicitly invalid
                return 422, {"detail": f"Invalid channel_epoch in {field_name}: {e}"}

        distinct_values = {val for _, val in validated_epochs}
        if len(distinct_values) > 1:
            conflict_desc = ", ".join(f"{fn}={val}" for fn, val in validated_epochs)
            return 422, {"detail": f"Conflicting epoch values supplied across multiple fields: {conflict_desc}"}

        event_epoch = validated_epochs[0][1]

    # 4B. Candidate channel sources in documented precedence order:
    # 1. parsed_dict['channel']
    # 2. source_manifest['channel']
    # 3. evidence['channel']
    # 4. evidence['log_name']
    candidate_channels: List[Tuple[str, Any]] = []
    if "channel" in parsed_dict:
        candidate_channels.append(("parsed_dict['channel']", parsed_dict["channel"]))
    if "channel" in source_manifest:
        candidate_channels.append(("source_manifest['channel']", source_manifest["channel"]))
    if "channel" in evidence:
        candidate_channels.append(("evidence['channel']", evidence["channel"]))
    if "log_name" in evidence:
        candidate_channels.append(("evidence['log_name']", evidence["log_name"]))

    channel: Optional[str] = None
    is_channel_ambiguous = False
    if candidate_channels:
        validated_channels: List[Tuple[str, str]] = []
        for field_name, raw_ch in candidate_channels:
            if isinstance(raw_ch, str) and raw_ch.strip():
                validated_channels.append((field_name, raw_ch.strip()))
            else:
                is_channel_ambiguous = True

        if validated_channels:
            distinct_channels = {ch for _, ch in validated_channels}
            if len(distinct_channels) > 1:
                is_channel_ambiguous = True
            elif not is_channel_ambiguous:
                channel = validated_channels[0][1]

    # 4C. Validate w5_correlation_v1 contract when present
    corr_err = validate_correlation_evidence_contract(
        parsed_dict,
        resolved_channel=channel,
        resolved_epoch=event_epoch,
    )
    if corr_err is not None:
        return 422, {"detail": f"Invalid w5_correlation_v1 contract: {corr_err}"}

    # Step 5: Begin atomic transaction
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass  # Transaction already started

    try:
        # Check existing event
        cur = conn.execute(
            "SELECT data, payload_hash, quarantine_status FROM events WHERE detection_event_id = ?",
            (event_id,)
        )
        row = cur.fetchone()

        if row is not None:
            existing_data_str = row["data"]
            existing_hash = row["payload_hash"]

            if not existing_hash:
                try:
                    if not existing_data_str:
                        raise ValueError("Stored event payload data is empty")
                    existing_parsed = parse_raw_json(existing_data_str.encode("utf-8"))
                    existing_hash = compute_payload_hash(existing_parsed)
                except Exception as e:
                    # Fail closed: unverifiable stored data cannot be confirmed as an identical duplicate.
                    # Preserve original event record without modification.
                    conn.rollback()
                    logger.error(
                        f"Integrity check failed for stored event {event_id}: corrupt payload data ({e})"
                    )
                    return 500, {
                        "detail": f"Stored event data is corrupted or unverifiable for event_id '{event_id}'",
                        "event_id": event_id,
                        "accepted": False
                    }

            if incoming_hash == existing_hash:
                # IDENTICAL DUPLICATE
                conn.commit()
                return 201, {
                    "accepted": True,
                    "detection_event_id": event_id,
                    "duplicate": True
                }
            else:
                # CONFLICTING PAYLOAD
                h_min = min(existing_hash, incoming_hash)
                h_max = max(existing_hash, incoming_hash)
                conflict_id = generate_outbox_conflict_id(event_id, h_min, h_max)

                incoming_data_str = json.dumps(parsed_dict, sort_keys=True)
                if existing_hash == h_min:
                    payload_a, payload_a_hash = existing_data_str, existing_hash
                    payload_b, payload_b_hash = incoming_data_str, incoming_hash
                else:
                    payload_a, payload_a_hash = incoming_data_str, incoming_hash
                    payload_b, payload_b_hash = existing_data_str, existing_hash

                now_iso = datetime.now(timezone.utc).isoformat()
                conn.execute("""
                    INSERT OR IGNORE INTO event_conflicts 
                    (conflict_id, event_id, payload_a, payload_a_hash, payload_b, payload_b_hash, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (conflict_id, event_id, payload_a, payload_a_hash, payload_b, payload_b_hash, now_iso))

                # Commit transaction so conflict record is guaranteed durable before returning HTTP 409
                conn.commit()

                return 409, {
                    "detail": "Event payload conflict detected",
                    "conflict_id": conflict_id,
                    "event_id": event_id,
                    "accepted": False,
                    "duplicate": False
                }

        # NEW EVENT: check channel identity and epoch governance state
        if not channel or is_channel_ambiguous or event_epoch is None:
            # Events without sufficient channel identity or verified epoch must remain LEGACY_UNVERIFIED.
            # Do NOT create or update an authoritative agent/channel epoch record for missing or ambiguous channel identity.
            quarantine_status = "LEGACY_UNVERIFIED"
            stored_epoch = None
            stored_channel = channel if not is_channel_ambiguous else None
        else:
            ch_cur = conn.execute(
                "SELECT current_epoch, status FROM agent_channel_epochs WHERE agent_id = ? AND channel = ?",
                (agent_id, channel)
            )
            ch_row = ch_cur.fetchone()

            if ch_row is not None:
                active_epoch = ch_row["current_epoch"]
                ch_status = ch_row["status"]
            else:
                active_epoch = 1
                ch_status = "ACTIVE"
                conn.execute("""
                    INSERT OR IGNORE INTO agent_channel_epochs
                    (agent_id, channel, current_epoch, status, updated_at)
                    VALUES (?, ?, 1, 'ACTIVE', CURRENT_TIMESTAMP)
                """, (agent_id, channel))

            if ch_status == "EPOCH_GAP_QUARANTINED":
                # Channel is currently frozen due to an epoch gap.
                # Subsequent events cannot become ACTIVE_VERIFIED while the channel is frozen.
                quarantine_status = "GAP_QUARANTINED"
                stored_epoch = event_epoch
            elif event_epoch > active_epoch:
                # Future-epoch gap detected!
                # Freeze the affected agent/channel and quarantine subsequent events until an authorized transition or recovery resolves the gap.
                quarantine_status = "GAP_QUARANTINED"
                stored_epoch = event_epoch
                now_iso = datetime.now(timezone.utc).isoformat()
                conn.execute("""
                    UPDATE agent_channel_epochs
                    SET status = 'EPOCH_GAP_QUARANTINED', updated_at = ?
                    WHERE agent_id = ? AND channel = ?
                """, (now_iso, agent_id, channel))
            elif event_epoch < active_epoch:
                quarantine_status = "RETIRED_EPOCH_DELAYED"
                stored_epoch = event_epoch
            else:
                quarantine_status = "ACTIVE_VERIFIED"
                stored_epoch = event_epoch
            stored_channel = channel

        # Insert new event
        conn.execute("""
            INSERT INTO events 
            (detection_event_id, data, payload_hash, quarantine_status, agent_id, channel, channel_epoch)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            json.dumps(parsed_dict),
            incoming_hash,
            quarantine_status,
            agent_id,
            stored_channel,
            stored_epoch
        ))

        conn.commit()
        return 201, {
            "accepted": True,
            "detection_event_id": event_id,
            "duplicate": False,
            "quarantine_status": quarantine_status
        }

    except Exception as e:
        conn.rollback()
        logger.error(f"Error in ingest_event_transactional: {e}")
        raise


def process_channel_transition(
    conn: sqlite3.Connection,
    transition_dict: Dict[str, Any],
    authenticated_actor: Optional[str] = None
) -> Tuple[int, Dict[str, Any]]:
    """
    Processes an incoming channel epoch transition envelope with sequential enforcement.
    Protects channel_transitions from replacement: duplicate idempotent submissions are acknowledged,
    while conflicting payloads for the same transition_id produce durable conflict records.
    Returns (status_code, response_data).
    """
    transition_id = transition_dict.get("transition_id")
    agent_id = transition_dict.get("agent_id")
    source_channel = transition_dict.get("source_channel")
    target_channel = transition_dict.get("target_channel") or source_channel
    raw_target_epoch = transition_dict.get("target_epoch")
    transition_type = transition_dict.get("transition_type", "EPOCH_ADVANCE")

    if not transition_id or not isinstance(transition_id, str):
        return 422, {"detail": "Missing or invalid 'transition_id'"}
    if not agent_id or not isinstance(agent_id, str):
        return 422, {"detail": "Missing or invalid 'agent_id'"}
    if not source_channel or not isinstance(source_channel, str):
        return 422, {"detail": "Missing or invalid 'source_channel'"}
    if raw_target_epoch is None:
        return 422, {"detail": "Missing 'target_epoch'"}

    try:
        target_epoch = validate_epoch(raw_target_epoch)
    except (TypeError, ValueError) as e:
        return 422, {"detail": f"Invalid target_epoch: {e}"}

    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        # Check if transition_id already exists (Requirement 3: Never silently overwrite)
        cur_t = conn.execute("""
            SELECT transition_id, agent_id, source_channel, target_channel, target_epoch, transition_type, payload, payload_hash
            FROM channel_transitions WHERE transition_id = ?
        """, (transition_id,))
        existing_t = cur_t.fetchone()

        # Sanitize and server-derive authorization fields
        stored_payload = dict(transition_dict)
        from app.response_bridge import TRUSTED_AUTHORIZATION_ACTORS
        if authenticated_actor and authenticated_actor in TRUSTED_AUTHORIZATION_ACTORS:
            stored_payload["authorized_by"] = authenticated_actor
            stored_payload["status"] = "APPROVED"
        else:
            # Strip caller-supplied administrative claims if not authenticated as trusted admin
            for field in ("authorized_by", "approved_by", "authorization_status", "status", "state"):
                stored_payload.pop(field, None)
            if isinstance(stored_payload.get("payload"), dict):
                inner_p = dict(stored_payload["payload"])
                for field in ("authorized_by", "approved_by", "authorization_status", "status", "state"):
                    inner_p.pop(field, None)
                stored_payload["payload"] = inner_p

        incoming_hash = compute_payload_hash(stored_payload)
        rec_req_id = stored_payload.get("recovery_request_id")

        if existing_t is not None:
            existing_hash = existing_t["payload_hash"]
            if not existing_hash and existing_t["payload"]:
                try:
                    existing_hash = compute_payload_hash(json.loads(existing_t["payload"]))
                except Exception as exc:
                    logger.error("Corrupt stored channel transition payload for %s: %s", transition_id, exc)
                    conn.rollback()
                    return 500, {"detail": "Corrupt stored channel transition payload"}

            # Check if identical duplicate
            if incoming_hash == existing_hash and (
                existing_t["agent_id"] == agent_id and
                existing_t["source_channel"] == source_channel and
                existing_t["target_epoch"] == target_epoch and
                existing_t["transition_type"] == transition_type
            ):
                conn.commit()
                return 200, {
                    "status": "ALREADY_APPLIED",
                    "agent_id": agent_id,
                    "channel": source_channel,
                    "active_epoch": target_epoch,
                    "transition_id": transition_id,
                    "duplicate": True
                }
            else:
                # Durable conflict detected (same transition_id, different payload/parameters)
                h_min = min(existing_hash or "0", incoming_hash)
                h_max = max(existing_hash or "0", incoming_hash)
                conflict_id = generate_outbox_conflict_id(transition_id, h_min, h_max)
                now_iso = datetime.now(timezone.utc).isoformat()
                existing_payload_str = existing_t["payload"] or "{}"
                incoming_payload_str = json.dumps(stored_payload, sort_keys=True)

                if (existing_hash or "0") == h_min:
                    payload_a, payload_a_hash = existing_payload_str, existing_hash or "0"
                    payload_b, payload_b_hash = incoming_payload_str, incoming_hash
                else:
                    payload_a, payload_a_hash = incoming_payload_str, incoming_hash
                    payload_b, payload_b_hash = existing_payload_str, existing_hash or "0"

                conn.execute("""
                    INSERT OR IGNORE INTO transition_conflicts 
                    (conflict_id, transition_id, payload_a, payload_a_hash, payload_b, payload_b_hash, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (conflict_id, transition_id, payload_a, payload_a_hash, payload_b, payload_b_hash, now_iso))
                conn.execute("""
                    INSERT OR IGNORE INTO event_conflicts 
                    (conflict_id, event_id, payload_a, payload_a_hash, payload_b, payload_b_hash, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (conflict_id, transition_id, payload_a, payload_a_hash, payload_b, payload_b_hash, now_iso))
                conn.commit()
                return 409, {
                    "detail": "Transition payload conflict detected",
                    "conflict_id": conflict_id,
                    "transition_id": transition_id,
                    "accepted": False,
                    "duplicate": False
                }

        # Check active channel epoch
        cur = conn.execute(
            "SELECT current_epoch, status FROM agent_channel_epochs WHERE agent_id = ? AND channel = ?",
            (agent_id, source_channel)
        )
        row = cur.fetchone()

        if row is not None:
            active_epoch = row["current_epoch"]
            ch_status = row["status"]
        else:
            active_epoch = 1
            ch_status = "ACTIVE"
            conn.execute("""
                INSERT OR IGNORE INTO agent_channel_epochs 
                (agent_id, channel, current_epoch, status, updated_at)
                VALUES (?, ?, 1, 'ACTIVE', CURRENT_TIMESTAMP)
            """, (agent_id, source_channel))

        # Check target_epoch relative to active_epoch
        if target_epoch == active_epoch + 1:
            # SEQUENTIAL ADVANCE
            now_iso = datetime.now(timezone.utc).isoformat()

            conn.execute("""
                INSERT INTO channel_transitions 
                (transition_id, agent_id, source_channel, target_channel, target_epoch, transition_type, received_at, payload, payload_hash, recovery_request_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                transition_id, agent_id, source_channel, target_channel,
                target_epoch, transition_type, now_iso, json.dumps(stored_payload), incoming_hash, rec_req_id
            ))

            # Path A resolution: If channel was quarantined or had gap-quarantined events,
            # release events now at or below new active epoch
            conn.execute("""
                UPDATE events 
                SET quarantine_status = 'RELEASED', transition_id = ?
                WHERE agent_id = ? AND channel = ? AND channel_epoch <= ? AND quarantine_status IN ('GAP_QUARANTINED', 'EPOCH_GAP_QUARANTINED')
            """, (transition_id, agent_id, source_channel, target_epoch))

            # Check if higher gap-quarantined events still remain for this channel
            cur_rem = conn.execute("""
                SELECT 1 FROM events
                WHERE agent_id = ? AND channel = ? AND channel_epoch > ?
                AND quarantine_status IN ('GAP_QUARANTINED', 'EPOCH_GAP_QUARANTINED')
                LIMIT 1
            """, (agent_id, source_channel, target_epoch))
            has_remaining_gap = cur_rem.fetchone() is not None
            new_status = 'EPOCH_GAP_QUARANTINED' if has_remaining_gap else 'ACTIVE'

            conn.execute("""
                UPDATE agent_channel_epochs
                SET current_epoch = ?, status = ?, last_transition_id = ?, updated_at = ?
                WHERE agent_id = ? AND channel = ?
            """, (target_epoch, new_status, transition_id, now_iso, agent_id, source_channel))

            conn.commit()
            return 200, {
                "status": "APPLIED",
                "agent_id": agent_id,
                "channel": source_channel,
                "active_epoch": target_epoch,
                "transition_id": transition_id
            }

        elif target_epoch == active_epoch:
            # ALREADY APPLIED / DUPLICATE
            conn.commit()
            return 200, {
                "status": "ALREADY_APPLIED",
                "agent_id": agent_id,
                "channel": source_channel,
                "active_epoch": active_epoch,
                "transition_id": transition_id
            }

        elif target_epoch < active_epoch:
            # OBSOLETE / RETIRED TRANSITION
            conn.commit()
            return 200, {
                "status": "OBSOLETE",
                "agent_id": agent_id,
                "channel": source_channel,
                "active_epoch": active_epoch,
                "transition_id": transition_id
            }

        else:
            # GAP DETECTED (target_epoch > active_epoch + 1)
            # Freeze channel at active_epoch, mark channel as EPOCH_GAP_QUARANTINED
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute("""
                UPDATE agent_channel_epochs 
                SET status = 'EPOCH_GAP_QUARANTINED', updated_at = ?
                WHERE agent_id = ? AND channel = ?
            """, (now_iso, agent_id, source_channel))

            conn.execute("""
                INSERT INTO channel_transitions 
                (transition_id, agent_id, source_channel, target_channel, target_epoch, transition_type, received_at, payload, payload_hash, recovery_request_id)
                VALUES (?, ?, ?, ?, ?, 'GAP_DETECTED', ?, ?, ?, ?)
            """, (
                transition_id, agent_id, source_channel, target_channel,
                target_epoch, now_iso, json.dumps(stored_payload), incoming_hash, rec_req_id
            ))

            conn.commit()
            return 409, {
                "status": "EPOCH_GAP_QUARANTINED",
                "agent_id": agent_id,
                "channel": source_channel,
                "active_epoch": active_epoch,
                "target_epoch": target_epoch,
                "detail": f"Epoch gap detected: expected {active_epoch + 1}, received {target_epoch}"
            }

    except Exception as e:
        conn.rollback()
        logger.error(f"Error in process_channel_transition: {e}")
        raise


def resolve_epoch_gap(
    conn: sqlite3.Connection,
    agent_id: str,
    channel: str,
    target_epoch: int,
    resolution_reason: str,
    authorized_by: str = "SOC_ADMIN",
    recovery_request_id: Optional[str] = None
) -> Tuple[int, Dict[str, Any]]:
    """
    Authoritative Administrative Gap Resolution (Path B).
    Forces channel active epoch to target_epoch, sets status to ACTIVE, and releases quarantined events.
    Sets exact transition_id and recovery_request_id on released event rows.
    """
    try:
        valid_target = validate_epoch(target_epoch)
    except (TypeError, ValueError) as e:
        return 422, {"detail": f"Invalid target_epoch: {e}"}

    if not agent_id or not isinstance(agent_id, str):
        return 422, {"detail": "Missing agent_id"}
    if not channel or not isinstance(channel, str):
        return 422, {"detail": "Missing channel"}

    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        now_iso = datetime.now(timezone.utc).isoformat()
        transition_id = f"GAP-RES-{uuid.uuid4().hex[:12]}"

        # Fetch current epoch prior to update to record authoritative source_epoch
        cur_row = conn.execute(
            "SELECT current_epoch FROM agent_channel_epochs WHERE agent_id = ? AND channel = ?",
            (agent_id, channel)
        ).fetchone()
        source_epoch = cur_row["current_epoch"] if cur_row else 1

        payload_data = {
            "reason": resolution_reason,
            "authorized_by": authorized_by,
            "source_epoch": source_epoch,
            "status": "RESOLVED"
        }
        if recovery_request_id:
            payload_data["recovery_request_id"] = recovery_request_id
        payload_hash = compute_payload_hash(payload_data)

        # Release quarantined events at or below the target epoch and bind transition_id & recovery_request_id
        cur = conn.execute("""
            UPDATE events 
            SET quarantine_status = 'RELEASED', transition_id = ?, recovery_request_id = ?
            WHERE agent_id = ? AND channel = ? AND (channel_epoch <= ? OR channel_epoch IS NULL) AND quarantine_status IN ('GAP_QUARANTINED', 'EPOCH_GAP_QUARANTINED')
        """, (transition_id, recovery_request_id, agent_id, channel, valid_target))
        released_count = cur.rowcount

        # Check if higher gap-quarantined events still remain for this channel
        cur_rem = conn.execute("""
            SELECT 1 FROM events
            WHERE agent_id = ? AND channel = ? AND channel_epoch > ?
            AND quarantine_status IN ('GAP_QUARANTINED', 'EPOCH_GAP_QUARANTINED')
            LIMIT 1
        """, (agent_id, channel, valid_target))
        has_remaining_gap = cur_rem.fetchone() is not None
        ch_status_after = 'EPOCH_GAP_QUARANTINED' if has_remaining_gap else 'ACTIVE'

        conn.execute("""
            INSERT INTO agent_channel_epochs (agent_id, channel, current_epoch, status, last_transition_id, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id, channel) DO UPDATE SET
                current_epoch = excluded.current_epoch,
                status = excluded.status,
                last_transition_id = excluded.last_transition_id,
                updated_at = excluded.updated_at
        """, (agent_id, channel, valid_target, ch_status_after, transition_id, now_iso))

        conn.execute("""
            INSERT INTO channel_transitions 
            (transition_id, agent_id, source_channel, target_channel, target_epoch, transition_type, received_at, payload, payload_hash, recovery_request_id)
            VALUES (?, ?, ?, ?, ?, 'ADMINISTRATIVE_GAP_RESOLUTION', ?, ?, ?, ?)
        """, (
            transition_id, agent_id, channel, channel, valid_target, now_iso,
            json.dumps(payload_data), payload_hash, recovery_request_id
        ))

        conn.commit()
        return 200, {
            "status": "RESOLVED",
            "agent_id": agent_id,
            "channel": channel,
            "active_epoch": valid_target,
            "released_events_count": released_count,
            "resolution_id": transition_id
        }

    except Exception as e:
        conn.rollback()
        logger.error(f"Error in resolve_epoch_gap: {e}")
        raise


def allocate_recovery_epoch(
    conn: sqlite3.Connection,
    recovery_request_id: str,
    agent_id: str,
    channel: str,
    recovery_reason: str
) -> Tuple[int, Dict[str, Any]]:
    """
    Scoped epoch allocation ledger API with strict scope verification and idempotency.
    """
    if not recovery_request_id or not isinstance(recovery_request_id, str):
        return 422, {"detail": "Missing or invalid recovery_request_id"}
    if not agent_id or not isinstance(agent_id, str):
        return 422, {"detail": "Missing or invalid agent_id"}
    if not channel or not isinstance(channel, str):
        return 422, {"detail": "Missing or invalid channel"}
    if not recovery_reason or not isinstance(recovery_reason, str):
        return 422, {"detail": "Missing or invalid recovery_reason"}

    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        pass

    try:
        # Check existing allocation for this request ID
        cur = conn.execute(
            "SELECT agent_id, channel, recovery_reason, allocated_epoch FROM epoch_allocation_ledger WHERE recovery_request_id = ?",
            (recovery_request_id,)
        )
        row = cur.fetchone()

        if row is not None:
            # Check scope match
            if (row["agent_id"] == agent_id and
                row["channel"] == channel and
                row["recovery_reason"] == recovery_reason):
                conn.commit()
                return 200, {
                    "allocated_epoch": row["allocated_epoch"],
                    "recovery_request_id": recovery_request_id,
                    "status": "ALREADY_ALLOCATED"
                }
            else:
                conn.commit()
                return 409, {
                    "detail": "ALLOCATION_REQUEST_ID_SCOPE_MISMATCH",
                    "recovery_request_id": recovery_request_id,
                    "expected_scope": {
                        "agent_id": row["agent_id"],
                        "channel": row["channel"],
                        "recovery_reason": row["recovery_reason"]
                    },
                    "provided_scope": {
                        "agent_id": agent_id,
                        "channel": channel,
                        "recovery_reason": recovery_reason
                    }
                }

        # Determine next epoch
        cur_epoch = conn.execute(
            "SELECT current_epoch FROM agent_channel_epochs WHERE agent_id = ? AND channel = ?",
            (agent_id, channel)
        ).fetchone()
        active = cur_epoch["current_epoch"] if cur_epoch else 1

        cur_alloc = conn.execute(
            "SELECT MAX(allocated_epoch) as max_alloc FROM epoch_allocation_ledger WHERE agent_id = ? AND channel = ?",
            (agent_id, channel)
        ).fetchone()
        max_allocated = cur_alloc["max_alloc"] if cur_alloc and cur_alloc["max_alloc"] is not None else 1

        highest = max(active, max_allocated)
        next_epoch = highest + 1

        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            INSERT INTO epoch_allocation_ledger 
            (recovery_request_id, agent_id, channel, recovery_reason, allocated_epoch, allocated_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (recovery_request_id, agent_id, channel, recovery_reason, next_epoch, now_iso))

        conn.commit()
        return 200, {
            "allocated_epoch": next_epoch,
            "recovery_request_id": recovery_request_id,
            "status": "ALLOCATED"
        }

    except Exception as e:
        conn.rollback()
        logger.error(f"Error in allocate_recovery_epoch: {e}")
        raise


def get_conflicts_query(
    conn: sqlite3.Connection,
    event_id: Optional[str] = None,
    incident_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Returns recorded payload conflicts, optionally filtered by event_id or incident_id.
    """
    query = "SELECT DISTINCT ec.* FROM event_conflicts ec"
    conditions = []
    params: List[str] = []
    if incident_id:
        query += " JOIN incident_evidence ie ON ie.detection_event_id = ec.event_id"
        conditions.append("ie.incident_id = ?")
        params.append(incident_id)
    if event_id:
        conditions.append("ec.event_id = ?")
        params.append(event_id)
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY ec.detected_at DESC"
    cur = conn.execute(query, params)
    return [dict(r) for r in cur.fetchall()]
