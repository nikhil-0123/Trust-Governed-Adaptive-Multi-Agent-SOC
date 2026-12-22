import logging
import json
import re
import time
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional

from .outbox import (
    Outbox,
    OutboxLock,
    OutboxLockTimeoutError,
    DeliveryLockTimeoutError,
    compute_transient_backoff,
    compute_auth_backoff,
    compute_rate_limit_backoff,
    parse_retry_after,
    sanitize_error_message
)
from .client import TransportClient

def classify_windows_delivery_failure(status_code: int, error_msg: str = "") -> str:
    """Classify Windows delivery failure into an explicit reliability category."""
    if status_code == 0:
        return "transient_network"
    if status_code in (401, 403):
        return "auth_failure"
    if status_code in (400, 422):
        return "permanent_validation"
    if status_code == 409:
        return "integrity_error"
    if status_code == 429:
        return "rate_limited"
    if status_code in (502, 504):
        return "transient_gateway_5xx"
    if status_code in (500, 503):
        return "transient_server_5xx"
    if 501 <= status_code <= 599:
        return "permanent_5xx"
    return "contract_violation"


def evaluate_delivery_outcome(
    event_id: str,
    status_code: int,
    resp_body: str,
    current_attempts: int,
    headers: Optional[Dict[str, str]] = None,
    error_msg: str = "",
    max_retries: int = 10
) -> Dict[str, Any]:
    """
    Evaluates the delivery outcome and determines the precise outbox state transition.
    Returns:
    {
        'action': 'DELIVER' | 'RETRY_TRANSIENT' | 'RETRY_AUTH' | 'RETRY_429' | 'QUARANTINE',
        'quarantine_reason': Optional[str],
        'is_duplicate': bool,
        'retry_delay': float,
        'error': str
    }
    """
    is_valid_event_id = bool(event_id) and isinstance(event_id, str) and bool(event_id.strip())

    # 1. HTTP 201 Created (Success only with matching ID, accepted=True, and valid dict)
    if status_code == 201:
        valid_ack = False
        try:
            data = json.loads(resp_body) if isinstance(resp_body, str) else resp_body
            if (
                isinstance(data, dict)
                and data.get("accepted") is True
                and is_valid_event_id
                and data.get("detection_event_id") == event_id
            ):
                valid_ack = True
        except Exception:
            pass

        if valid_ack:
            return {
                "action": "DELIVER",
                "is_duplicate": data.get("duplicate") is True,
                "quarantine_reason": None,
                "retry_delay": 0.0,
                "error": ""
            }

        new_attempts = current_attempts + 1
        sanitized_resp = sanitize_error_message(resp_body or error_msg)
        err = f"Contract violation on HTTP 201: {sanitized_resp}"
        if new_attempts >= max_retries:
            return {
                "action": "QUARANTINE",
                "quarantine_reason": "max_retries_exceeded",
                "is_duplicate": False,
                "retry_delay": 0.0,
                "error": err
            }
        delay = compute_transient_backoff(new_attempts)
        return {
            "action": "RETRY_TRANSIENT",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": err
        }

    # 2. HTTP 409 Conflict (Duplicate acknowledged only with accepted=True, duplicate=True, matching ID, and valid dict)
    if status_code == 409:
        valid_dup_ack = False
        try:
            data = json.loads(resp_body) if isinstance(resp_body, str) else resp_body
            if (
                isinstance(data, dict)
                and data.get("accepted") is True
                and data.get("duplicate") is True
                and is_valid_event_id
                and data.get("detection_event_id") == event_id
            ):
                valid_dup_ack = True
        except Exception:
            pass

        if valid_dup_ack:
            return {
                "action": "DELIVER",
                "is_duplicate": True,
                "quarantine_reason": None,
                "retry_delay": 0.0,
                "error": ""
            }

        new_attempts = current_attempts + 1
        sanitized_resp = sanitize_error_message(resp_body or error_msg)
        err = f"Contract violation on HTTP 409: {sanitized_resp}"
        if new_attempts >= max_retries:
            return {
                "action": "QUARANTINE",
                "quarantine_reason": "max_retries_exceeded",
                "is_duplicate": False,
                "retry_delay": 0.0,
                "error": err
            }
        delay = compute_transient_backoff(new_attempts)
        return {
            "action": "RETRY_TRANSIENT",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": err
        }

    # 3. HTTP 200 and HTTP 202: Strict contract violation (Central SOC contract requires HTTP 201 Created)
    if status_code in (200, 202):
        new_attempts = current_attempts + 1
        err = f"Contract violation: Unexpected HTTP status {status_code}. Central SOC requires HTTP 201."
        if new_attempts >= max_retries:
            return {
                "action": "QUARANTINE",
                "quarantine_reason": "max_retries_exceeded",
                "is_duplicate": False,
                "retry_delay": 0.0,
                "error": err
            }
        delay = compute_transient_backoff(new_attempts)
        return {
            "action": "RETRY_TRANSIENT",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": err
        }

    # 4. HTTP 400 Bad Request or HTTP 422 Unprocessable Entity (Immediate Quarantine)
    if status_code in (400, 422):
        sanitized_err = sanitize_error_message(error_msg or resp_body or f"HTTP {status_code}")
        return {
            "action": "QUARANTINE",
            "quarantine_reason": "payload_validation_failed",
            "is_duplicate": False,
            "retry_delay": 0.0,
            "error": sanitized_err
        }

    # 5. HTTP 401 Unauthorized or HTTP 403 Forbidden (Never Quarantine, Indefinite Auth Backoff)
    if status_code in (401, 403):
        delay = compute_auth_backoff(current_attempts + 1)
        sanitized_err = sanitize_error_message(error_msg or resp_body or f"HTTP {status_code}")
        return {
            "action": "RETRY_AUTH",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": sanitized_err
        }

    # 6. HTTP 429 Too Many Requests (Rate Limit Backoff)
    if status_code == 429:
        retry_after_val = (headers or {}).get("Retry-After") or (headers or {}).get("retry-after")
        retry_secs = parse_retry_after(retry_after_val, default_seconds=30.0)
        delay = compute_rate_limit_backoff(retry_secs)
        sanitized_err = sanitize_error_message(error_msg or resp_body or "HTTP 429 Too Many Requests")
        return {
            "action": "RETRY_429",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": sanitized_err
        }

    # 7. Network/transport outage (status_code == 0) and gateway timeouts (502/504):
    # remain retryable indefinitely with bounded backoff so prolonged outages never quarantine valid detections.
    new_attempts = current_attempts + 1
    sanitized_err = sanitize_error_message(error_msg or f"HTTP {status_code}")
    fclass = classify_windows_delivery_failure(status_code, sanitized_err)
    if status_code in (0, 502, 504):
        delay = compute_transient_backoff(new_attempts)
        return {
            "action": "RETRY_TRANSIENT",
            "failure_class": fclass,
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": sanitized_err
        }

    # 8. HTTP 5xx or other status (preserves existing WP2 max_retries quarantine contract for 500/503)
    if new_attempts >= max_retries:
        return {
            "action": "QUARANTINE",
            "failure_class": fclass,
            "quarantine_reason": "max_retries_exceeded",
            "is_duplicate": False,
            "retry_delay": 0.0,
            "error": sanitized_err
        }
    delay = compute_transient_backoff(new_attempts)
    return {
        "action": "RETRY_TRANSIENT",
        "failure_class": fclass,
        "quarantine_reason": None,
        "is_duplicate": False,
        "retry_delay": delay,
        "error": sanitized_err
    }

def evaluate_transition_delivery_outcome(
    transition_id: str,
    status_code: int,
    resp_body: str,
    current_attempts: int,
    headers: Optional[Dict[str, str]] = None,
    error_msg: str = "",
    max_retries: int = 10
) -> Dict[str, Any]:
    """
    Evaluates the channel transition delivery outcome and determines the precise outbox state transition.
    Target endpoint: POST /api/v1/events/transition
    Returns:
    {
        'action': 'DELIVER' | 'RETRY_TRANSIENT' | 'RETRY_AUTH' | 'RETRY_429' | 'QUARANTINE',
        'quarantine_reason': Optional[str],
        'is_duplicate': bool,
        'retry_delay': float,
        'error': str
    }
    """
    is_valid_tid = bool(transition_id) and isinstance(transition_id, str) and bool(transition_id.strip())

    # 1. HTTP 200 OK (Success: APPLIED, ALREADY_APPLIED, OBSOLETE)
    if status_code == 200:
        valid_ack = False
        is_dup = False
        try:
            data = json.loads(resp_body) if isinstance(resp_body, str) else resp_body
            if isinstance(data, dict):
                st = data.get("status")
                if st in ("APPLIED", "ALREADY_APPLIED", "OBSOLETE") and is_valid_tid:
                    valid_ack = True
                    is_dup = bool(data.get("duplicate", False)) or st in ("ALREADY_APPLIED", "OBSOLETE")
        except Exception:
            pass

        if valid_ack:
            return {
                "action": "DELIVER",
                "is_duplicate": is_dup,
                "quarantine_reason": None,
                "retry_delay": 0.0,
                "error": ""
            }

        new_attempts = current_attempts + 1
        sanitized_resp = sanitize_error_message(resp_body or error_msg)
        err = f"Contract violation on HTTP 200: {sanitized_resp}"
        if new_attempts >= max_retries:
            return {
                "action": "QUARANTINE",
                "quarantine_reason": "max_retries_exceeded",
                "is_duplicate": False,
                "retry_delay": 0.0,
                "error": err
            }
        delay = compute_transient_backoff(new_attempts)
        return {
            "action": "RETRY_TRANSIENT",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": err
        }

    # 2. HTTP 409 Conflict
    if status_code == 409:
        valid_dup_ack = False
        try:
            data = json.loads(resp_body) if isinstance(resp_body, str) else resp_body
            if isinstance(data, dict) and data.get("duplicate") is True:
                valid_dup_ack = True
        except Exception:
            pass

        if valid_dup_ack:
            return {
                "action": "DELIVER",
                "is_duplicate": True,
                "quarantine_reason": None,
                "retry_delay": 0.0,
                "error": ""
            }

        sanitized_resp = sanitize_error_message(resp_body or error_msg)
        return {
            "action": "QUARANTINE",
            "quarantine_reason": "transition_payload_conflict",
            "is_duplicate": False,
            "retry_delay": 0.0,
            "error": f"Conflict on HTTP 409: {sanitized_resp}"
        }

    # 3. HTTP 400 Bad Request / 422 Unprocessable Entity -> Schema/Contract Error -> QUARANTINE
    if status_code in (400, 422):
        sanitized_resp = sanitize_error_message(resp_body or error_msg)
        return {
            "action": "QUARANTINE",
            "quarantine_reason": "invalid_transition_schema",
            "is_duplicate": False,
            "retry_delay": 0.0,
            "error": f"Client error HTTP {status_code}: {sanitized_resp}"
        }

    # 4. HTTP 401 Unauthorized / 403 Forbidden -> Auth Backoff
    if status_code in (401, 403):
        new_attempts = current_attempts + 1
        sanitized_err = sanitize_error_message(resp_body or error_msg)
        err = f"Auth error HTTP {status_code}: {sanitized_err}"
        if new_attempts >= max_retries:
            return {
                "action": "QUARANTINE",
                "quarantine_reason": "auth_exhausted",
                "is_duplicate": False,
                "retry_delay": 0.0,
                "error": err
            }
        delay = compute_auth_backoff(new_attempts)
        return {
            "action": "RETRY_AUTH",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": err
        }

    # 5. HTTP 429 Too Many Requests -> Rate Limit Backoff
    if status_code == 429:
        new_attempts = current_attempts + 1
        sanitized_err = sanitize_error_message(resp_body or error_msg)
        err = f"Rate limited HTTP 429: {sanitized_err}"
        if new_attempts >= max_retries:
            return {
                "action": "QUARANTINE",
                "quarantine_reason": "rate_limit_exhausted",
                "is_duplicate": False,
                "retry_delay": 0.0,
                "error": err
            }
        retry_after_val = (headers or {}).get("Retry-After") or (headers or {}).get("retry-after")
        retry_secs = parse_retry_after(retry_after_val, default_seconds=30.0)
        delay = compute_rate_limit_backoff(retry_secs)
        return {
            "action": "RETRY_429",
            "quarantine_reason": None,
            "is_duplicate": False,
            "retry_delay": delay,
            "error": err
        }

    # 6. Transient Server Errors (HTTP 5xx) or Connection / Network Errors (status_code == 0)
    new_attempts = current_attempts + 1
    sanitized_err = sanitize_error_message(resp_body or error_msg or f"HTTP {status_code}")
    if new_attempts >= max_retries:
        return {
            "action": "QUARANTINE",
            "quarantine_reason": "max_retries_exceeded",
            "is_duplicate": False,
            "retry_delay": 0.0,
            "error": f"Max retries exceeded ({new_attempts}/{max_retries}): {sanitized_err}"
        }

    delay = compute_transient_backoff(new_attempts)
    return {
        "action": "RETRY_TRANSIENT",
        "quarantine_reason": None,
        "is_duplicate": False,
        "retry_delay": delay,
        "error": sanitized_err
    }

class DeliveryManager:
    def __init__(
        self,
        outbox: Outbox,
        client: TransportClient,
        logger: logging.Logger,
        max_retries: int = 10,
        retention_hours: int = 72,
        purge_interval_seconds: float = 3600.0,
        vacuum_freelist_threshold: int = 50,
        vacuum_min_interval_seconds: float = 86400.0,
        vacuum_enabled: bool = True,
        transition_outbox: Optional[Any] = None,
        transition_client: Optional[Any] = None,
        lock: Optional[OutboxLock] = None,
        allow_unlocked_for_testing: bool = False
    ):
        self.outbox = outbox
        self.client = client
        self.logger = logger
        self.max_retries = max_retries
        self.retention_hours = max(1, int(retention_hours))
        self.purge_interval_seconds = max(1.0, float(purge_interval_seconds))
        self.vacuum_freelist_threshold = max(1, int(vacuum_freelist_threshold))
        self.vacuum_min_interval_seconds = max(60.0, float(vacuum_min_interval_seconds))
        self.vacuum_enabled = bool(vacuum_enabled)
        self.transition_outbox = transition_outbox
        self.transition_client = transition_client
        self.allow_unlocked_for_testing = allow_unlocked_for_testing
        self._lock = lock
        self._active_lock: Optional[OutboxLock] = None
        self._last_purge_monotonic: float = 0.0
        self._last_vacuum_monotonic: float = 0.0

        if self._lock is None and not self.allow_unlocked_for_testing:
            db_path = getattr(outbox, "db_path", None)
            if isinstance(db_path, str) and db_path.strip() and db_path.strip() != ":memory:":
                try:
                    self._lock = OutboxLock(db_path.strip(), logger=logger)
                except Exception as e:
                    self.logger.warning(f"Could not initialize OutboxLock for delivery manager: {e}")

    def _should_purge(self, force: bool = False) -> bool:
        if force:
            return True
        now = time.monotonic()
        if self._last_purge_monotonic == 0.0:
            return True
        return (now - self._last_purge_monotonic) >= self.purge_interval_seconds

    def purge_expired_records(self, force: bool = False) -> Dict[str, Any]:
        """
        Executes throttled purge of expired delivered events and transitions.
        """
        if not force and not self._should_purge():
            return {"detections": 0, "transitions": 0, "status": "throttled"}

        detections_purged = 0
        transitions_purged = 0

        try:
            detections_purged = self.outbox.purge_delivered_events(retention_hours=self.retention_hours)
        except Exception as e:
            sanitized_e = sanitize_error_message(e)
            self.logger.warning(f"Failed to purge expired delivered events: {sanitized_e}")

        if self.transition_outbox and hasattr(self.transition_outbox, "purge_delivered_transitions"):
            try:
                transitions_purged = self.transition_outbox.purge_delivered_transitions(retention_hours=self.retention_hours)
            except Exception as e:
                sanitized_e = sanitize_error_message(e)
                self.logger.warning(f"Failed to purge expired delivered transitions: {sanitized_e}")

        self._last_purge_monotonic = time.monotonic()
        return {"detections": detections_purged, "transitions": transitions_purged, "status": "purged"}

    def maybe_compact(self, force: bool = False) -> Optional[Dict[str, Any]]:
        """
        Conditionally executes SQLite compaction if vacuum_enabled is True,
        freelist threshold is met, and min_interval_seconds has elapsed.
        """
        if not self.vacuum_enabled and not force:
            return None
        if not hasattr(self.outbox, "compact"):
            return None

        now = time.monotonic()
        if not force and self._last_vacuum_monotonic > 0.0:
            if (now - self._last_vacuum_monotonic) < self.vacuum_min_interval_seconds:
                return {"status": "skipped", "reason": "interval_not_elapsed"}

        active_lock = getattr(self, "_active_lock", None) or self._lock
        result = self.outbox.compact(
            freelist_threshold=self.vacuum_freelist_threshold,
            min_interval_seconds=self.vacuum_min_interval_seconds,
            force=force,
            active_lock=active_lock
        )
        if result and result.get("status") == "compacted":
            self._last_vacuum_monotonic = time.monotonic()
            self.logger.info(f"Outbox database compacted: {result}")
        return result

    def _process_detection_outbox(self):
        # 1. Throttled purge of expired delivered events
        purge_res = self.purge_expired_records()
        if purge_res.get("status") == "purged" and (purge_res.get("detections", 0) > 0 or purge_res.get("transitions", 0) > 0):
            self.maybe_compact()

        # 2. Retrieve eligible pending events (where next_attempt_at <= now)
        try:
            pending_events = self.outbox.get_pending_events(eligible_only=True)
        except TypeError:
            pending_events = self.outbox.get_pending_events()
        except Exception as e:
            sanitized_e = sanitize_error_message(e)
            self.logger.error(f"Failed to retrieve pending events: {sanitized_e}")
            return

        for row in pending_events:
            event_id = row["detection_event_id"]
            current_attempts = row.get("attempts", 0)

            # 3. Parse local payload
            try:
                event_data = json.loads(row["event_data"])
                if not isinstance(event_data, dict):
                    raise ValueError("Payload is not a valid JSON object")
            except Exception as e:
                sanitized_e = sanitize_error_message(f"JSON parse error: {e}")
                self.logger.error(f"Corrupt event data in outbox for {event_id}: {sanitized_e}")
                self.outbox.mark_quarantined(event_id, "corrupted_payload", sanitized_e, increment_attempts=False)
                continue
                
            # 4. Dispatch event via client
            send_result = self.client.send_event(event_data)
            error_msg = send_result[2] if len(send_result) > 2 else ""

            status_code = getattr(send_result, "status_code", 0)
            resp_body = getattr(send_result, "response_body", "")
            headers = getattr(send_result, "headers", {})

            if status_code == 0 and error_msg:
                m = re.search(r'\b(?:HTTP\s*|status:\s*)(\d{3})\b', error_msg)
                if m:
                    status_code = int(m.group(1))

            # 5. Evaluate outcome
            outcome = evaluate_delivery_outcome(
                event_id=event_id,
                status_code=status_code,
                resp_body=resp_body,
                current_attempts=current_attempts,
                headers=headers,
                error_msg=error_msg,
                max_retries=self.max_retries
            )

            action = outcome["action"]
            if action == "DELIVER":
                if outcome["is_duplicate"]:
                    self.logger.info(f"Event {event_id} delivered to Central SOC (duplicate).")
                else:
                    self.logger.info(f"Event {event_id} delivered to Central SOC.")
                self.outbox.mark_delivered(event_id)
            elif action == "QUARANTINE":
                reason = outcome["quarantine_reason"] or "unknown_quarantine_reason"
                self.logger.warning(f"Quarantining event {event_id} ({reason}): {outcome['error']}")
                self.outbox.mark_quarantined(event_id, reason, outcome["error"], increment_attempts=True)
            else:
                # RETRY_TRANSIENT, RETRY_AUTH, RETRY_429
                delay = outcome["retry_delay"]
                next_attempt_dt = datetime.now(timezone.utc) + timedelta(seconds=delay)
                next_attempt_str = next_attempt_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                self.logger.warning(
                    f"Delivery attempt failed for {event_id} ({action}, retry delay {delay:.1f}s): {outcome['error']}"
                )
                self.outbox.mark_failed(event_id, outcome["error"], next_attempt_at=next_attempt_str)

    def process_transition_outbox(self):
        if not self.transition_client or not self.transition_outbox:
            return

        # 1. Ensure throttled purge has been evaluated
        if self._should_purge():
            self.purge_expired_records()

        # 2. Retrieve eligible pending transitions
        try:
            if hasattr(self.transition_outbox, "get_pending_transitions"):
                pending_transitions = self.transition_outbox.get_pending_transitions(eligible_only=True)
            else:
                return
        except TypeError:
            pending_transitions = self.transition_outbox.get_pending_transitions()
        except Exception as e:
            sanitized_e = sanitize_error_message(e)
            self.logger.error(f"Failed to retrieve pending transitions: {sanitized_e}")
            return

        for row in pending_transitions:
            transition_id = row["transition_id"]
            current_attempts = row.get("attempts", 0)

            # 3. Parse local payload
            try:
                raw_data = row["transition_data"]
                t_data = json.loads(raw_data) if isinstance(raw_data, str) else raw_data
                if not isinstance(t_data, dict):
                    raise ValueError("Payload is not a valid JSON object")
            except Exception as e:
                sanitized_e = sanitize_error_message(f"JSON parse error: {e}")
                self.logger.error(f"Corrupt transition data in outbox for {transition_id}: {sanitized_e}")
                if hasattr(self.transition_outbox, "mark_quarantined"):
                    self.transition_outbox.mark_quarantined(transition_id, "corrupted_payload", sanitized_e)
                continue

            # 4. Dispatch via transition_client
            send_result = self.transition_client.send_transition(t_data)
            error_msg = send_result.error if hasattr(send_result, "error") else (send_result[2] if len(send_result) > 2 else "")
            status_code = getattr(send_result, "status_code", 0)
            resp_body = getattr(send_result, "response_body", "")
            headers = getattr(send_result, "headers", {})

            if status_code == 0 and error_msg:
                m = re.search(r'\b(?:HTTP\s*|status:\s*)(\d{3})\b', error_msg)
                if m:
                    status_code = int(m.group(1))

            # 5. Evaluate outcome
            outcome = evaluate_transition_delivery_outcome(
                transition_id=transition_id,
                status_code=status_code,
                resp_body=resp_body,
                current_attempts=current_attempts,
                headers=headers,
                error_msg=error_msg,
                max_retries=self.max_retries
            )

            action = outcome["action"]
            if action == "DELIVER":
                if outcome["is_duplicate"]:
                    self.logger.info(f"Transition {transition_id} delivered to Central SOC (duplicate).")
                else:
                    self.logger.info(f"Transition {transition_id} delivered to Central SOC.")
                self.transition_outbox.mark_delivered(transition_id)
            elif action == "QUARANTINE":
                reason = outcome["quarantine_reason"] or "unknown_quarantine_reason"
                self.logger.warning(f"Quarantining transition {transition_id} ({reason}): {outcome['error']}")
                self.transition_outbox.mark_quarantined(transition_id, reason, outcome["error"])
            else:
                delay = outcome["retry_delay"]
                next_attempt_dt = datetime.now(timezone.utc) + timedelta(seconds=delay)
                next_attempt_str = next_attempt_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                self.logger.warning(
                    f"Transition delivery attempt failed for {transition_id} ({action}, retry delay {delay:.1f}s): {outcome['error']}"
                )
                self.transition_outbox.mark_failed(transition_id, outcome["error"], next_attempt_at=next_attempt_str)

    def process_outbox(
        self,
        timeout: float = 0.0,
        lock_already_acquired: bool = False,
        raise_on_lock_failure: bool = False,
        force_purge: bool = False,
        force_vacuum: bool = False
    ):
        """
        Coordinates execution of detection and transition outbox processing under
        process-level and cross-process mutual exclusion.
        Avoids nested lock acquisition if the current thread already holds the lock.
        Supports forced purge and threshold-driven/forced SQLite compaction.
        """
        if force_purge:
            self.purge_expired_records(force=True)
        if force_vacuum:
            self.maybe_compact(force=True)

        if not self.allow_unlocked_for_testing and self._lock is not None:
            if lock_already_acquired or self._lock.is_held_by_current_thread():
                self._process_detection_outbox()
                self.process_transition_outbox()
                return

            acquired = self._lock.acquire(timeout=timeout)
            if not acquired:
                msg = f"Outbox lock contention: another worker or process holds the delivery lock (timeout={timeout}s)."
                self.logger.warning(msg)
                if raise_on_lock_failure:
                    raise DeliveryLockTimeoutError(msg)
                return

            try:
                self._process_detection_outbox()
                self.process_transition_outbox()
            finally:
                self._lock.release()
        else:
            self._process_detection_outbox()
            self.process_transition_outbox()
