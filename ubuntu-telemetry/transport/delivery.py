import logging
import json
import time
from typing import Any, List, Optional
from .outbox import Outbox
from .client import TransportClient

class DeliveryManager:
    """
    Coordinates asynchronous outbox polling, delivering transitions before dependent events,
    honoring persisted exponential backoff schedules, and separating transient vs permanent failures.
    """
    def __init__(
        self,
        outbox: Outbox,
        client: TransportClient,
        logger: Optional[logging.Logger] = None,
        transition_outbox: Optional[Any] = None,
        transition_client: Optional[Any] = None,
    ):
        self.outbox = outbox
        self.client = client
        self.logger = logger or logging.getLogger("DeliveryManager")
        self.transition_outbox = transition_outbox
        self.transition_client = transition_client

    def recover_exhausted_transient_events(
        self,
        *,
        event_ids: Optional[List[str]] = None,
        reason: str = "manual_transient_network_recovery",
        now: Optional[float] = None,
    ) -> List[str]:
        """Explicit, audited recovery for exhausted events caused by transient network failures."""
        return self.outbox.recover_exhausted_transient_events(
            event_ids=event_ids,
            reason=reason,
            now=now,
        )

    def recover_exhausted_transient_transitions(
        self,
        *,
        transition_ids: Optional[List[str]] = None,
        reason: str = "manual_transient_transition_recovery",
        now: Optional[float] = None,
    ) -> List[str]:
        """Explicit, audited recovery for exhausted channel transitions caused by transient network failures."""
        if not self.transition_outbox or not hasattr(self.transition_outbox, "recover_exhausted_transient_transitions"):
            return []
        return self.transition_outbox.recover_exhausted_transient_transitions(
            transition_ids=transition_ids,
            reason=reason,
            now=now,
        )

    def _has_blocking_transitions(self) -> bool:
        if not self.transition_outbox:
            return False
        if hasattr(self.transition_outbox, "has_blocking_transitions"):
            return bool(self.transition_outbox.has_blocking_transitions())
        return bool(self.transition_outbox.get_pending_transitions())

    def process_transitions(self, now: Optional[float] = None) -> bool:
        """Flushes due epoch transitions before shipping higher-epoch detection events."""
        if not self.transition_outbox or not self.transition_client:
            return True
        now_ts = time.time() if now is None else float(now)
        try:
            if hasattr(self.transition_outbox, "get_due_transitions"):
                due = self.transition_outbox.get_due_transitions(now=now_ts)
            else:
                due = self.transition_outbox.get_pending_transitions()
        except Exception as e:
            self.logger.error(f"Failed to retrieve pending transitions: {e}")
            return False

        for row in due:
            tid = row["transition_id"]
            try:
                t_data = json.loads(row["transition_data"])
            except Exception as e:
                self.transition_outbox.mark_failed(
                    tid,
                    f"JSON parse error: {e}",
                    failure_class="integrity_error",
                    now=now_ts,
                )
                return False
            res = self.transition_client.send_transition(t_data)
            if res[0]:
                self.transition_outbox.mark_delivered(tid)
            else:
                status_code = getattr(res, "status_code", None)
                self.transition_outbox.mark_failed(
                    tid,
                    res[2],
                    status_code=status_code,
                    now=now_ts,
                )
                return False

        return not self._has_blocking_transitions()

    def process_outbox(self, now: Optional[float] = None):
        now_ts = time.time() if now is None else float(now)
        if self.transition_outbox and self.transition_client:
            if self._has_blocking_transitions() and not self.process_transitions(now=now_ts):
                self.logger.warning(
                    "Pending, deferred, or failed channel transition blocks delivery; halting dependent detection delivery."
                )
                return

        try:
            if hasattr(self.outbox, "get_due_events"):
                pending_events = self.outbox.get_due_events(now=now_ts)
            else:
                pending_events = self.outbox.get_pending_events()
        except Exception as e:
            self.logger.error(f"Failed to retrieve due events from outbox: {e}")
            return

        for row in pending_events:
            event_id = row["detection_event_id"]
            try:
                event_data = json.loads(row["event_data"])
            except Exception as e:
                self.logger.error(f"Corrupted event data in outbox for {event_id}: {e}")
                self.outbox.mark_failed(
                    event_id,
                    f"JSON parse error: {e}",
                    failure_class="integrity_error",
                    now=now_ts,
                )
                continue

            res = self.client.send_event(event_data)
            success, duplicate, error = res[0], res[1], res[2]
            status_code = getattr(res, "status_code", None)
            if success:
                if duplicate:
                    self.logger.info(f"Event {event_id} delivered to Central SOC (server noted duplicate).")
                else:
                    self.logger.info(f"Event {event_id} successfully delivered to Central SOC.")
                self.outbox.mark_delivered(event_id)
            else:
                new_status = self.outbox.mark_failed(
                    event_id,
                    error,
                    status_code=status_code,
                    now=now_ts,
                )
                self.logger.warning(
                    f"Failed to deliver event {event_id} to Central SOC (status={new_status}, http={status_code}): {error}"
                )
