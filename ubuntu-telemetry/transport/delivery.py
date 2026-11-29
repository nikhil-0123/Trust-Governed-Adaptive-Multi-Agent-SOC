import logging
import json
from typing import Any, Optional
from .outbox import Outbox
from .client import TransportClient

class DeliveryManager:
    """
    Coordinates asynchronous outbox polling, delivering transitions before dependent events.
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

    def process_transitions(self) -> bool:
        """Flushes pending epoch transitions before shipping higher-epoch detection events."""
        if not self.transition_outbox or not self.transition_client:
            return True
        try:
            pending = self.transition_outbox.get_pending_transitions()
        except Exception as e:
            self.logger.error(f"Failed to retrieve pending transitions: {e}")
            return False

        for row in pending:
            tid = row["transition_id"]
            try:
                t_data = json.loads(row["transition_data"])
            except Exception as e:
                self.transition_outbox.mark_failed(tid, f"JSON parse error: {e}")
                return False
            res = self.transition_client.send_transition(t_data)
            if res[0]:
                self.transition_outbox.mark_delivered(tid)
            else:
                self.transition_outbox.mark_failed(tid, res[2])
                return False
        return True

    def process_outbox(self):
        if self.transition_outbox and self.transition_client:
            if not self.process_transitions():
                self.logger.warning("Pending channel transition failed; halting dependent detection delivery.")
                return

        try:
            pending_events = self.outbox.get_pending_events()
        except Exception as e:
            self.logger.error(f"Failed to retrieve pending events from outbox: {e}")
            return

        for row in pending_events:
            event_id = row["detection_event_id"]
            try:
                event_data = json.loads(row["event_data"])
            except Exception as e:
                self.logger.error(f"Corrupted event data in outbox for {event_id}: {e}")
                self.outbox.mark_failed(event_id, f"JSON parse error: {e}")
                continue

            success, duplicate, error = self.client.send_event(event_data)
            if success:
                if duplicate:
                    self.logger.info(f"Event {event_id} delivered to Central SOC (server noted duplicate).")
                else:
                    self.logger.info(f"Event {event_id} successfully delivered to Central SOC.")
                self.outbox.mark_delivered(event_id)
            else:
                self.logger.warning(f"Failed to deliver event {event_id} to Central SOC: {error}")
                self.outbox.mark_failed(event_id, error)
