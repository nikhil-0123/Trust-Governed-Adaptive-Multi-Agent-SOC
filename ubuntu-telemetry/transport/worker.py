import threading
import logging
import time
from typing import Callable, Optional
from .delivery import DeliveryManager

class DeliveryWorker(threading.Thread):
    """
    Background worker that periodically triggers outbox delivery to decouple
    the local detection pipeline from network availability and SOC latency.
    Deferred events remain dormant in SQLite until their persisted next_attempt_at is due.
    """
    def __init__(
        self,
        delivery_manager: DeliveryManager,
        logger: Optional[logging.Logger] = None,
        poll_interval: float = 2.0,
        clock: Optional[Callable[[], float]] = None,
    ):
        super().__init__(daemon=True, name="DeliveryWorker")
        self.delivery_manager = delivery_manager
        self.logger = logger or logging.getLogger("DeliveryWorker")
        self.poll_interval = max(0.05, float(poll_interval))
        self._clock = clock or time.time
        self._stop_event = threading.Event()

    def run(self):
        self.logger.info("DeliveryWorker thread started.")
        while not self._stop_event.is_set():
            try:
                self.delivery_manager.process_outbox(now=self._clock())
            except Exception as e:
                self.logger.error(f"Unexpected error in DeliveryWorker loop: {e}")
            self._stop_event.wait(self.poll_interval)
        self.logger.info("DeliveryWorker thread stopped.")

    def stop(self):
        self._stop_event.set()
