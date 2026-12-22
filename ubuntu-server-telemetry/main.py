"""Standalone CLI entry point for Ubuntu Server Telemetry Agent (W14)."""

from __future__ import annotations

import logging
import signal
import sys
import time

from agent import UbuntuServerTelemetryAgent


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logger = logging.getLogger("UbuntuServerTelemetry")
    agent = UbuntuServerTelemetryAgent(logger=logger)
    stop_requested = False

    def _handle_signal(_sig, _frame):
        nonlocal stop_requested
        stop_requested = True

    try:
        signal.signal(signal.SIGINT, _handle_signal)
        signal.signal(signal.SIGTERM, _handle_signal)
    except (ValueError, AttributeError):
        pass

    try:
        agent.initialize()
        logger.info(f"Ubuntu Server Telemetry started: {agent.get_profile_summary()}")
        if "--once" in sys.argv:
            agent.process_batch()
            return
        while not stop_requested:
            agent.process_batch()
            time.sleep(5.0)
    finally:
        agent.shutdown()
        logger.info("Ubuntu Server Telemetry stopped cleanly.")


if __name__ == "__main__":
    main()
