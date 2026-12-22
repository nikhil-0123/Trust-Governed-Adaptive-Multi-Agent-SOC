"""
Ubuntu Server Telemetry Agent (W13).

Reuses the shared `ubuntu-telemetry/` collectors, normalizers, detectors,
checkpointing, outbox, transport, and governed response executor without
duplicating core code. Adds server-profile defaults and capability tagging.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

_UBUNTU_CORE_DIR = str(Path(__file__).resolve().parent.parent / "ubuntu-telemetry")
if _UBUNTU_CORE_DIR not in sys.path:
    sys.path.insert(0, _UBUNTU_CORE_DIR)

from config.settings import config  # noqa: E402
from pipeline import UbuntuDetectionPipeline  # noqa: E402

SERVER_PROFILE_CAPABILITIES: List[str] = [
    "ServerRole_Ubuntu",
    "AuthLog_SSH",
    "Proc_ProcessMonitor",
    "Proc_SocketMonitor",
    "COMMAND_CONTRACT_W4_V1",
]


class UbuntuServerTelemetryAgent:
    """
    Managed server-role wrapper over `UbuntuDetectionPipeline`.
    Applies server-specific default channel/profile metadata while keeping
    all state isolated per execution mode.
    """

    def __init__(
        self,
        logger: Optional[logging.Logger] = None,
        execution_mode: Optional[str] = None,
        server_role: Optional[str] = None,
    ):
        self.logger = logger or logging.getLogger("UbuntuServerTelemetryAgent")
        self.server_role = (server_role or os.getenv("UBUNTU_SERVER_ROLE", "generic_server")).strip()
        self.pipeline = UbuntuDetectionPipeline(logger=self.logger, execution_mode=execution_mode)
        self._apply_server_capabilities()

    def _apply_server_capabilities(self) -> None:
        existing = list(getattr(self.pipeline.heartbeat_worker, "capabilities", []) or [])
        for cap in SERVER_PROFILE_CAPABILITIES:
            if cap not in existing:
                existing.append(cap)
        self.pipeline.heartbeat_worker.capabilities = existing

    def get_profile_summary(self) -> Dict[str, Any]:
        return {
            "agent_id": self.pipeline.identity.agent_id,
            "profile": "ubuntu_server",
            "server_role": self.server_role,
            "execution_mode": self.pipeline.execution_mode,
            "capabilities": list(self.pipeline.heartbeat_worker.capabilities),
            "channels": self.pipeline.get_channel_health_summaries(),
            "ml_transport_enabled": bool(getattr(config, "ubuntu_ml_transport_enabled", False)),
        }

    def initialize(self) -> None:
        self.pipeline.initialize()

    def process_batch(self) -> None:
        self.pipeline.process_batch()

    def shutdown(self) -> None:
        self.pipeline.shutdown()
