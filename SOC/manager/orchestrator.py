"""
Central SOC Manager Orchestrator (W13).

Integrates existing backend workers (`EvidenceFusionWorker`, `MitreWorker`,
`AssessmentWorker`, `ReasoningWorker`, `GovernanceWorker`, `ShadowMLWorker`)
under one managed lifecycle with health aggregation and graceful shutdown.
Does NOT duplicate worker business logic.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Tuple


class SOCManagerOrchestrator:
    """
    Coordinates central SOC worker threads with fail-safe startup,
    per-worker status reporting, and deterministic reverse-order shutdown.
    """

    def __init__(
        self,
        workers: Optional[List[Tuple[str, Any]]] = None,
        logger: Optional[logging.Logger] = None,
    ):
        self.logger = logger or logging.getLogger("SOCManagerOrchestrator")
        self._workers: List[Tuple[str, Any]] = list(workers or [])
        self._started_names: List[str] = []

    @classmethod
    def from_default_backend_workers(cls, logger: Optional[logging.Logger] = None) -> "SOCManagerOrchestrator":
        """
        Instantiates the canonical central SOC workers by importing existing backend
        modules lazily (no duplicated worker logic).
        """
        log = logger or logging.getLogger("SOCManagerOrchestrator")
        worker_specs: List[Tuple[str, Callable[[], Any]]] = [
            ("fusion", lambda: __import__("app.worker", fromlist=["EvidenceFusionWorker"]).EvidenceFusionWorker()),
            ("mitre", lambda: __import__("app.mitre_worker", fromlist=["MitreWorker"]).MitreWorker()),
            ("assessment", lambda: __import__("app.assessment_worker", fromlist=["AssessmentWorker"]).AssessmentWorker()),
            ("reasoning", lambda: __import__("app.reasoning_worker", fromlist=["ReasoningWorker"]).ReasoningWorker()),
            ("governance", lambda: __import__("app.governance_worker", fromlist=["GovernanceWorker"]).GovernanceWorker()),
            ("ml_shadow", lambda: __import__("app.ml_shadow", fromlist=["ShadowMLWorker"]).ShadowMLWorker()),
        ]
        instances: List[Tuple[str, Any]] = []
        for name, factory in worker_specs:
            try:
                instances.append((name, factory()))
            except Exception as exc:
                log.warning(f"SOC Manager skipped optional/unconfigured worker '{name}': {exc}")
        return cls(workers=instances, logger=log)

    def register_worker(self, name: str, worker: Any) -> None:
        self._workers.append((str(name), worker))

    def start_all(self) -> List[str]:
        started: List[str] = []
        for name, worker in self._workers:
            try:
                if hasattr(worker, "start"):
                    worker.start()
                self._started_names.append(name)
                started.append(name)
            except Exception as exc:
                self.logger.error(f"Failed to start worker '{name}': {exc}")
        return started

    def stop_all(self) -> List[str]:
        stopped: List[str] = []
        for name, worker in reversed(self._workers):
            if name not in self._started_names:
                continue
            try:
                if hasattr(worker, "stop"):
                    worker.stop()
                stopped.append(name)
            except Exception as exc:
                self.logger.warning(f"Failed to stop worker '{name}': {exc}")
        self._started_names.clear()
        return stopped

    def get_health_summary(self) -> Dict[str, Any]:
        worker_statuses: Dict[str, Dict[str, Any]] = {}
        healthy_count = 0
        for name, worker in self._workers:
            running = name in self._started_names
            alive = None
            if hasattr(worker, "is_alive"):
                try:
                    alive = bool(worker.is_alive())
                except Exception:
                    alive = False
            status = "RUNNING" if (running and (alive is None or alive)) else ("STOPPED" if not running else "DEGRADED")
            if status == "RUNNING":
                healthy_count += 1
            worker_statuses[name] = {
                "status": status,
                "started": running,
                "alive": alive,
            }
        overall = "HEALTHY" if self._workers and healthy_count == len(self._workers) else ("DEGRADED" if healthy_count > 0 else "STOPPED")
        return {
            "status": overall,
            "worker_count": len(self._workers),
            "healthy_count": healthy_count,
            "workers": worker_statuses,
        }
