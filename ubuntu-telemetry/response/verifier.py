"""
Ubuntu/Linux Post-Action & Post-Rollback Response Verifier (`w4_verification_v1`, W20).

Distinguishes OS command return codes from actual target-state verification,
keeps synthetic/simulation observations explicitly labeled, and fails closed
(`VERIFICATION_FAILED`) when live read-only inspection is unavailable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

VERIFICATION_SCHEMA_VERSION = "w4_verification_v1"


class UbuntuResponseVerifier:
    """Verifies Linux response execution and rollback outcomes using read-only inspectors."""

    def __init__(
        self,
        *,
        firewall_inspector: Optional[Callable[[str], Dict[str, Any]]] = None,
        process_inspector: Optional[Callable[[int], Dict[str, Any]]] = None,
        account_inspector: Optional[Callable[[str], Dict[str, Any]]] = None,
    ):
        self.firewall_inspector = firewall_inspector
        self.process_inspector = process_inspector
        self.account_inspector = account_inspector

    def verify(
        self,
        command_type: str,
        parameters: Dict[str, Any],
        execution_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        action = str(command_type or "").strip().upper()
        simulated = bool(execution_result.get("simulated", False))
        checked_at = datetime.now(timezone.utc).isoformat()

        if simulated:
            return {
                "schema_version": VERIFICATION_SCHEMA_VERSION,
                "action": action,
                "verification_status": "PASSED",
                "synthetic_observation": True,
                "reason": "simulation_only_no_host_state_modified",
                "checked_at": checked_at,
            }

        if action in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP", "UNBLOCK_SOURCE"):
            ip = str(parameters.get("ip") or parameters.get("target_ip") or "").strip()
            if self.firewall_inspector is None or not ip:
                return self._unavailable(action, checked_at, "firewall_inspector_unavailable")
            obs = self.firewall_inspector(ip)
            present = bool(obs.get("rule_present", False))
            expected = action in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP")
            ok = present == expected
            return {
                "schema_version": VERIFICATION_SCHEMA_VERSION,
                "action": action,
                "verification_status": "PASSED" if ok else "VERIFICATION_FAILED",
                "synthetic_observation": False,
                "observation": obs,
                "checked_at": checked_at,
            }

        if action == "KILL_PROCESS":
            pid = parameters.get("process_id") or parameters.get("target_pid") or parameters.get("pid")
            if self.process_inspector is None or pid is None:
                return self._unavailable(action, checked_at, "process_inspector_unavailable")
            obs = self.process_inspector(int(pid))
            running = bool(obs.get("running", False))
            return {
                "schema_version": VERIFICATION_SCHEMA_VERSION,
                "action": action,
                "verification_status": "PASSED" if not running else "VERIFICATION_FAILED",
                "synthetic_observation": False,
                "observation": obs,
                "checked_at": checked_at,
            }

        if action in ("DISABLE_ACCOUNT", "ENABLE_ACCOUNT"):
            username = str(parameters.get("username") or parameters.get("target_account_id") or "").strip()
            if self.account_inspector is None or not username:
                return self._unavailable(action, checked_at, "account_inspector_unavailable")
            obs = self.account_inspector(username)
            locked = bool(obs.get("locked", False))
            expected_locked = action == "DISABLE_ACCOUNT"
            ok = locked == expected_locked
            return {
                "schema_version": VERIFICATION_SCHEMA_VERSION,
                "action": action,
                "verification_status": "PASSED" if ok else "VERIFICATION_FAILED",
                "synthetic_observation": False,
                "observation": obs,
                "checked_at": checked_at,
            }

        return self._unavailable(action, checked_at, f"no_verifier_for_action:{action}")

    @classmethod
    def from_default_inspectors(cls) -> "UbuntuResponseVerifier":
        """W27-D factory wiring the real read-only Linux state inspectors."""
        from response.inspectors import (
            linux_account_inspector,
            linux_firewall_inspector,
            linux_process_inspector,
        )
        return cls(
            firewall_inspector=linux_firewall_inspector,
            process_inspector=linux_process_inspector,
            account_inspector=linux_account_inspector,
        )

    @staticmethod
    def _unavailable(action: str, checked_at: str, reason: str) -> Dict[str, Any]:
        return {
            "schema_version": VERIFICATION_SCHEMA_VERSION,
            "action": action,
            "verification_status": "VERIFICATION_FAILED",
            "synthetic_observation": False,
            "reason": reason,
            "checked_at": checked_at,
        }


class UbuntuIsolationWatchdog:
    """W27-D bounded isolation lease watchdog for Ubuntu Desktop endpoints."""

    def __init__(self, max_isolation_seconds: int = 300):
        self.max_isolation_seconds = max(30, int(max_isolation_seconds))
        self._active_since: Optional[float] = None
        self._command_id: Optional[str] = None

    def mark_isolated(self, command_id: str, now_ts: float) -> None:
        self._command_id = str(command_id)
        self._active_since = float(now_ts)

    def mark_restored(self) -> None:
        self._command_id = None
        self._active_since = None

    def should_trigger_recovery(self, now_ts: float) -> bool:
        if self._active_since is None:
            return False
        return (float(now_ts) - self._active_since) >= self.max_isolation_seconds

    def get_status(self) -> Dict[str, Any]:
        return {
            "isolated": self._active_since is not None,
            "command_id": self._command_id,
            "active_since": self._active_since,
            "max_isolation_seconds": self.max_isolation_seconds,
        }
