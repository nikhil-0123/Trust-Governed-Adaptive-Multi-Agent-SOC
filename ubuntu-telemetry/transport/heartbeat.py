import threading
import time
import socket
import json
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Callable

from config.settings import config
from response.contract import (
    W4_ENDPOINT_CAPABILITY,
    build_verification_record,
    validate_governed_command_envelope,
)
from response.executor import LinuxResponseExecutor

DEFAULT_LINUX_CAPABILITIES = [
    "AuthLog_SSH",
    W4_ENDPOINT_CAPABILITY,
    "BLOCK_SOURCE", "KILL_PROCESS", "ISOLATE_HOST", "DISABLE_ACCOUNT"
]

class HeartbeatWorker(threading.Thread):
    """
    Background worker that sends periodic heartbeats to Central SOC
    and polls/executes management and mitigation commands.
    """
    def __init__(
        self,
        agent_id: str,
        os_type: str,
        soc_api_url: str,
        api_token: str,
        logger: logging.Logger,
        capabilities: Optional[List[str]] = None,
        heartbeat_interval: float = 15.0,
        channel_health_provider: Optional[Callable[[], List[Dict[str, Any]]]] = None,
        simulation_mode: Optional[bool] = None,
    ):
        super().__init__(name="HeartbeatWorker", daemon=True)
        self.agent_id = agent_id
        self.os_type = os_type
        if "/api/v1" in soc_api_url:
            self.base_url = soc_api_url.split("/api/v1")[0]
        else:
            self.base_url = soc_api_url.rstrip("/")
        self.api_token = api_token
        self.logger = logger
        self.capabilities = capabilities or list(DEFAULT_LINUX_CAPABILITIES)
        self.heartbeat_interval = heartbeat_interval
        self.channel_health_provider = channel_health_provider
        self._stop_event = threading.Event()
        self._start_time = time.time()
        self._first_heartbeat_sent = False
        enforce_sim = (config.execution_mode != "PRODUCTION") if simulation_mode is None else simulation_mode
        self.executor = LinuxResponseExecutor(
            soc_base_url=self.base_url,
            logger=self.logger,
            simulation_mode=enforce_sim,
        )

    def run(self):
        self.logger.info(f"HeartbeatWorker started for agent {self.agent_id} targeting {self.base_url} (interval={self.heartbeat_interval}s).")
        while not self._stop_event.is_set():
            try:
                self._send_heartbeat()
            except Exception as e:
                self.logger.warning(f"Heartbeat check failed: {e}")
            self._stop_event.wait(self.heartbeat_interval)
        self.logger.info("HeartbeatWorker stopped.")

    def stop(self):
        self._stop_event.set()
        if self.is_alive():
            self.join(timeout=5.0)

    def _get_local_ip(self) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    def _send_heartbeat(self):
        url = f"{self.base_url}/api/v1/endpoints/heartbeat"
        payload = {
            "agent_id": self.agent_id,
            "hostname": socket.gethostname(),
            "os": self.os_type,
            "ip_address": self._get_local_ip(),
            "agent_version": config.version,
            "capabilities": self.capabilities
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_token}"
            },
            method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                if resp.status == 200:
                    if not self._first_heartbeat_sent:
                        self.logger.info(f"Heartbeat successfully registered with Central SOC at {url}.")
                        self._first_heartbeat_sent = True
                    body = json.loads(resp.read().decode("utf-8"))
                    commands = body.get("commands", [])
                    for cmd in commands:
                        self._handle_command(cmd)
        except Exception as e:
            self.logger.warning(f"Heartbeat dispatch failed to {url}: {e}")

    def _handle_command(self, cmd: Dict[str, Any]):
        cmd_id = cmd.get("command_id")
        cmd_type = cmd.get("command_type", "").upper()
        if not cmd_id:
            return

        self.logger.info(f"Executing remote command {cmd_type} (id: {cmd_id})")
        result: Dict[str, Any] = {}
        status = "EXECUTED"

        try:
            if cmd_type == "PING":
                result = {
                    "pong": True,
                    "agent_id": self.agent_id,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
            elif cmd_type == "GET_HEALTH":
                channels_health = []
                if self.channel_health_provider:
                    try:
                        channels_health = self.channel_health_provider()
                    except Exception as e:
                        self.logger.warning(f"Could not retrieve channel health for GET_HEALTH: {e}")
                all_healthy = all(c.get("status") == "HEALTHY" for c in channels_health) if channels_health else True
                result = {
                    "status": "HEALTHY" if all_healthy else "DEGRADED",
                    "hostname": socket.gethostname(),
                    "os": self.os_type,
                    "channels": channels_health,
                    "uptime_seconds": round(time.time() - self._start_time, 2),
                    "local_ip": self._get_local_ip()
                }
            elif cmd_type == "GET_STATUS":
                result = {
                    "status": "RUNNING",
                    "agent_id": self.agent_id,
                    "capabilities": self.capabilities,
                    "agent_version": config.version
                }
            elif cmd_type in (
                "BLOCK_SOURCE", "BLOCK_SOURCE_IP", "UNBLOCK_SOURCE",
                "KILL_PROCESS", "ISOLATE_HOST", "RESTORE_HOST", "DISABLE_ACCOUNT", "ENABLE_ACCOUNT"
            ):
                if cmd.get("envelope") is not None:
                    validated, env_err = validate_governed_command_envelope(
                        cmd,
                        local_agent_id=self.agent_id,
                        local_execution_mode=getattr(config, "execution_mode", "DEMONSTRATION"),
                    )
                    if env_err is not None or validated is None:
                        raise PermissionError(f"Governed command envelope rejected: {env_err}")
                raw_params = cmd.get("parameters") or {}
                if isinstance(raw_params, str):
                    try:
                        raw_params = json.loads(raw_params)
                    except ValueError as exc:
                        raise ValueError("Malformed command parameters") from exc
                if not isinstance(raw_params, dict):
                    raise ValueError("Command parameters must be an object")
                result = self.executor.execute(cmd_type, raw_params)
                if result.get("simulated") is True:
                    status = "SIMULATED"
                    result["verification"] = build_verification_record(
                        command_id=cmd_id,
                        action_type=cmd_type,
                        status="SIMULATED",
                        simulated=True,
                        details={"reason": "simulation_mode_enforced"},
                    )
                elif "error" in result or not any(
                    result.get(key) is True for key in ("applied", "removed", "terminated", "restored", "disabled", "enabled")
                ):
                    status = "FAILED"
                    result["verification"] = build_verification_record(
                        command_id=cmd_id,
                        action_type=cmd_type,
                        status="FAILED",
                        simulated=False,
                        details={"error": result.get("error")},
                    )
                else:
                    # W28: Run actual read-only state verification via UbuntuResponseVerifier
                    try:
                        from response.verifier import UbuntuResponseVerifier
                        verifier_out = UbuntuResponseVerifier.from_default_inspectors().verify(
                            cmd_type, raw_params, result
                        )
                    except Exception as ver_exc:
                        verifier_out = {"verification_status": "VERIFICATION_FAILED", "reason": str(ver_exc)}
                    v_status = str(verifier_out.get("verification_status") or "VERIFICATION_FAILED").upper()
                    status = "EXECUTED" if v_status == "PASSED" else "VERIFICATION_FAILED"
                    result["verification"] = build_verification_record(
                        command_id=cmd_id,
                        action_type=cmd_type,
                        status=v_status,
                        simulated=False,
                        details=verifier_out,
                    )
            else:
                status = "REJECTED"
                result = {"error": f"Unknown command type: {cmd_type}"}
        except (ValueError, PermissionError) as err:
            status = "REJECTED"
            result = {"error": str(err)}
        except Exception as err:
            status = "FAILED"
            result = {"error": str(err)}

        self._report_command_result(cmd_id, status, result)

    def _report_command_result(self, cmd_id: str, status: str, result: Dict[str, Any]):
        url = f"{self.base_url}/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/result"
        payload = {"status": status, "result": result}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_token}"
            },
            method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                self.logger.info(f"Command {cmd_id} result reported: status={resp.status}")
        except Exception as e:
            self.logger.warning(f"Failed to report command result for {cmd_id}: {e}")
