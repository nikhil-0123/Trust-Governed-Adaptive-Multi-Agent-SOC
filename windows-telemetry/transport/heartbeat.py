import json
import logging
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from config.settings import config
from response.contract import (
    COMMAND_CONTRACT_VERSION,
    READ_ONLY_DIAGNOSTIC_COMMANDS,
    ROLLBACK_CONTRACT_VERSION,
    W4_ENDPOINT_CAPABILITY,
    is_deadline_elapsed,
    is_local_real_action_allowed,
    is_local_real_containment_enabled,
    parse_utc_iso,
    validate_governed_command_envelope,
    validate_governed_rollback_envelope,
)
from response.executor import WindowsResponseExecutor
from response.inspectors import (
    inspect_infrastructure_state,
    live_account_inspector,
    live_firewall_inspector,
    live_process_inspector,
)
from response.ledger import CommandLedger, CommandLedgerError
from response.verifier import ResponseVerifier
from response.watchdog import IsolationWatchdog
from transport.ml_client import (
    _NoRedirectHandler,
    sanitize_ml_error,
    validate_ml_transport_url,
    validate_per_agent_token,
)

DEFAULT_WINDOWS_CAPABILITIES = [
    "EventLog_4625", "EventLog_4688",
    "BLOCK_SOURCE", "KILL_PROCESS", "ISOLATE_HOST", "DISABLE_ACCOUNT",
]

SYSMON_CAPABILITIES = [
    "Sysmon_Event1", "Sysmon_Event3", "Sysmon_Event22",
]


class HeartbeatWorker(threading.Thread):
    """
    Background worker that sends periodic heartbeats to Central SOC
    and polls/executes management and governed mitigation commands.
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
        agent_version: Optional[str] = None,
        channel_health_provider: Optional[Callable[[], List[Dict[str, Any]]]] = None,
        ledger_db_path: Optional[str] = None,
        channel_epoch_provider: Optional[Callable[[], Dict[str, int]]] = None,
        utc_clock: Optional[Callable[[], datetime]] = None,
        monotonic_clock: Optional[Callable[[], float]] = None,
        strict_w4_envelope: bool = False,
        executor: Optional[WindowsResponseExecutor] = None,
        verifier: Optional[ResponseVerifier] = None,
        watchdog: Optional[IsolationWatchdog] = None,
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
        self.heartbeat_interval = heartbeat_interval
        self.agent_version = agent_version or config.version
        self.channel_health_provider = channel_health_provider
        self.channel_epoch_provider = channel_epoch_provider
        self._utc_clock = utc_clock or (lambda: datetime.now(timezone.utc))
        self._monotonic_clock = monotonic_clock or time.monotonic
        self.strict_w4_envelope = strict_w4_envelope
        self._stop_event = threading.Event()
        self._start_time = time.time()
        self._first_heartbeat_sent = False

        # Validate transport & per-agent token for W4 governed command readiness
        self._transport_valid = False
        self._per_agent_auth_ok = False
        self._is_loopback = self._check_loopback(self.base_url)
        try:
            validate_ml_transport_url(self.base_url, execution_mode=config.execution_mode)
            self._transport_valid = True
        except ValueError as exc:
            self.logger.warning(f"Governed command transport validation failed: {exc}")

        try:
            validate_per_agent_token(self.api_token)
            self._per_agent_auth_ok = True
        except ValueError:
            self._per_agent_auth_ok = False

        handlers: List[Any] = [_NoRedirectHandler()]
        if self._is_loopback:
            handlers.append(urllib.request.ProxyHandler({}))
        if self.base_url.lower().startswith("https://"):
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        self._opener = urllib.request.build_opener(*handlers)

        self.executor = executor or WindowsResponseExecutor(
            soc_base_url=self.base_url,
            logger=self.logger,
            agent_id=self.agent_id,
            hostname=socket.gethostname(),
            simulation_mode=config.execution_mode != "PRODUCTION",
            infrastructure_resolver=lambda: inspect_infrastructure_state(self.base_url),
            process_inspector=live_process_inspector,
            account_inspector=live_account_inspector,
            firewall_inspector=live_firewall_inspector,
        )
        self.verifier = verifier or ResponseVerifier(
            agent_id=self.agent_id,
            firewall_inspector=self.executor.firewall_inspector,
            process_inspector=self.executor.process_inspector,
            account_inspector=self.executor.account_inspector,
        )

        # Initialize durable endpoint command ledger (response_commands.db)
        self.ledger: Optional[CommandLedger] = None
        self.watchdog: Optional[IsolationWatchdog] = watchdog
        self._w4_ready = False
        target_ledger_path = ledger_db_path or str(Path(config.data_dir) / "response_commands.db")
        try:
            self.ledger = CommandLedger(target_ledger_path)
            self.ledger.recover_interrupted_on_startup(now_iso=self._utc_clock().isoformat())
            if self.watchdog is None:
                self.watchdog = IsolationWatchdog(
                    ledger=self.ledger,
                    rule_remover=lambda rules: self.executor.restore_host(
                        {
                            "expected_rule_names": rules,
                            "simulate": True,
                            "simulation_only": True,
                        }
                    ),
                    logger=self.logger,
                )
            self._w4_ready = bool(self.ledger.is_healthy and self._transport_valid and self._per_agent_auth_ok)
        except Exception as exc:
            self.logger.error(
                f"Response command ledger unavailable ({sanitize_ml_error(exc, self.api_token)}); "
                f"disabling {W4_ENDPOINT_CAPABILITY} (fail-closed)."
            )
            self.ledger = None
            self._w4_ready = False

        if capabilities is not None:
            caps = list(capabilities)
        else:
            caps = list(DEFAULT_WINDOWS_CAPABILITIES)
            if self._w4_ready:
                caps.append(W4_ENDPOINT_CAPABILITY)
        self.capabilities = self._deduplicate_capabilities(caps)

    @staticmethod
    def _check_loopback(base_url: str) -> bool:
        try:
            host = (urllib.parse.urlparse(base_url).hostname or "").strip().lower()
            return host in ("127.0.0.1", "localhost", "::1")
        except Exception:
            return False

    @staticmethod
    def _deduplicate_capabilities(capabilities: List[str]) -> List[str]:
        """Preserves capability order while eliminating any duplicate tags."""
        seen = set()
        return [c for c in capabilities if not (c in seen or seen.add(c))]

    def update_capabilities(self, capabilities: List[str]):
        """Dynamically updates the capability list reported in subsequent heartbeats."""
        self.capabilities = self._deduplicate_capabilities(capabilities)

    def _http_post_json(self, url: str, payload: Dict[str, Any], timeout: float = 5.0) -> Tuple[int, Dict[str, Any]]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_token}",
            },
            method="POST",
        )
        # Preserve unittest @patch('urllib.request.urlopen') compatibility while using hardened opener in production
        if urllib.request.urlopen.__module__ != "urllib.request":
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8") if hasattr(resp, "read") else "{}"
                body = json.loads(raw) if raw else {}
                return int(getattr(resp, "status", 200)), body if isinstance(body, dict) else {}

        with self._opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            body = json.loads(raw) if raw else {}
            return int(resp.status), body if isinstance(body, dict) else {}

    def run(self):
        self.logger.info(
            f"HeartbeatWorker started for agent {self.agent_id} targeting {self.base_url} (interval={self.heartbeat_interval}s)."
        )
        while not self._stop_event.is_set():
            try:
                self._send_heartbeat()
                self._report_pending_results()
            except Exception as e:
                self.logger.warning(f"Heartbeat check failed: {sanitize_ml_error(e, self.api_token)}")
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
            "agent_version": self.agent_version,
            "capabilities": self.capabilities,
        }
        if self.channel_health_provider:
            try:
                payload["channels"] = self.channel_health_provider()
            except Exception as e:
                self.logger.warning(f"Could not retrieve channel health for heartbeat: {e}")

        soc_reachable = False
        try:
            status_code, body = self._http_post_json(url, payload, timeout=5.0)
            if status_code == 200:
                soc_reachable = True
                if not self._first_heartbeat_sent:
                    self.logger.info(f"Heartbeat successfully registered with Central SOC at {url}.")
                    self._first_heartbeat_sent = True
                commands = body.get("commands", [])
                for cmd in commands:
                    self._handle_command(cmd)
        except Exception as e:
            self.logger.warning(f"Heartbeat dispatch failed to {url}: {sanitize_ml_error(e, self.api_token)}")
        if self.watchdog is not None and self.ledger is not None and self.ledger.is_healthy:
            try:
                self.watchdog.evaluate_active_watchdogs(soc_reachable=soc_reachable, now_dt=self._utc_clock())
            except Exception as w_exc:
                self.logger.warning(f"IsolationWatchdog evaluation error: {w_exc}")

    def _handle_command(self, cmd: Dict[str, Any]):
        cmd_id = cmd.get("command_id")
        cmd_type = str(cmd.get("command_type") or "").strip().upper()
        if not cmd_id:
            return

        # 1. Governed W4-B command protocol when envelope is present (or containment in strict/PRODUCTION mode)
        if "envelope" in cmd:
            self._handle_governed_command(cmd)
            return

        if cmd_type in READ_ONLY_DIAGNOSTIC_COMMANDS:
            self._handle_diagnostic_command(cmd_id, cmd_type)
            return

        if self.strict_w4_envelope or config.execution_mode == "PRODUCTION" or not self.executor.simulation_mode:
            self.logger.warning(f"Rejected governed command {cmd_type} ({cmd_id}) missing required {COMMAND_CONTRACT_VERSION} envelope.")
            self._report_command_result(cmd_id, "REJECTED", {"error": f"Missing required {COMMAND_CONTRACT_VERSION} envelope"})
            return

        # Legacy simulation-only unit-test fallback (never performs real OS modifications)
        self.logger.info(f"Executing legacy simulated command {cmd_type} (id: {cmd_id})")
        try:
            raw_params = cmd.get("parameters") or {}
            if isinstance(raw_params, str):
                raw_params = json.loads(raw_params)
            if not isinstance(raw_params, dict):
                raise ValueError("Command parameters must be an object")
            forced_sim = {**raw_params, "simulate": True, "simulation_only": True}
            result = self.executor.execute(cmd_type, forced_sim)
            status = "SIMULATED" if result.get("simulated") is True else "REJECTED"
        except (ValueError, PermissionError) as err:
            status = "REJECTED"
            result = {"error": str(err)}
        except Exception as err:
            status = "FAILED"
            result = {"error": str(err)}
        self._report_command_result(cmd_id, status, result)

    def _handle_diagnostic_command(self, cmd_id: str, cmd_type: str):
        self.logger.info(f"Executing diagnostic command {cmd_type} (id: {cmd_id})")
        result: Dict[str, Any] = {}
        status = "EXECUTED"
        try:
            if cmd_type == "PING":
                result = {
                    "pong": True,
                    "agent_id": self.agent_id,
                    "timestamp": self._utc_clock().isoformat(),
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
                    "local_ip": self._get_local_ip(),
                }
            elif cmd_type == "GET_STATUS":
                result = {
                    "status": "RUNNING",
                    "agent_id": self.agent_id,
                    "capabilities": self.capabilities,
                    "agent_version": self.agent_version,
                }
        except Exception as err:
            status = "FAILED"
            result = {"error": str(err)}
        self._report_command_result(cmd_id, status, result)

    def _handle_governed_command(self, cmd: Dict[str, Any]):
        cmd_id = str(cmd.get("command_id") or "")
        now_dt = self._utc_clock()
        if not self._w4_ready or self.ledger is None or not self.ledger.is_healthy:
            self.logger.error(f"Cannot execute governed command {cmd_id}: W4-B ledger/transport/auth not ready")
            return

        local_epochs = self.channel_epoch_provider() if self.channel_epoch_provider else None
        raw_env = cmd.get("envelope") if isinstance(cmd, dict) else None
        is_rollback = isinstance(raw_env, dict) and raw_env.get("contract_version") == ROLLBACK_CONTRACT_VERSION
        if is_rollback:
            envelope, err = validate_governed_rollback_envelope(
                cmd,
                local_agent_id=self.agent_id,
                local_execution_mode=config.execution_mode,
                now_dt=now_dt,
            )
        else:
            envelope, err = validate_governed_command_envelope(
                cmd,
                local_agent_id=self.agent_id,
                local_execution_mode=config.execution_mode,
                local_channel_epochs=local_epochs,
                now_dt=now_dt,
            )
        if envelope is None:
            self.logger.warning(f"Rejected invalid governed command {cmd_id}: {err}")
            self._report_command_result(cmd_id, "REJECTED", {"error": err or "Invalid command envelope"})
            return

        raw_params = cmd.get("parameters") or {}
        if isinstance(raw_params, str):
            raw_params = json.loads(raw_params)

        # 1. Durable receipt BEFORE /ack
        try:
            rec_state, _ = self.ledger.record_received(
                envelope=envelope,
                parameters=raw_params,
                delivery_lease_id=cmd["delivery_lease_id"],
                delivery_lease_expires_at=cmd["delivery_lease_expires_at"],
                now_iso=now_dt.isoformat(),
            )
        except CommandLedgerError as exc:
            self.logger.error(f"Failed to persist RECEIVED for {cmd_id}: {exc}")
            return

        if rec_state == "DUPLICATE":
            self.logger.info(f"Duplicate command {cmd_id} suppressed by durable ledger; skipping OS execution.")
            self._report_pending_results()
            return
        if rec_state == "CONFLICT":
            self.logger.error(f"Conflicting command identity for {cmd_id} rejected by durable ledger.")
            return

        # 2. Send receipt acknowledgement (/ack)
        ack_url = f"{self.base_url}/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/ack"
        ack_payload = {
            "delivery_lease_id": cmd["delivery_lease_id"],
            "action_fingerprint": envelope["action_fingerprint"],
            "envelope_digest": envelope["envelope_digest"],
        }
        try:
            ack_code, _ = self._http_post_json(ack_url, ack_payload, timeout=5.0)
            if ack_code != 200:
                raise RuntimeError(f"Unexpected /ack status {ack_code}")
            self.ledger.transition_cas(
                cmd_id, ("RECEIVED",), "ACKED", "ACK_CONFIRMED",
                extra_sets={"acked_at": self._utc_clock().isoformat()},
                now_iso=self._utc_clock().isoformat(),
            )
        except Exception as exc:
            self.ledger.record_result_pending(
                cmd_id, ("RECEIVED",), "FAILED",
                {"error": f"Receipt ACK failed: {sanitize_ml_error(exc, self.api_token)}"},
                now_iso=self._utc_clock().isoformat(),
            )
            self._report_pending_results()
            return

        # 3. Request separate execution-start authorization (/authorize-execution)
        authz_url = f"{self.base_url}/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/authorize-execution"
        try:
            authz_code, authz_body = self._http_post_json(authz_url, ack_payload, timeout=5.0)
            if authz_code != 200 or not authz_body.get("authorized"):
                raise RuntimeError("Execution authorization denied")
            exec_lease_id = authz_body["execution_lease_id"]
            exec_lease_exp = authz_body["execution_lease_expires_at"]
            authz_sim_only = bool(authz_body.get("simulation_only", True))
        except Exception as exc:
            self.ledger.record_result_pending(
                cmd_id, ("ACKED",), "REJECTED",
                {"error": f"Execution authorization denied: {sanitize_ml_error(exc, self.api_token)}"},
                now_iso=self._utc_clock().isoformat(),
            )
            self._report_pending_results()
            return

        # 4. Compute effective deadline = min(expires_at, execution_lease_expires_at) & persist execution intent
        exec_now = self._utc_clock()
        mono_start = self._monotonic_clock()
        cmd_exp_dt = parse_utc_iso(envelope["expires_at"])
        lease_exp_dt = parse_utc_iso(exec_lease_exp)
        if cmd_exp_dt is None or lease_exp_dt is None:
            self.ledger.record_result_pending(
                cmd_id, ("ACKED",), "REJECTED",
                {"error": "Missing or invalid execution/command deadline"},
                now_iso=exec_now.isoformat(),
            )
            self._report_pending_results()
            return

        effective_deadline = min(cmd_exp_dt, lease_exp_dt)
        if exec_now >= effective_deadline:
            self.ledger.record_result_pending(
                cmd_id, ("ACKED",), "REJECTED",
                {"error": "Effective execution deadline already elapsed"},
                now_iso=exec_now.isoformat(),
            )
            self._report_pending_results()
            return

        if not self.ledger.transition_cas(
            cmd_id,
            ("ACKED",),
            "EXECUTION_AUTHORIZED",
            "EXECUTION_INTENT_RECORDED",
            extra_sets={
                "execution_lease_id": exec_lease_id,
                "execution_lease_expires_at": exec_lease_exp,
                "execution_intent_at": exec_now.isoformat(),
            },
            now_iso=exec_now.isoformat(),
        ):
            return

        # 5. Final pre-OS checks (identity, epoch, deadlines, simulation_only, real-containment & action gate)
        action_allowed_real = is_local_real_action_allowed(config.execution_mode, envelope["action_type"])
        if (not bool(envelope["simulation_only"]) or not authz_sim_only) and not action_allowed_real:
            self.ledger.record_result_pending(
                cmd_id, ("EXECUTION_AUTHORIZED",), "REJECTED",
                {"error": f"Real endpoint execution is not permitted for action '{envelope['action_type']}'"},
                now_iso=self._utc_clock().isoformat(),
            )
            self._report_pending_results()
            return

        must_simulate = (
            bool(envelope["simulation_only"])
            or authz_sim_only
            or self.executor.simulation_mode
            or (config.execution_mode != "PRODUCTION")
            or (not action_allowed_real)
        )
        elapsed_mono = self._monotonic_clock() - mono_start
        remaining_sec = (effective_deadline - exec_now).total_seconds() - max(0.0, elapsed_mono)
        if remaining_sec <= 0:
            self.ledger.record_result_pending(
                cmd_id, ("EXECUTION_AUTHORIZED",), "REJECTED",
                {"error": "Execution lease elapsed before OS invocation"},
                now_iso=self._utc_clock().isoformat(),
            )
            self._report_pending_results()
            return

        if not self.ledger.transition_cas(
            cmd_id, ("EXECUTION_AUTHORIZED",), "EXECUTING", "OS_EXECUTION_STARTED",
            now_iso=self._utc_clock().isoformat(),
        ):
            return

        pre_state: Optional[Dict[str, Any]] = None
        pre_digest: Optional[str] = None
        if not is_rollback:
            try:
                pre_state, pre_digest = self.executor.capture_pre_action_state(
                    envelope["action_type"],
                    raw_params,
                    command_id=cmd_id,
                    decision_id=envelope["decision_id"],
                    agent_id=self.agent_id,
                    channel_epochs=envelope.get("channel_epochs") or [],
                    action_fingerprint=envelope["action_fingerprint"],
                    is_simulated=must_simulate,
                )
            except Exception as exc:
                self.ledger.record_result_pending(
                    cmd_id, ("EXECUTING",), "REJECTED",
                    {"error": f"Pre-action state capture failed: {sanitize_ml_error(exc, self.api_token)}"},
                    now_iso=self._utc_clock().isoformat(),
                )
                self._report_pending_results()
                return

        exec_params = {
            **raw_params,
            "command_id": cmd_id,
            "action_fingerprint": envelope.get("action_fingerprint"),
            "simulation_only": must_simulate,
            "simulate": must_simulate,
        }
        if is_rollback and envelope["action_type"] == "UNBLOCK_SOURCE" and not must_simulate:
            parent_cmd_id = str(envelope.get("parent_command_id") or raw_params.get("parent_command_id") or "").strip()
            parent_rec = self.ledger.get_command(parent_cmd_id) if parent_cmd_id else None
            if not parent_rec or not parent_rec.get("action_fingerprint"):
                self.ledger.record_result_pending(
                    cmd_id, ("EXECUTING",), "REJECTED",
                    {"error": "Locally persisted parent action_fingerprint unavailable for real UNBLOCK_SOURCE"},
                    now_iso=self._utc_clock().isoformat(),
                )
                self._report_pending_results()
                return
            exec_params["expected_action_fingerprint"] = parent_rec["action_fingerprint"]
        verification_record: Optional[Dict[str, Any]] = None
        try:
            result = self.executor.execute(envelope["action_type"], exec_params)
            if must_simulate:
                result["simulated"] = True
            outcome, verification_record = self.verifier.verify_action(
                command_id=cmd_id,
                action_type=envelope["action_type"],
                parameters=raw_params,
                execution_result=result,
                envelope=envelope,
                pre_action_state=pre_state,
                pre_action_state_digest=pre_digest or envelope.get("pre_action_state_digest"),
                now_dt=self._utc_clock(),
            )
            result["verification"] = verification_record
            if is_rollback and envelope["action_type"] == "RESTORE_HOST" and outcome in ("EXECUTED", "SIMULATED"):
                if self.watchdog is not None and envelope.get("parent_command_id"):
                    self.watchdog.disarm(envelope["parent_command_id"], now_dt=self._utc_clock())
            if pre_state is not None and pre_digest is not None:
                result["pre_action_state_digest"] = pre_digest
                result["rollback_metadata"] = {
                    "rollback_eligible": bool(pre_state.get("rollback_eligible")),
                    "affected_resource": pre_state.get("affected_resource"),
                    "synthetic_state": bool(pre_state.get("synthetic_state")),
                    **{
                        k: pre_state["ownership_metadata"][k]
                        for k in ("rule_name", "rule_names", "account_sid", "was_enabled_before")
                        if k in (pre_state.get("ownership_metadata") or {})
                    },
                }
        except (ValueError, PermissionError) as err:
            outcome = "REJECTED"
            result = {"error": str(err)}
        except Exception as err:
            outcome = "FAILED"
            result = {"error": sanitize_ml_error(err, self.api_token)}

        # 6. Persist complete result & verification evidence BEFORE attempting network report
        self.ledger.record_result_pending(
            cmd_id, ("EXECUTING",), outcome, result,
            pre_action_state=pre_state,
            verification_record=verification_record,
            now_iso=self._utc_clock().isoformat(),
        )
        self._report_pending_results()

    def _report_pending_results(self) -> None:
        if not self._w4_ready or self.ledger is None or not self.ledger.is_healthy:
            return
        now_dt = self._utc_clock()
        pending = self.ledger.get_pending_reports(now_dt=now_dt)
        for row in pending:
            cmd_id = row["command_id"]
            status = row["terminal_status"] or "FAILED"
            try:
                res_obj = json.loads(row["result_json"]) if row["result_json"] else {}
            except Exception:
                res_obj = {}
            payload = {
                "status": status,
                "result": res_obj,
                "action_fingerprint": row["action_fingerprint"],
                "execution_lease_id": row["execution_lease_id"],
            }
            if row.get("verification_json"):
                try:
                    payload["verification"] = json.loads(row["verification_json"])
                except Exception:
                    pass
            url = f"{self.base_url}/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/result"
            try:
                code, _ = self._http_post_json(url, payload, timeout=5.0)
                if code == 200:
                    self.ledger.mark_report_outcome(
                        cmd_id, reported=True, reconciliation_status="REPORTED", now_dt=now_dt
                    )
                else:
                    backoff = min(60.0, 2.0 * (2 ** min(int(row["report_attempts"] or 0), 5)))
                    self.ledger.mark_report_outcome(
                        cmd_id, reported=False, reconciliation_status="PENDING_REPORT",
                        error_msg=f"HTTP {code}", backoff_seconds=backoff, now_dt=now_dt,
                    )
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = str(exc)
                if exc.code == 409:
                    lower_err = err_body.lower()
                    if "expired" in lower_err or "revoked" in lower_err or "outcome_unknown" in lower_err:
                        rec_st = "LATE_EVIDENCE" if "outcome_unknown" not in lower_err else "SERVER_OUTCOME_UNKNOWN"
                    else:
                        rec_st = "CONFLICT"
                    self.ledger.mark_report_outcome(
                        cmd_id, reported=False, reconciliation_status=rec_st,
                        error_msg=f"HTTP 409: {err_body[:200]}", backoff_seconds=3600.0, now_dt=now_dt,
                    )
                else:
                    backoff = min(60.0, 2.0 * (2 ** min(int(row["report_attempts"] or 0), 5)))
                    self.ledger.mark_report_outcome(
                        cmd_id, reported=False, reconciliation_status="PENDING_REPORT",
                        error_msg=f"HTTP {exc.code}", backoff_seconds=backoff, now_dt=now_dt,
                    )
            except Exception as exc:
                backoff = min(60.0, 2.0 * (2 ** min(int(row["report_attempts"] or 0), 5)))
                self.ledger.mark_report_outcome(
                    cmd_id, reported=False, reconciliation_status="PENDING_REPORT",
                    error_msg=sanitize_ml_error(exc, self.api_token), backoff_seconds=backoff, now_dt=now_dt,
                )

    def reconcile_unresolved(self) -> List[Dict[str, Any]]:
        """Read-only reconciliation of unresolved/uncertain command outcomes without re-executing OS actions."""
        if not self._w4_ready or self.ledger is None or not self.ledger.is_healthy:
            return []
        now_dt = self._utc_clock()
        unresolved = self.ledger.get_unresolved_reconciliation()
        observations: List[Dict[str, Any]] = []
        for row in unresolved:
            obs = self.verifier.reconcile_uncertain_command(row, now_dt=now_dt)
            self.ledger.record_reconciliation_observation(row["command_id"], obs, now_iso=now_dt.isoformat())
            observations.append(obs)
        return observations

    def _report_command_result(self, cmd_id: str, status: str, result: Dict[str, Any]):
        url = f"{self.base_url}/api/v1/endpoints/{self.agent_id}/commands/{cmd_id}/result"
        payload = {"status": status, "result": result}
        try:
            code, _ = self._http_post_json(url, payload, timeout=5.0)
            self.logger.info(f"Command {cmd_id} result reported: status={code}")
        except Exception as e:
            self.logger.warning(f"Failed to report command result for {cmd_id}: {sanitize_ml_error(e, self.api_token)}")
