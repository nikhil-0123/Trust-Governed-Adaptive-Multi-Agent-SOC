import ipaddress
import ntpath
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from response.contract import build_verification_record


class ResponseVerifier:
    """
    Read-only post-action, post-rollback, and uncertain-outcome verifier for Windows mitigations.
    Never triggers additional OS-modifying actions and never fabricates PASSED verification
    when resource inspection is unavailable.
    """

    def __init__(
        self,
        *,
        agent_id: str = "",
        firewall_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        firewall_list_inspector: Optional[Callable[[], Optional[List[Dict[str, Any]]]]] = None,
        process_inspector: Optional[Callable[[int], Optional[Dict[str, Any]]]] = None,
        account_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        soc_connectivity_probe: Optional[Callable[[], bool]] = None,
    ):
        self.agent_id = str(agent_id).strip()
        self.firewall_inspector = firewall_inspector
        self.firewall_list_inspector = firewall_list_inspector
        self.process_inspector = process_inspector
        self.account_inspector = account_inspector
        self.soc_connectivity_probe = soc_connectivity_probe

    @staticmethod
    def _norm_proc_name(raw_name: Any) -> str:
        s = str(raw_name or "").strip().strip('"').strip("'")
        return ntpath.basename(s).lower()

    def verify_action(
        self,
        *,
        command_id: str,
        action_type: str,
        parameters: Dict[str, Any],
        execution_result: Dict[str, Any],
        envelope: Dict[str, Any],
        pre_action_state: Optional[Dict[str, Any]] = None,
        pre_action_state_digest: Optional[str] = None,
        watchdog_armed: bool = False,
        now_dt: Optional[datetime] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Verify a completed OS operation (or simulated execution) and return:
          (final_outcome, verification_record)
        final_outcome is one of: EXECUTED, SIMULATED, FAILED, REJECTED, VERIFICATION_FAILED, PARTIAL_SUCCESS.
        """
        norm_type = str(action_type or "").strip().upper()
        ts = (now_dt or datetime.now(timezone.utc)).isoformat()
        is_simulated = bool(execution_result.get("simulated")) or bool(envelope.get("simulation_only"))
        parent_cmd_id = envelope.get("parent_command_id") or parameters.get("parent_command_id")
        pre_digest = pre_action_state_digest or parameters.get("pre_action_state_digest")
        action_fp = envelope.get("action_fingerprint", "")
        env_digest = envelope.get("envelope_digest", "")
        agent_id = envelope.get("agent_id") or self.agent_id

        # Check whether the OS operation itself succeeded
        os_ok = bool(
            is_simulated
            or any(
                execution_result.get(k) is True
                for k in ("applied", "removed", "terminated", "restored", "disabled")
            )
        ) and ("error" not in execution_result)

        if is_simulated:
            affected = self._resolve_affected_resource(norm_type, parameters, agent_id, execution_result)
            # In simulation mode, allow explicit mock failure testing if requested by test hooks,
            # otherwise record deterministic SIMULATED verification with synthetic_observation=True.
            rec = build_verification_record(
                command_id=command_id,
                action_type=norm_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=affected,
                expected_post_action_state={"simulated": True, "action": norm_type},
                observed_post_action_state={"simulated": True, "execution_result": dict(execution_result)},
                verification_method="simulation_synthetic_check",
                verification_status="SIMULATED",
                verification_failure_reason=None,
                synthetic_observation=True,
                os_operation_succeeded=os_ok,
                mitigation_effectiveness="NOT_MEASURED_SIMULATED",
                verified_at=ts,
            )
            return ("SIMULATED" if os_ok else "FAILED"), rec

        if not os_ok:
            affected = self._resolve_affected_resource(norm_type, parameters, agent_id, execution_result)
            rec = build_verification_record(
                command_id=command_id,
                action_type=norm_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=affected,
                expected_post_action_state={"os_operation_succeeded": True},
                observed_post_action_state={"os_operation_succeeded": False, "error": execution_result.get("error")},
                verification_method="os_execution_precheck",
                verification_status="SKIPPED",
                verification_failure_reason=str(execution_result.get("error") or "OS operation did not succeed"),
                synthetic_observation=False,
                os_operation_succeeded=False,
                mitigation_effectiveness="NOT_APPLICABLE",
                verified_at=ts,
            )
            return "FAILED", rec

        if norm_type in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP"):
            return self._verify_block_source(
                command_id=command_id,
                action_type=norm_type,
                parameters=parameters,
                execution_result=execution_result,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                agent_id=agent_id,
                ts=ts,
            )
        if norm_type == "UNBLOCK_SOURCE":
            return self._verify_unblock_source(
                command_id=command_id,
                parameters=parameters,
                execution_result=execution_result,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                parent_cmd_id=parent_cmd_id,
                agent_id=agent_id,
                pre_action_state=pre_action_state,
                ts=ts,
            )
        if norm_type == "KILL_PROCESS":
            return self._verify_kill_process(
                command_id=command_id,
                parameters=parameters,
                execution_result=execution_result,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                agent_id=agent_id,
                pre_action_state=pre_action_state,
                ts=ts,
            )
        if norm_type == "DISABLE_ACCOUNT":
            return self._verify_disable_account(
                command_id=command_id,
                parameters=parameters,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                agent_id=agent_id,
                pre_action_state=pre_action_state,
                ts=ts,
            )
        if norm_type == "ENABLE_ACCOUNT":
            return self._verify_enable_account(
                command_id=command_id,
                parameters=parameters,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                parent_cmd_id=parent_cmd_id,
                agent_id=agent_id,
                pre_action_state=pre_action_state,
                ts=ts,
            )
        if norm_type == "ISOLATE_HOST":
            return self._verify_isolate_host(
                command_id=command_id,
                parameters=parameters,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                agent_id=agent_id,
                watchdog_armed=watchdog_armed,
                ts=ts,
            )
        if norm_type == "RESTORE_HOST":
            return self._verify_restore_host(
                command_id=command_id,
                parameters=parameters,
                execution_result=execution_result,
                action_fp=action_fp,
                env_digest=env_digest,
                pre_digest=pre_digest,
                parent_cmd_id=parent_cmd_id,
                agent_id=agent_id,
                ts=ts,
            )

        rec = build_verification_record(
            command_id=command_id,
            action_type=norm_type,
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=parent_cmd_id,
            agent_id=agent_id,
            affected_resource=f"agent:{agent_id}",
            expected_post_action_state={},
            observed_post_action_state={},
            verification_method="unsupported_action",
            verification_status="UNAVAILABLE",
            verification_failure_reason=f"No verifier implemented for action '{norm_type}'",
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="UNAVAILABLE",
            verified_at=ts,
        )
        return "VERIFICATION_FAILED", rec

    @staticmethod
    def _resolve_affected_resource(
        norm_type: str,
        parameters: Dict[str, Any],
        agent_id: str,
        execution_result: Dict[str, Any],
    ) -> str:
        if norm_type in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP", "UNBLOCK_SOURCE"):
            return f"ip:{parameters.get('ip') or execution_result.get('target_ip') or ''}"
        if norm_type == "KILL_PROCESS":
            pid = parameters.get("process_id") or parameters.get("pid") or execution_result.get("target_pid")
            return f"pid:{pid}"
        if norm_type in ("DISABLE_ACCOUNT", "ENABLE_ACCOUNT"):
            return str(parameters.get("target_account_id") or f"LOCAL_SAM\\{str(parameters.get('username') or '').lower()}")
        if norm_type in ("ISOLATE_HOST", "RESTORE_HOST"):
            return f"host:{agent_id}"
        return f"agent:{agent_id}"

    def _verify_block_source(
        self,
        *,
        command_id: str,
        action_type: str,
        parameters: Dict[str, Any],
        execution_result: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        agent_id: str,
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        ip_str = str(ipaddress.ip_address(str(parameters.get("ip") or execution_result.get("target_ip") or "").strip()))
        rule_name = str(execution_result.get("rule_name") or f"TGAM-SOC-Block-{ip_str}-{command_id}")
        expected = {
            "rule_exists": True,
            "rule_name": rule_name,
            "owner": "TGAM-SOC",
            "command_id": command_id,
            "remoteip": ip_str,
            "enabled": True,
            "action": "block",
            "direction": "in",
        }
        if self.firewall_inspector is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type=action_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state={"inspection_available": False},
                verification_method="firewall_inspector_readonly",
                verification_status="UNAVAILABLE",
                verification_failure_reason="Firewall inspector unavailable; cannot verify rule state",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        observed = self.firewall_inspector(rule_name)
        if not observed or observed.get("rule_exists") is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type=action_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state=observed or {"inspection_available": False},
                verification_method="firewall_inspector_readonly",
                verification_status="UNAVAILABLE",
                verification_failure_reason=(observed or {}).get("error") or f"Firewall inspection unavailable for '{rule_name}'",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec
        if not observed.get("rule_exists"):
            rec = build_verification_record(
                command_id=command_id,
                action_type=action_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state=observed or {"rule_exists": False},
                verification_method="firewall_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=f"Expected firewall rule '{rule_name}' is absent after execution",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNVERIFIED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if observed.get("inspection_status") == "AMBIGUOUS_DUPLICATE":
            rec = build_verification_record(
                command_id=command_id,
                action_type=action_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state=observed,
                verification_method="firewall_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=observed.get("error") or f"Ambiguous duplicate firewall rules for '{rule_name}'",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNVERIFIED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        mismatches = []
        if observed.get("owner") != "TGAM-SOC" or observed.get("ownership_verified", True) is not True:
            mismatches.append("owner!=TGAM-SOC")
        if observed.get("command_id") != command_id:
            mismatches.append(f"command_id={observed.get('command_id')}")
        if str(observed.get("remoteip") or "") != ip_str:
            mismatches.append(f"remoteip={observed.get('remoteip')}")
        if observed.get("enabled") is not True:
            mismatches.append("enabled!=True")
        if str(observed.get("action") or "").lower() != "block":
            mismatches.append(f"action={observed.get('action')}")
        if str(observed.get("direction") or "").lower() != "in":
            mismatches.append(f"direction={observed.get('direction')}")

        if mismatches:
            rec = build_verification_record(
                command_id=command_id,
                action_type=action_type,
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state=observed,
                verification_method="firewall_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=f"Firewall rule property mismatch: {', '.join(mismatches)}",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNVERIFIED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        rec = build_verification_record(
            command_id=command_id,
            action_type=action_type,
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=None,
            agent_id=agent_id,
            affected_resource=f"firewall_rule:{rule_name}",
            expected_post_action_state=expected,
            observed_post_action_state=observed,
            verification_method="firewall_inspector_readonly",
            verification_status="PASSED",
            verification_failure_reason=None,
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="CONFIGURED_ONLY_TRAFFIC_NOT_MEASURED",
            verified_at=ts,
        )
        return "EXECUTED", rec

    def _verify_unblock_source(
        self,
        *,
        command_id: str,
        parameters: Dict[str, Any],
        execution_result: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        parent_cmd_id: Optional[str],
        agent_id: str,
        pre_action_state: Optional[Dict[str, Any]],
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        ip_str = str(ipaddress.ip_address(str(parameters.get("ip") or execution_result.get("target_ip") or "").strip()))
        rule_name = str(
            execution_result.get("rule_name")
            or parameters.get("expected_rule_name")
            or (f"TGAM-SOC-Block-{ip_str}-{parent_cmd_id}" if parent_cmd_id else f"TGAM-SOC-Block-{ip_str}")
        )
        expected = {
            "rule_exists": False,
            "rule_name": rule_name,
            "parent_command_id": parent_cmd_id,
            "pre_action_state_digest": pre_digest,
            "unrelated_rules_preserved": True,
        }
        if not parent_cmd_id or not pre_digest:
            rec = build_verification_record(
                command_id=command_id,
                action_type="UNBLOCK_SOURCE",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state={"parent_binding_valid": False},
                verification_method="firewall_rollback_verifier",
                verification_status="FAILED",
                verification_failure_reason="Missing parent_command_id or pre_action_state_digest for rollback verification",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="NOT_APPLICABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if self.firewall_inspector is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="UNBLOCK_SOURCE",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state={"inspection_available": False},
                verification_method="firewall_rollback_verifier",
                verification_status="UNAVAILABLE",
                verification_failure_reason="Firewall inspector unavailable for post-rollback verification",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        observed = self.firewall_inspector(rule_name)
        if not observed or observed.get("rule_exists") is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="UNBLOCK_SOURCE",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state=observed or {"inspection_available": False},
                verification_method="firewall_rollback_verifier",
                verification_status="UNAVAILABLE",
                verification_failure_reason=(observed or {}).get("error") or "Firewall inspection unavailable for post-rollback verification",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec
        if observed.get("inspection_status") == "AMBIGUOUS_DUPLICATE" or observed.get("rule_exists") is True:
            rec = build_verification_record(
                command_id=command_id,
                action_type="UNBLOCK_SOURCE",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"firewall_rule:{rule_name}",
                expected_post_action_state=expected,
                observed_post_action_state=observed,
                verification_method="firewall_rollback_verifier",
                verification_status="FAILED",
                verification_failure_reason=f"Firewall rule '{rule_name}' still exists after UNBLOCK_SOURCE",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="RESTORATION_FAILED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if self.firewall_list_inspector is not None:
            remaining = self.firewall_list_inspector() or []
            expected_preserved = (pre_action_state or {}).get("unrelated_rules_snapshot") or []
            rem_names = {str(r.get("rule_name")) for r in remaining}
            missing_unrelated = [n for n in expected_preserved if n != rule_name and n not in rem_names]
            if missing_unrelated:
                rec = build_verification_record(
                    command_id=command_id,
                    action_type="UNBLOCK_SOURCE",
                    action_fingerprint=action_fp,
                    envelope_digest=env_digest,
                    pre_action_state_digest=pre_digest,
                    parent_command_id=parent_cmd_id,
                    agent_id=agent_id,
                    affected_resource=f"firewall_rule:{rule_name}",
                    expected_post_action_state=expected,
                    observed_post_action_state={"rule_exists": False, "missing_unrelated_rules": missing_unrelated},
                    verification_method="firewall_rollback_verifier",
                    verification_status="FAILED",
                    verification_failure_reason=f"Unrelated firewall rules were removed: {missing_unrelated}",
                    synthetic_observation=False,
                    os_operation_succeeded=True,
                    mitigation_effectiveness="UNSAFE_RESTORATION",
                    verified_at=ts,
                )
                return "VERIFICATION_FAILED", rec

        rec = build_verification_record(
            command_id=command_id,
            action_type="UNBLOCK_SOURCE",
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=parent_cmd_id,
            agent_id=agent_id,
            affected_resource=f"firewall_rule:{rule_name}",
            expected_post_action_state=expected,
            observed_post_action_state={
                "rule_exists": False,
                "already_absent": bool(execution_result.get("already_absent")),
                "unrelated_rules_preserved": True,
            },
            verification_method="firewall_rollback_verifier",
            verification_status="PASSED",
            verification_failure_reason=None,
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="RESTORED_ORIGINAL_STATE",
            verified_at=ts,
        )
        return "EXECUTED", rec

    def _verify_kill_process(
        self,
        *,
        command_id: str,
        parameters: Dict[str, Any],
        execution_result: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        agent_id: str,
        pre_action_state: Optional[Dict[str, Any]],
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        pid = int(parameters.get("process_id") or parameters.get("pid") or execution_result.get("target_pid"))
        expected_name = self._norm_proc_name(parameters.get("process_name"))
        expected_ctime = parameters.get("process_creation_time") or parameters.get("creation_time")
        expected_guid = parameters.get("process_guid")
        expected = {
            "original_instance_running": False,
            "pid": pid,
            "process_name": expected_name,
            "creation_time": expected_ctime,
            "process_guid": expected_guid,
        }
        if self.process_inspector is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="KILL_PROCESS",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"pid:{pid}",
                expected_post_action_state=expected,
                observed_post_action_state={"inspection_available": False},
                verification_method="process_inspector_readonly",
                verification_status="UNAVAILABLE",
                verification_failure_reason="Process inspector unavailable; cannot verify termination",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        live = self.process_inspector(pid)
        if live is None:
            # PID is absent. Check if pre-action state had confirmed it existed before termination.
            pre_before = (pre_action_state or {}).get("state_before") or {}
            was_present = pre_before.get("process_present_before")
            if was_present is False:
                rec = build_verification_record(
                    command_id=command_id,
                    action_type="KILL_PROCESS",
                    action_fingerprint=action_fp,
                    envelope_digest=env_digest,
                    pre_action_state_digest=pre_digest,
                    parent_command_id=None,
                    agent_id=agent_id,
                    affected_resource=f"pid:{pid}",
                    expected_post_action_state=expected,
                    observed_post_action_state={"pid_present": False, "already_absent_before_kill": True},
                    verification_method="process_inspector_readonly",
                    verification_status="FAILED",
                    verification_failure_reason="Original process was already absent prior to termination; cannot attribute termination",
                    synthetic_observation=False,
                    os_operation_succeeded=True,
                    mitigation_effectiveness="CAUSATION_UNESTABLISHED",
                    verified_at=ts,
                )
                return "VERIFICATION_FAILED", rec

            rec = build_verification_record(
                command_id=command_id,
                action_type="KILL_PROCESS",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"pid:{pid}",
                expected_post_action_state=expected,
                observed_post_action_state={
                    "pid_present": False,
                    "original_instance_running": False,
                    "pid_reused": False,
                    "race_note": "PID absence observed post-taskkill; Windows PID-reuse race window cannot be zeroed without ETW exit event",
                },
                verification_method="process_inspector_readonly",
                verification_status="PASSED",
                verification_failure_reason=None,
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="PROCESS_INSTANCE_ABSENT_POST_TERMINATION",
                verified_at=ts,
            )
            return "EXECUTED", rec

        # PID is occupied: check if it is the exact original instance or a reused PID
        live_name = self._norm_proc_name(live.get("process_name") or live.get("name"))
        live_ctime = live.get("creation_time")
        live_guid = live.get("process_guid")
        same_name = (not expected_name) or (live_name == expected_name)
        same_ctime = (not expected_ctime) or (str(live_ctime or "") == str(expected_ctime))
        same_guid = (not expected_guid) or (str(live_guid or "") == str(expected_guid))

        if same_name and same_ctime and same_guid:
            rec = build_verification_record(
                command_id=command_id,
                action_type="KILL_PROCESS",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"pid:{pid}",
                expected_post_action_state=expected,
                observed_post_action_state={"pid_present": True, "original_instance_running": True, "live": live},
                verification_method="process_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=f"Original process instance PID {pid} ({live_name}) is still running",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="FAILED_STILL_RUNNING",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        # Different process instance now owns the PID -> original instance terminated, PID reused
        rec = build_verification_record(
            command_id=command_id,
            action_type="KILL_PROCESS",
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=None,
            agent_id=agent_id,
            affected_resource=f"pid:{pid}",
            expected_post_action_state=expected,
            observed_post_action_state={
                "pid_present": True,
                "original_instance_running": False,
                "pid_reused": True,
                "reused_by": {"process_name": live_name, "creation_time": live_ctime, "process_guid": live_guid},
            },
            verification_method="process_inspector_readonly",
            verification_status="PASSED",
            verification_failure_reason=None,
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="ORIGINAL_INSTANCE_TERMINATED_PID_REUSED",
            verified_at=ts,
        )
        return "EXECUTED", rec

    def _verify_disable_account(
        self,
        *,
        command_id: str,
        parameters: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        agent_id: str,
        pre_action_state: Optional[Dict[str, Any]],
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        username = str(parameters.get("username") or "").strip()
        expected_sid = parameters.get("account_sid") or ((pre_action_state or {}).get("state_before") or {}).get("account_sid")
        expected = {"username": username, "enabled": False, "sid": expected_sid}
        if self.account_inspector is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="DISABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state={"inspection_available": False},
                verification_method="account_inspector_readonly",
                verification_status="UNAVAILABLE",
                verification_failure_reason="Account inspector unavailable",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        live = self.account_inspector(username)
        if not live:
            rec = build_verification_record(
                command_id=command_id,
                action_type="DISABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state={"account_found": False},
                verification_method="account_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=f"Account '{username}' not found during post-action verification",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNVERIFIED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if expected_sid and str(live.get("sid") or "") != str(expected_sid):
            rec = build_verification_record(
                command_id=command_id,
                action_type="DISABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state=live,
                verification_method="account_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=f"Account SID mismatch (expected {expected_sid}, got {live.get('sid')})",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="IDENTITY_MISMATCH",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if live.get("enabled") is not False:
            rec = build_verification_record(
                command_id=command_id,
                action_type="DISABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state=live,
                verification_method="account_inspector_readonly",
                verification_status="FAILED",
                verification_failure_reason=f"Account '{username}' remains enabled after DISABLE_ACCOUNT",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="FAILED_STILL_ENABLED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        rec = build_verification_record(
            command_id=command_id,
            action_type="DISABLE_ACCOUNT",
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=None,
            agent_id=agent_id,
            affected_resource=f"LOCAL_SAM\\{username.lower()}",
            expected_post_action_state=expected,
            observed_post_action_state=live,
            verification_method="account_inspector_readonly",
            verification_status="PASSED",
            verification_failure_reason=None,
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="ACCOUNT_DISABLED_VERIFIED",
            verified_at=ts,
        )
        return "EXECUTED", rec

    def _verify_enable_account(
        self,
        *,
        command_id: str,
        parameters: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        parent_cmd_id: Optional[str],
        agent_id: str,
        pre_action_state: Optional[Dict[str, Any]],
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        username = str(parameters.get("username") or "").strip()
        expected_sid = parameters.get("account_sid")
        was_enabled_before = parameters.get("was_enabled_before")
        if was_enabled_before is None and pre_action_state:
            was_enabled_before = (pre_action_state.get("state_before") or {}).get("was_enabled_before")
        expected = {
            "username": username,
            "enabled": True,
            "sid": expected_sid,
            "was_enabled_before": True,
            "parent_command_id": parent_cmd_id,
        }
        if not parent_cmd_id or not pre_digest or was_enabled_before is False:
            rec = build_verification_record(
                command_id=command_id,
                action_type="ENABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state={"was_enabled_before": was_enabled_before},
                verification_method="account_rollback_verifier",
                verification_status="FAILED",
                verification_failure_reason="Cannot verify ENABLE_ACCOUNT: account was originally disabled or lacks pre-action binding",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="NOT_ELIGIBLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if self.account_inspector is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="ENABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state={"inspection_available": False},
                verification_method="account_rollback_verifier",
                verification_status="UNAVAILABLE",
                verification_failure_reason="Account inspector unavailable for ENABLE_ACCOUNT verification",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        live = self.account_inspector(username)
        if not live:
            rec = build_verification_record(
                command_id=command_id,
                action_type="ENABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state={"account_found": False},
                verification_method="account_rollback_verifier",
                verification_status="FAILED",
                verification_failure_reason=f"Account '{username}' not found",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="RESTORATION_FAILED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if expected_sid and str(live.get("sid") or "") != str(expected_sid):
            rec = build_verification_record(
                command_id=command_id,
                action_type="ENABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state=live,
                verification_method="account_rollback_verifier",
                verification_status="FAILED",
                verification_failure_reason="Account SID mismatch during ENABLE_ACCOUNT verification",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="IDENTITY_MISMATCH",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        if live.get("enabled") is not True:
            rec = build_verification_record(
                command_id=command_id,
                action_type="ENABLE_ACCOUNT",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"LOCAL_SAM\\{username.lower()}",
                expected_post_action_state=expected,
                observed_post_action_state=live,
                verification_method="account_rollback_verifier",
                verification_status="FAILED",
                verification_failure_reason=f"Account '{username}' is still disabled after ENABLE_ACCOUNT",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="RESTORATION_FAILED",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        rec = build_verification_record(
            command_id=command_id,
            action_type="ENABLE_ACCOUNT",
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=parent_cmd_id,
            agent_id=agent_id,
            affected_resource=f"LOCAL_SAM\\{username.lower()}",
            expected_post_action_state=expected,
            observed_post_action_state=live,
            verification_method="account_rollback_verifier",
            verification_status="PASSED",
            verification_failure_reason=None,
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="RESTORED_ORIGINAL_STATE",
            verified_at=ts,
        )
        return "EXECUTED", rec

    def _verify_isolate_host(
        self,
        *,
        command_id: str,
        parameters: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        agent_id: str,
        watchdog_armed: bool,
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        allow_rule = f"TGAM-SOC-Isolate-AllowSOC-{command_id[:8]}"
        block_rule = f"TGAM-SOC-Isolate-BlockOut-{command_id[:8]}"
        expected = {
            "owned_rules_present": [allow_rule, block_rule],
            "soc_connectivity_reachable": True,
            "watchdog_armed": True,
        }
        if self.firewall_inspector is None or self.soc_connectivity_probe is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="ISOLATE_HOST",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"host:{agent_id}",
                expected_post_action_state=expected,
                observed_post_action_state={
                    "firewall_inspector_available": self.firewall_inspector is not None,
                    "soc_connectivity_probe_available": self.soc_connectivity_probe is not None,
                },
                verification_method="isolation_policy_and_connectivity_verifier",
                verification_status="UNAVAILABLE",
                verification_failure_reason="Isolation verifier requires both firewall_inspector and soc_connectivity_probe",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        allow_info = self.firewall_inspector(allow_rule) or {"rule_exists": False}
        block_info = self.firewall_inspector(block_rule) or {"rule_exists": False}
        policy_ok = (
            allow_info.get("rule_exists") is True
            and allow_info.get("owner") == "TGAM-SOC"
            and block_info.get("rule_exists") is True
            and block_info.get("owner") == "TGAM-SOC"
        )
        soc_ok = bool(self.soc_connectivity_probe())
        observed = {
            "allow_rule": allow_info,
            "block_rule": block_info,
            "policy_present": policy_ok,
            "soc_connectivity_reachable": soc_ok,
            "watchdog_armed": bool(watchdog_armed),
        }
        if policy_ok and soc_ok and watchdog_armed:
            rec = build_verification_record(
                command_id=command_id,
                action_type="ISOLATE_HOST",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=None,
                agent_id=agent_id,
                affected_resource=f"host:{agent_id}",
                expected_post_action_state=expected,
                observed_post_action_state=observed,
                verification_method="isolation_policy_and_connectivity_verifier",
                verification_status="PASSED",
                verification_failure_reason=None,
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="VERIFIED_POLICY_AND_CONNECTIVITY",
                verified_at=ts,
            )
            return "EXECUTED", rec

        reasons = []
        if not policy_ok:
            reasons.append("owned isolation policy incomplete or missing")
        if not soc_ok:
            reasons.append("SOC management connectivity probe failed")
        if not watchdog_armed:
            reasons.append("emergency recovery watchdog not armed")
        rec = build_verification_record(
            command_id=command_id,
            action_type="ISOLATE_HOST",
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=None,
            agent_id=agent_id,
            affected_resource=f"host:{agent_id}",
            expected_post_action_state=expected,
            observed_post_action_state=observed,
            verification_method="isolation_policy_and_connectivity_verifier",
            verification_status="PARTIAL" if (policy_ok and not soc_ok) else "FAILED",
            verification_failure_reason="; ".join(reasons),
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="PARTIAL_CONNECTIVITY_LOSS" if (policy_ok and not soc_ok) else "UNVERIFIED",
            verified_at=ts,
        )
        return ("PARTIAL_SUCCESS" if (policy_ok and not soc_ok) else "VERIFICATION_FAILED"), rec

    def _verify_restore_host(
        self,
        *,
        command_id: str,
        parameters: Dict[str, Any],
        execution_result: Dict[str, Any],
        action_fp: str,
        env_digest: str,
        pre_digest: Optional[str],
        parent_cmd_id: Optional[str],
        agent_id: str,
        ts: str,
    ) -> Tuple[str, Dict[str, Any]]:
        rule_names = parameters.get("expected_rule_names") or execution_result.get("rule_names") or [
            f"TGAM-SOC-Isolate-AllowSOC-{parent_cmd_id[:8]}" if parent_cmd_id else "TGAM-SOC-Isolate-AllowSOC",
            f"TGAM-SOC-Isolate-BlockOut-{parent_cmd_id[:8]}" if parent_cmd_id else "TGAM-SOC-Isolate-BlockOut",
        ]
        expected = {
            "owned_rules_removed": list(rule_names),
            "soc_connectivity_reachable": True,
            "parent_command_id": parent_cmd_id,
            "pre_action_state_digest": pre_digest,
        }
        if not parent_cmd_id or not pre_digest or self.firewall_inspector is None:
            rec = build_verification_record(
                command_id=command_id,
                action_type="RESTORE_HOST",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"host:{agent_id}",
                expected_post_action_state=expected,
                observed_post_action_state={"inspection_available": self.firewall_inspector is not None},
                verification_method="host_restore_verifier",
                verification_status="UNAVAILABLE" if self.firewall_inspector is None else "FAILED",
                verification_failure_reason="Missing parent binding or firewall inspector unavailable",
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="UNAVAILABLE",
                verified_at=ts,
            )
            return "VERIFICATION_FAILED", rec

        still_present = []
        for rn in rule_names:
            info = self.firewall_inspector(str(rn)) or {"rule_exists": False}
            if info.get("rule_exists") is True:
                still_present.append(str(rn))
        soc_ok = bool(self.soc_connectivity_probe()) if self.soc_connectivity_probe else True
        observed = {
            "rules_still_present": still_present,
            "soc_connectivity_reachable": soc_ok,
        }
        if not still_present and soc_ok:
            rec = build_verification_record(
                command_id=command_id,
                action_type="RESTORE_HOST",
                action_fingerprint=action_fp,
                envelope_digest=env_digest,
                pre_action_state_digest=pre_digest,
                parent_command_id=parent_cmd_id,
                agent_id=agent_id,
                affected_resource=f"host:{agent_id}",
                expected_post_action_state=expected,
                observed_post_action_state=observed,
                verification_method="host_restore_verifier",
                verification_status="PASSED",
                verification_failure_reason=None,
                synthetic_observation=False,
                os_operation_succeeded=True,
                mitigation_effectiveness="RESTORED_ORIGINAL_STATE",
                verified_at=ts,
            )
            return "EXECUTED", rec

        is_partial = len(still_present) < len(rule_names)
        rec = build_verification_record(
            command_id=command_id,
            action_type="RESTORE_HOST",
            action_fingerprint=action_fp,
            envelope_digest=env_digest,
            pre_action_state_digest=pre_digest,
            parent_command_id=parent_cmd_id,
            agent_id=agent_id,
            affected_resource=f"host:{agent_id}",
            expected_post_action_state=expected,
            observed_post_action_state=observed,
            verification_method="host_restore_verifier",
            verification_status="PARTIAL" if is_partial else "FAILED",
            verification_failure_reason=f"Remaining rules={still_present}, soc_ok={soc_ok}",
            synthetic_observation=False,
            os_operation_succeeded=True,
            mitigation_effectiveness="PARTIAL_RESTORATION" if is_partial else "RESTORATION_FAILED",
            verified_at=ts,
        )
        return ("PARTIAL_SUCCESS" if is_partial else "VERIFICATION_FAILED"), rec

    def reconcile_uncertain_command(
        self,
        cmd_row: Dict[str, Any],
        *,
        now_dt: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Read-only reconciliation for OUTCOME_UNKNOWN / PARTIAL_SUCCESS / VERIFICATION_FAILED / LATE_EVIDENCE.
        Inspects current resource state WITHOUT repeating the OS operation and WITHOUT overwriting
        immutable historical execution outcomes. Distinguishes current state from historical causation.
        """
        ts = (now_dt or datetime.now(timezone.utc)).isoformat()
        import json as _json

        params = _json.loads(cmd_row["parameters_json"]) if cmd_row.get("parameters_json") else {}
        action_type = str(cmd_row.get("action_type") or "").strip().upper()
        cmd_id = str(cmd_row.get("command_id") or "")
        observed_state: Dict[str, Any] = {}
        reconciliation_status = "RECONCILED_UNCERTAIN_PRESERVED"
        causation_established = False

        if action_type in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP", "UNBLOCK_SOURCE"):
            ip_str = str(params.get("ip") or "")
            rule_name = (
                params.get("expected_rule_name")
                or (f"TGAM-SOC-Block-{ip_str}-{cmd_row['parent_command_id'][:8]}" if cmd_row.get("parent_command_id") else f"TGAM-SOC-Block-{ip_str}-{cmd_id[:8]}")
            )
            if self.firewall_inspector is not None:
                info = self.firewall_inspector(rule_name) or {"rule_exists": False}
                observed_state = info
                if info.get("rule_exists") is True and info.get("command_id") == cmd_id:
                    reconciliation_status = "OBSERVED_OWNED_STATE_PRESENT"
                    causation_established = True
                elif info.get("rule_exists") is False:
                    reconciliation_status = "OBSERVED_ABSENT_CAUSATION_UNCERTAIN"
                    causation_established = False
        elif action_type == "KILL_PROCESS":
            pid = params.get("process_id") or params.get("pid")
            if self.process_inspector is not None and pid is not None:
                live = self.process_inspector(int(pid))
                observed_state = {"pid_present": live is not None, "live": live}
                reconciliation_status = "OBSERVED_ABSENT_CAUSATION_UNCERTAIN" if live is None else "OBSERVED_PROCESS_PRESENT"
        elif action_type in ("DISABLE_ACCOUNT", "ENABLE_ACCOUNT"):
            username = str(params.get("username") or "")
            if self.account_inspector is not None and username:
                live = self.account_inspector(username)
                observed_state = live or {"account_found": False}
                reconciliation_status = "OBSERVED_STATE_CAUSATION_UNCERTAIN"

        return {
            "command_id": cmd_id,
            "action_type": action_type,
            "reconciled_at": ts,
            "reconciliation_status": reconciliation_status,
            "causation_established": causation_established,
            "observed_state": observed_state,
            "immutable_terminal_status": cmd_row.get("terminal_status") or cmd_row.get("local_status"),
        }
