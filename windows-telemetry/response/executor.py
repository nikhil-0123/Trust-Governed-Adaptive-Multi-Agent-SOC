import ipaddress
import logging
import ntpath
import os
import re
import subprocess
import sys
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

_TELEMETRY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _TELEMETRY_ROOT)

from normalizer.evidence_enhancer import parse_process_id
from response.contract import compute_payload_hash

PROTECTED_WINDOWS_PROCESSES: Set[str] = {
    "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
    "wininit.exe", "winlogon.exe", "system", "idle",
    "svchost.exe", "explorer.exe", "taskhostw.exe",
    "uvicorn.exe", "wininit", "lsass", "csrss",
}

PROTECTED_WINDOWS_ACCOUNTS: Set[str] = {
    "administrator", "guest", "defaultaccount", "system"
}


class WindowsResponseExecutor:
    """
    Executes governed mitigation actions on Windows endpoints.
    Supported actions:
      - BLOCK_SOURCE / BLOCK_SOURCE_IP
      - UNBLOCK_SOURCE
      - KILL_PROCESS
      - ISOLATE_HOST
      - RESTORE_HOST
      - DISABLE_ACCOUNT
    """

    def __init__(
        self,
        soc_base_url: str = "",
        logger: Optional[logging.Logger] = None,
        agent_id: str = "",
        hostname: str = "",
        simulation_mode: bool = False,
        infrastructure_resolver: Optional[Callable[[], Dict[str, Any]]] = None,
        process_inspector: Optional[Callable[[int], Optional[Dict[str, Any]]]] = None,
        account_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        firewall_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        protected_processes: Optional[Set[str]] = None,
        strict_process_identity: bool = False,
    ):
        self.soc_base_url = soc_base_url
        self.logger = logger or logging.getLogger("WindowsResponseExecutor")
        self.agent_id = str(agent_id).strip()
        self.hostname = str(hostname).strip()
        self.infrastructure_resolver = infrastructure_resolver
        self.process_inspector = process_inspector
        self.account_inspector = account_inspector
        self.firewall_inspector = firewall_inspector
        self.protected_processes = {p.lower() for p in (protected_processes or set())} | PROTECTED_WINDOWS_PROCESSES
        self.strict_process_identity = strict_process_identity
        self.simulation_mode = (
            simulation_mode
            or os.getenv("SIMULATION_MODE") == "1"
            or os.getenv("TGAM_SIMULATION_MODE") == "1"
            or (os.getenv("EXECUTION_MODE") or os.getenv("TGAM_EXECUTION_MODE") or "PRODUCTION").strip().upper()
            != "PRODUCTION"
        )

    def execute(self, command_type: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatches mitigation command to specific handler."""
        norm_type = command_type.upper()
        if self.simulation_mode or parameters.get("is_simulated") or parameters.get("simulation_only"):
            parameters = {**parameters, "simulate": True}
        self.logger.info(f"Executing mitigation: {norm_type} (command_id={parameters.get('command_id', 'none')}, simulate={bool(parameters.get('simulate'))})")

        if norm_type in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP"):
            return self.block_source(parameters)
        elif norm_type == "UNBLOCK_SOURCE":
            return self.unblock_source(parameters)
        elif norm_type == "KILL_PROCESS":
            return self.kill_process(parameters)
        elif norm_type == "ISOLATE_HOST":
            return self.isolate_host(parameters)
        elif norm_type == "RESTORE_HOST":
            return self.restore_host(parameters)
        elif norm_type == "DISABLE_ACCOUNT":
            return self.disable_account(parameters)
        elif norm_type == "ENABLE_ACCOUNT":
            return self.enable_account(parameters)
        else:
            raise ValueError(f"Unsupported Windows mitigation command: {command_type}")

    def capture_pre_action_state(
        self,
        command_type: str,
        parameters: Dict[str, Any],
        *,
        command_id: str,
        decision_id: str,
        agent_id: str,
        channel_epochs: List[int],
        action_fingerprint: str,
        is_simulated: bool,
    ) -> Tuple[Dict[str, Any], str]:
        """
        Read-only pre-action state capture persisted before execution begins.
        Simulation-generated state is marked synthetic_state=True and cannot authorize real rollback.
        """
        norm_type = str(command_type or "").strip().upper()
        now_iso = datetime.now(timezone.utc).isoformat()
        state_before: Dict[str, Any] = {}
        intended_change: Dict[str, Any] = {}
        ownership_metadata: Dict[str, Any] = {"owner": "TGAM-SOC", "command_id": command_id}
        affected_resource = ""
        rollback_eligible = True

        if norm_type in ("BLOCK_SOURCE", "BLOCK_SOURCE_IP"):
            ip_str = str(ipaddress.ip_address(str(parameters.get("ip") or "").strip()))
            rule_name = f"TGAM-SOC-Block-{ip_str}-{command_id}" if command_id else f"TGAM-SOC-Block-{ip_str}"
            affected_resource = f"ip:{ip_str}"
            existing = self.firewall_inspector(rule_name) if self.firewall_inspector else {"rule_exists": None, "inspection_status": "UNAVAILABLE"}
            if (existing is None or existing.get("rule_exists") is None or existing.get("inspection_status") == "AMBIGUOUS_DUPLICATE") and not is_simulated:
                rollback_eligible = False
            state_before = existing or {"rule_exists": False}
            desc = f"TGAM-SOC|command_id={command_id}|fp={action_fingerprint}" if command_id else "TGAM-SOC"
            intended_change = {
                "add_rule": rule_name,
                "action": "block",
                "dir": "in",
                "remoteip": ip_str,
                "description": desc,
            }
            ownership_metadata["rule_name"] = rule_name
            ownership_metadata["target_ip"] = ip_str
            ownership_metadata["action_fingerprint"] = action_fingerprint
            ownership_metadata["direction"] = "in"
            ownership_metadata["action"] = "block"
            ownership_metadata["description"] = desc
        elif norm_type == "ISOLATE_HOST":
            affected_resource = f"host:{agent_id}"
            rule_names = [f"TGAM-SOC-Isolate-AllowSOC-{command_id[:8]}", f"TGAM-SOC-Isolate-BlockOut-{command_id[:8]}"]
            state_before = {"isolation_rules_present": False}
            intended_change = {"rule_names": rule_names, "mode": "non_overlapping_soc_preserved"}
            ownership_metadata["rule_names"] = rule_names
        elif norm_type == "DISABLE_ACCOUNT":
            username = str(parameters.get("username") or "").strip()
            affected_resource = str(parameters.get("target_account_id") or f"LOCAL_SAM\\{username.lower()}")
            acct_info = self.account_inspector(username) if self.account_inspector else ({"enabled": True, "sid": f"SYNTH-SID-{username.lower()}"} if is_simulated else None)
            if acct_info is None:
                rollback_eligible = False
                state_before = {"account_found": False}
            else:
                was_enabled = bool(acct_info.get("enabled", False))
                state_before = {"account_found": True, "was_enabled_before": was_enabled, "account_sid": acct_info.get("sid")}
                ownership_metadata["account_sid"] = acct_info.get("sid")
                ownership_metadata["was_enabled_before"] = was_enabled
                if not was_enabled:
                    rollback_eligible = False
            intended_change = {"disable_account": username}
        elif norm_type == "KILL_PROCESS":
            pid = parameters.get("process_id") or parameters.get("pid")
            affected_resource = f"pid:{pid}"
            state_before = {"process_id": pid, "process_name": parameters.get("process_name")}
            intended_change = {"terminate": True}
            rollback_eligible = False
        else:
            affected_resource = f"agent:{agent_id}"
            rollback_eligible = False

        state_record = {
            "metadata_schema_version": "pre_action_state_v1",
            "original_command_id": command_id,
            "original_decision_id": decision_id,
            "action_fingerprint": action_fingerprint,
            "agent_id": agent_id,
            "channel_epochs": list(channel_epochs),
            "affected_resource": affected_resource,
            "state_before": state_before,
            "intended_change": intended_change,
            "ownership_metadata": ownership_metadata,
            "rollback_eligible": rollback_eligible,
            "synthetic_state": bool(is_simulated),
            "captured_at": now_iso,
        }
        digest = compute_payload_hash(state_record)
        return state_record, digest

    def _collect_protected_ips(self, require_infra: bool = False) -> Set[str]:
        protected: Set[str] = {"255.255.255.255"}
        if self.soc_base_url:
            parsed = urllib.parse.urlparse(self.soc_base_url)
            if parsed.hostname:
                try:
                    protected.add(str(ipaddress.ip_address(parsed.hostname.strip())))
                except ValueError:
                    pass
        if self.infrastructure_resolver is not None:
            infra = self.infrastructure_resolver()
            if not isinstance(infra, dict) or not infra:
                if require_infra:
                    raise RuntimeError("Infrastructure IP protection info unavailable; failing closed")
                return protected
            for key in ("soc_ips", "local_ips", "gateways", "dns_servers", "protected_ips"):
                vals = infra.get(key) or []
                for v in vals:
                    try:
                        protected.add(str(ipaddress.ip_address(str(v).strip())))
                    except ValueError:
                        continue
        elif require_infra:
            raise RuntimeError("Infrastructure resolver unavailable for real BLOCK_SOURCE execution")
        return protected

    @staticmethod
    def _normalize_proc_basename(raw_name: Any) -> str:
        s = str(raw_name or "").strip().strip('"').strip("'")
        return ntpath.basename(s).lower()

    def block_source(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Blocks an attacker IP using Windows Advanced Firewall (netsh) with infrastructure protection.
        """
        raw_ip = parameters.get("ip")
        if not raw_ip:
            raise ValueError("Target IP address ('ip') is required for BLOCK_SOURCE")

        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
            raise ValueError(f"Cannot block protected/special-purpose IP: {raw_ip}")
        if isinstance(ip_obj, ipaddress.IPv4Address) and str(ip_obj) == "255.255.255.255":
            raise ValueError(f"Cannot block broadcast IP: {raw_ip}")

        ip_str = str(ip_obj)
        simulate = self.simulation_mode or bool(parameters.get("simulate", False)) or bool(parameters.get("simulation_only", False))
        protected_ips = self._collect_protected_ips(require_infra=(not simulate and self.infrastructure_resolver is not None))
        if ip_str in protected_ips:
            raise PermissionError(f"Target IP '{ip_str}' is a protected management/infrastructure address")

        cmd_id = str(parameters.get("command_id") or "").strip()
        action_fp = str(parameters.get("action_fingerprint") or "").strip()
        rule_name = f"TGAM-SOC-Block-{ip_str}-{cmd_id}" if cmd_id else f"TGAM-SOC-Block-{ip_str}"
        description = (
            f"TGAM-SOC|command_id={cmd_id}" + (f"|fp={action_fp}" if action_fp else "")
            if cmd_id
            else "TGAM-SOC"
        )

        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip_str}",
            f"description={description}",
        ]

        if simulate:
            self.logger.info(f"[SIMULATION] Would execute: {' '.join(cmd)}")
            return {
                "action": "BLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "command_id": cmd_id or None,
                "description": description,
                "simulated": True,
                "command": " ".join(cmd),
            }

        if not cmd_id:
            raise PermissionError("Real BLOCK_SOURCE requires full command_id for ownership binding")
        if self.firewall_inspector is None:
            raise RuntimeError("Firewall inspector unavailable for real BLOCK_SOURCE execution")

        info = self.firewall_inspector(rule_name)
        if not info or info.get("rule_exists") is None:
            raise RuntimeError((info or {}).get("error") or f"Firewall inspection unavailable for '{rule_name}'")
        if info.get("inspection_status") == "AMBIGUOUS_DUPLICATE":
            raise PermissionError(info.get("error") or f"Ambiguous duplicate firewall rules for '{rule_name}'")
        if info.get("rule_exists") is True:
            owned_by_cmd = (
                info.get("owner") == "TGAM-SOC"
                and info.get("ownership_verified", True) is True
                and info.get("command_id") == cmd_id
                and str(info.get("remoteip") or "") == ip_str
                and str(info.get("direction") or "").lower() == "in"
                and str(info.get("action") or "").lower() == "block"
                and info.get("enabled") is True
            )
            if not owned_by_cmd:
                raise PermissionError(f"Firewall rule ownership or property conflict for '{rule_name}'; refusing to overwrite or adopt")
            return {
                "action": "BLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "command_id": cmd_id,
                "description": description,
                "applied": True,
                "already_present": True,
                "output": info.get("description") or "Owned rule already present",
            }

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if res.returncode != 0:
                err_msg = res.stderr.strip() or res.stdout.strip()
                self.logger.warning(f"Failed to add netsh firewall rule: {err_msg}")
                return {
                    "action": "BLOCK_SOURCE",
                    "target_ip": ip_str,
                    "rule_name": rule_name,
                    "command_id": cmd_id,
                    "description": description,
                    "applied": False,
                    "error": err_msg or "Failed to add firewall rule (Administrator privileges required).",
                }
            return {
                "action": "BLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "command_id": cmd_id,
                "description": description,
                "applied": True,
                "output": res.stdout.strip(),
            }
        except Exception as e:
            self.logger.error(f"Error executing BLOCK_SOURCE for {ip_str}: {e}")
            raise

    def unblock_source(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ownership-aware firewall rule removal for TGAM-SOC-owned rules only.
        """
        raw_ip = parameters.get("ip")
        if not raw_ip:
            raise ValueError("Target IP address ('ip') is required for UNBLOCK_SOURCE")

        ip_str = str(ipaddress.ip_address(str(raw_ip).strip()))
        parent_cmd_id = str(parameters.get("parent_command_id") or "").strip()
        expected_rule = str(parameters.get("expected_rule_name") or "").strip()
        rule_name = expected_rule or (f"TGAM-SOC-Block-{ip_str}-{parent_cmd_id}" if parent_cmd_id else f"TGAM-SOC-Block-{ip_str}")

        if not rule_name.startswith(f"TGAM-SOC-Block-{ip_str}"):
            raise PermissionError(f"Ownership mismatch: rule '{rule_name}' is not bound to TGAM-SOC IP '{ip_str}'")
        if parent_cmd_id and expected_rule and not (
            expected_rule.endswith(f"-{parent_cmd_id}") or expected_rule.endswith(f"-{parent_cmd_id[:8]}")
        ):
            raise PermissionError(f"Ownership mismatch: rule '{rule_name}' is not bound to parent command '{parent_cmd_id}'")

        simulate = self.simulation_mode or bool(parameters.get("simulate", False)) or bool(parameters.get("simulation_only", False))

        cmd = [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}"
        ]

        if simulate:
            return {
                "action": "UNBLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "parent_command_id": parent_cmd_id or None,
                "simulated": True,
                "command": " ".join(cmd)
            }

        if not parent_cmd_id or not parameters.get("pre_action_state_digest"):
            raise PermissionError("Real UNBLOCK_SOURCE requires parent_command_id and pre_action_state_digest")
        if self.firewall_inspector is None:
            raise RuntimeError("Firewall inspector unavailable for real UNBLOCK_SOURCE execution")

        info = self.firewall_inspector(rule_name)
        if not info or info.get("rule_exists") is None:
            raise RuntimeError((info or {}).get("error") or f"Firewall inspection unavailable for '{rule_name}'")
        if info.get("inspection_status") == "AMBIGUOUS_DUPLICATE":
            raise PermissionError(info.get("error") or f"Ambiguous duplicate firewall rules for '{rule_name}'; refusing deletion")
        if info.get("rule_exists") is False:
            return {
                "action": "UNBLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "parent_command_id": parent_cmd_id,
                "removed": True,
                "already_absent": True,
                "output": "Rule already absent; verified no-change",
            }
        expected_fp = str(parameters.get("expected_action_fingerprint") or "").strip()
        if (
            info.get("owner") != "TGAM-SOC"
            or info.get("ownership_verified", True) is not True
            or info.get("command_id") != parent_cmd_id
            or (expected_fp and info.get("action_fingerprint") and info.get("action_fingerprint") != expected_fp)
            or (expected_fp and not info.get("action_fingerprint"))
            or str(info.get("remoteip") or "") != ip_str
            or str(info.get("direction") or "").lower() != "in"
            or str(info.get("action") or "").lower() != "block"
        ):
            raise PermissionError(f"Firewall rule '{rule_name}' ownership or target mismatch; refusing deletion")

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            return {
                "action": "UNBLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "removed": res.returncode == 0,
                "output": (res.stdout or res.stderr).strip()
            }
        except Exception as e:
            self.logger.error(f"Error executing UNBLOCK_SOURCE for {ip_str}: {e}")
            raise

    def kill_process(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Terminates a malicious process by PID (with instance-identity verification) or Image Name.
        """
        raw_pid = parameters.get("process_id") if parameters.get("process_id") is not None else parameters.get("pid")
        process_name = parameters.get("process_name")
        expected_creation_time = parameters.get("process_creation_time") or parameters.get("creation_time")
        expected_guid = parameters.get("process_guid")
        simulate = self.simulation_mode or bool(parameters.get("simulate", False)) or bool(parameters.get("simulation_only", False))
        require_exact_instance = (not simulate) and (self.strict_process_identity or bool(parameters.get("command_id")))

        if raw_pid is None and not process_name:
            raise ValueError("Either 'process_id' or 'process_name' is required for KILL_PROCESS")

        if process_name is not None and str(process_name).strip():
            clean_name = str(process_name).strip()
            norm_base = self._normalize_proc_basename(clean_name)
            if norm_base in self.protected_processes:
                raise PermissionError(f"Process '{clean_name}' is in the protected Windows process list.")

        # 1. PID-based termination
        if raw_pid is not None:
            pid = parse_process_id(raw_pid)
            if pid is None:
                raise ValueError(f"Invalid process_id: {raw_pid}")

            current_pid = os.getpid()
            parent_pid = os.getppid() if hasattr(os, "getppid") else -1
            if pid <= 4 or pid == current_pid or pid == parent_pid:
                raise PermissionError(f"Target PID {pid} is a protected system or agent process.")

            if require_exact_instance:
                if not process_name or not str(process_name).strip():
                    raise ValueError("Real KILL_PROCESS requires exact 'process_name' alongside 'process_id'")
                if not expected_creation_time and not expected_guid:
                    raise ValueError("Real KILL_PROCESS requires 'process_creation_time' or 'process_guid' to prevent PID reuse")
                if self.process_inspector is None:
                    raise RuntimeError("Process inspector unavailable for live PID-instance verification; failing closed")
                live_info = self.process_inspector(pid)
                if not live_info:
                    raise ValueError(f"Target PID {pid} not found or inaccessible during pre-termination check")
                live_base = self._normalize_proc_basename(live_info.get("process_name") or live_info.get("name"))
                expected_base = self._normalize_proc_basename(process_name)
                if live_base in self.protected_processes:
                    raise PermissionError(f"Live process '{live_base}' at PID {pid} is protected")
                if live_base != expected_base:
                    raise PermissionError(f"PID reuse/mismatch: expected '{expected_base}', live PID {pid} is '{live_base}'")
                if expected_creation_time and str(live_info.get("creation_time") or "") != str(expected_creation_time):
                    raise PermissionError(f"PID reuse detected: creation_time mismatch for PID {pid}")
                if expected_guid and str(live_info.get("process_guid") or "") != str(expected_guid):
                    raise PermissionError(f"PID reuse detected: process_guid mismatch for PID {pid}")

            cmd = ["taskkill", "/F", "/PID", str(pid)]
            if simulate:
                return {
                    "action": "KILL_PROCESS",
                    "target_pid": pid,
                    "simulated": True,
                    "command": " ".join(cmd)
                }

            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            success = res.returncode == 0
            return {
                "action": "KILL_PROCESS",
                "target_pid": pid,
                "terminated": success,
                "output": (res.stdout if success else res.stderr).strip()
            }

        # 2. Broad image-name termination is forbidden for real governed execution
        if require_exact_instance:
            raise ValueError("Real KILL_PROCESS cannot fall back to broad image-name termination without PID and instance identity")

        clean_name = str(process_name).strip()
        if not clean_name:
            raise ValueError("Either 'process_id' or non-empty 'process_name' is required for KILL_PROCESS")
        if self._normalize_proc_basename(clean_name) in self.protected_processes:
            raise PermissionError(f"Process '{clean_name}' is in the protected Windows process list.")

        cmd = ["taskkill", "/F", "/IM", clean_name]
        if simulate:
            return {
                "action": "KILL_PROCESS",
                "target_process_name": clean_name,
                "simulated": True,
                "command": " ".join(cmd)
            }

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        success = res.returncode == 0
        return {
            "action": "KILL_PROCESS",
            "target_process_name": clean_name,
            "terminated": success,
            "output": (res.stdout if success else res.stderr).strip()
        }

    def isolate_host(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Isolates the Windows host from the network while preserving SOC connectivity.
        """
        simulate = self.simulation_mode or bool(parameters.get("simulate", False))
        preserve_soc = parameters.get("preserve_soc_communication", True)

        # Determine Central SOC IP
        soc_ip = parameters.get("soc_ip")
        if not soc_ip and self.soc_base_url:
            parsed = urllib.parse.urlparse(self.soc_base_url)
            soc_ip = parsed.hostname

        if not soc_ip or soc_ip in ("localhost", "127.0.0.1"):
            soc_ip = "127.0.0.1"

        cmds = []
        if preserve_soc and soc_ip != "127.0.0.1":
            # Allow outbound to SOC
            cmds.append([
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=TGAM-SOC-Isolate-AllowSOC",
                "dir=out", "action=allow", f"remoteip={soc_ip}"
            ])

        # Block other outbound
        cmds.append([
            "netsh", "advfirewall", "firewall", "add", "rule",
            "name=TGAM-SOC-Isolate-BlockOut",
            "dir=out", "action=block", "remoteip=any"
        ])

        if simulate:
            return {
                "action": "ISOLATE_HOST",
                "preserved_soc_ip": soc_ip,
                "simulated": True,
                "commands": [" ".join(c) for c in cmds],
                "precedence_note": "Real ISOLATE_HOST blocked until W4-C ownership-aware non-overlapping rule plan and dead-man's switch",
            }

        raise PermissionError(
            "ISOLATE_HOST real execution is blocked until W4-C governed recovery and emergency watchdog are implemented"
        )

    def restore_host(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Reverts ONLY TGAM-SOC-owned host isolation rules bound to parent_command_id.
        """
        simulate = self.simulation_mode or bool(parameters.get("simulate", False)) or bool(parameters.get("simulation_only", False))
        expected_rules = parameters.get("expected_rule_names") or [
            "TGAM-SOC-Isolate-AllowSOC",
            "TGAM-SOC-Isolate-BlockOut",
        ]
        for rname in expected_rules:
            if not str(rname).startswith("TGAM-SOC-Isolate-"):
                raise PermissionError(f"Refusing broad/unrelated firewall rule deletion: '{rname}'")

        cmds = [
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rname}"]
            for rname in expected_rules
        ]

        if simulate:
            return {
                "action": "RESTORE_HOST",
                "rule_names": list(expected_rules),
                "simulated": True,
                "commands": [" ".join(c) for c in cmds]
            }

        if not parameters.get("parent_command_id") or not parameters.get("pre_action_state_digest"):
            raise PermissionError("Real RESTORE_HOST requires parent_command_id and pre_action_state_digest")

        details = []
        for cmd in cmds:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            details.append({"command": " ".join(cmd), "code": r.returncode, "msg": (r.stdout or r.stderr).strip()})

        return {
            "action": "RESTORE_HOST",
            "restored": all(detail["code"] == 0 for detail in details),
            "details": details
        }

    def disable_account(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Disables a local user account on Windows.
        Strictly enforces endpoint identity verification and domain safety conditions.
        """
        # 1. Endpoint Identity Verification
        target_agent_id = parameters.get("target_agent_id")
        if self.agent_id and (not target_agent_id or str(target_agent_id).strip().lower() != self.agent_id.lower()):
            if not target_agent_id:
                raise PermissionError("Missing required target_agent_id")
            if str(target_agent_id).strip().lower() != self.agent_id.lower():
                raise PermissionError(
                    f"Target endpoint mismatch: target_agent_id '{target_agent_id}' "
                    f"does not match executor agent_id '{self.agent_id}'"
                )

        target_hostname = parameters.get("target_hostname")
        if self.hostname and (not target_hostname or str(target_hostname).strip().lower() != self.hostname.lower()):
            if not target_hostname:
                raise PermissionError("Missing required target_hostname")
            if str(target_hostname).strip().lower() != self.hostname.lower():
                raise PermissionError(
                    f"Target endpoint mismatch: target_hostname '{target_hostname}' "
                    f"does not match executor hostname '{self.hostname}'"
                )

        # 2. Domain Namespace Verification
        # LOCAL_SAM is the only domain_namespace permitted for local execution.
        domain = parameters.get("domain")
        if domain == "OBSERVED_DOMAIN":
            raise ValueError("Invalid domain namespace: 'OBSERVED_DOMAIN' is a status category, not a qualified namespace")
        if not domain or domain == "UNVERIFIED":
            raise ValueError("Cannot disable account with UNVERIFIED domain context")
        domain_str = str(domain).strip()
        if domain_str.startswith("DOMAIN:"):
            raise PermissionError(
                f"Cannot disable remote Active Directory domain account '{domain_str}' on local endpoint; "
                "Domain Controller escalation required."
            )
        if domain_str != "LOCAL_SAM":
            raise ValueError(f"Unsupported domain namespace '{domain_str}' for local account disable")

        # 3. Target Username Validation
        raw_user = parameters.get("username")
        if not raw_user:
            raise ValueError("Target 'username' is required for DISABLE_ACCOUNT")

        username = str(raw_user).strip()
        if not re.match(r"^[a-zA-Z0-9_\-\.]+$", username):
            raise ValueError(f"Invalid username format: {username}")

        # 4. Consistency Assertion
        target_account_id = parameters.get("target_account_id")
        if target_account_id:
            expected_id = f"LOCAL_SAM\\{username.lower()}"
            if str(target_account_id).strip().lower() != expected_id.lower():
                raise ValueError(
                    f"Inconsistent account parameters: target_account_id '{target_account_id}' "
                    f"does not match domain '{domain}' and username '{username}'"
                )

        # 5. Machine Account Safeguard
        if username.endswith("$"):
            raise ValueError(f"Machine accounts ending in '$' ('{username}') cannot be disabled via DISABLE_ACCOUNT")

        # 6. Protected Accounts Safeguard
        if username.lower() in PROTECTED_WINDOWS_ACCOUNTS:
            raise PermissionError(f"Account '{username}' is protected and cannot be disabled.")

        simulate = self.simulation_mode or bool(parameters.get("simulate", False))
        cmd = ["net", "user", username, "/active:no"]

        if simulate:
            return {
                "action": "DISABLE_ACCOUNT",
                "target_user": username,
                "simulated": True,
                "command": " ".join(cmd)
            }

        raise PermissionError(
            "DISABLE_ACCOUNT real execution is disabled until W4-C pre-action state capture and governed recovery are implemented"
        )

    def enable_account(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Narrowly scoped governed local account recovery (not general account administration).
        Requires parent_command_id, pre_action_state_digest, LOCAL_SAM, exact SID match,
        and refuses to enable accounts that were already disabled before DISABLE_ACCOUNT.
        """
        target_agent_id = parameters.get("target_agent_id")
        if self.agent_id and (not target_agent_id or str(target_agent_id).strip().lower() != self.agent_id.lower()):
            raise PermissionError("Target endpoint agent_id mismatch for ENABLE_ACCOUNT")

        domain = str(parameters.get("domain") or "").strip()
        if domain != "LOCAL_SAM":
            raise PermissionError(f"ENABLE_ACCOUNT permitted only for LOCAL_SAM, got '{domain}'")

        username = str(parameters.get("username") or "").strip()
        if not username or not re.match(r"^[a-zA-Z0-9_\-\.]+$", username):
            raise ValueError(f"Invalid username for ENABLE_ACCOUNT: {username!r}")
        if username.endswith("$") or username.lower() in PROTECTED_WINDOWS_ACCOUNTS:
            raise PermissionError(f"Account '{username}' is protected and cannot be modified")

        parent_cmd_id = str(parameters.get("parent_command_id") or "").strip()
        if not parent_cmd_id or not parameters.get("pre_action_state_digest"):
            raise PermissionError("ENABLE_ACCOUNT requires parent_command_id and pre_action_state_digest")

        expected_sid = parameters.get("account_sid")
        if self.account_inspector is not None:
            live = self.account_inspector(username)
            if not live:
                raise ValueError(f"Local account '{username}' not found")
            if expected_sid and str(live.get("sid") or "") != str(expected_sid):
                raise PermissionError(f"Account SID mismatch for '{username}': account may have been replaced")
            if live.get("enabled") is True:
                return {
                    "action": "ENABLE_ACCOUNT",
                    "target_user": username,
                    "restored": True,
                    "already_enabled": True,
                    "simulated": bool(self.simulation_mode or parameters.get("simulate") or parameters.get("simulation_only")),
                }

        simulate = self.simulation_mode or bool(parameters.get("simulate", False)) or bool(parameters.get("simulation_only", False))
        cmd = ["net", "user", username, "/active:yes"]
        if simulate:
            return {
                "action": "ENABLE_ACCOUNT",
                "target_user": username,
                "parent_command_id": parent_cmd_id,
                "simulated": True,
                "command": " ".join(cmd),
            }

        raise PermissionError(
            "ENABLE_ACCOUNT real execution remains disabled until W4-D/W4-E physical verification"
        )
