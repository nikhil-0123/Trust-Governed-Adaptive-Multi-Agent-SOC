import ipaddress
import logging
import os
import re
import subprocess
import sys
import urllib.parse
from typing import Dict, Any, Optional, Set

_TELEMETRY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TELEMETRY_ROOT not in sys.path:
    sys.path.insert(0, _TELEMETRY_ROOT)

from normalizer.evidence_enhancer import parse_process_id

PROTECTED_WINDOWS_PROCESSES: Set[str] = {
    "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
    "wininit.exe", "winlogon.exe", "system", "idle",
    "svchost.exe", "explorer.exe", "taskhostw.exe"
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
        simulation_mode: bool = False
    ):
        self.soc_base_url = soc_base_url
        self.logger = logger or logging.getLogger("WindowsResponseExecutor")
        self.agent_id = str(agent_id).strip()
        self.hostname = str(hostname).strip()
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
        if self.simulation_mode or parameters.get("is_simulated"):
            parameters = {**parameters, "simulate": True}
        self.logger.info(f"Executing mitigation: {norm_type} with parameters: {parameters}")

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
        else:
            raise ValueError(f"Unsupported Windows mitigation command: {command_type}")

    def block_source(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Blocks an attacker IP using Windows Advanced Firewall (netsh).
        """
        raw_ip = parameters.get("ip")
        if not raw_ip:
            raise ValueError("Target IP address ('ip') is required for BLOCK_SOURCE")

        ip_obj = ipaddress.ip_address(raw_ip.strip())
        if ip_obj.is_loopback:
            raise ValueError(f"Cannot block loopback IP: {raw_ip}")

        ip_str = str(ip_obj)
        rule_name = f"TGAM-SOC-Block-{ip_str}"
        simulate = self.simulation_mode or bool(parameters.get("simulate", False))

        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip_str}"
        ]

        if simulate:
            self.logger.info(f"[SIMULATION] Would execute: {' '.join(cmd)}")
            return {
                "action": "BLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "simulated": True,
                "command": " ".join(cmd)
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
                    "applied": False,
                    "error": err_msg or "Failed to add firewall rule (Administrator privileges required)."
                }
            return {
                "action": "BLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "applied": True,
                "output": res.stdout.strip()
            }
        except Exception as e:
            self.logger.error(f"Error executing BLOCK_SOURCE for {ip_str}: {e}")
            raise

    def unblock_source(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Removes previously applied blocking rule for an IP.
        """
        raw_ip = parameters.get("ip")
        if not raw_ip:
            raise ValueError("Target IP address ('ip') is required for UNBLOCK_SOURCE")

        ip_str = str(ipaddress.ip_address(raw_ip.strip()))
        rule_name = f"TGAM-SOC-Block-{ip_str}"
        simulate = self.simulation_mode or bool(parameters.get("simulate", False))

        cmd = [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}"
        ]

        if simulate:
            return {
                "action": "UNBLOCK_SOURCE",
                "target_ip": ip_str,
                "rule_name": rule_name,
                "simulated": True,
                "command": " ".join(cmd)
            }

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
        Terminates a malicious process by PID or Image Name with safety protection.
        """
        raw_pid = parameters.get("process_id") if parameters.get("process_id") is not None else parameters.get("pid")
        process_name = parameters.get("process_name")
        simulate = self.simulation_mode or bool(parameters.get("simulate", False))

        if raw_pid is None and not process_name:
            raise ValueError("Either 'process_id' or 'process_name' is required for KILL_PROCESS")

        if process_name is not None and str(process_name).strip():
            clean_name = str(process_name).strip()
            if clean_name.lower() in PROTECTED_WINDOWS_PROCESSES:
                raise PermissionError(f"Process '{clean_name}' is in the protected Windows process list.")

        # 1. PID-based termination
        if raw_pid is not None:
            pid = parse_process_id(raw_pid)
            if pid is None:
                raise ValueError(f"Invalid process_id: {raw_pid}")

            # Safety checks
            current_pid = os.getpid()
            parent_pid = os.getppid() if hasattr(os, "getppid") else -1
            if pid <= 4 or pid == current_pid or pid == parent_pid:
                raise PermissionError(f"Target PID {pid} is a protected system or agent process.")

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

        # 2. Process Name termination
        clean_name = str(process_name).strip()
        if not clean_name:
            raise ValueError("Either 'process_id' or non-empty 'process_name' is required for KILL_PROCESS")
        if clean_name.lower() in PROTECTED_WINDOWS_PROCESSES:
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
                "commands": [" ".join(c) for c in cmds]
            }

        results = []
        for cmd in cmds:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            results.append({"command": " ".join(cmd), "code": r.returncode, "msg": (r.stdout or r.stderr).strip()})

        all_ok = all(r["code"] == 0 for r in results)
        return {
            "action": "ISOLATE_HOST",
            "preserved_soc_ip": soc_ip,
            "applied": all_ok,
            "details": results
        }

    def restore_host(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Reverts host isolation by deleting isolation firewall rules.
        """
        simulate = self.simulation_mode or bool(parameters.get("simulate", False))
        cmds = [
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=TGAM-SOC-Isolate-AllowSOC"],
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=TGAM-SOC-Isolate-BlockOut"]
        ]

        if simulate:
            return {
                "action": "RESTORE_HOST",
                "simulated": True,
                "commands": [" ".join(c) for c in cmds]
            }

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

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        success = res.returncode == 0
        return {
            "action": "DISABLE_ACCOUNT",
            "target_user": username,
            "disabled": success,
            "output": (res.stdout if success else res.stderr).strip()
        }
