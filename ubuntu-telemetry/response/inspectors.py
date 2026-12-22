"""
Read-Only Linux State Inspectors (W26-E).

Provides safe, non-destructive inspection helpers for `UbuntuResponseVerifier`:
- `linux_firewall_inspector(ip)` via `iptables -C` (or unavailable on non-Linux)
- `linux_process_inspector(pid)` via `/proc/<pid>`
- `linux_account_inspector(username)` via `passwd -S`
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict

_SAFE_USER_RE = re.compile(r"^[a-zA-Z0-9_\-\.]+$")


def linux_firewall_inspector(ip: str) -> Dict[str, Any]:
    clean_ip = str(ipaddress.ip_address(str(ip).strip()))
    if os.name != "posix":
        return {"rule_present": False, "inspector_available": False, "reason": "non_posix_host"}
    try:
        res = subprocess.run(
            ["iptables", "-C", "INPUT", "-s", clean_ip, "-j", "DROP"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return {
            "rule_present": res.returncode == 0,
            "inspector_available": True,
            "ip": clean_ip,
            "returncode": res.returncode,
        }
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired) as exc:
        return {"rule_present": False, "inspector_available": False, "reason": str(exc)}


def linux_process_inspector(pid: int) -> Dict[str, Any]:
    safe_pid = int(pid)
    if safe_pid <= 0:
        return {"running": False, "inspector_available": True, "reason": "invalid_pid"}
    if os.name != "posix" or not Path("/proc").exists():
        return {"running": False, "inspector_available": False, "reason": "proc_unavailable"}
    proc_dir = Path(f"/proc/{safe_pid}")
    if not proc_dir.exists():
        return {"running": False, "inspector_available": True, "pid": safe_pid}
    comm = None
    try:
        comm = (proc_dir / "comm").read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        pass
    return {"running": True, "inspector_available": True, "pid": safe_pid, "comm": comm}


def linux_account_inspector(username: str) -> Dict[str, Any]:
    clean = str(username or "").strip()
    if not _SAFE_USER_RE.match(clean):
        return {"locked": False, "inspector_available": False, "reason": "invalid_username"}
    if os.name != "posix":
        return {"locked": False, "inspector_available": False, "reason": "non_posix_host"}
    try:
        res = subprocess.run(["passwd", "-S", clean], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return {"locked": False, "inspector_available": False, "reason": res.stderr.strip()}
        parts = res.stdout.strip().split()
        state_flag = parts[1] if len(parts) > 1 else ""
        return {
            "locked": state_flag in ("L", "LK"),
            "state_flag": state_flag,
            "inspector_available": True,
            "username": clean,
        }
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired) as exc:
        return {"locked": False, "inspector_available": False, "reason": str(exc)}
