import ipaddress
import json
import re
import socket
import subprocess
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

try:
    import psutil
except ImportError:  # pragma: no cover - exercised in missing-dependency tests
    psutil = None  # type: ignore[assignment]


_SAFE_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.]+$")
_OWNERSHIP_DESC_RE = re.compile(r"TGAM-SOC\|command_id=([A-Za-z0-9\-_]+)(?:\|fp=([A-Za-z0-9]+))?")


def _normalize_netsh_remoteip(raw_remoteip: str) -> Optional[str]:
    val = (raw_remoteip or "").strip()
    if not val:
        return None
    if "/" in val:
        try:
            net = ipaddress.ip_network(val, strict=False)
            if (isinstance(net, ipaddress.IPv4Network) and net.prefixlen == 32) or (
                isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128
            ):
                return str(net.network_address)
        except ValueError:
            pass
        return val
    try:
        return str(ipaddress.ip_address(val))
    except ValueError:
        return val


def _parse_netsh_rule_output(stdout: str, requested_rule: str) -> Dict[str, Any]:
    rule_name_count = 0
    fields: Dict[str, str] = {}
    for line in (stdout or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key == "rule name":
            rule_name_count += 1
        if key and key not in fields:
            fields[key] = val

    rule_name = fields.get("rule name")
    if not rule_name:
        return {
            "rule_exists": None,
            "inspection_status": "MALFORMED",
            "error": f"Malformed netsh output for rule '{requested_rule}'",
        }

    if rule_name_count > 1:
        return {
            "rule_exists": True,
            "inspection_status": "AMBIGUOUS_DUPLICATE",
            "rule_name": rule_name,
            "duplicate_rule_count": rule_name_count,
            "owner": None,
            "command_id": None,
            "ownership_verified": False,
            "synthetic_observation": False,
            "error": f"Ambiguous duplicate firewall rules ({rule_name_count}) share name '{rule_name}'",
        }

    desc = fields.get("description", "")
    match = _OWNERSHIP_DESC_RE.search(desc)
    owner = "TGAM-SOC" if match else None
    cmd_id = match.group(1) if match else None
    fp_val = match.group(2) if (match and match.group(2)) else None

    enabled_raw = fields.get("enabled", "").lower()
    enabled = True if enabled_raw == "yes" else (False if enabled_raw == "no" else None)
    remoteip_raw = fields.get("remoteip", "") or None
    remoteip_norm = _normalize_netsh_remoteip(remoteip_raw or "")

    return {
        "rule_exists": True,
        "inspection_status": "FOUND",
        "rule_name": rule_name,
        "enabled": enabled,
        "direction": fields.get("direction", "").lower() or None,
        "action": fields.get("action", "").lower() or None,
        "remoteip": remoteip_norm,
        "remoteip_raw": remoteip_raw,
        "localip": fields.get("localip", "") or None,
        "profiles": fields.get("profiles", "") or None,
        "interface_types": fields.get("interfacetypes", "") or None,
        "description": desc or None,
        "owner": owner,
        "command_id": cmd_id,
        "action_fingerprint": fp_val,
        "action_fingerprint_prefix": fp_val[:16] if fp_val else None,
        "ownership_verified": bool(owner == "TGAM-SOC" and cmd_id),
        "synthetic_observation": False,
    }


def live_firewall_inspector(
    rule_name: str,
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> Dict[str, Any]:
    """
    Read-only Windows Firewall rule inspector using `netsh advfirewall firewall show rule`.
    Never infers TGAM-SOC ownership from rule-name prefixes alone; requires explicit
    structured ownership metadata in the rule's Description field.
    """
    clean_name = str(rule_name or "").strip()
    if not clean_name:
        return {"rule_exists": None, "inspection_status": "ERROR", "error": "Empty rule_name"}

    cmd = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={clean_name}", "verbose"]
    try:
        res = runner(cmd, capture_output=True, text=True, timeout=10)
    except FileNotFoundError as exc:
        return {"rule_exists": None, "inspection_status": "UNAVAILABLE", "error": str(exc)}
    except Exception as exc:
        return {"rule_exists": None, "inspection_status": "ERROR", "error": str(exc)}

    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    combined = f"{out}\n{err}".lower()

    if "no rules match the specified criteria" in combined:
        return {
            "rule_exists": False,
            "inspection_status": "ABSENT",
            "rule_name": clean_name,
            "synthetic_observation": False,
        }
    if "access is denied" in combined or "requires elevation" in combined or "administrator" in combined:
        return {
            "rule_exists": None,
            "inspection_status": "ACCESS_DENIED",
            "rule_name": clean_name,
            "error": err or out or "Access denied inspecting Windows Firewall",
        }
    if res.returncode != 0:
        return {
            "rule_exists": None,
            "inspection_status": "ERROR",
            "rule_name": clean_name,
            "error": err or out or f"netsh exited with code {res.returncode}",
        }
    if "rule name:" not in combined:
        return {
            "rule_exists": None,
            "inspection_status": "MALFORMED",
            "rule_name": clean_name,
            "error": "Unexpected netsh output without Rule Name",
        }
    return _parse_netsh_rule_output(out, clean_name)


def inspect_infrastructure_state(
    soc_base_url: str = "",
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> Dict[str, Any]:
    """
    Read-only Windows network infrastructure inspector collecting local IPv4/IPv6 addresses,
    default gateways, DNS servers, and resolved Central SOC destination addresses.
    Fails closed (raises RuntimeError) if live network state cannot be retrieved.
    """
    local_ips: Set[str] = set()
    gateways: Set[str] = set()
    dns_servers: Set[str] = set()
    soc_ips: Set[str] = set()
    ambiguous: List[str] = []

    if psutil is not None:
        try:
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                        raw_ip = addr.address.split("%", 1)[0].strip()
                        try:
                            local_ips.add(str(ipaddress.ip_address(raw_ip)))
                        except ValueError:
                            continue
        except Exception as exc:
            ambiguous.append(f"psutil_net_if_addrs_error:{exc}")

    # Query gateways and DNS servers via fast read-only `ipconfig /all`
    net_ok = False
    try:
        res = runner(["ipconfig", "/all"], capture_output=True, text=True, timeout=10)
        out_txt = (res.stdout or "").strip()
        if res.returncode == 0 and out_txt:
            if out_txt.startswith("[") or out_txt.startswith("{"):
                parsed = json.loads(out_txt)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    for gw_key in ("IPv4DefaultGateway", "IPv6DefaultGateway"):
                        for gw in item.get(gw_key) or []:
                            try:
                                gateways.add(str(ipaddress.ip_address(str(gw).split("%", 1)[0].strip())))
                            except ValueError:
                                continue
                    for dns in item.get("DNSServer") or []:
                        try:
                            dns_servers.add(str(ipaddress.ip_address(str(dns).split("%", 1)[0].strip())))
                        except ValueError:
                            continue
                net_ok = True
            else:
                cur_section = None
                for line in out_txt.splitlines():
                    stripped = line.strip()
                    if not stripped:
                        continue
                    if ":" in line:
                        left, right = line.split(":", 1)
                        low_left = left.strip().lower()
                        val = right.strip()
                        if "default gateway" in low_left:
                            cur_section = "gw"
                        elif "dns servers" in low_left:
                            cur_section = "dns"
                        else:
                            cur_section = None
                        if cur_section and val:
                            try:
                                ip_str = str(ipaddress.ip_address(val.split("%", 1)[0].strip()))
                                (gateways if cur_section == "gw" else dns_servers).add(ip_str)
                            except ValueError:
                                pass
                    elif cur_section and not line[0].isalnum():
                        # Continuation IP line under Default Gateway or DNS Servers
                        try:
                            ip_str = str(ipaddress.ip_address(stripped.split("%", 1)[0].strip()))
                            (gateways if cur_section == "gw" else dns_servers).add(ip_str)
                        except ValueError:
                            pass
                net_ok = True
        else:
            ambiguous.append(f"ipconfig_rc_{res.returncode}")
    except Exception as exc:
        ambiguous.append(f"ipconfig_error:{exc}")

    if soc_base_url:
        host = (urllib.parse.urlparse(soc_base_url).hostname or "").strip()
        if host:
            try:
                soc_ips.add(str(ipaddress.ip_address(host)))
            except ValueError:
                try:
                    for info in socket.getaddrinfo(host, None):
                        soc_ips.add(str(ipaddress.ip_address(info[4][0].split("%", 1)[0])))
                except Exception as exc:
                    ambiguous.append(f"soc_dns_resolution_failed:{exc}")

    if not local_ips and not net_ok:
        raise RuntimeError("Live Windows infrastructure inspection unavailable")

    return {
        "status": "OK" if not ambiguous else "PARTIAL",
        "local_ips": sorted(local_ips),
        "gateways": sorted(gateways),
        "dns_servers": sorted(dns_servers),
        "soc_ips": sorted(soc_ips),
        "protected_ips": ["127.0.0.1", "::1", "255.255.255.255"],
        "ambiguous_configs": ambiguous,
        "synthetic_observation": False,
    }


def inspect_process_detailed(pid: int) -> Dict[str, Any]:
    """
    Read-only Windows process inspector returning 5-state inspection status:
    PRESENT, ABSENT, ACCESS_DENIED, IDENTITY_UNAVAILABLE, or ERROR.
    """
    if psutil is None:
        return {"pid": pid, "inspection_status": "ERROR", "error": "psutil dependency not installed"}
    try:
        proc = psutil.Process(int(pid))
        name = proc.name()
        ctime_float = proc.create_time()
        ctime_iso = datetime.fromtimestamp(ctime_float, tz=timezone.utc).isoformat()
        try:
            exe_path: Optional[str] = proc.exe()
        except psutil.AccessDenied:
            exe_path = None
        return {
            "pid": int(pid),
            "inspection_status": "PRESENT",
            "process_name": name,
            "name": name,
            "executable_path": exe_path,
            "creation_time": ctime_iso,
            "process_instance_id": f"{int(pid)}:{ctime_iso}",
            "synthetic_observation": False,
        }
    except psutil.NoSuchProcess:
        return {"pid": int(pid), "inspection_status": "ABSENT", "synthetic_observation": False}
    except psutil.AccessDenied as exc:
        return {"pid": int(pid), "inspection_status": "ACCESS_DENIED", "error": str(exc)}
    except Exception as exc:
        return {"pid": int(pid), "inspection_status": "ERROR", "error": str(exc)}


def live_process_inspector(pid: int) -> Optional[Dict[str, Any]]:
    """
    Executor/verifier-compatible process inspector:
    - Returns dict when process is PRESENT.
    - Returns None when process is ABSENT (NoSuchProcess).
    - Raises PermissionError on ACCESS_DENIED or RuntimeError on ERROR/missing psutil.
    """
    info = inspect_process_detailed(pid)
    st = info["inspection_status"]
    if st == "PRESENT":
        return info
    if st == "ABSENT":
        return None
    if st == "ACCESS_DENIED":
        raise PermissionError(info.get("error") or f"Access denied inspecting PID {pid}")
    raise RuntimeError(info.get("error") or f"Process inspection failed for PID {pid}")


def inspect_account_detailed(
    username: str,
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> Dict[str, Any]:
    """
    Read-only local Windows account inspector using PowerShell Get-LocalUser.
    Never modifies, creates, disables, or enables accounts.
    """
    clean_user = str(username or "").strip()
    if not clean_user or not _SAFE_USERNAME_RE.match(clean_user):
        return {"username": clean_user, "inspection_status": "ERROR", "error": "Invalid username format"}

    ps_script = (
        f"$u = Get-LocalUser -Name '{clean_user}' -ErrorAction Stop; "
        "[PSCustomObject]@{Name=$u.Name; Enabled=$u.Enabled; SID=$u.SID.Value} | ConvertTo-Json -Compress"
    )
    try:
        res = runner(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception as exc:
        return {"username": clean_user, "inspection_status": "ERROR", "error": str(exc)}

    err = (res.stderr or "").strip()
    if res.returncode != 0:
        low = err.lower()
        if "was not found" in low or "usernotfoundexception" in low:
            return {"username": clean_user, "account_found": False, "inspection_status": "ABSENT", "synthetic_observation": False}
        if "access is denied" in low or "permission" in low:
            return {"username": clean_user, "inspection_status": "ACCESS_DENIED", "error": err}
        return {"username": clean_user, "inspection_status": "ERROR", "error": err or f"rc={res.returncode}"}

    try:
        data = json.loads((res.stdout or "").strip())
    except Exception as exc:
        return {"username": clean_user, "inspection_status": "MALFORMED", "error": str(exc)}

    if not isinstance(data, dict) or not data.get("SID"):
        return {"username": clean_user, "inspection_status": "MALFORMED", "error": "Missing SID in Get-LocalUser output"}

    return {
        "account_found": True,
        "inspection_status": "FOUND",
        "username": str(data.get("Name") or clean_user),
        "sid": str(data["SID"]),
        "enabled": bool(data.get("Enabled")),
        "identity_scope": "LOCAL_SAM",
        "synthetic_observation": False,
    }


def live_account_inspector(
    username: str,
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> Optional[Dict[str, Any]]:
    """Executor/verifier-compatible local account inspector."""
    info = inspect_account_detailed(username, runner=runner)
    st = info["inspection_status"]
    if st == "FOUND":
        return info
    if st == "ABSENT":
        return None
    if st == "ACCESS_DENIED":
        raise PermissionError(info.get("error") or f"Access denied inspecting account '{username}'")
    raise RuntimeError(info.get("error") or f"Account inspection failed for '{username}'")
