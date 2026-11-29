"""Read-only PC1 network, firewall, port, Ollama, and clock preflight inspector."""
import argparse
import ipaddress
import json
import os
import socket
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List

LAB_SUBNET = ipaddress.ip_network("192.168.100.0/24")
PC1_EXPECTED_IP = "192.168.100.1"


def _run_ps(script: str, timeout: int = 10) -> Dict[str, Any]:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }
    except Exception as exc:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": str(exc)}


def collect_ipv4_adapters() -> Dict[str, Any]:
    """Read active IPv4 adapters via Get-NetIPAddress without modifying configuration."""
    res = _run_ps(
        "Get-NetIPAddress -AddressFamily IPv4 | "
        "Select-Object InterfaceAlias,IPAddress,PrefixLength | ConvertTo-Json -Compress"
    )
    if not res["ok"] or not res["stdout"]:
        return {"available": False, "error": res["stderr"] or "Get-NetIPAddress unavailable", "adapters": []}
    raw = json.loads(res["stdout"])
    items = raw if isinstance(raw, list) else [raw]
    adapters: List[Dict[str, Any]] = []
    lab_subnet_present = False
    pc1_ip_present = False
    for row in items:
        ip_str = str(row.get("IPAddress", ""))
        prefix = row.get("PrefixLength")
        in_lab = False
        try:
            addr = ipaddress.ip_address(ip_str)
            in_lab = addr in LAB_SUBNET
        except ValueError:
            pass
        if in_lab:
            lab_subnet_present = True
        if ip_str == PC1_EXPECTED_IP:
            pc1_ip_present = True
        adapters.append({
            "interface": row.get("InterfaceAlias"),
            "ipv4": ip_str,
            "prefix_length": prefix,
            "in_192_168_100_0_24": in_lab,
        })
    return {
        "available": True,
        "adapters": adapters,
        "lab_subnet_192_168_100_0_24_in_use": lab_subnet_present,
        "pc1_expected_ip_192_168_100_1_present": pc1_ip_present,
    }


def collect_routes() -> Dict[str, Any]:
    """Inspect existing IPv4 default gateways and lab subnet routes."""
    res = _run_ps(
        "Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -like '192.168.100.*' } | "
        "Select-Object InterfaceAlias,DestinationPrefix,NextHop,RouteMetric | ConvertTo-Json -Compress"
    )
    if not res["ok"]:
        return {"available": False, "error": res["stderr"] or "Get-NetRoute unavailable", "default_gateways": [], "lab_routes": []}
    raw = json.loads(res["stdout"]) if res["stdout"] else []
    items = raw if isinstance(raw, list) else [raw]
    default_gateways = [r for r in items if r.get("DestinationPrefix") == "0.0.0.0/0"]
    lab_routes = [r for r in items if str(r.get("DestinationPrefix", "")).startswith("192.168.100.")]
    return {
        "available": True,
        "default_gateways": default_gateways,
        "lab_routes": lab_routes,
    }


def check_tcp_ports() -> Dict[str, Any]:
    """Read-only check of TCP 8000 availability and Ollama 11434 loopback binding."""
    res = _run_ps("netstat -ano -p TCP | Select-String ':8000|:11434|:5173' | ForEach-Object { $_.Line.Trim() }")
    lines = [ln for ln in res["stdout"].splitlines() if ln.strip()] if res["ok"] and res["stdout"] else []
    listening_8000 = [ln for ln in lines if ":8000 " in ln and "LISTENING" in ln]
    listening_11434 = [ln for ln in lines if ":11434 " in ln and "LISTENING" in ln]
    ollama_loopback_only = bool(listening_11434) and all(
        ln.startswith("TCP    127.0.0.1:11434") or ln.startswith("TCP    [::1]:11434")
        for ln in listening_11434
    )

    port_8000_bindable = False
    if not listening_8000:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 8000))
            port_8000_bindable = True
        except OSError:
            port_8000_bindable = False
        finally:
            sock.close()

    ollama_api = {"reachable": False, "models": []}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://127.0.0.1:11434/api/tags", timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            ollama_api = {
                "reachable": resp.status == 200,
                "models": [m.get("name") for m in data.get("models", []) if isinstance(m, dict)],
            }
    except Exception as exc:
        ollama_api["error"] = str(exc)

    return {
        "tcp_8000_listening": listening_8000,
        "tcp_8000_available": (not listening_8000) and port_8000_bindable,
        "ollama_listeners": listening_11434,
        "ollama_loopback_only": ollama_loopback_only,
        "ollama_loopback_api": ollama_api,
    }


def collect_firewall_profiles() -> Dict[str, Any]:
    """Read Windows Defender Firewall profile states without modifying rules."""
    res = _run_ps("Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress")
    if not res["ok"] or not res["stdout"]:
        return {"available": False, "error": res["stderr"] or "Get-NetFirewallProfile unavailable", "profiles": []}
    raw = json.loads(res["stdout"])
    items = raw if isinstance(raw, list) else [raw]
    return {"available": True, "profiles": items}


def collect_clock_status() -> Dict[str, Any]:
    """Read actual Windows Time service status without configuring NTP."""
    try:
        proc = subprocess.run(["w32tm", "/query", "/status"], capture_output=True, text=True, timeout=5)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        parsed = {}
        for ln in lines:
            if ":" in ln:
                k, v = ln.split(":", 1)
                parsed[k.strip()] = v.strip()
        return {
            "available": proc.returncode == 0,
            "pc1_provides_ntp_server": False,
            "raw_lines": lines,
            "parsed": parsed,
        }
    except Exception as exc:
        return {"available": False, "pc1_provides_ntp_server": False, "error": str(exc)}


def run_preflight() -> Dict[str, Any]:
    adapters = collect_ipv4_adapters()
    routes = collect_routes()
    ports = check_tcp_ports()
    firewall = collect_firewall_profiles()
    clock = collect_clock_status()

    if adapters.get("pc1_expected_ip_192_168_100_1_present"):
        effective_bind = PC1_EXPECTED_IP
        bind_note = "Isolated lab address 192.168.100.1 detected; use 192.168.100.1 only on isolated switch."
    else:
        effective_bind = "127.0.0.1"
        bind_note = "192.168.100.1 not present; bind 127.0.0.1 for local dry run and assign 192.168.100.1/24 physically before 4-PC lab."

    return {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "python_version": sys.version.split()[0],
        "network_adapters": adapters,
        "routing": routes,
        "ports_and_ollama": ports,
        "firewall": firewall,
        "clock_sync": clock,
        "effective_soc_bind_address": os.getenv("SOC_BIND_HOST", effective_bind),
        "effective_soc_port": int(os.getenv("SOC_PORT", "8000")),
        "bind_advisory": bind_note,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only PC1 four-PC demonstration preflight report.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output.")
    args = parser.parse_args()
    report = run_preflight()
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
