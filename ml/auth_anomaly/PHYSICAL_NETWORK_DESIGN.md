# TGAM-SOC Physical Four-PC Lab Network Design (Phase 3B-L.2A)

**Status:** Preparation document — Execution blocked pending explicit owner authorization (`Phase 3B-L.2B`)  
**Architecture:** Physical four-PC isolated lab network (VirtualBox NOT required)  
**Production boundary:** Zero modifications to `windows-telemetry/` (`1.1.0`), `ubuntu-telemetry/`, `SOC/`, `~/.tgam_soc`, `C:\ProgramData\TGAM-SOC`, or `DATA_DIR`.

---

## 1. Physical Lab Topology

```
                    ┌─────────────────────────────────┐
                    │   ISOLATED LAB SWITCH/ROUTER    │
                    │   192.168.100.0/24              │
                    │   NO upstream internet during   │
                    │   experiment runs               │
                    └────┬──────┬──────┬──────────────┘
                         │      │      │
              ┌──────────┘  ┌───┘  ┌───┘
              │             │      │
    ┌─────────▼──────┐  ┌───▼──┐  ┌▼─────────┐  ┌──────────────┐
    │ PC 1 (SOC)     │  │ PC 2 │  │  PC 3    │  │   PC 4       │
    │ 192.168.100.1  │  │ .2   │  │   .3     │  │   .4         │
    │ Central SOC    │  │ Win  │  │  Ubuntu  │  │  Kali Linux  │
    │ ML pipeline    │  │ Emp. │  │  Emp.    │  │  Red-Team    │
    │ Dev laptop     │  │ Endp.│  │  Client  │  │  [AUTHORIZED │
    └────────────────┘  └──────┘  └──────────┘  │   ONLY]      │
                                                 └──────────────┘
```

> [!IMPORTANT]
> PCs 2, 3, and 4 have **not been inspected**. All addressing, OS versions, and hardware specifications below are proposed. Physical access is required to verify and configure each endpoint.

---

## 2. Proposed IP Addressing Plan

| PC | Role | Proposed Static IPv4 | Subnet | Gateway | DNS |
|---|---|---|---|---|---|
| PC 1 | Central SOC server / ML pipeline (dev laptop) | `192.168.100.1` | `/24` | None (no upstream) | None |
| PC 2 | Windows employee endpoint (genuine Security log source) | `192.168.100.2` | `/24` | None | None |
| PC 3 | Ubuntu employee endpoint (auth-client only during Windows collection) | `192.168.100.3` | `/24` | None | None |
| PC 4 | Kali Linux authorized red-team endpoint | `192.168.100.4` | `/24` | None | None |

**Network isolation requirement:** The lab switch or router must have **no upstream NAT, no default gateway, and no internet routing** during active experiment runs. Physical cable disconnection from any upstream router is the safest enforcement method.

---

## 3. Permitted Communication Paths

| Source | Destination | Protocol / Port | Purpose | Authorization |
|---|---|---|---|---|
| PC 2 | PC 1 | SOC ingestion API (future, Phase 4) | Telemetry forwarding | Phase 4 transport security gate |
| PC 3 | PC 2 | SMB `445` / SSH `22` | Authorized remote auth (legitimate `4624` generation with valid non-loopback `source_ip`) | Per-session, pre-declared scenario |
| PC 3 | PC 1 | (Operator file transfer only) | Approved dataset export of JSONL from PC 2 → PC 1 | Explicit operator action |
| PC 4 | PC 2 | SMB `445` / WinRM `5985` / RDP `3389` | Controlled positive scenarios (`label=1`; intentional `4625` generation) | **Explicit owner authorization required per session** |
| PC 1 | PC 2 | `robocopy` / `scp` (operator-initiated transfer) | Approved research data export from PC 2 collector → `D:\TGAM-SOC-Datasets\native_windows_lab\` | Explicit operator action |

> [!CAUTION]
> PC 4 ↔ PC 3 traffic is **not authorized** during Windows collection. PC 4 targets PC 2 only during explicitly approved controlled scenario windows. All PC 4 sessions require explicit owner authorization before every run, per AGENTS.md security boundary.

---

## 4. Firewall Configuration (PC 2 — Windows Endpoint)

Configure Windows Defender Firewall **inbound rules** on PC 2 to restrict lab services to the isolated subnet only. Never disable Windows Defender Antivirus or Firewall.

| Rule | Protocol | Port | Allowed Remote Address | Action |
|---|---|---|---|---|
| SMB Inbound (Lab) | TCP | 445 | `192.168.100.0/24` | Allow |
| WinRM HTTP Inbound (Lab) | TCP | 5985 | `192.168.100.0/24` | Allow |
| RDP Inbound (Lab) | TCP | 3389 | `192.168.100.0/24` | Allow |
| File and Printer Sharing | TCP/UDP | 137–139, 445 | `192.168.100.0/24` | Allow |
| All other inbound | Any | Any | External (`0.0.0.0/0` except lab subnet) | **Block** |

**Verification command on PC 2 (after setup):**
```powershell
Get-NetFirewallRule -Direction Inbound -Enabled True | Where-Object { $_.Profile -ne "Domain" } | Select-Object DisplayName, Action, Profile | Format-Table -AutoSize
```

---

## 5. Clock Synchronization Protocol

> [!WARNING]
> PC 1 (dev laptop) `w32tm /query /status` shows **`Leap Indicator: 3 (not synchronized)`**, `Source: Local CMOS Clock`. Clock drift between PCs will corrupt `[t − W, t)` rolling feature windows. NTP synchronization is **mandatory** before any collection session.

### Option A — PC 1 as NTP Server (Recommended)
Configure PC 1 as a local NTP server for the isolated lab network:
```powershell
# On PC 1 — configure as authoritative NTP server (manual clock)
w32tm /config /manualpeerlist:"time.windows.com" /syncfromflags:manual /reliable:YES /update
w32tm /resync /force
# Verify
w32tm /query /status
```

Configure PC 2 (and PC 3 / PC 4 where applicable) to sync to PC 1:
```
# Windows (PC 2):
w32tm /config /manualpeerlist:"192.168.100.1" /syncfromflags:manual /update
w32tm /resync /force

# Ubuntu (PC 3):
sudo timedatectl set-ntp false
sudo timedatectl set-ntp true
# Edit /etc/systemd/timesyncd.conf: NTP=192.168.100.1
sudo systemctl restart systemd-timesyncd

# Kali (PC 4):
sudo ntpdate 192.168.100.1  # or timedatectl equivalent
```

### Option B — Dedicated Router NTP
If the lab uses a router with NTP server capability, configure all four PCs to point at the router's LAN IP.

### Pre/Post Session Clock Verification Protocol
Record UTC wall-clock offset between all active PCs **before and after** every scenario block:
```powershell
# Run on each PC immediately before and after every block:
python -c "from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat())"
```
Maximum tolerated skew between any two PCs: **≤ 2 seconds** (`OfflineAuthFeatureExtractor` default tolerance: `5.0 s`).

---

## 6. Network Isolation Verification

Before every experiment run, verify the lab network is fully isolated:

```powershell
# PC 2 — verify no default gateway
route print | Select-String "0.0.0.0"
# Expected: only 192.168.100.0 subnet routes — no 0.0.0.0 default gateway

# PC 2 — verify no internet reachability
Test-NetConnection -ComputerName 8.8.8.8 -InformationLevel Quiet
# Expected: False (or timeout)

# PC 1 — verify only lab subnet routes during experiment
route print | Select-String "192.168.100"
```

---

## 7. Required Physical Hardware

| Item | Minimum Requirement | Purpose |
|---|---|---|
| Managed switch or router | Gigabit, 4+ ports, no internet uplink | Lab network isolation |
| Ethernet cables (Cat5e+) | 4× patch cables | PC 1–4 to switch |
| PC 1 (existing dev laptop) | Verified: i5-12450HX, 23.71 GiB RAM, `D:` 39.24 GB free | SOC server + ML pipeline |
| PC 2 (Windows endpoint) | Windows 10/11, ≥ 8 GiB RAM, ≥ 40 GB free disk | Genuine Security log source |
| PC 3 (Ubuntu endpoint) | Ubuntu 20.04+, ≥ 4 GiB RAM | Authorized SMB/SSH client |
| PC 4 (Kali red-team) | Kali Linux, ≥ 4 GiB RAM, `smbclient` installed | Controlled scenario generation |

---

## 8. Emergency Network Termination Procedure

If any unexpected external traffic, uncontrolled credential exposure, or scope violation occurs:

1. **Immediate:** Physical cable disconnection — unplug the uplink cable from the lab switch.
2. Stop all running collection scripts (`Ctrl+C`; verify `offline_ml_security_state.json` checkpoint was written).
3. Record the UTC timestamp of termination.
4. Preserve all log files and collector state under `D:\TGAM-SOC-Datasets\native_windows_lab\` (do not delete).
5. Report to project owner before resuming.

---

## 9. Data Export Path (PC 2 → PC 1)

All raw JSONL files collected on PC 2 must be transferred to PC 1's designated research storage using an approved, operator-initiated mechanism:

**Option A — USB Drive (air-gap transfer):**
```
PC 2: Copy D:\TGAM-SOC-Datasets\native_windows_lab\raw\<session>.jsonl to USB
PC 1: robocopy <USB>:\<session>.jsonl D:\TGAM-SOC-Datasets\native_windows_lab\raw\ /COPYALL /LOG:<logfile>
```

**Option B — Direct LAN copy (while lab switch is isolated):**
```powershell
# From PC 1, pull from PC 2 (requires File Sharing enabled on PC 2 for lab subnet):
robocopy \\192.168.100.2\research_export D:\TGAM-SOC-Datasets\native_windows_lab\raw /COPYALL /LOG:D:\TGAM-SOC-Datasets\native_windows_lab\transfer_log.txt
```

**Never** use automatic sync, cloud storage, or any mechanism that bypasses operator approval. All transfer operations must be manually triggered and logged.
