# TGAM-SOC Physical Four-PC Lab Setup Checklists (Phase 3B-L.2A)

**Status:** Preparation document — Execution blocked pending explicit owner authorization (`Phase 3B-L.2B`)  
**Purpose:** Per-PC setup verification checklists for the physical four-PC lab topology.

> [!IMPORTANT]
> Items marked **[PHYSICAL ACCESS REQUIRED]** cannot be verified remotely or programmatically. Physical access to the respective PC is required. Items marked **[OWNER APPROVAL REQUIRED]** must receive explicit project owner authorization before execution.

---

## PC 1 — Central SOC Server / ML Pipeline (Development Laptop)

**Network address:** `192.168.100.1/24`  
**OS:** Microsoft Windows 11 Home Single Language `10.0.26300`  
**Inspection status:** ✅ Verified in this session (read-only probes)

### Hardware Baseline (Verified)
- [x] CPU: `12th Gen Intel Core i5-12450HX` (8 cores / 12 logical processors)
- [x] RAM: `23.71 GiB` total; `12.31 GiB` free during baseline probe
- [x] Disk C: `98.64 GB` free (`334.71 GB` total)
- [x] Disk D: `39.24 GB` free (`120.47 GB` total) — research dataset storage
- [x] Disk P: `14.36 GB` free (`19.53 GB` total) — source repository only

### Software Baseline (Verified)
- [x] Python `3.12.7` (global system Python)
- [x] `scratch\venv_ml_test\` virtual environment with PyArrow `22.0.0`, scikit-learn, XGBoost installed
- [x] Git repository at `HEAD: 1f8d6fd17de12057ba08ada642cfa70eddfd62be`, branch `feature/collector-outbox-robustness`
- [x] `ml/auth_anomaly/cli.py` and `ml/auth_anomaly/__main__.py` present (Phase 3B-L.1 untracked)

### Setup Actions Required `[OWNER APPROVAL REQUIRED]`
- [ ] **NTP configuration:** `w32tm /query /status` shows `Leap Indicator: 3 (not synchronized)`, `Source: Local CMOS Clock`. Configure PC 1 as local NTP server for the isolated lab network. See `PHYSICAL_NETWORK_DESIGN.md` §5.
- [ ] **Network adapter configuration:** Assign static IP `192.168.100.1/24` on the lab switch NIC. Verify no default gateway during experiment runs.
- [ ] **Research storage creation:**
  ```powershell
  New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\raw"
  New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\collector_state"
  New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\manifests"
  New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\evidence"
  New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\quarantine"
  New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\processed"
  ```
- [ ] **Security log access verification (read-only check for ML pipeline source):**
  ```powershell
  # Elevated or Event Log Readers group membership required:
  wevtutil gl Security
  wevtutil qe Security /c:1 /rd:true /f:text
  ```
- [ ] **Isolation verification:** `validate_isolated_ml_paths()` check passes on all PC 1 research paths.

### Pre-Experiment Readiness Verification
- [ ] `scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly readiness` completes without error
- [ ] Regression baseline still passes: `914 passed, 1 skipped, 0 failed` (do not re-run without source changes)
- [ ] No competing writer processes on PC 1 (`git status --short` shows only expected 13 Phase 3B-L.1 files)

---

## PC 2 — Windows Employee Endpoint

**Proposed network address:** `192.168.100.2/24`  
**Expected OS:** Windows 10 or Windows 11 (version TBD — **not inspected**)  
**Inspection status:** ⚠️ NOT INSPECTED — physical access required for all items below

> [!CAUTION]
> Do not claim any PC 2 item is verified until physical access confirms it. All specifications below are requirements, not observed states.

### Hardware Verification `[PHYSICAL ACCESS REQUIRED]`
- [ ] OS version: Windows 10 (1903+) or Windows 11 — record exact build number
- [ ] RAM: ≥ 8 GiB recommended (4 GiB minimum for collector + Security log buffering)
- [ ] Disk: ≥ 40 GB free on a non-system drive for `D:\TGAM-SOC-Datasets\native_windows_lab\`
- [ ] Network: Gigabit Ethernet adapter available for lab switch connection
- [ ] Record CPU, OS build, and disk layout before any configuration

### Software Verification `[PHYSICAL ACCESS REQUIRED]`
- [ ] Python `3.12+` installed — `python --version`
- [ ] Or: Plan for `wevtutil qe` raw XML export fallback (no Python required, but no incremental checkpoint)
- [ ] `wevtutil gl Security` accessible (check current maxSize and enabled state)
- [ ] `auditpol /get /category:"Logon/Logoff"` accessible (requires elevation)

### Security Log Configuration `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] Security log capacity set to ≥ 128 MiB: `wevtutil sl Security /ms:134217728`
- [ ] Audit subcategories enabled:
  - [ ] Logon: `Success and Failure`
  - [ ] Logoff: `Success`
  - [ ] Account Lockout: `Success`
  - [ ] Special Logon: `Success`
  - [ ] Credential Validation: `Success and Failure`
  - [ ] Other Logon/Logoff Events: `Success and Failure`
- [ ] `Event Log Readers` group: collector account added OR collection runs elevated
- [ ] No `1102` (Security audit log cleared) events present at collection start — fresh log baseline documented

### Network Configuration `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] Static IP `192.168.100.2/24` assigned on lab NIC (no default gateway, no DNS)
- [ ] Windows Defender Firewall inbound rules configured for lab subnet only (see `PHYSICAL_NETWORK_DESIGN.md` §4)
- [ ] Internet connectivity confirmed absent during experiment runs
- [ ] `Test-NetConnection -ComputerName 192.168.100.1 -Port 445` succeeds (from PC 3 → PC 2 side)

### Account Setup `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] `tgam_lab_alice` local account created (disposable, never reuse personal credentials)
- [ ] `tgam_lab_bob` local account created
- [ ] `tgam_lab_svc` local account created
- [ ] Account lockout policy documented (threshold set for lab safety per scenario plan)
- [ ] Lab account passwords stored in physical lab notebook ONLY — not in Git, scripts, or JSON

### Research Storage `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] `D:\TGAM-SOC-Datasets\native_windows_lab\` directory tree created on PC 2 (or appropriate non-system drive)
- [ ] Path confirmed separate from: `~\.tgam_soc`, `C:\ProgramData\TGAM-SOC`, any `DATA_DIR` production path

### Clock Synchronization `[PHYSICAL ACCESS REQUIRED]`
- [ ] NTP client configured pointing to PC 1 (`192.168.100.1`) or dedicated lab NTP source
- [ ] `w32tm /query /status` shows `Synchronized`, `Source: 192.168.100.1`
- [ ] Clock offset vs PC 1 ≤ 2 seconds (verified with simultaneous UTC print)

---

## PC 3 — Ubuntu Employee Endpoint (Auth-Client Only During Windows Collection)

**Proposed network address:** `192.168.100.3/24`  
**Expected OS:** Ubuntu 20.04+ (version TBD — **not inspected**)  
**Inspection status:** ⚠️ NOT INSPECTED — physical access required for all items below  
**Scope constraint:** PC 3 acts as an **authorized authentication client only** during Windows collection. No Ubuntu telemetry implementation is authorized until after Phase 5 acceptance.

### Hardware Verification `[PHYSICAL ACCESS REQUIRED]`
- [ ] OS: Ubuntu (record exact version and kernel)
- [ ] RAM: ≥ 4 GiB
- [ ] Network: Ethernet adapter available

### Network Configuration `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] Static IP `192.168.100.3/24` assigned (no default gateway, no DNS during experiments)
- [ ] Internet connectivity confirmed absent during experiment runs
- [ ] `ping 192.168.100.2` succeeds (PC 3 → PC 2 reachability)

### Client Tools for Auth Traffic Generation `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] `smbclient` installed: `apt-get install smbclient` (or confirm pre-installed)
- [ ] `ssh` available (standard OpenSSH client)
- [ ] Python `3.10+` available for UTC timestamp recording
- [ ] Verify `smbclient -L //192.168.100.2 -U tgam_lab_alice%<password>` connects successfully (after PC 2 setup)

### Clock Synchronization `[PHYSICAL ACCESS REQUIRED]`
- [ ] NTP configured to PC 1 (`192.168.100.1`): edit `/etc/systemd/timesyncd.conf`, set `NTP=192.168.100.1`
- [ ] `timedatectl status` shows `synchronized: yes`
- [ ] Clock offset vs PC 1 ≤ 2 seconds

### Scope Restriction Acknowledgment
- [ ] Confirmed: PC 3 will NOT run Ubuntu telemetry software during Windows collection phase
- [ ] Confirmed: PC 3 → PC 2 traffic is authorized for `4624` generation only (no attack traffic from PC 3)
- [ ] Confirmed: PC 3 → PC 4 traffic is NOT authorized during any Windows collection session

---

## PC 4 — Kali Linux Authorized Red-Team Endpoint

**Proposed network address:** `192.168.100.4/24`  
**Expected OS:** Kali Linux (version TBD — **not inspected**)  
**Inspection status:** ⚠️ NOT INSPECTED — physical access required for all items below  
**Authorization requirement:** Every PC 4 attack session requires **explicit owner authorization** before execution, per AGENTS.md security boundary.

> [!CAUTION]
> PC 4 is for **authorized controlled lab research only**. All traffic from PC 4 targets PC 2 only. No unauthorized security testing on external networks, college networks, or production systems. No real malware, ransomware, or destructive payloads. Use only bounded, manually-timed, inert credential attempts.

### Hardware Verification `[PHYSICAL ACCESS REQUIRED]`
- [ ] OS: Kali Linux (record exact version)
- [ ] RAM: ≥ 4 GiB
- [ ] Network: Ethernet adapter available

### Network Configuration `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] Static IP `192.168.100.4/24` assigned (no default gateway, no DNS during experiments)
- [ ] Internet connectivity confirmed absent during experiment runs
- [ ] `ping 192.168.100.2` succeeds (PC 4 → PC 2 reachability)
- [ ] PC 4 → PC 3 and PC 4 → PC 1 traffic is confirmed blocked (firewall rules or physical isolation)

### Authorized Tools Verification `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
- [ ] `smbclient` installed and version recorded
- [ ] Python `3.x` for UTC timestamp recording
- [ ] Tools to be used: **manual bounded credential attempts only**
  - [ ] Confirm: NO automated password-cracking dictionary tools (e.g., `hashcat`, `john`, `hydra` in autonomous mode) during data collection sessions
  - [ ] Confirm: Controlled attempts are manually timed (stopwatch + operator log)
  - [ ] Confirm: Attempt counts declared in advance in scenario manifest before execution

### Clock Synchronization `[PHYSICAL ACCESS REQUIRED]`
- [ ] NTP configured to PC 1 (`192.168.100.1`)
- [ ] Clock offset vs PC 1 ≤ 2 seconds

### Per-Session Authorization Gate `[OWNER APPROVAL REQUIRED]`
Before every PC 4 controlled scenario session:
- [ ] Owner explicitly authorizes: specific scenario ID, target account, IP pair, attempt count, and time window
- [ ] Scenario record v2 manifest entry pre-populated with `authorized_test_purpose`, `expected_observations`, and `expected_event_category` before execution begins
- [ ] `independent_evidence_ref` prepared (operator log file reference + planned SHA-256 path)
- [ ] Stopwatch or terminal session log ready for timestamping

---

## Cross-PC Integration Checklist `[OWNER APPROVAL REQUIRED]`

After all four PCs are individually configured, verify the integrated lab environment before the first collection session:

- [ ] All four PCs can ping each other within the `192.168.100.0/24` subnet
- [ ] No PC can reach external networks (8.8.8.8 timeout or blocked from all four PCs)
- [ ] PC 2 Security log baseline clean: no prior lab events, `1102` count = 0, fresh collection start documented
- [ ] PC 1 `python -m ml.auth_anomaly readiness` passes
- [ ] PC 3 → PC 2 `smbclient` test authentication succeeds (generates 1 known `4624` for calibration)
- [ ] Clock offset between PC 1 and PC 2 ≤ 2 seconds (UTC Python timestamp comparison)
- [ ] Clock offset between PC 1 and PC 3 ≤ 2 seconds
- [ ] Physical stopwatch / operator log ready for independent evidence recording
- [ ] `D:\TGAM-SOC-Datasets\native_windows_lab\evidence\` directory exists on PC 1 for operator logs
- [ ] HMAC pseudonym salt generated and stored in memory only (`$env:TGAM_ML_PSEUDONYM_SALT`) — NOT written to disk
