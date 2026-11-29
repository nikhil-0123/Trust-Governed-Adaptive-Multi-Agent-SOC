# TGAM-SOC PC 2 Windows Endpoint Collection Methodology (Phase 3B-L.2A)

**Status:** Preparation document — Execution blocked pending explicit owner authorization (`Phase 3B-L.2B`)  
**Target:** PC 2 — Windows employee endpoint (`192.168.100.2/24`), genuine Security log source  
**Production boundary:** Zero modifications to `windows-telemetry/` (`1.1.0`). The offline `ml.auth_anomaly` collector is strictly separate from the production Windows telemetry pipeline.

> [!WARNING]
> PC 2 has **not been physically inspected**. All specifications below are proposed requirements. Physical access to PC 2 is required before any collection step. Do not assume PC 2 is configured, available, or matches the hardware described.

---

## 1. Collection Architecture

The offline `OfflineSecurityAuthCollector` (`ml/auth_anomaly/collector.py`) is the **only** authorized collector for native Windows lab data. It is a completely separate read-only tool from the production `windows-telemetry/` pipeline.

```
PC 2 (Windows Employee Endpoint)
├── Windows Security Event Log (genuine 4624/4625)
│   └── wevtutil access (Event Log Readers group or admin elevation)
│
├── OfflineSecurityAuthCollector (ml/auth_anomaly/collector.py)
│   ├── Reads Security log via wevtutil
│   ├── Filters: EventID 4624 (success) and 4625 (failure) only
│   ├── Atomic write: .tmp → fsync → os.replace → .jsonl
│   ├── Checkpoint: offline_ml_security_state.json (atomic)
│   └── Output: D:\TGAM-SOC-Datasets\native_windows_lab\raw\<session>.jsonl
│
└── Transfer (operator-approved, manual)
    └── → PC 1: D:\TGAM-SOC-Datasets\native_windows_lab\raw\
```

**Single-process ownership:** `OfflineSecurityAuthCollector` is single-process. Never run two collector instances simultaneously on the same PC 2 session. The checkpoint file (`offline_ml_security_state.json`) serves as the single cursor; concurrent writes will corrupt checkpoint ordering.

---

## 2. Prerequisite PC 2 Configuration (`[OWNER APPROVAL REQUIRED]`)

### 2.1 Security Log Capacity
The Security log **must** be enlarged before collection. The dev laptop pilot showed `~34,836` events filled `20 MiB` in `51.3 hours` — circular overwrite will cause unrecoverable gaps during multi-hour sessions.

```powershell
# Check current capacity on PC 2:
wevtutil gl Security
# Required: maxSize >= 134217728 (128 MiB)

# If too small (authorized update on PC 2 only, never on host production system):
wevtutil sl Security /ms:134217728
# Verify:
wevtutil gl Security | Select-String "maxSize"
```

### 2.2 Audit Policy Verification
```powershell
# Check current audit subcategories (requires SeSecurityPrivilege — run elevated):
auditpol /get /category:"Logon/Logoff"
auditpol /get /category:"Account Logon"

# Required minimum settings:
#   Logon:                Success and Failure
#   Logoff:               Success
#   Account Lockout:      Success
#   Special Logon:        Success
#   Credential Validation: Success and Failure
#   Other Logon/Logoff:   Success and Failure (for full RDP/NLA visibility)

# Enable if missing (elevated, on PC 2 only):
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable
auditpol /set /subcategory:"Account Lockout" /success:enable
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
```

### 2.3 Event Log Readers Access
Grant the collector account membership in the built-in `Event Log Readers` group (`S-1-5-32-573`) on PC 2:
```powershell
# Check membership:
Get-LocalGroupMember -Group "Event Log Readers"

# Add collector account (replace <collector_account> with actual account name):
Add-LocalGroupMember -Group "Event Log Readers" -Member "<collector_account>"
```
Alternatively, run the collector from an elevated (Administrator) session on PC 2.

### 2.4 Disposable Lab Account Creation (`[OWNER APPROVAL REQUIRED]`)
Create strictly isolated lab accounts on PC 2. **Never reuse personal, organizational, or domain credentials.**

```powershell
# On PC 2 (elevated PowerShell):
$pw_alice = Read-Host "alice password" -AsSecureString
New-LocalUser -Name "tgam_lab_alice" -Password $pw_alice -FullName "TGAM Lab Alice" -Description "TGAM research lab account - disposable"
$pw_bob = Read-Host "bob password" -AsSecureString
New-LocalUser -Name "tgam_lab_bob" -Password $pw_bob -FullName "TGAM Lab Bob" -Description "TGAM research lab account - disposable"
$pw_svc = Read-Host "svc password" -AsSecureString
New-LocalUser -Name "tgam_lab_svc" -Password $pw_svc -FullName "TGAM Lab Service" -Description "TGAM research lab account - disposable"
```

> [!CAUTION]
> Never save lab passwords in Git, CLI arguments, manifests, `.json` files, or logs. Use `Read-Host -AsSecureString` for all account creation on PC 2. Store passwords in a physical lab notebook for the duration of the experiment only.

Account lockout configuration for PC 2 lab environment:
- If testing multi-attempt brute-force (controlled `4625` scenarios): set lockout threshold to `0` (disabled) or `≥ 20` on disposable accounts to prevent accidental lockout masking benign recovery observations.
- Never modify the lockout policy on the host development laptop (PC 1).

### 2.5 Research Storage Setup on PC 2
```powershell
# Create isolated storage on PC 2 (not on P: or in production paths):
New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\raw"
New-Item -ItemType Directory -Force -Path "D:\TGAM-SOC-Datasets\native_windows_lab\collector_state"

# Verify isolation:
# This path must NOT overlap with:
#   ~/.tgam_soc
#   C:\ProgramData\TGAM-SOC
#   Any DATA_DIR production path
```

---

## 3. Collector Deployment on PC 2

### 3.1 Python Environment
PC 2 requires Python 3.12+ and the same offline ML dependencies as PC 1:
```powershell
# Check Python on PC 2:
python --version
# Required: 3.12.x

# Install offline dependencies (no internet on lab network — transfer wheels from PC 1 or use USB):
# Required packages: (same as scratch\venv_ml_test on PC 1)
#   pyarrow, scikit-learn, xgboost, python-dateutil, pywin32 (for Windows)
```

**Alternative (no Python on PC 2):** Collect using `wevtutil qe` raw XML export and transfer to PC 1 for processing. This bypasses the incremental checkpoint but is acceptable for a first pilot. Document the export command and event count explicitly.

### 3.2 Collector Invocation on PC 2

Set HMAC salt in memory only (never commit, echo to files, or save in scripts):
```powershell
$env:TGAM_ML_PSEUDONYM_SALT = "<generated-session-secret-not-in-git>"
```

Pre-flight readiness check (non-mutating):
```powershell
python -m ml.auth_anomaly readiness `
  --out-json D:\TGAM-SOC-Datasets\native_windows_lab\manifests\host_readiness_pc2.json
```

Incremental telemetry collection:
```powershell
python -m ml.auth_anomaly collect `
  --session-id lab_session_pc2_01 `
  --batch-size 250 `
  --max-batches 40 `
  --state-file D:\TGAM-SOC-Datasets\native_windows_lab\collector_state\offline_ml_security_state.json `
  --out-jsonl D:\TGAM-SOC-Datasets\native_windows_lab\raw\security_auth_lab_session_pc2_01.jsonl
```

**After every collection run, verify:**
- `truncated_by_max_batches: false` — if `true`, re-run immediately (log is filling)
- `gap_detected: false` — if `true`, do not proceed; investigate and document the gap
- `channel_epoch` continuity — verify epoch matches prior session

---

## 4. Checkpoint and Restart Recovery

The collector uses atomic write semantics:
1. Write to `.tmp` file
2. `fsync` to flush OS buffers
3. `os.replace` to atomically swap the checkpoint

If the collector crashes mid-run:
- The `.tmp` file (if present) is an incomplete write — delete it and re-run from the last committed checkpoint
- The `.jsonl` output uses the same atomic pattern — the last successfully written batch is the checkpoint boundary
- **Never advance the checkpoint manually**; always let the collector re-read from its committed position

**Checkpoint file location on PC 2:**
```
D:\TGAM-SOC-Datasets\native_windows_lab\collector_state\offline_ml_security_state.json
```

---

## 5. Feature Availability Requirements for PC 2 Data

The `auth_anomaly_features_v1` model requires (all mandatory for valid F1–F5):

| Requirement | Source | Failure Mode |
|---|---|---|
| Non-loopback, non-missing `source_ip` | PC 3 (`192.168.100.3`) or PC 4 (`192.168.100.4`) must authenticate to PC 2 | F1–F5 all unavailable (`MISSING_OR_INVALID_SOURCE_IP`) — identical to local-host pilot failure |
| Verified `target_user` and `target_domain` | Disposable lab accounts (`tgam_lab_alice`, `tgam_lab_bob`, `tgam_lab_svc`) | `TARGET_DOMAIN_UNVERIFIED` |
| Continuous warm-up ≥ 900 s | PC 3 → PC 2 remote auth traffic before first scenario | `INSUFFICIENT_HISTORICAL_COVERAGE` |
| Zero overwrite gaps | Log capacity ≥ 128 MiB, monitor every 30–60 min | `UNRECOVERABLE_OVERWRITE_GAP` |
| Zero channel resets (1102/104) | No log clears during collection | `TELEMETRY_GAP_DETECTED` |

**Root cause of earlier 100% F1–F5 failure (local-host pilot):** All 1,153 `4624` events came from local logons with loopback/missing `source_ip`. **Physical PC 3 → PC 2 remote authentication is mandatory** to produce valid non-loopback `source_ip` in Security log events.

---

## 6. Data Transfer to PC 1

After each collection session, transfer JSONL files to PC 1 using an explicitly approved, operator-initiated mechanism. See `PHYSICAL_NETWORK_DESIGN.md` §9 for detailed transfer procedures.

**Transfer verification on PC 1 after each file:**
```powershell
# Verify SHA-256 of received file matches PC 2 original:
Get-FileHash D:\TGAM-SOC-Datasets\native_windows_lab\raw\security_auth_lab_session_pc2_01.jsonl -Algorithm SHA256
# Compare with hash computed on PC 2 before transfer
```

---

## 7. Isolation Verification

Before every collection run, verify the collector does not touch production paths:
```python
# The collector enforces this via validate_isolated_ml_paths() on initialization.
# The following paths trigger CollectorIsolationError if detected:
#   ~/.tgam_soc
#   C:\ProgramData\TGAM-SOC
#   outbox.db
#   agent_identity.json
#   soc_central.db
# Any explicit DATA_DIR overlap
```

---

## 8. Retention Monitoring

Check log retention during every active collection session:
```powershell
# Check on PC 2 every 30–60 minutes during sustained activity:
wevtutil gl Security | Select-String -Pattern "maxSize|logSize"

# Check earliest record ID vs collection checkpoint:
wevtutil qe Security /rd:false /c:1 /f:text | Select-String "RecordId"
```

If `earliest_host_record_id` advances past `end_checkpoint_record_id` from the previous session, a gap has occurred — stop and document before proceeding.
