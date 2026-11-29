# TGAM-SOC Native Windows Pilot Protocol — Phase 3B-L.2A Physical Lab

**Status:** Preparation document — Execution blocked pending explicit owner authorization (`Phase 3B-L.2B`)  
**Purpose:** Step-by-step collection protocol for the initial native Windows authentication pilot using the physical four-PC lab topology.  
**Experiment scope:** Pipeline readiness proof only — not statistical sufficiency for training.

> [!IMPORTANT]
> This protocol MUST NOT be executed until:
> 1. All four PC setup checklists (`SETUP_CHECKLISTS.md`) are verified with physical access.
> 2. Explicit owner authorization is granted for `Phase 3B-L.2B` execution.
> 3. No competing writer processes exist on any PC.
> Do not begin collection if any prerequisite is unknown or unverified.

---

## 1. Pilot Acceptance Criteria

Passing this pilot proves **pipeline readiness only** — it does not establish statistical sufficiency for supervised training.

| Gate | Requirement |
|---|---|
| Telemetry origin | Non-simulated; genuine Security log on PC 2 from physical remote connections |
| Remote auth coverage | ≥ 1 genuine remote `4624` with valid non-loopback `source_ip` (`192.168.100.3` or `192.168.100.4`) and verified `target_account_id` |
| Failure coverage | ≥ 1 controlled remote `4625` with valid non-loopback `source_ip` and independently documented scenario |
| Warm-up | Continuous ≥ 900 s of remote auth traffic before first scenario window, yielding `f1_available..f5_available == 1` |
| Label coverage | ≥ 1 verified `label=0` background session + ≥ 1 independently evidenced `label=1` scenario |
| Zero leakage | No raw hostnames, real IPs, or personal credentials in any saved manifest or processed file |

**Supervised training readiness** (future, Phase 3C-Native gate) additionally requires:
- Multiple target host pseudonyms (`host_pseudonym ≥ 2`, `≥ 3` recommended)
- Chronological splits with ≥ 900 s embargo between train/val/test
- Both business-hours (`f7=0.0`) and off-hours (`f7=1.0`) coverage
- Scenario groups across hosts supporting `assert_no_partition_leakage(..., require_disjoint_hosts=True)`

---

## 2. Pre-Session Preflight

Execute on PC 1 before every collection session:

```powershell
# 1. Verify git status — no unexpected changes
cd P:\Trust-Governed-Adaptive-Multi-Agent-SOC
git status --short
# Expected: 13 Phase 3B-L.1 files only (8 M + 5 ??)

# 2. Verify HMAC salt is set (never echo value):
[bool]$env:TGAM_ML_PSEUDONYM_SALT
# Expected: True

# 3. Readiness check (non-mutating):
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly readiness `
  --out-json D:\TGAM-SOC-Datasets\native_windows_lab\manifests\host_readiness_pc1.json

# 4. Record UTC timestamp:
scratch\venv_ml_test\Scripts\python.exe -c "from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat())"

# 5. Record PC 2 clock (compare via physical stopwatch or simultaneous execution):
# On PC 2: python -c "from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat())"
# Maximum skew: 2 seconds
```

---

## 3. Session Structure and Scenario Sequence

### Session Naming Convention
```
lab_session_pc2_<date_utc>_<block_id>
Example: lab_session_pc2_20261201_B1
```

### Recommended Scenario Sequence for Pilot

**Block 0: Warm-up (minimum 900 s, recommended 1200 s)**
- Source: PC 3 (`192.168.100.3`) authenticates to PC 2 (`192.168.100.2`) via SMB
- Account: `tgam_lab_alice`
- Action: 1 successful SMB connect every 60–120 s (LogonType 3)
- Purpose: Fill rolling 900 s window with valid non-loopback `source_ip` before first scenario
- Scenario label: `label=0` (BENIGN_NORMAL_LOGON background)
- Required: `source_ip = 192.168.100.3` must appear in Security log `4624` events

**Block 1: Benign Normal Logons (label=0)**
- Source: PC 3 → PC 2, `tgam_lab_alice`, SMB Type 3
- Action: 5–10 successful logons over 10–15 minutes, varying inter-arrival times
- Scenario ID: `benign_normal_logon_B1_01`
- Record in physical operator log: UTC start, end, expected event count

**Block 2: Benign Mistyped Failure (label=0)**
- Source: PC 3 → PC 2, `tgam_lab_bob`, SMB Type 3
- Action: 1 intentional wrong-password `4625` followed by correct-password `4624`
- Scenario ID: `benign_mistyped_failure_B1_01`
- Record: UTC of each attempt, passwords used only in physical log (not in manifest)

**Block 3: Embargo gap (≥ 900 s)**
- Continue warm-up benign traffic from PC 3 at reduced rate
- No scenario windows during embargo

**Block 4: Controlled Brute-Force (label=1) `[OWNER APPROVAL REQUIRED]`**
- Source: PC 4 (`192.168.100.4`) → PC 2, `tgam_lab_bob`, SMB Type 3
- Action: Manually time-boxed, operator-executed wrong-password attempts
- Count: Declare exact count in advance (e.g., 5 attempts over 2 minutes)
- **Mandatory:** Stopwatch or terminal session log recording exact UTC timestamp of each attempt
- Scenario ID: `controlled_brute_force_B1_01`
- `independent_evidence_ref`: Path to operator log file + planned SHA-256
- `authorized_test_purpose`: Non-circular description (e.g., "Test detection of repeated failed SMB auth from single source IP within 15-minute window")
- PC 3 traffic during this block: declared as `AMBIGUOUS_UNLABELED` if PC 3 → PC 2 traffic overlaps the same time window

**Block 5: Recovery benign logon (label=0)**
- Source: PC 3 → PC 2, `tgam_lab_alice`, successful logon
- Demonstrates pipeline captures post-scenario benign traffic correctly
- Scenario ID: `benign_post_scenario_recovery_B1_01`

**Block 6: Off-hours session (optional for pilot; required for training readiness)**
- Repeat Blocks 1 and 4 during IST off-hours (before 08:00 or after 18:00 Mon–Fri)
- Purpose: `f7_is_off_hours = 1.0` coverage for feature completeness

---

## 4. Scenario Manifest (scenario_record_v2 Template)

Before executing Block 4, create the scenario manifest entry. The HMAC pseudonym salt must be in memory:

```python
# On PC 1, using Python:
from ml.auth_anomaly.scenarios import create_pseudonymized_scenario, LabelUncertainty
import os

salt = os.environ["TGAM_ML_PSEUDONYM_SALT"].encode()

record = create_pseudonymized_scenario(
    scenario_id="controlled_brute_force_B1_01",
    authorized_endpoint_id="PC2_WIN_EMPLOYEE",   # logical ID only, not hostname
    real_source_ip="192.168.100.4",              # pseudonymized in output
    salt=salt,
    authorized_test_purpose=(
        "Controlled test of repeated failed SMB authentication from single source IP "
        "within 15-minute window to generate 4625 events for label=1 training data."
    ),
    start_timestamp_utc="<UTC ISO8601 — fill before execution>",
    end_timestamp_utc="<UTC ISO8601 — fill after execution>",
    expected_event_category="4625_remote_type3",
    expected_observations="5 failed SMB logon attempts for tgam_lab_bob from 192.168.100.4",
    actual_observed_outcome="<fill after execution>",
    actual_observed_event_count=0,               # update after execution
    ground_truth_label=1,
    label_justification=(
        "Controlled operator-executed brute-force simulation. "
        "Physical stopwatch log reference: evidence/brute_force_B1_01_operator_log.txt"
    ),
    label_uncertainty=LabelUncertainty.CONFIRMED,
    independent_evidence_ref=(
        "D:\\TGAM-SOC-Datasets\\native_windows_lab\\evidence\\"
        "brute_force_B1_01_operator_log.txt"
    ),
    collection_coverage_status="CONTINUOUS_COMPLETE",
    host_pseudonym=None,  # auto-derived from authorized_endpoint_id + salt
)
```

---

## 5. Collection Commands (PC 2 or PC 1 depending on deployment)

### Incremental collection on PC 2 (preferred):
```powershell
# Session environment (memory only):
$env:TGAM_ML_PSEUDONYM_SALT = "<session-secret>"

# Start incremental collection (run from PC 2 or via remote session):
python -m ml.auth_anomaly collect `
  --session-id lab_session_pc2_20261201_B1 `
  --batch-size 250 `
  --max-batches 60 `
  --state-file D:\TGAM-SOC-Datasets\native_windows_lab\collector_state\offline_ml_security_state.json `
  --out-jsonl D:\TGAM-SOC-Datasets\native_windows_lab\raw\security_auth_lab_session_pc2_20261201_B1.jsonl

# After collection: verify no gap and not truncated:
# Check printed summary: truncated_by_max_batches: false, gap_detected: false
```

### Transfer JSONL to PC 1 (after collection):
```powershell
# Option A — USB (record SHA-256 on PC 2 before ejecting USB):
Get-FileHash D:\TGAM-SOC-Datasets\native_windows_lab\raw\security_auth_lab_session_pc2_20261201_B1.jsonl -Algorithm SHA256

# Option B — LAN robocopy from PC 1:
robocopy \\192.168.100.2\research_export D:\TGAM-SOC-Datasets\native_windows_lab\raw /COPYALL /LOG:D:\TGAM-SOC-Datasets\native_windows_lab\transfer_log.txt
# Verify SHA-256 on PC 1 matches PC 2 value
```

---

## 6. Post-Collection Pipeline (All Steps on PC 1)

```powershell
# 1. Validate scenario manifest:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly validate-scenarios `
  --manifest D:\TGAM-SOC-Datasets\native_windows_lab\manifests\scenario_manifest_v2.json

# 2. Build leakage-free dataset:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly build-dataset `
  --raw-jsonl D:\TGAM-SOC-Datasets\native_windows_lab\raw\security_auth_lab_session_pc2_20261201_B1.jsonl `
  --scenario-manifest D:\TGAM-SOC-Datasets\native_windows_lab\manifests\scenario_manifest_v2.json `
  --output-dir D:\TGAM-SOC-Datasets\native_windows_lab\processed `
  --quarantine-unlabeled D:\TGAM-SOC-Datasets\native_windows_lab\quarantine\unlabeled_v1.0.0.jsonl `
  --dataset-name tgam_native_lab --dataset-version 1.0.0 --output-format parquet

# 3. Audit pilot acceptance:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly audit-pilot `
  --dataset D:\TGAM-SOC-Datasets\native_windows_lab\processed\tgam_native_lab_v1.0.0.parquet `
  --manifest D:\TGAM-SOC-Datasets\native_windows_lab\processed\tgam_native_lab_v1.0.0.manifest.json
```

Expected audit-pilot acceptance gates:
- `pilot_minimum_met: true` (non-simulated origin, remote 4624/4625, warm-up, label coverage)
- `training_structural_prerequisites_met: false` (expected for a single-session pilot — multiple hosts required)
- Feature availability: `f1_available_rate > 0.0` (proves remote non-loopback source_ip succeeded)
- `raw_identifier_leaked: false`

---

## 7. Independent Evidence Requirements

For every `label=1` scenario, the operator must maintain a physical or terminal session log:

**Operator log template (`evidence/brute_force_B1_01_operator_log.txt`):**
```
TGAM-SOC Lab Evidence Log
Session: controlled_brute_force_B1_01
Date (UTC): <YYYY-MM-DD>
Operator: <initials or pseudonym>
PC 4 IP: 192.168.100.4
PC 2 target IP: 192.168.100.2
Target account: tgam_lab_bob
Tool used: smbclient (manual, single-command per attempt)
Pre-session authorization received: YES — <date/time of explicit owner authorization>

Attempt log:
  <HH:MM:SS UTC> — Attempt 1: smbclient //192.168.100.2/IPC$ -U tgam_lab_bob%<wrong_pw> — Result: NT_STATUS_LOGON_FAILURE
  <HH:MM:SS UTC> — Attempt 2: smbclient //192.168.100.2/IPC$ -U tgam_lab_bob%<wrong_pw> — Result: NT_STATUS_LOGON_FAILURE
  <HH:MM:SS UTC> — Attempt 3: smbclient //192.168.100.2/IPC$ -U tgam_lab_bob%<wrong_pw> — Result: NT_STATUS_LOGON_FAILURE
  <HH:MM:SS UTC> — Attempt 4: smbclient //192.168.100.2/IPC$ -U tgam_lab_bob%<wrong_pw> — Result: NT_STATUS_LOGON_FAILURE
  <HH:MM:SS UTC> — Attempt 5: smbclient //192.168.100.2/IPC$ -U tgam_lab_bob%<wrong_pw> — Result: NT_STATUS_LOGON_FAILURE

Session end: <HH:MM:SS UTC>
Expected event count: 5 × EventID 4625
Actual observed: <fill from Security log after collection>
```

Compute SHA-256 of this file after writing:
```powershell
Get-FileHash D:\TGAM-SOC-Datasets\native_windows_lab\evidence\brute_force_B1_01_operator_log.txt -Algorithm SHA256
```
Record this hash in the `independent_evidence_ref` field of the scenario manifest.

---

## 8. Labeling Discipline

> [!IMPORTANT]
> Never label an event as malicious solely because `EventID == 4625` or `BruteForceRule` triggered. Scope positive `ScenarioRecord`s strictly by `host_pseudonym` + `source_ip_pseudonym` (and `event_ids` where mixed traffic shares a client IP).

| Scenario | Label | Justification |
|---|---|---|
| PC 3 → PC 2 successful SMB (tgam_lab_alice) | `0` | Authorized benign remote logon |
| PC 3 → PC 2 single intentional mistype + success | `0` | Accidental failure followed by successful correction |
| PC 4 → PC 2 repeated failures (controlled, authorized) | `1` | Pre-declared, independently evidenced, operator-timed |
| PC 3 → PC 2 traffic overlapping PC 4 scenario window | `None` (AMBIGUOUS_UNLABELED) | Cannot distinguish background from positive within same window; quarantined |
| Any event without independent evidence for label=1 | `None` | Insufficient independent evidence |

---

## 9. Post-Session Cleanup `[OWNER APPROVAL REQUIRED]`

After each session:
1. Stop all running collection scripts — verify checkpoint written
2. Record final UTC timestamp
3. Clear `$env:TGAM_ML_PSEUDONYM_SALT` from memory on all PCs
4. Transfer all JSONL + operator logs to PC 1 `D:\TGAM-SOC-Datasets\native_windows_lab\`
5. Verify SHA-256 of transferred files
6. Document session summary: event counts, block durations, any gaps or anomalies
7. Do NOT delete raw JSONL from PC 2 until PC 1 transfer is verified
8. `[OWNER APPROVAL REQUIRED]` for any PC configuration changes (VM revert, account deletion)

**Production boundary check after every session:**
```powershell
# On PC 1 — verify no production files modified:
cd P:\Trust-Governed-Adaptive-Multi-Agent-SOC
git diff --stat HEAD
# Expected: only the 13 known Phase 3B-L.1 uncommitted paths
```
