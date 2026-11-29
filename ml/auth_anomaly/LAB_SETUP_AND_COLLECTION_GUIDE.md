# TGAM-SOC Native Windows Authentication Lab Setup & Collection Guide

**Status:** Phase 3B-L.2A — Physical Four-PC Lab Preparation Complete. **Execution blocked pending explicit owner authorization (`Phase 3B-L.2B`).**  
**Architecture:** Physical four-PC isolated lab (VirtualBox NOT required)  
**Feature Contract:** `auth_anomaly_features_v1` (strictly separate from offline research-only `lanl_auth_features_v1`)  
**Frozen Production Boundary:** Zero modifications permitted to `windows-telemetry/` (`1.1.0`), `ubuntu-telemetry/`, `SOC/`, `~/.tgam_soc`, `C:\ProgramData\TGAM-SOC`, or `DATA_DIR`.

> [!IMPORTANT]
> **Architecture correction (2026-11-28):** The original VirtualBox-hosted VM topology has been superseded by the physical four-PC configuration. VirtualBox is NOT required. Ubuntu telemetry implementation is deferred until after Phase 5 (Empirical Windows System Evaluation) acceptance.

---

## 1. Physical Four-PC Lab Topology

| Role | PC | Static Lab IP | Inspection Status |
|---|---|---|---|
| Central SOC server / ML pipeline (dev laptop) | PC 1 | `192.168.100.1/24` | ✅ Verified |
| Windows employee endpoint (genuine Security log source) | PC 2 | `192.168.100.2/24` | ⚠️ **Not inspected — physical access required** |
| Ubuntu employee endpoint (auth-client only during Windows collection) | PC 3 | `192.168.100.3/24` | ⚠️ **Not inspected — auth-client role only, NO Ubuntu telemetry** |
| Kali Linux authorized red-team endpoint | PC 4 | `192.168.100.4/24` | ⚠️ **Not inspected — explicit owner authorization required per session** |

For detailed network design, IP addressing, firewall rules, NTP synchronization, and data-export paths, see [`PHYSICAL_NETWORK_DESIGN.md`](PHYSICAL_NETWORK_DESIGN.md).

For per-PC hardware, software, and configuration checklists, see [`SETUP_CHECKLISTS.md`](SETUP_CHECKLISTS.md).

---

## 2. Verified PC 1 (SOC Server) Baseline

Read-only probes established the following on PC 1 (development laptop):

- **CPU:** `12th Gen Intel(R) Core(TM) i5-12450HX` (`8` cores / `12` logical processors).
- **Host OS:** `Microsoft Windows 11 Home Single Language` (`10.0.26300`, Build `26300`), `Virtualization-based security: Running`, `HypervisorPresent: True`.
- **Physical RAM:** `23.71 GiB` total; `12.31 GiB` free during baseline probe.
- **Disk Free Space:** `C:` `98.64 GB` free, `D:` `39.24 GB` free (`D:\TGAM-SOC-Datasets\` research storage), `P:` `14.36 GB` free (source repo only).
- **Host Audit, Access, & Clock Findings:**
  - `wevtutil gl Security`: `enabled: true`, `maxSize: 20,971,520` (20 MiB — insufficient for multi-hour collection; must be expanded on PC 2 to ≥ 128 MiB).
  - Un-elevated shell `wevtutil qe Security`: `Access is denied` — requires `Event Log Readers` group or elevation.
  - Un-elevated `auditpol /get`: `Error 0x00000522` (`SeSecurityPrivilege` required).
  - **Clock status: `Leap Indicator: 3 (not synchronized)`, `Source: Local CMOS Clock` — NTP configuration is a mandatory blocker before any collection session.**

> [!WARNING]
> The VirtualBox `7.2.22r175245`, WSL2 `Ubuntu-24.04`, and Docker installations on PC 1 have no role in the current physical four-PC architecture. VirtualBox is NOT a prerequisite for Phase 3B-L. Do not create VMs, use Host-Only adapters, or reference `C:\VirtualBoxVMs\` paths in this phase.

---

## 3. Why Physical PCs Are Required for F1–F5 Feature Availability

The earlier local-host pilot (`ml/data/pilot_read_only/raw/security_auth_host_baseline_01.jsonl`) produced **1,153 genuine `4624` events, all with `source_ip` = loopback or missing**, resulting in `F1_available == 0` for 100% of observations.

**Root cause:** Local host logons (PC 1 logging its own events) always produce `127.0.0.1`, `::1`, `-`, or `0.0.0.0` as `source_ip`. The `auth_anomaly_features_v1` extractor marks F1–F5 `MISSING_OR_INVALID_SOURCE_IP` for all such events.

**Solution:** PC 3 (`192.168.100.3`) authenticating to PC 2 (`192.168.100.2`) generates genuine remote logon events with `source_ip = 192.168.100.3` — a valid, non-loopback, non-missing value that enables F1–F5 computation after the 900 s warm-up window.

---

## 4. Feature Availability Requirements (`auth_anomaly_features_v1`)

All 17 ordered predictors in `MODEL_INPUT_COLUMNS` (`ml/auth_anomaly/schema.py`) require strict telemetry discipline:

- **`F1`–`F3` and `F4`:** Require valid non-loopback `source_ip`, verified `target_user`/`target_domain`, and ≥ 900 s continuous warm-up. Physical PC 3 → PC 2 remote auth is the **only** way to satisfy this in the current lab.
- **`F5` (`f5_logon_type_entropy_15m`):** Requires ≥ 1 valid historical record with supported `LogonType` (`2, 3, 4, 5, 7, 8, 9, 10, 11`) in `[t − 900, t)`.
- **`F6`–`F7`:** Point-in-time local hour and business-hours indicator — independent of IP history.
- **Context columns:** `windows_event_id`, `is_auth_failure`, `logon_type`.

---

## 5. Step-by-Step Authorization Gates

Steps marked **`[OWNER APPROVAL REQUIRED]`** MUST receive explicit project-owner authorization before execution.

### Step A — Physical Lab Network Setup `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
1. Connect PC 1–4 to an isolated switch or router with no upstream internet during experiments.
2. Assign static IPv4 addresses (`192.168.100.1/24` through `192.168.100.4/24`) with no default gateway and no DNS on any PC.
3. Configure PC 2 Windows Defender Firewall inbound rules to restrict SMB (`445`), WinRM (`5985`), and RDP (`3389`) to `192.168.100.0/24` only. Never disable Windows Defender Antivirus or Firewall.
4. Verify network isolation: no PC can reach `8.8.8.8`.

### Step B — Clock Synchronization `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
1. Configure PC 1 as local NTP server for the lab (see `PHYSICAL_NETWORK_DESIGN.md` §5).
2. Configure PC 2, PC 3, PC 4 to sync NTP to `192.168.100.1`.
3. Verify clock skew ≤ 2 s between all PCs using simultaneous UTC Python timestamp comparison.
4. Record pre- and post-session UTC offsets for every collection block.

### Step C — PC 2 Security Log Configuration `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
1. Set Security log capacity ≥ 128 MiB: `wevtutil sl Security /ms:134217728` (on PC 2 only).
2. Enable required audit subcategories (see `PC2_COLLECTION_METHODOLOGY.md` §2.2).
3. Grant collector account `Event Log Readers` group membership on PC 2.
4. Document baseline: Security log earliest record ID, event count, `1102` count = 0.

### Step D — Disposable Lab Account Setup `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
1. Create `tgam_lab_alice`, `tgam_lab_bob`, `tgam_lab_svc` on PC 2 (see `PC2_COLLECTION_METHODOLOGY.md` §2.4).
2. Store passwords in physical lab notebook ONLY — never in Git, scripts, or JSON files.
3. Configure account lockout threshold appropriate for controlled scenario testing.

### Step E — PC 3 and PC 4 Client Configuration `[OWNER APPROVAL REQUIRED]` `[PHYSICAL ACCESS REQUIRED]`
1. Install `smbclient` on PC 3 (Ubuntu) and verify `smbclient -L //192.168.100.2 -U tgam_lab_alice%<pw>` succeeds.
2. Verify PC 4 (Kali) cannot reach PC 1 or PC 3 (firewall restricted to PC 2 only).
3. Per AGENTS.md security boundary: every PC 4 session requires explicit owner authorization before execution.

---

## 6. Required Scenario Coverage

Execute sessions across multiple distinct UTC/IST time blocks (including business hours `f7=0.0` and off-hours `f7=1.0`):

1. `BENIGN_NORMAL_LOGON` (`label=0`): PC 3 → PC 2 remote SMB (`LogonType 3`) successes using `tgam_lab_alice`, `tgam_lab_bob`.
2. `BENIGN_MISTYPED_FAILURE` (`label=0`): PC 3 → PC 2, 1–2 intentional wrong-password `4625` from authorized client.
3. `BENIGN_OPERATIONAL_RETRY` (`label=0`): `1–2` failures followed immediately by successful `4624`, or scheduled service logon (`tgam_lab_svc`, `LogonType 4`/`5`).
4. `CONTROLLED_BRUTE_FORCE` (`label=1`): PC 4 → PC 2, manually timed, operator-executed wrong-password attempts under explicit owner authorization. Stopwatch/terminal session log required (`independent_evidence_ref` mandatory).
5. `AMBIGUOUS_UNLABELED` (`label=None`): PC 3 → PC 2 traffic overlapping a PC 4 scenario window — quarantined via `--quarantine-unlabeled`.

> [!IMPORTANT]
> Never label an event malicious merely because `EventID == 4625` or `BruteForceRule` triggered. Scope positive `ScenarioRecord`s strictly by `host_pseudonym` + `source_ip_pseudonym`. Treat controlled lab scenarios as bounded defensive lab patterns — not exhaustive real-world adversary coverage.

---

## 7. Versioned Independent Scenario Schema (`scenario_record_v2`)

Implemented in `ml/auth_anomaly/scenarios.py` (`validate_v2_pilot_manifest`):
- `schema_version`: `"scenario_record_v2"`
- `authorized_test_purpose`: Non-circular operator intent description
- `host_pseudonym` & `source_ip_pseudonym`: HMAC-SHA256 pseudonyms (zero raw IPs/hostnames)
- `independent_evidence_ref`: External lab notebook / operator log reference + SHA-256 (mandatory for all `label=1`)
- `label_uncertainty`: `CONFIRMED`, `LOW`, `MEDIUM`, or `AMBIGUOUS_EXCLUDED`
- `event_ids`: Optional explicit per-event ID allowlist when background shares client IP

For complete pilot step-by-step instructions, see [`PILOT_PROTOCOL_PHASE3B_L2A.md`](PILOT_PROTOCOL_PHASE3B_L2A.md).

---

## 8. Storage Layout, CLI Commands & Cleanup

### Isolated External Storage Layout (`D:\TGAM-SOC-Datasets\native_windows_lab\`)
```text
D:\TGAM-SOC-Datasets\native_windows_lab\
├── collector_state\offline_ml_security_state.json   # Atomic collector cursor + epoch + seen_keys
├── raw\security_auth_<session_id>.jsonl              # Whitelisted 4624/4625 JSONL + session manifest
├── manifests\scenario_manifest_v2.json               # Pseudonymized scenario ledger (no raw IPs/hosts)
├── evidence\                                         # Operator stopwatch/run logs (independent_evidence_ref targets)
├── quarantine\unlabeled_<version>.jsonl              # AMBIGUOUS_UNLABELED / bystander observations
└── processed\tgam_native_lab_v<version>.jsonl|parquet + .manifest.json
```

### Operator Workflow Commands (After Phase 3B-L.2B Authorization Only)

```powershell
# Set HMAC salt in memory only (never commit or echo to files):
$env:TGAM_ML_PSEUDONYM_SALT = "<generated-session-secret-not-in-git>"

# 1. Non-mutating pre-flight readiness check:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly readiness `
  --out-json D:\TGAM-SOC-Datasets\native_windows_lab\manifests\host_readiness.json

# 2. Incremental collection (run on PC 2 or pull via transfer):
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly collect `
  --session-id lab_session_01 --batch-size 250 --max-batches 40

# 3. Validate scenario ledger:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly validate-scenarios `
  --manifest D:\TGAM-SOC-Datasets\native_windows_lab\manifests\scenario_manifest_v2.json

# 4. Build leakage-free dataset:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly build-dataset `
  --raw-jsonl D:\TGAM-SOC-Datasets\native_windows_lab\raw\security_auth_lab_session_01.jsonl `
  --scenario-manifest D:\TGAM-SOC-Datasets\native_windows_lab\manifests\scenario_manifest_v2.json `
  --output-dir D:\TGAM-SOC-Datasets\native_windows_lab\processed `
  --quarantine-unlabeled D:\TGAM-SOC-Datasets\native_windows_lab\quarantine\unlabeled_v1.0.0.jsonl `
  --dataset-name tgam_native_lab --dataset-version 1.0.0 --output-format parquet

# 5. Audit pilot acceptance gates:
scratch\venv_ml_test\Scripts\python.exe -m ml.auth_anomaly audit-pilot `
  --dataset D:\TGAM-SOC-Datasets\native_windows_lab\processed\tgam_native_lab_v1.0.0.parquet `
  --manifest D:\TGAM-SOC-Datasets\native_windows_lab\processed\tgam_native_lab_v1.0.0.manifest.json
```

### Pilot Acceptance vs Supervised Training Sufficiency

- **Minimum Pilot Acceptance (Phase 3B-L.2B pipeline proof):** Non-simulated telemetry; ≥ 1 genuine remote `4624`/`4625` with valid non-loopback `source_ip`; continuous ≥ 900 s warm-up; independently evidenced `label=1`; zero raw identifier leakage. **Proves pipeline readiness ONLY — not statistical sufficiency.**
- **Supervised Training Readiness (Phase 3C-Native gate):** `host_pseudonym ≥ 2` (≥ 3 recommended), chronological splits with ≥ 900 s embargo, both business-hours and off-hours coverage, `assert_no_partition_leakage(..., require_disjoint_hosts=True)` passing.

### Retention Monitoring & Safe Post-Experiment Cleanup

- **Monitoring:** Check `wevtutil gl Security` and earliest record ID on PC 2 before/after every scenario block; re-run collect if `truncated_by_max_batches: true` or every 30–60 min during sustained activity.
- **Safe Cleanup `[OWNER APPROVAL REQUIRED]`:** Stop collection, record final UTC, transfer all files to PC 1, verify SHA-256, clear `$env:TGAM_ML_PSEUDONYM_SALT` on all PCs, retain `D:\TGAM-SOC-Datasets\native_windows_lab\` artifacts (never commit raw logs or Parquet). Leave host `~/.tgam_soc`, `C:\ProgramData\TGAM-SOC`, and `P:\Trust-Governed-Adaptive-Multi-Agent-SOC\` completely clean.
