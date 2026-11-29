# TGAM-SOC Four-PC Demonstration Runbook

**Frozen LangGraph Baseline Commit:** `dd335d09e3b2eacf603d54bd0a77390623194dfa` (`feature/collector-outbox-robustness`)
**Scope:** Reproducible setup, read-only preflight checks, demonstration safety guarantees, and repeatable PC1 dry run for the 4 December 2026 four-physical-PC lab demonstration and 9 December 2026 Semester 1 presentation.

> [!IMPORTANT]
> **Physical Inspection Boundary:** Only **PC1** (development laptop) has been inspected. **PC2 (Windows endpoint)**, **PC3 (Ubuntu endpoint)**, and **PC4 (authorized Kali red-team node)** have **NOT** been inspected and require physical access and explicit owner verification before claiming acceptance. Never represent synthetic dry runs or prerecorded databases as live multi-PC physical telemetry.

---

## 1. Topology & Verified Configuration Semantics

| Host | Role | Proposed Lab IP | Local LLM / Server Ports | Current Inspection Status |
| :--- | :--- | :--- | :--- | :--- |
| **PC1** | Central SOC (`uvicorn`), SQLite, React Dashboard (`vite`), LangGraph + Ollama | `192.168.100.1/24` *(unconfigured on current NICs)* | `127.0.0.1:11434` (Ollama, loopback-only), `8000` (SOC API), `5173` (Dashboard) | **Inspected (read-only)** |
| **PC2** | Windows Employee Endpoint (`windows-telemetry`) | `192.168.100.2/24` | Outbound only to PC1 `8000` | **NOT INSPECTED — physical access required** |
| **PC3** | Ubuntu Employee Endpoint (`ubuntu-telemetry`) | `192.168.100.3/24` | Outbound only to PC1 `8000` | **NOT INSPECTED — physical access required** |
| **PC4** | Kali Red-Team Endpoint (manual bounded SSH/SMB probes) | `192.168.100.4/24` | Target PC2/PC3 only; blocked from PC1 `8000` | **NOT INSPECTED — physical access + owner gate required** |

### Verified Source URL & Authentication Semantics
Verified directly from `windows-telemetry/config/settings.py`, `windows-telemetry/transport/client.py`, `windows-telemetry/transport/heartbeat.py`, `ubuntu-telemetry/config/settings.py`, `ubuntu-telemetry/transport/client.py`, `ubuntu-telemetry/transport/heartbeat.py`, and `SOC/backend/app/main.py`:

- **`SOC_API_URL` takes a FULL detection ingestion URL**, **not** a base origin:
  `http://192.168.100.1:8000/api/v1/detection-events` (or HTTPS equivalent).
  `TransportClient.send_event()` POSTs verbatim to `SOC_API_URL`; `HeartbeatWorker` derives the base origin by stripping `/api/v1` via `.split("/api/v1")[0]`.
- **`SOC_TRANSITION_API_URL` takes a FULL transition URL**:
  `http://192.168.100.1:8000/api/v1/events/transition`.
- **Credential separation (`PC1` vs `PC2`/`PC3`):**
  - On **PC1**, set fresh non-default ephemeral credentials:
    - `SOC_API_TOKEN`: server/dashboard bearer token (never reuse default `"dev-token-123"`).
    - `SOC_ADMIN_API_TOKEN`: distinct administrator token (must differ from `SOC_API_TOKEN`, enforced by `verify_admin_token()`).
    - `SOC_AGENT_API_TOKENS`: JSON object mapping registered endpoint IDs to unique per-agent secrets, e.g. `'{"<pc2_agent_id>":"<pc2_secret>","<pc3_agent_id>":"<pc3_secret>"}'`.
  - On **PC2** and **PC3**, leave `SOC_API_TOKEN` **unset** and set **both**:
    - `SOC_ENDPOINT_API_TOKEN=<agent_secret>` (accepted by `verify_token()` for detection ingestion, heartbeats, and command results).
    - `SOC_AGENT_API_TOKEN=<agent_secret>` (required by `TransitionTransportClient` and `derive_authenticated_agent()`; rejects shared `SOC_API_TOKEN` with `HTTP 403`, fails closed with `HTTP 503` if `SOC_AGENT_API_TOKENS` is missing).
- **Transport security rule (`ubuntu-telemetry`):** `ubuntu-telemetry/transport/client.py` (`_validate_transport_security`) rejects non-loopback `http://` URLs whenever `ENVIRONMENT` is not `development` or `test`. Use **either** HTTPS termination on PC1 **or** an isolated trusted air-gapped lab switch (`192.168.100.0/24`, no gateway/Internet/untrusted Wi-Fi) with `ENVIRONMENT=development` and unique demo tokens. **Never** expose plain HTTP bearer tokens to Wi-Fi (`192.168.29.x`), college LAN (`172.16.x.x`), or any untrusted network.

---

## 2. Read-Only Preflight Verification Matrix

Run these read-only checks before starting demonstration traffic. Do **not** modify OS firewalls, audit policies, or install privileged software automatically.

### PC1 (Central SOC Host)
Run the read-only preflight inspector directly (`python scripts/pc1_network_preflight.py --json`, makes zero network/firewall/time changes):
- **Hardware & OS / Python / Node / Deps:**
  `python --version` (`3.12.7`), `node --version` (`v24.22.3`), `python -m pip show langgraph pydantic fastapi httpx`.
- **Loopback-only Ollama & `qwen3:4b`:**
  Confirm `ports_and_ollama.ollama_loopback_only == true` (`127.0.0.1:11434` only) and `qwen3:4b` is present via `/api/tags`.
- **Lab Network, Routing & Firewall Exposure:**
  Inspect `network_adapters`, `routing`, and `firewall` output to confirm active lab interface IP (`192.168.100.1/24`), absence of bridging/default gateway on the lab NIC, and that ports `8000`/`5173` are not exposed on Wi-Fi or external NICs. `[ADMINISTRATOR / OWNER APPROVAL REQUIRED]` before modifying adapters or firewall rules.
- **Time Sync Status:**
  Inspect `clock_sync` (`w32tm /query /status`). Note: PC1 currently syncs as a client to `time.windows.com` and is **not** configured as a local NTP server; do not require PC1 to serve NTP unless an authoritative lab time service is explicitly configured and tested.

### PC2 (Windows Endpoint — Requires Physical Access)
- **Hardware, OS & Python:** `winver` / `systeminfo`, `python --version` (`3.12+` recommended; stdlib runtime only).
- **Addressing & Reachability:** `ipconfig` confirms `192.168.100.2/24` (no gateway); `Test-NetConnection -ComputerName 192.168.100.1 -Port 8000` succeeds once PC1 SOC backend is started on `192.168.100.1`.
- **Measured Clock Offset:** Record `w32tm /query /status` and compare simultaneous UTC output (`python -c "from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat())"`) against PC1 (`|offset| <= 2s`).
- **Windows Log Access (Read-Only):**
  `Get-WinEvent -LogName Security -MaxEvents 1`
  `Get-WinEvent -LogName System -MaxEvents 1`
  `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 1`
  Verify account permissions (`Event Log Readers` or approved demo account) without altering existing OS audit policy unless owner-approved.
- **Identity & Mode Preflight:** With `EXECUTION_MODE=DEMONSTRATION` and dedicated `DATA_DIR=C:\ProgramData\TGAM-SOC\pc2`, print and register PC2's `agent_id`:
  `python -c "from config.settings import config; from core.agent_identity import AgentIdentity; assert config.execution_mode == 'DEMONSTRATION'; config.ensure_directories(); print(AgentIdentity(config.data_dir).agent_id)"`

### PC3 (Ubuntu Endpoint — Requires Physical Access)
- **Hardware, OS & Python:** `lsb_release -a`, `uname -r`, `free -h`, `python3 --version` (`3.10+`, stdlib runtime only).
- **Addressing & Reachability:** `ip -4 addr` confirms `192.168.100.3/24` (no default route); authenticated check `curl -sS -H "Authorization: Bearer <token>" http://192.168.100.1:8000/api/v1/reasoning/health` succeeds.
- **Measured Clock Offset:** `timedatectl status` and simultaneous UTC timestamp comparison with PC1 (`|offset| <= 2s`).
- **Telemetry Source Access (Read-Only):**
  - `/var/log/auth.log`: `test -r /var/log/auth.log && tail -n 1 /var/log/auth.log` (verify `adm` group membership or reader access).
  - `journald` (if enabled/used): `journalctl -n 1 --no-pager`.
  - `/proc` & socket collection: confirm `ls /proc/self/stat` and `head -n 2 /proc/net/tcp /proc/net/tcp6` succeed; note any root-owned `/proc/<pid>/fd` permissions cleanly (`unavailable_permission_denied` degradation).
- **Identity & Mode Preflight:** With `EXECUTION_MODE=DEMONSTRATION` and dedicated `DATA_DIR=/var/lib/tgam-soc-demo`, generate/print PC3's `agent_id` for `SOC_AGENT_API_TOKENS` registration on PC1.

### PC4 (Kali Red-Team Node — Requires Physical Access & Owner Gate)
- **Network Isolation:** `ip -4 addr` shows `192.168.100.4/24` (no default gateway); verify reachability to PC2/PC3 and confirm PC4 is blocked from reaching external networks and PC1 backend (`8000`).
- **Authorized Bounded Scenarios Only:** Manually timed, owner-approved SSH/SMB auth attempts against PC2/PC3 only. No autonomous dictionary brute-forcing (`hydra`/`john`/`hashcat`), malware, or destructive payloads.

---

## 3. Demonstration Safety Controls (Verified)

1. **`DEMONSTRATION` Mode Forced Simulation:** Both `WindowsResponseExecutor` (`windows-telemetry/response/executor.py`) and `LinuxResponseExecutor` (`ubuntu-telemetry/response/executor.py`) enforce `simulation_mode = True` whenever `EXECUTION_MODE != "PRODUCTION"` and override `parameters["simulate"] = True` in `execute(...)` even if a command payload requests `"simulate": False`. Verified by `test_demo_heartbeat_forces_simulation_and_rejects_unknown` (Windows) and `test_demo_heartbeat_forces_simulation_rejects_unknown_and_reports_degraded_health` (Ubuntu).
2. **Manual Disruptive Dispatch Blocked Centrally:** `POST /api/v1/endpoints/{agent_id}/commands` in `SOC/backend/app/main.py` permits only `READ_ONLY_DIAGNOSTIC_COMMANDS = {"PING", "GET_HEALTH", "GET_STATUS"}` and returns `HTTP 403` (`"Disruptive manual command dispatch is disabled; use the governed analyst-approved response workflow"`) for all mitigation commands.
3. **No Autonomous Containment:** The LangGraph workflow (`analysis_node -> verification_node -> synthesis_node`) has zero shell execution tools, zero filesystem write tools, and zero endpoint dispatch authority. Governance decisions default to `HUMAN_APPROVAL` / `HOLD` / `REJECT`, leaving `dispatched_commands = []`.

---

## 4. Startup, Live Verification & Repeatable PC1 Dry-Run Sequence

### PC1 Startup (`EXECUTION_MODE=DEMONSTRATION`, Isolated Demo State)
See [demonstration.env.example](../SOC/backend/demonstration.env.example) for the complete placeholder template. In `EXECUTION_MODE=DEMONSTRATION`, `SOC/backend/app/main.py` enforces non-default `SOC_API_TOKEN` (rejecting `"dev-token-123"`), distinct `SOC_ADMIN_API_TOKEN`, non-empty `SOC_AGENT_API_TOKENS`, isolated `SOC_DB_PATH`, and explicit CORS origins (`http://127.0.0.1:5173`, `http://localhost:5173`, plus optional `SOC_EXTRA_CORS_ORIGINS`; wildcard `*` and open regex are disabled):
- Set placeholders cleanly: `EXECUTION_MODE=DEMONSTRATION`, `SOC_DB_PATH=<ISOLATED_PATH>\demo_soc.db`, `SOC_API_TOKEN=<DEMO_API_TOKEN>`, `SOC_ADMIN_API_TOKEN=<DISTINCT_DEMO_ADMIN_TOKEN>`, `SOC_AGENT_API_TOKENS='{"<PC2_ID>":"<PC2_SECRET>","<PC3_ID>":"<PC3_SECRET>"}'`, `TGAM_REASONING_PROVIDER=ollama`, `OLLAMA_BASE_URL=http://127.0.0.1:11434`, `OLLAMA_MODEL=qwen3:4b`.
- Launch backend (`SOC/backend`): `uvicorn app.main:app --host <pc1_ip> --port 8000` (use `127.0.0.1` for PC1-only dry runs; `192.168.100.1` only on isolated lab switch).
- Launch dashboard (`SOC/dashboard`): `npm run build && npm run preview -- --host 127.0.0.1 --port 5173` (add `-- --host 192.168.100.1 --port 5173` & `SOC_EXTRA_CORS_ORIGINS=http://192.168.100.1:5173` only if viewing remotely from an isolated lab browser).
- Launch endpoints (`EXECUTION_MODE=DEMONSTRATION`, `ENVIRONMENT=development` over isolated HTTP, `SOC_API_URL=http://192.168.100.1:8000/api/v1/detection-events`, `SOC_TRANSITION_API_URL=http://192.168.100.1:8000/api/v1/events/transition`) on PC2 (`.\agent.ps1 run` / `start`) and PC3 (`./agent.sh start`) only after registering their `agent_id` values on PC1 `[PHYSICAL ACCESS + ADMINISTRATOR APPROVAL REQUIRED]`.

### Repeatable PC1 Dry Run Steps (1–10)
1. **Start isolated SOC backend & dashboard** against a fresh empty SQLite DB (`SOC_DB_PATH=...\demo_dry_run.db`), wait for authenticated `GET /api/v1/reasoning/health` HTTP `200`.
2. **Verify Ollama `qwen3:4b` availability** via `GET /api/v1/reasoning/health` (`ollama_health.reachable == true`, `requested_model_present == true`).
3. **Pre-warm `qwen3:4b`** via a single small loopback `/api/chat` warmup request (`think: false`, `num_predict: 8`) so cold model load (`~37–46 s`) completes prior to timing.
4. **Ingest one authorized synthetic detection event** (`POST /api/v1/detection-events` matching `normalized_event_contract_v1.schema.json`, e.g. SSH brute force with `source_event_id` & `detection_event_id`, explicitly marked synthetic).
5. **Run Fusion, MITRE, and Assessment (`Trust`/`Risk`)** and confirm persisted `incident_id` and evidence provenance links (`detection_event_id`, `source_event_id`).
6. **Execute 3-node LangGraph workflow (`ReasoningWorker`)** and confirm all three nodes (`analysis_node`, `verification_node`, `synthesis_node`) complete.
7. **Check provenance fields:** confirm `reasoning_provenance.real_local_inference == true`, `fallback_used == false`, `model_provenance == "langgraph_v1|ollama/qwen3:4b|real_inference=true"`, and `node_provenance` lists `provider == "ollama"` on all 3 nodes.
8. **Verify Trust, Risk & Governance decision:** confirm `GovernanceDecision` (`HUMAN_APPROVAL` / `PENDING` or policy `REJECT`) matches deterministic rules.
9. **Verify zero disruptive dispatch:** confirm `endpoint_commands` has `0` entries dispatched for the incident and test `POST /api/v1/endpoints/<id>/commands` rejects `"BLOCK_SOURCE"` with `HTTP 403`.
10. **Verify dashboard visibility & recovery:** fetch dashboard summary (`Overview`, `Incidents`, `Investigation`, `AI Analysis`, `Governance`) or verify API responses; cleanly terminate `uvicorn`/`vite`, preserving logs/DB outside Git.

### Recorded-Investigation Fallback Rule
If local CPU load or hardware issues disrupt live `qwen3:4b` inference during the presentation, switch strictly to the preserved recorded evidence database (`demo_langgraph_soc.db`) and screenshot bundle archived outside Git, and **label every shown artifact explicitly as a pre-recorded PC1 capture from 29 November 2026**. Never present a prerecorded database as a live physical endpoint run.
