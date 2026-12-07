# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Product Purpose

**Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense (TGAM-SOC)** is an academic engineering and security operations platform built in `P:\Trust-Governed-Adaptive-Multi-Agent-SOC` (with read-only research documentation in `P:\TGAM-SOC-knowledge`). Its web interface (`SOC/dashboard/`) is an enterprise-style Security Operations Center (SOC) analyst console backed by a FastAPI/SQLite central coordination server (`SOC/backend/`) and distributed endpoint telemetry agents (`windows-telemetry/`, `ubuntu-telemetry/`).

### Core Objectives
1. **Reduce alert fatigue through edge-to-core decoupling**: Perform OS-specific telemetry collection, normalization (`NormalizedEventContract v1.1`), and local rule/feature detection at the endpoint while centralizing correlation, threat context, mathematical assessment, reasoning, and response governance.
2. **Prevent autonomous AI runaway**: Separate LLM-assisted reasoning (`AnalysisAgent`, `VerificationAgent`, `SynthesisAgent`) from deterministic Trust/Risk scoring (`AssessmentEngine`), deterministic policy enforcement (`GovernancePolicyEngine`), and transactional command leasing (`response_bridge.py`).
3. **Ensure evidence-backed, auditable operations**: Require claims to cite persisted `detection_event_id` evidence, preserve immutable `governance_decisions`, record provenance across every pipeline stage, and enforce human-in-the-loop (HITL) review on high-risk or high-severity mitigations.
4. **Separate research from runtime authority**: Keep offline ML research (`ml/auth_anomaly/`, `ml/lanl_benchmark/`, `ml/public_datasets/`) and shadow ML scoring (`ShadowMLWorker`) strictly non-authoritative so unverified models cannot dispatch alerts, governance decisions, or containment commands.

## Users

### Primary Personas (Observed & Supported by Existing Console Workflows)
1. **Tier-1 SOC Triage Analyst**
   - **Situation**: Monitors active telemetry ingestion across Windows and Ubuntu endpoints during live lab runs or shift triage.
   - **Jobs to be done**: Check backend and AI reasoning health (`Header`), monitor KPI counts and severity distribution (`OverviewPage`), filter/sort correlated incidents (`IncidentsPage`), and verify endpoint heartbeat liveness (`EndpointsPage`).
2. **Tier-2 Forensic & Threat Investigator**
   - **Situation**: Investigates correlated incidents to validate attack chains before escalation or containment.
   - **Jobs to be done**: Inspect correlated entities (users, hosts, IPs, processes), MITRE ATT&CK technique mappings, chronological evidence timelines, and raw JSON payloads (`InvestigationPage`), and cross-check fleet-wide technique coverage (`MitrePage`).
3. **SOC Lead / Governance Approver**
   - **Situation**: Reviews incidents gated by `HUMAN_APPROVAL` or `HOLD` before containment commands reach endpoints.
   - **Jobs to be done**: Audit mathematical Trust and Risk factor breakdowns, inspect LangGraph multi-agent claim verification (`AnalysisPage`), approve/customize parameters or reject mitigations with written rationale (`GovernancePage`), inspect command execution audit trails, and verify immutable audit guardrails.
4. **Security Engineer / Lab Administrator**
   - **Situation**: Operates isolated development or `DEMONSTRATION` environments, configures credentials, and recovers channel state.
   - **Jobs to be done**: Configure API base URL, Bearer token, session-only Admin token, and analyst attribution (`SettingsModal`), inspect payload hash collision conflicts (`/api/v1/conflicts`), prune inactive test endpoints, and resolve frozen channel epoch gaps via Admin-token-gated `resolve_gap` (`EndpointsPage`).

## Positioning

Unlike conventional SIEM/SOAR consoles that treat ML/LLM outputs or automated playbooks as opaque black boxes with direct execution authority, TGAM-SOC enforces a **verified, dual-axis Trust-and-Risk governance boundary** between evidence, reasoning, and containment:
- **Deterministic Trust & Risk vs. Probabilistic Reasoning**: Reasoning agents extract, cross-examine, and synthesize claims (`Analysis` -> `Verification` -> `Synthesis`), while `AssessmentEngine` and `GovernancePolicyEngine` remain purely deterministic and configuration-driven.
- **Canonical Identity & Replay Fidelity**: Both Windows (`windows-telemetry/`) and Ubuntu (`ubuntu-telemetry/`) agents share `TGAM-RCC-v1` canonicalization (`canonical.py`), epoch-scoped source identities, `detector_revision` digests, and deterministic payload-collision conflict auditing (`conflict_id`).
- **Explicit Distinction of Lifecycle States**: The product explicitly separates detection, correlation, policy decision (`AUTO_APPROVE`, `HUMAN_APPROVAL`, `HOLD`, `REJECT`), analyst approval state (`PENDING`, `APPROVED`, `REJECTED`, `NOT_REQUIRED`), command dispatch lease (`(agent_id, incident_id, action_type)`), and endpoint heartbeat execution acknowledgment.

## Operating Context

### Multi-Agent & Worker Pipeline Architecture
1. **Distributed Endpoint Agents (Implemented)**
   - **Windows (`windows-telemetry/`)**: Collects Windows Security, System, and Sysmon events; normalizes to `NormalizedEventContract v1.1`; runs deterministic rules + feature builders with `detector_manifest` revisioning; persists events via SQLite `Outbox` and channel checkpoints with witness-verified epoch transitions; polls heartbeats every 15s and executes governed/diagnostic commands (`response/executor.py`, forced simulation outside `PRODUCTION`).
   - **Ubuntu (`ubuntu-telemetry/`)**: Tails `/var/log/auth.log` / `journald` cursor plus `/proc` and `/proc/net/tcp[6]` collectors; enforces v2 epoch-scoped identity, SQLite `Outbox`/`TransitionOutbox`, and safe simulation outside `PRODUCTION`.
2. **Central SOC Ingestion & Six Background Workers (`SOC/backend/app/main.py`)**
   - **Ingestion & Epoch Governance (`epoch_governance.py`)**: Validates Bearer/per-agent auth, enforces `(agent_id, channel)` epoch progression, freezes future-epoch gaps, and audits unequal-hash payload collisions in `/api/v1/conflicts`.
   - **`FusionWorker` (`fusion.py`)**: Correlates eligible detection events by source event time within configured windows, anchors `(agent_id, source_event_id)` incidents, classifies re-processed revisions as `HISTORICAL_RE_EVALUATION`, and extracts entities.
   - **`MitreWorker` (`mitre.py`, `mitre_catalog.json`)**: Maps detections deterministically to MITRE ATT&CK tactics and techniques.
   - **`AssessmentWorker` (`assessment.py`, `assessment_config.json`)**: Computes bounded `[0.0, 1.0]` Trust (`E` from primary-compatible evidence volume and mean confidence, renormalized over available factors) and Risk (`S` normalized severity and `C` distinct primary MITRE technique weight), persisting `input_snapshot`, `trust_explanation`, and `risk_explanation`.
   - **`ReasoningWorker` (`reasoning_worker.py`, `reasoning/langgraph_workflow.py`)**: Runs a bounded 3-node LangGraph `StateGraph` (`AnalysisAgent` -> `VerificationAgent` -> `SynthesisAgent`) backed by `OllamaLLMProvider` (default `qwen3:4b` on `127.0.0.1:11434`) or explicit `MockLLMProvider` fallback, validated by `EvidenceValidator`.
   - **`GovernanceWorker` (`governance.py`, `governance_worker.py`, `governance_config.json`)**: Applies strict policy precedence (`REJECT > HOLD > HUMAN_APPROVAL > AUTO_APPROVE`), rejects ineligible evidence (`check_incident_evidence_eligibility`), persists immutable `governance_decisions`, and for `AUTO_APPROVE` calls `dispatch_governed_response` via `response_bridge.py`.
   - **`ShadowMLWorker` (`ml_shadow.py`)**: Runs passive shadow scoring and drift tracking (`/api/v1/ml/shadow-scores`, `/api/v1/ml/drift-summary`, `/api/v1/ml/feedback`) without dispatch authority.

### Trust Governance Workflow
- **Policy Precedence (`governance.py`)**: `REJECT > HOLD > HUMAN_APPROVAL > AUTO_APPROVE`.
- **Policy Thresholds (`SOC/backend/app/governance_config.json`)**:
  - `global_reject_max_trust_threshold`: `0.2`
  - `global_reject_min_risk_threshold`: `0.9`
  - `auto_approve_min_trust`: `0.35`
  - `auto_approve_max_risk`: `0.4`
  - `auto_approve_min_confidence`: `0.8`
  - `severity_policy`: `LOW`/`MEDIUM` -> `AUTO_APPROVE`; `HIGH`/`CRITICAL` -> `HUMAN_APPROVAL`
  - `verification_policy`: `VERIFIED` -> `AUTO_APPROVE`; `PARTIALLY_VERIFIED` -> `HUMAN_APPROVAL`; `UNVERIFIED`/`INSUFFICIENT_EVIDENCE` -> `HOLD`; `CONTRADICTED` -> `REJECT`
  - `autonomous_action_allowlist`: `ISOLATE_HOST`, `BLOCK_SOURCE`, `DISABLE_ACCOUNT`, `KILL_PROCESS`, `NO_ACTION`, `COLLECT_MORE_EVIDENCE`
- **Immutability & Safety Guards**:
  - `POST /api/v1/incidents/{incident_id}/governance/override` returns `HTTP 501 Not Implemented` (decisions are append-only).
  - Manual containment command dispatch on endpoint command routes is blocked with `HTTP 403`; only read-only diagnostics (`PING`, `GET_HEALTH`, `GET_STATUS`) are permitted directly from `EndpointsPage`.
  - Governed approvals (`POST .../governance/approve`) enforce unique `(agent_id, incident_id, action_type)` leases in `response_bridge.py` and default `simulate=true` in the parameter-customization modal (`GovernancePage.jsx`).

### Threat Monitoring & Incident Response Workflow (Console)
1. **Monitor**: `Header` displays UTC clock, LangGraph/Ollama health (`GET /api/v1/reasoning/health`), and backend connectivity; `App.jsx` polls `/api/v1/incidents` and `/api/v1/reasoning/health` every 12s (pausing when `document.hidden`) and syncs `?tab=` and `?incident=` query parameters.
2. **Triage**: `OverviewPage` summarizes KPIs, severity distribution (`SeverityPieChart`), and recent incidents; `IncidentsPage` filters by text, severity, status, governance decision, and approval status, sorts columns, paginates (`PAGE_SIZE = 15`), and offers a Quick Triage Card.
3. **Investigate**: `InvestigationPage` loads `/evidence`, `/entities`, and `/mitre` in parallel with raw JSON inspection (`JsonModal`); `MitrePage` polls `/api/v1/mitre/matrix` every 15s and drills into incident correlations.
4. **Verify Reasoning**: `AnalysisPage` visualizes the 3-stage pipeline, Trust/Risk gauges, provider/model provenance (`Real Local LLM`, `Mock Fallback`, `Deterministic Mock`), latency, uncertainty factors, searchable Claim Verification Matrix, and synthesized containment recommendations.
- **Governance & Policy Transparency**: `GovernancePage` aggregates `/assessment`, `/decision`, `/history`, `/governance`, `/conflicts`, and read-only `/api/v1/governance/policy` (`api.getGovernancePolicy()`), allowing analysts to view live policy thresholds (or an explicit unavailable notice when unreachable), approve all, customize parameters & simulate, reject with rationale, inspect command audit rows (`PENDING`/`SENT`/`EXECUTED`/`SIMULATED`/`FAILED`/`REJECTED`), verify the `501` override blocker, and audit payload collisions.
- **Polling & Fault Isolation (`App.jsx`, `Header.jsx`, `ErrorBoundary.jsx`)**: Background polling preserves previously loaded valid incidents on transient failure and surfaces explicit `fresh`, `stale`, `disconnected`, and `failed` states with last successful sync timestamps; page-level `ErrorBoundary` instances isolate malformed-payload render faults per view without losing navigation or settings recovery.
- **Endpoint Deletion Confirmation (`EndpointsPage.jsx`)**: Single-endpoint deletion and inactive-endpoint pruning require explicit confirmation in an accessible dialog warning that associated `endpoint_commands` audit records are also removed.
6. **Manage Fleet**: `EndpointsPage` polls `/api/v1/endpoints` every 15s, dispatches `PING` / `GET_HEALTH` / `GET_STATUS`, inspects command execution results, prunes offline endpoints, and opens the Admin-token-gated Epoch Gap Resolution modal.

## Capabilities and Constraints

### Implemented vs. Reserved / Future Capabilities
| Capability | Current Status in Repository | Source Evidence |
|---|---|---|
| Windows endpoint collection, v2 identity, outbox, response executor | Implemented (`1.1.0` rules-only candidate) | `windows-telemetry/`, `PLANS.md` |
| Ubuntu endpoint auth-log/journald/proc/net collection, outbox, executor | Implemented (`Phase B/C/D` verified; Passive DNS deferred) | `ubuntu-telemetry/`, `PLANS.md` |
| Central ingestion, epoch governance, Fusion, MITRE, Assessment, Reasoning (LangGraph + Ollama/Mock), Governance, Response Bridge | Implemented (6 startup workers + FastAPI routes) | `SOC/backend/app/` |
| Analyst console (7 tabs, SettingsModal, JsonModal, API client) | Implemented (`SOC/dashboard/`) | `SOC/dashboard/src/` |
| Shadow ML scoring & drift endpoints | Implemented in backend (`ml_shadow.py`); **not yet surfaced** in `SOC/dashboard/` | `SOC/backend/app/main.py` (`ml_shadow` routes) |
| Offline native auth anomaly & LANL research pipelines | Implemented offline (`ml/`); LANL is strictly `research_only` | `ml/`, `PLANS.md` |
| Ubuntu Server telemetry (`ubuntu-server-telemetry/`) & separate SOC Manager (`SOC/manager/`) | **Reserved paths only** (not implemented) | `AGENTS.md`, `project.config.json` |
| Federated learning, MapReduce processing, adaptive learning, RAG/vector threat memory | **Future / Disabled** (`false` in `project.config.json`; excluded from Semester I) | `project.config.json`, `PLANS.md` |

### Security & Operational Requirements
- **Authentication & Token Isolation**: Operator Bearer token (`tgam_soc_api_token`) and analyst name (`tgam_soc_analyst_name`) are stored in `localStorage` with `DEFAULT_TOKEN = 'dev-token-123'` for local dev only; `adminToken` (`tgam_soc_admin_token`) is isolated to `sessionStorage` (`SOC/dashboard/src/api/client.js`, verified by `test_client_contract.js`). In `DEMONSTRATION` mode, backend startup rejects default dev tokens, requires distinct `SOC_API_TOKEN`, `SOC_ADMIN_API_TOKEN`, and per-agent `SOC_AGENT_API_TOKENS`, and rejects the default `soc_central.db` (`validate_demonstration_security_config` in `SOC/backend/app/main.py`). Per-agent tokens are blocked with HTTP `403` across operator/governance/conflict routes (`verify_operator_or_admin_token`).
- **Network & CORS Hardening**: Backend CORS restricts origins to explicit allowlists (`http://127.0.0.1:5173`, `http://localhost:5173`, or `SOC_CORS_ORIGINS`/`SOC_EXTRA_CORS_ORIGINS`) with no wildcards. Ollama binds strictly to `127.0.0.1:11434`.
- **Untrusted Telemetry Boundary**: Log payloads, command lines, and event fields are strictly untrusted data; LLM nodes receive zero shell, filesystem, or containment tools.
- **Safety & Testing Boundary**: No destructive containment tests on real endpoints; non-production modes enforce `simulate=true`. No fabricated telemetry or simulated backend data may be shown as live data.

### Product Constraints
- **Frontend Stack Lock**: Must preserve React 19, Vite, JavaScript/JSX, Tailwind CSS v3, Lucide React, Recharts, and `SOC/dashboard/src/api/client.js` (no Next.js, RSC, `"use client"`, or unapproved packages).
- **Phase 1–3 Reconciled UI/Backend Contracts & Deferred Boundaries**:
  1. `ResponseSafetyNotice` (`ArchitectureNotices.jsx`) and `GovernancePage.jsx` accurately distinguish policy authorization (`AUTO_APPROVE` / `HUMAN_APPROVAL` / `HOLD` / `REJECT`), command queueing (`PENDING`/`SENT`), and endpoint acknowledgment (`EXECUTED`/`SIMULATED`/`FAILED`/`REJECTED`).
  2. `GovernancePage.jsx` reads live policy metadata from `GET /api/v1/governance/policy` instead of hardcoding thresholds, and `OverviewPage.jsx` / `IncidentsPage.jsx` / `GovernancePage.jsx` recognize `governance_decision === 'AUTO_APPROVE'` even when backend `approval_status` is `'NOT_REQUIRED'`.
  3. `SettingsModal.jsx` `Test Link` uses non-persisting candidate overrides (`api.testConnection({ baseUrl, tokenOverride })`) so closing without saving never mutates stored configuration.
  4. **Deferred Schema/Contract Limitations (Under Strict Feature Freeze)**:
     - **Audit retention on endpoint deletion**: `endpoint_commands` enforces `FOREIGN KEY(agent_id) REFERENCES endpoints(agent_id)`, so `DELETE /api/v1/endpoints/{agent_id}` deletes dependent command history inside an atomic transaction until a schema migration adds soft-delete or nullable FK retention.
     - **Atomic server-side inactive pruning**: `DELETE /api/v1/endpoints/{agent_id}` lacks a server-side `?inactive_only=true` precondition; the UI mitigates races by re-fetching live `/api/v1/endpoints` state prior to sequential inactive deletions.
  5. **Open Coverage Boundaries**: `EndpointsPage.jsx` still falls back to recent incident evidence (read-only `UNREGISTERED` view, capped at 15 incidents) when `/api/v1/endpoints` is empty, and `ShadowMLWorker` (`/api/v1/ml/*`) remains backend-only under Feature Freeze.

## Brand Commitments

- **Product Identity**: `TGAM-SOC` — *Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense* (`Console v1.0`).
- **Footer Integrity Pledge (`App.jsx`)**: `Append-Only Governance • Zero Fabricated Data • Live API Synchronized`.
- **Operational Tone**: Authoritative, restrained, evidence-first, and explicitly transparent about mock vs. local-LLM provenance and simulation vs. production safety boundaries.

## Evidence on Hand

- **Dashboard Contract, Lint & Build**: `SOC/dashboard/test_client_contract.js` (`11/11` checks passed, including `sessionStorage` admin-token isolation, bulk deletion safeguards, and non-persistent `Test Link` overrides), `oxlint` (`0 warnings, 0 errors`), and `vite build` (`30.50 kB` entry JS chunk).
- **Combined Python Regression Verification (`1,075 passed, 0 failed, 0 skipped`)**:
  - `SOC/backend/tests/`: `370 passed` (isolated `SOC_DB_PATH`).
  - `windows-telemetry/tests/`: `551 passed` (verified in normal Windows PowerShell `169.87s`; `4 passed` in `test_xgboost_detector.py`).
  - `ubuntu-telemetry/tests/`: `88 passed`.
  - `ml/tests/`: `66 passed`.
  - **Known Dependency Mismatch**: Installed `xgboost` `3.4.1` vs pinned `xgboost==3.1.3` in `ml/requirements.txt` (documented without altering pinned manifests or shared environment).
- **Live Isolated Chrome Verification**: Verified all 7 console views, non-persistent `SettingsModal` `Test Link`, 16.5s polling stability, keyboard row navigation, responsive viewports (`1920x1080`, `1440x900`, `768x1024`, `390x844`), `24/24` HTTP 200 requests, and `0` console errors against isolated `127.0.0.1:8000`.
- **Contracts & Architecture Docs**: `docs/contracts/normalized_event_contract_v1.md`, `docs/contracts/normalized_event_contract_v1.schema.json`, `docs/PROJECT_IMPLEMENTATION_AUDIT_REPORT.md`, `docs/SEMESTER_I_EVIDENCE_COLLECTION_CHECKLIST.md`, `docs/FOUR_PC_DEMONSTRATION_RUNBOOK.md`.
- **Absences Not to Fabricate**: No live multi-PC physical lab telemetry benchmarks (PC2–PC4), no automated OS-level real-endpoint containment dispatch tests in browser runs, and no active dashboard views for `ShadowMLWorker` (`/api/v1/ml/*`).

## Product Principles

1. **Deterministic Authority Over AI**: Models assist investigation and propose strategies; deterministic assessment, evidence validation, and policy engines hold sole decision authority.
2. **Zero Fabricated Telemetry**: Never display placeholder incidents, synthetic metrics, or unverified mock outputs without explicit provenance labeling (`Deterministic Mock` / `Mock Fallback` / `Real Local LLM`).
3. **Lifecycle & Safety Clarity**: Always distinguish policy decision, human approval, queued command, endpoint execution, and simulation mode.
4. **Operate-Mode Clarity Under Pressure**: Prioritize scanability, stable layouts during polling, keyboard accessibility, and unambiguous severity/status semantics over decorative flair.
5. **Single-Source Contract Fidelity**: Keep UI controls, policy copy, and status badges strictly synchronized with actual backend API behavior and `governance_config.json`.

## Accessibility & Inclusion

- **Standard**: WCAG 2.1 AA contrast, full keyboard operability across tables, tabs, filters, expandable claims, and modals (`Escape` dismissal, focus visibility, focus trapping in dialogs), and `prefers-reduced-motion` compliance.
- **Color Independence**: Severity, approval state, OS identity, and Trust/Risk thresholds must pair color with explicit text labels and icons rather than relying on color alone.
- **Numeric Stability**: Use tabular figures (`tabular-nums`) and fixed/reserved dimensions for live UTC clocks, KPI cards, percentages, and polling tables to prevent layout shift during 12s–15s refresh cycles.
