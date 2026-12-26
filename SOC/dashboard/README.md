# TGAM-SOC Analyst Console Dashboard

Modern, high-density React & Vite dashboard for the **Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense** (`TGAM-SOC`).

---

## Architecture & Integration Overview

The SOC dashboard interfaces directly with the central FastAPI backend (`SOC/backend`) via authenticated REST APIs (`Authorization: Bearer <token>`).

### Implemented Pages

1. **SOC Overview (`overview`):**
   - KPI metrics: Total Correlated Incidents, Critical Alerts, Open/Active Cases, and AI Reasoning completion ratios.
   - Severity Distribution donut chart (powered by Recharts).
   - Real-time incident stream with chronological ordering, severity badges, and quick-inspection navigation.

2. **Incidents (`incidents`):**
   - Interactive, searchable, and filterable table with column sorting.
   - Filter by max severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and status (`OPEN`, `TRIAGED`, `DECIDED`).
   - Incident triage drawer providing case summary and routing to deep forensic views.

3. **Investigation (`investigation`):**
   - Correlated Entities breakdown (`IP`, `HOST`, `USER`, `PROCESS`).
   - MITRE ATT&CK mapping cards displaying technique IDs, tactics, mapping rules, and versioning.
   - Multi-agent reasoning synthesis, claims verification, and durable evidence timeline with JSON inspection.

4. **ML Intelligence (`ml-intelligence`):**
   - Shadow ML model registry status, drift monitoring, hybrid detection summary, and adaptive detector reliability.

5. **Trust & Governance (`governance`):**
   - Trust Score (0.0–1.0) and Risk Score (0.0–1.0) visual gauges with mathematical rationale explanations.
   - Authoritative Governance Decision badge (`AUTO_APPROVE`, `HUMAN_APPROVAL`, `HOLD`, `REJECT`) with bound action targets, approval/rejection/rollback controls, and Provenance History audit trail.
   - Live architectural guardrail verification test demonstrating that manual write overrides are rejected by the backend (`HTTP 501 Not Implemented`).

6. **MITRE ATT&CK Matrix (`mitre`):**
   - Fleet-wide MITRE ATT&CK Matrix heatmap displaying Tactics and Techniques coverage across incidents.

7. **Endpoints (`endpoints`):**
   - Endpoint telemetry inventory for Windows and Ubuntu Desktop nodes (`ubuntu-server-telemetry` is deferred to Future Scope).
   - Operating system identification, channel health, first/last seen timestamps, and governed command/rollback lifecycle audit logs.

8. **System Health (`system-health`):**
   - Backend storage mode (SQLite / PostgreSQL + pgvector), worker health, reasoning provider status, and Threat Intelligence feed status.

---

## API Mapping Reference

| Dashboard View | Backend API Endpoint | HTTP Method | Auth Required |
|---|---|---|---|
| Health / Ping | `/api/v1/incidents` | `GET` | Operator/Admin Token |
| Incidents List | `/api/v1/incidents` | `GET` | Operator/Admin Token |
| Incident Details | `/api/v1/incidents/{incident_id}` | `GET` | Operator/Admin Token |
| Evidence Timeline | `/api/v1/incidents/{incident_id}/evidence` | `GET` | Operator/Admin Token |
| Correlated Entities | `/api/v1/incidents/{incident_id}/entities` | `GET` | Operator/Admin Token |
| MITRE Context | `/api/v1/incidents/{incident_id}/mitre` | `GET` | Operator/Admin Token |
| Trust/Risk Assessment | `/api/v1/incidents/{incident_id}/assessment` | `GET` | Operator/Admin Token |
| AI Reasoning Analysis | `/api/v1/incidents/{incident_id}/analysis` | `GET` | Operator/Admin Token |
| Governance Status & Decision | `/api/v1/incidents/{incident_id}/governance` | `GET` | Operator/Admin Token |
| Governance Policy Metadata | `/api/v1/governance/policy` | `GET` | Operator/Admin Token |
| Provenance History | `/api/v1/incidents/{incident_id}/history` | `GET` | Operator/Admin Token |
| Reasoning Engine Health | `/api/v1/reasoning/health` | `GET` | Operator/Admin Token |
| Governed Mitigation Approve | `/api/v1/incidents/{incident_id}/governance/approve` | `POST` | Operator/Admin Token |
| Governed Mitigation Reject | `/api/v1/incidents/{incident_id}/governance/reject` | `POST` | Operator/Admin Token |
| Governed Command Rollback | `/api/v1/endpoints/{agent_id}/commands/{command_id}/rollback` | `POST` | Operator/Admin Token |
| ML Registry & Drift | `/api/v1/ml/registry`, `/api/v1/ml/drift` | `GET` | Operator/Admin Token |
| Override Blocker Test | `/api/v1/incidents/{incident_id}/governance/override` | `POST` | Operator/Admin Token (Returns 501) |
| Endpoints Inventory | `/api/v1/endpoints` | `GET` | Operator/Admin Token |
| Endpoint Deregistration | `/api/v1/endpoints/{agent_id}` | `DELETE` | Operator/Admin Token |
| Endpoint Remote Commands | `/api/v1/endpoints/{agent_id}/commands` | `GET`, `POST` | Operator/Admin Token (`403` for manual containment) |
| Epoch Gap Resolution | `/api/v1/agents/{agent_id}/channels/{channel}/resolve_gap` | `POST` | Admin Token |
| MITRE Fleet Heatmap | `/api/v1/mitre/matrix` | `GET` | Operator/Admin Token |

---

## Safety and Governance Guardrails

1. **Read-Only / Append-Only Governance:** Governance decisions are immutable. The dashboard does not alter or erase decision history. Attempting manual overrides triggers an explicit 501 check confirming architecture compliance.
2. **Response Safety:** Policy authorization (`AUTO_APPROVE` / `HUMAN_APPROVAL` / `HOLD` / `REJECT`) is cleanly distinguished from analyst approval, command queueing, endpoint execution, and simulation states. Manual containment via `/api/v1/endpoints/{agent_id}/commands` returns `HTTP 403`, and non-`PRODUCTION` environments enforce `simulate=true` without OS mutation.
3. **No Fabricated Telemetry:** When database records are absent or pending (e.g. analysis has not completed yet), the UI renders informative pending/empty states rather than inventing dummy events or scores.

---

## Development & Build Commands

```bash
# Navigate to dashboard directory
cd SOC/dashboard

# Install dependencies
npm install

# Run client & helper contract tests
npm test

# Start local development server
npm run dev

# Run linting check
npm run lint

# Compile production bundle
npm run build

# Preview production bundle
npm run preview
```
