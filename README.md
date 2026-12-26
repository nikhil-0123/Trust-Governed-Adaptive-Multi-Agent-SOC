# Trust-Governed Adaptive Multi-Agent SOC for IT Cyber Defense (TGAM-SOC)

An advanced, evidence-driven Security Operations Center (SOC) framework implementing a **Hybrid Decentralized Multi-Agent Architecture with Centralized Coordination and Human-in-the-Loop Governance**.

---

## 📌 Project Overview

Traditional Security Information and Event Management (SIEM) and Security Orchestration, Automation, and Response (SOAR) platforms suffer from severe alert fatigue, high false-positive rates, and unconstrained autonomous responses that risk business disruption.

**TGAM-SOC** addresses these challenges by decoupling detection from central coordination:
1. **Edge-Level Detection**: Windows and Ubuntu endpoints perform local event normalization and high-confidence threat detection with a zero-telemetry-loss transactional outbox.
2. **Central Multi-Agent Coordination**: Central SOC correlates distributed events into unified incidents, enriches them with authoritative MITRE ATT&CK context, and calculates dual-axis Trust and Risk scores.
3. **Trust-Governed Remediation**: High-risk mitigations require explicit Human-in-the-Loop analyst authorization, while low-risk, high-trust actions can be safely auto-governed, closing the loop with automated endpoint firewall and process remediation.

---

## 🏗️ System Architecture & Operational Flow

```text
IT Endpoints (Windows / Ubuntu)
        │
        ▼
Local Telemetry Collection (EventLog / auth.log)
        │
        ▼
Schema Normalization (NormalizedEventContract v1.1)
        │
        ▼
Local Threat Detection (MITRE-aligned Rules)
        │
        ▼
Durable SQLite Outbox (At-least-once Delivery)
        │
        ▼
Central Ingestion API (FastAPI REST / Bearer Auth)
        │
        ▼
Evidence Fusion Engine (Graph / Entity Correlation)
        │
        ▼
MITRE ATT&CK Threat Context (Tactics & Techniques)
        │
        ▼
Dual-Axis Assessment (Mathematical Trust & Risk)
        │
        ▼
Multi-Agent Reasoning (Claim Extraction & Synthesis)
        │
        ▼
Trust-Governed Decision Engine (AUTO_APPROVE / HOLD)
        │
        ▼
Human-in-the-Loop Approval (Analyst Dashboard)
        │
        ▼
Closed-Loop Endpoint Mitigation (Firewall / Kill)
        │
        ▼
Real-Time Fleet Heatmap & Audit Verification
```

---

## 🧩 Project Modules

| Directory | Subsystem | Description |
| :--- | :--- | :--- |
| **`SOC/backend/`** | Central SOC Server | FastAPI application hosting ingestion APIs, SQLite (default) or optional PostgreSQL + pgvector persistence, Threat Intel (TAXII 2.1), Threat Memory, and autonomous workers (`FusionWorker`, `MitreWorker`, `AssessmentWorker`, `ReasoningWorker`, `GovernanceWorker`, `MLShadowWorker`). |
| **`SOC/dashboard/`** | Analyst Console | React 19 analyst console featuring Overview, Incidents, Investigation, ML Intelligence, Trust & Governance, MITRE ATT&CK Matrix, Endpoints, and System Health. |
| **`windows-telemetry/`** | Windows Endpoint Agent | Windows telemetry collector (Security, System, Sysmon 1/3/10/22), 22 local rules + shadow Isolation Forest/XGBoost (`WindowsLocalMLEngine`), durable SQLite outbox, heartbeat worker, and governed `netsh`/`taskkill` response + rollback executor. |
| **`ubuntu-telemetry/`** | Linux Endpoint Agent | Linux telemetry agent collecting `/var/log/auth.log`, `/proc`, and `/proc/net/tcp`, 12 local rules + shadow Isolation Forest/XGBoost (`UbuntuLocalMLEngine`), persistent exponential-backoff outbox, and governed `iptables`/process response + rollback executor. |
| **`ubuntu-server-telemetry/`** | Server Endpoint Agent | Deferred to Future Scope (not part of active desktop/central runtime). |
| **`ml/`** | Offline ML & Public Adapters | Offline dataset pipelines (`ml/auth_anomaly/`, `ml/lanl_benchmark/`, `ml/native_ml/`, `ml/public_datasets/`). Trained artifacts and datasets are stored externally outside Git. |
| **`scripts/`** | Operational Tools | Standalone administration and evaluation scripts, including `reset_soc_data.py` and baseline/dataset runners. |

---

## 🚀 Quickstart Guide

### Prerequisites
- Python 3.10+
- Node.js 18+ & npm
- Supported OS: Windows 10/11, Ubuntu 20.04/22.04 LTS

---

### 1. Central SOC Backend Setup
Copy `.env.example` to `.env` and configure distinct tokens (`SOC_API_TOKEN`, `SOC_ADMIN_API_TOKEN`, `SOC_AGENT_API_TOKENS`) and an isolated `SOC_DB_PATH` when running in `EXECUTION_MODE=DEMONSTRATION` (real containment remains disabled via `SOC_REAL_CONTAINMENT_ENABLED=false`).

```bash
cd SOC/backend

# Install dependencies
pip install -r requirements.txt

# Start backend server (listening on port 8000)
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
- API Documentation (Swagger UI): `http://127.0.0.1:8000/docs`
- Optional PostgreSQL + pgvector stack: `docker compose --profile postgres up --build`

---

### 2. SOC Analyst Dashboard Setup
```bash
cd SOC/dashboard

# Install packages
npm install

# Start Vite dev server
npm run dev -- --host 0.0.0.0
```
- Dashboard Console: `http://localhost:5173`

---

### 3. Running Telemetry Endpoints

#### Windows Telemetry Agent:
```powershell
cd windows-telemetry
powershell -ExecutionPolicy Bypass -File .\agent.ps1 run
```

#### Ubuntu Telemetry Agent:
```bash
cd ubuntu-telemetry
python3 main.py
```

---

### 4. Database Reset (Clean Baseline)
To reset the central SQLite database and clear all test events and telemetry devices back to a clean zero-incident baseline:
```bash
python scripts/reset_soc_data.py
```

---

## 🛡️ Key Capabilities

- **Normalized Event Contract**: Strict JSON Schema enforcement guaranteeing cross-platform telemetry interoperability.
- **MITRE ATT&CK Matrix Alignment**: Real-time fleet-wide tactic and technique heatmap visualization (`T1110`, `T1059.001`, `T1105`, `T1082`).
- **Mathematical Trust & Risk Bounding**: Bounded dual-axis scoring `[0.0, 1.0]` preventing autonomous runaway.
- **Zero-Hallucination Guardrails**: Multi-agent reasoning protected by deterministic evidence validation.
- **Audit-Trail Enforcement**: SQLite trigger-protected append-only governance decisions.
- **Closed-Loop Mitigation**: Inbound firewall blocking and malicious process termination with built-in non-destructive simulation modes.

---

## 📄 License & Attribution

Developed as an academic engineering research project for Advanced Cyber Defense and Multi-Agent Systems. For project synopses, research papers, and architectural presentations, refer to the project documentation repository.
