# TGAM-SOC Central Backend

## Step 6 Architecture (Central SOC Ingestion)

This backend implements the first entry point for the Central SOC: receiving `DetectionEvent`s from endpoints.

### Components
- **Ingestion API**: A FastAPI application listening at `/api/v1/detection-events`.
- **Authentication**: A simple static Bearer token configured via `SOC_API_TOKEN`.
- **Validation**: Incoming JSON is rigorously validated against the `DetectionEvent` Pydantic model (which enforces confidence bounds, required fields, etc.).
- **Persistence & Deduplication**: SQLite is used for minimal development persistence. It checks for the existence of `detection_event_id`. If the ID exists, it returns a 201 Created with `duplicate: true`. If new, it persists the event and returns `duplicate: false`.

### Central Delivery Acknowledgement
**Central delivery acknowledgement is independent of the Windows EventRecordID collection checkpoint.** 
The endpoint uses a durable local outbox with at-least-once delivery semantics. It expects a definitive HTTP 200/201 ACK from this backend before marking an event as delivered.

### Configuration
Configure using environment variables (see `SOC/backend/.env.example` for the full template):
- `EXECUTION_MODE`: `DEMONSTRATION` (recommended for isolated live demos), `SIMULATION`, `TEST`, or `PRODUCTION`.
- `SOC_REAL_CONTAINMENT_ENABLED`: `false` by default (never enable during development).
- `SOC_API_TOKEN`, `SOC_ADMIN_API_TOKEN`, `SOC_AGENT_API_TOKENS`: Distinct Bearer credentials (default dev tokens like `dev-token-123` are rejected in `DEMONSTRATION` mode).
- `SOC_DB_PATH`: SQLite database path (must be isolated and non-default in `DEMONSTRATION` mode).
- `TGAM_USE_POSTGRES_PRIMARY` & `TGAM_DATABASE_URL`: Optional PostgreSQL + pgvector primary backend.
- `TGAM_REASONING_PROVIDER` (`mock` or `ollama`), `OLLAMA_BASE_URL`, `OLLAMA_MODEL` (`qwen3:4b`): Multi-agent LangGraph reasoning and deterministic semantic verification.
- `SOC_ML_MODE` (`shadow`) & `SOC_ML_REGISTRY_DIR`: Shadow ML scoring and registry governance.
- `TAXII_COLLECTION_URL` & `TAXII_API_TOKEN`: Optional Threat Intelligence TAXII 2.1 feed.

### How to Run Local Integration Test
1. Configure `SOC/backend/.env` from `SOC/backend/.env.example` with non-default tokens and an isolated `SOC_DB_PATH`.
2. Start the central SOC backend:
   ```bash
   cd SOC/backend
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
3. In another terminal, configure `windows-telemetry/.env` (or `ubuntu-telemetry/.env`) with matching credentials and run `python main.py`.
4. Observe the outbox and backend logs indicating authenticated delivery, fusion, MITRE enrichment, assessment, reasoning, and governance.

## Complete Central SOC Pipeline (Beyond Step 7)
In addition to Step 6 ingestion and Step 7 fusion, the backend executes:
- **MITRE Enrichment (`MitreWorker`)**: Maps detections to MITRE ATT&CK tactics/techniques.
- **Threat Intelligence & Threat Memory**: IOC matching (with optional TAXII 2.1 refresh) and semantic/vector incident memory retrieval (with pgvector support on PostgreSQL).
- **Dual-Axis Assessment (`AssessmentWorker`)**: Computes bounded `Trust = f(E, V, R, H)` and `Risk = f(S, A, I, C)` with adaptive detector reliability and post-verification reassessment.
- **Multi-Agent Reasoning (`ReasoningWorker`)**: LangGraph 3-node workflow (Analysis, Verification, Synthesis) with deterministic evidence verification and prompt-injection/data-poisoning guards.
- **Governance & Response Bridge (`GovernanceWorker`)**: Append-only `governance_decisions` (`AUTO_APPROVE`, `HUMAN_APPROVAL`, `HOLD`, `REJECT`), authoritative target binding, unique action leases, endpoint command delivery, verification, and rollback (`w4_rollback_v1`).

## Step 7 Architecture (Evidence Fusion Engine)

Step 7 implements deterministic Evidence Fusion. It groups related `DetectionEvent`s into unified `Incident` structures asynchronously.

### Architecture & Components
- **FusionWorker**: A background daemon thread that polls for new, un-fused events in the `events` table (tracked via `fusion_event_state`).
- **EvidenceFusionEngine**: Applies deterministic correlation rules to link events to incidents.
- **Database Tables**:
  - `fusion_event_state`: Tracks processing status (`PENDING`, `PROCESSING`, `PROCESSED`, `FAILED`) and attempts.
  - `incidents`: Contains unified incident lifecycle metadata (`max_severity`, `first_seen`, `last_seen`, `status`).
  - `incident_evidence`: Preserves provenance by linking `incident_id` to the original `detection_event_id`.
  - `incident_entities`: Stores extracted entities (`hostname`, `source_ip`, `username`, `agent_id`) for candidate lookup.

### Correlation Rules
Events are correlated deterministically:
1. **Entity**: Exact match on `hostname`. If `source_ip` is present in the new event, it must also match an existing `source_ip` for that incident. (Fallback to `hostname`-only if `source_ip` is missing, which is a weaker correlation).
2. **Temporal**: The new event's `timestamp` must be within `FUSION_TIME_WINDOW_SECONDS` of the incident's `last_seen`.
3. **Selection**: If multiple incidents match, the engine selects the one with the most recent `last_seen`.

If a match is found, evidence is **attached** and the incident's severity is escalated (LOW < MEDIUM < HIGH < CRITICAL). If no match is found, a **new incident** is created.

### Configuration
- `FUSION_TIME_WINDOW_SECONDS` (Default: 3600): The maximum time gap between related events.
- `FUSION_POLL_INTERVAL_SECONDS` (Default: 5): Worker polling interval.

*Note: These are configurable development parameters requiring future evaluation. They are not experimentally validated.*
