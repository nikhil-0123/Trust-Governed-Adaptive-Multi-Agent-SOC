# TGAM-SOC development plan

## Active Semester I delivery decision, 29 November 2026

This assignment takes precedence over the dated research sequence below. Codex owns the bounded Windows corrections and freeze verification. The project owner approves the release and commits. Antigravity starts the Ubuntu assignment after Windows functional acceptance, in its own writer scope. Copilot assists the assigned writer. The restricted test evidence and source manifests are under `scratch/semester1_windows_20261129/`.

| Audited functional scope | Fixed weight | Completion |
|---|---:|---:|
| Windows sensing/delivery | 13 | 90.0% |
| Ubuntu sensing/delivery | 11 | 79.5% |
| Central evidence services | 15 | 87.5% |
| Multi-agent reasoning | 12 | 62.5% |
| Trust, governance and response | 17 | 62.5% |
| Learned detection and adaptation | 17 | 25.0% |
| Analyst dashboard | 7 | 75.0% |
| Deployment and integration | 8 | 50.0% |

The 28 November audited central estimates were whole-project implementation 62.5%, Semester I deliverables 71.9%, integrated physical demonstration readiness 43.8%, empirical validation 43.8% and production readiness 31.3% (narrower core platform 70.1%). After **Ubuntu Phase B/C/D**, the **original 11-category Ubuntu rubric** scores **79.5%** (`875 / 1100`: Passive DNS = `0%` unimplemented; `auth.log`, `journald` cursor resume, `/proc` process telemetry, `/proc/net/tcp[6]` socket telemetry, and heartbeat/health/response safety = `75%` pending physical PC3 soak; v2 identity, local detection rules, crash-safe checkpointing/transitions, durable outbox/ACKs, and SOC E2E fusion = `100%`), bringing original-rubric whole-project completion to **65.2%**. Under the **declared revised Semester 1 functional scope** (Passive DNS deferred per the conditional rule below), Ubuntu scores **87.5%** across the 10 active Semester 1 capabilities (`875 / 1000`, or **86.4%** / `950 / 1100` when accounting for version-controlled test packaging at `75%`, weighted whole-project **66.0%**). Physical PC2/PC3/PC4 hardware installation, Security privileges on PC2, live systemd `journald` auth traffic on PC3, and loaded multi-PC throughput remain separate physical lab gates.

| Deadline | Acceptance gate |
|---|---|
| 29 November | Development-host Windows rules-only candidate. Disjoint state, local demo enforcement, truthful terminal acknowledgments and historical primary-score invariance. Verify genuine available channels, permission limits and archived replay separately. Run full Windows, backend and ML suites on a source-only candidate with isolated state, record JUnit, warnings, skip reasons, fingerprint and exit codes. |
| 2 December | Ubuntu employee implementation begins immediately after Windows acceptance. First pass the real builder-to-verified-incident gate, then reassess the 80% target using the audited eleven-capability denominator. |
| 3 December | Single-machine integrated SOC candidate and actual browser walkthrough (mock reasoning explicitly labelled, traceable decisions/history); attempt basic LangGraph + local Ollama integration **only after Windows and Ubuntu functional priorities are satisfied**. |
| 4 December | PC1 central server, PC2 Windows employee, PC3 Ubuntu employee, PC4 authorized Kali. Verify distinct credentials, clocks, actual logs, host identity, network reachability and safe outcomes on the physical laptops. Only the development laptop is currently available. |
| 6 December | Target stable LangGraph `StateGraph` + local Ollama (`qwen3:4b`, subject to resource/structured-output testing) implementation and acceptance. |
| 7 December | Freeze the Semester I external presentation candidate. |
| 9 December | Present provenance-tagged evidence, actual local-LLM execution vs explicitly labelled deterministic fallback, limitations, frozen source and truthful physical acceptance status. |

**Windows gate and release boundary.** The PC2 procedure is in `windows-telemetry/README.md`. Use the new DEMONSTRATION mode for genuine collection with locally simulated containment. Existing production data stays in place. Reject incompatible effective paths. Validate critical historical revisions as retained evidence with the original primary severity/score. The demo uses a new isolated central database. Remediation of previously contaminated historical databases and authorization/lease coverage of every manual route remain central work. A source-only export can verify an uncommitted candidate. Final Git release acceptance still needs a clean worktree at the subsequently authorized commit.

**Verification decision.** An isolated loopback replay identified an HTTP 201 duplicate flag lost by the Windows client and delivery classifier. Preserve the matching acknowledgment and test the initial and duplicate cases separately. See the candidate manifest, final JUnit files and runtime receipt under the evidence directory above. Security and Sysmon access on the development account is permission-dependent. Archived genuine detections must carry their original observation time and a separate replay incident ID.

**Ubuntu assignment & Phase B/C/D candidate.** Use durable Linux source-generation provenance, verified at the producing endpoint. Phase B/C/D completed `TGAM-RCC-v1` v2 epoch-scoped source and `detector_revision` detection identities, safe-int string rotation inodes in witness payloads, sequential `auth.log` rotation transitions, fail-closed `journald` `--after-cursor` resume (`DISCONTINUITY_CURSOR_UNAVAILABLE`), SQLite `Outbox`/`TransitionOutbox` backpressure + conflict auditing, matching HTTP 200/201 ACK verification, `ProcessMonitorCollector` + `NetworkMonitorCollector` (explicit `unavailable_permission_denied` fd degradation and snapshot deduplication) wired into `UbuntuDetectionPipeline`, execution-mode state isolation + forced simulation off `PRODUCTION`, central `/api/v1/commands/dispatch` HTTP 403 manual safety block, un-ignored `ubuntu-telemetry/tests/` (`88 passed` cleanly on host & clean source export, `335 passed` on SOC backend), and non-destructive WSL2 `Ubuntu-24.04` verification (`agent.sh` start/status/restart/stop in `DEMONSTRATION` mode, `/proc`, `/proc/net/tcp`, read-only `/var/log/auth.log`, loopback stub delivery, `81` stdlib `unittest` passes). **WSL2 runtime verification does not substitute for physical PC3 hardware verification.** With both Windows (`90.0%`) and Ubuntu (`79.5%` original rubric with Passive DNS at `0%`; `87.5%` across the 10 active Semester I capabilities / `86.4%` including test packaging) functional candidates verified, the **3 December** prerequisite gate for **Basic LangGraph + local Ollama** (`qwen3:4b`) integration is authorized to begin. Passive DNS and physical PC3 launch await PC3 hardware access.

**Native collection gate.** The 17-path baseline includes six modified native source modules, two new CLI modules, five lab guides, the native test module, two modified documentation files and the untracked LANL closure summary. The LANL spec is already tracked and unchanged. Native preflight covers v2 independent attribution, host scope, quarantine preserving causal history and pilot-versus-training readiness. Raw capture publication formerly placed its checkpoint ahead of the session receipt and used shared temporary filenames without a writer lock. The revised collector serializes writers, verifies the capture digest and completes a recoverable publication before committing progress. Before physical capture verify interruption/restart under PC2 filesystem permissions, current clear-witness provenance and a fresh versioned output per session. Keep the offline collector out of the rules-only demo.

**Basic LangGraph and local LLM gate (owner-directed Semester I scope addition, pre-9 December 2026).** Mandatory basic LangGraph + local Ollama multi-agent reasoning milestone before the 9 December external presentation. **Sequencing constraint: preserve existing Windows and Ubuntu functional priorities first; do NOT begin LangGraph or local-LLM implementation until the Windows and Ubuntu functional priorities are satisfied.**

- **Schedule & scope boundaries:** Attempt basic integration by **3 December**, target stable implementation and acceptance by **6 December**, and freeze the presentation candidate by **7 December** ahead of the **9 December** external presentation. **Excluded from Semester I:** Do not implement RAG, vector databases, adaptive threat memory, or autonomous learning during this milestone.
- **Implementation requirements:**
  1. Reuse existing `AnalysisAgent` ([reasoning_agents.py](SOC/backend/app/reasoning_agents.py)), `VerificationAgent` ([verification.py](SOC/backend/app/reasoning/verification.py)), `SynthesisAgent` ([synthesis.py](SOC/backend/app/reasoning/synthesis.py)), `EvidenceValidator` ([evidence_validator.py](SOC/backend/app/evidence_validator.py)), [reasoning_models.py](SOC/backend/app/reasoning_models.py), and `ReasoningWorker` ([reasoning_worker.py](SOC/backend/app/reasoning_worker.py)).
  2. Implement a LangGraph `StateGraph` with typed incident state and three separate role-specific agent nodes (analysis, verification, synthesis).
  3. Implement a genuine local Ollama `LLMProvider` alongside existing `MockLLMProvider` ([reasoning_provider.py](SOC/backend/app/reasoning_provider.py)), without requiring any cloud API.
  4. Begin model selection with `qwen3:4b`, subject to actual PC1 resource (CPU/RAM) and structured-output compatibility testing.
  5. Preserve existing incident database schemas, FastAPI/API contracts, and governance semantics wherever possible.
  6. Require Pydantic-validated structured outputs and incident-scoped evidence references across all graph nodes.
  7. Treat all telemetry content (logs, command lines, event fields) strictly as untrusted data; embedded instructions must never control agent behavior or graph transitions.
  8. Reject fabricated evidence references and unsupported claims via `EvidenceValidator` and verification checks.
  9. Enforce bounded retries, context sizes, inference timeouts, and graph execution/recursion limits.
  10. Keep trust scoring (`AssessmentEngine`), risk computation, and response authorization (`GovernanceEngine` / `response_bridge.py`) strictly deterministic.
  11. Provide the LLM zero shell execution tools, zero unrestricted filesystem access, and zero endpoint containment tools.
  12. Preserve an explicitly identified deterministic fallback (`MockLLMProvider`); never silently represent mock-provider results as genuine LLM reasoning.
  13. Persist provenance metadata: provider name, model identity, graph version, execution duration, and validation outcome.
  14. Bind Ollama strictly to local PC1 (`127.0.0.1`/localhost); never expose the inference API to employee endpoints (PC2/PC3/PC4).
  15. Verify Python dependency compatibility cleanly (e.g., `langgraph` vs existing `fastapi`/`pydantic`/`httpx` in `SOC/backend/requirements.txt`) before modifying the backend environment.
- **Acceptance criteria:**
  - Genuine SOC incident enters the LangGraph `StateGraph` workflow and executes all three agent nodes through the actual graph.
  - Local Ollama LLM generates Pydantic-valid structured findings without cloud APIs.
  - Unsupported claims / fabricated evidence references are rejected, invalid model responses fail safely, and provider unavailability falls back or queues without disrupting telemetry ingestion.
  - Existing deterministic governance engine receives validated findings and the React dashboard displays the resulting investigation with accurate provider/model provenance.
  - PC1 CPU, memory, and per-node/end-to-end inference latency are measured and all existing regression suites (`windows-telemetry/tests`, `SOC/backend/tests`, `ml/tests`) remain passing.

**Semester II.** Native positive data qualification, native XGBoost/Isolation Forest, F1-F4 serving parity, artifacts, shadow and governed hybrid inference, broader independent multi-provider evaluation, validated threat memory (RAG/vector/adaptive learning), drift and promotion gates, mTLS and empirical load/effectiveness evaluation remain separate Semester II research or hardening milestones. The LANL holdout remains closed.

## Historical decision record, 28 November 2026

The dates and phase states below describe the earlier Windows-first research sequence. The November 29 table governs current delivery, including the immediate Ubuntu handoff.


**Phase 3C-LANL (`phase3c_test_81970c7366b2e8cee6fd0151`) is completed and permanently closed at committed baseline `1f8d6fd17de12057ba08ada642cfa70eddfd62be` (`908 passed, 1 skipped, 0 failed, 909 collected`). Current active phase: Phase 3B-L.2A — Physical Four-PC Lab Preparation, gating Phase 3B-L.2B (live collection) upon explicit owner authorization.**

**Architecture correction (2026-11-28):** The lab topology is revised from a VirtualBox-hosted VM design to a **physical four-PC configuration**. VirtualBox is no longer a prerequisite for Phase 3B-L. The November 28 sequence deferred Ubuntu until after Phase 5. The November 29 delivery decision supersedes that ordering.

**Windows-first development roadmap (approved 2026-11-28):**

| Phase | Scope | Status |
|---|---|---|
| Phase 1 | Windows telemetry reliability and storage | Complete |
| Phase 2 | Advanced Windows telemetry (freeze `1.1.0` at `1f8d6fd`) | Complete |
| Phase 3 | ML development and integration — native Windows dataset (current) | Active (Phase 3B-L.2A) |
| Phase 4 | Secure transport and endpoint authentication | Blocked on Phase 3 acceptance |
| Phase 5 | Empirical Windows system evaluation | Blocked on Phase 4 acceptance |
| Ubuntu telemetry | Full Ubuntu endpoint telemetry implementation | **After Phase 5 acceptance** |

**Physical four-PC lab topology (not yet inspected — requires physical access to PCs 2–4):**

| Role | PC | Static Lab IP | Status |
|---|---|---|---|
| Central SOC server / ML pipeline | PC 1 — development laptop (`P:\Trust-Governed-Adaptive-Multi-Agent-SOC`) | `192.168.100.1/24` | Verified (this session) |
| Windows employee endpoint | PC 2 — Windows 10/11 (spec TBD) | `192.168.100.2/24` | **Not inspected — physical access required** |
| Ubuntu employee endpoint | PC 3 — Ubuntu (spec TBD) | `192.168.100.3/24` | **Not inspected; auth-client role only during Windows collection** |
| Kali Linux red-team endpoint | PC 4 — Kali Linux (spec TBD) | `192.168.100.4/24` | **Not inspected — explicit owner authorization required per session** |

- **Experimental completion vs detection effectiveness**: Single-shot locked comparative evaluation finished in `46.14 s` (`3,713.23 MiB` peak RSS) across `test_day29_h708_710` (`2,963,452` strict rows, `6` positives on single source host `C19932`, `3.0 h`; `2,963,455` inclusive rows with `9` positives). Experimental completion establishes protocol execution, artifact integrity, and negative hybrid / threshold-shift findings; it **does not** establish operational or native Windows detection effectiveness.
- **Strict held-out comparative findings (`locked_test_evaluation_v1.1.0.json`, SHA-256 `84790ec17650d6f3448b58352a4dc02f3707556fd195e957e55eb2202306d455`)**:
  - **XGBoost (`xgb_lanl_v1`, `X1`, iter `6`)**: Test AP **`0.000084`** (`41.37x` lift, `ROC-AUC = 0.982748`), frozen validation-selected threshold (`0.000534`) recall **`0/6`** (`1,467` unannotated alerts).
  - **Logistic regression (`logreg_lanl_v1`, `LR_4`)**: Test AP **`0.000045`** (`22.24x` lift, `ROC-AUC = 0.967401`), frozen-threshold (`0.100659`) recall **`3/6`** (`44,369` alerts; `44,366` unannotated).
  - **Deterministic composite intensity (`lanl_count_threshold_v1`, `C3`)**: Test AP **`0.000003`** (`1.44x` lift, `ROC-AUC = 0.576334`), frozen continuous (`8.0`: `0/6`, `388,390` alerts) and binary (`683.0`: `0/6`, `29,308` alerts).
  - **Hybrid (`hybrid_rule_plus_xgb_lanl_v1`, `alpha=0.05`)**: Test AP **`0.000004`** (`2.02x` lift, `ROC-AUC = 0.697083`), frozen-threshold (`0.001009`) recall **`0/6`** (`201,302` alerts); all OR-union budgets were infeasible (`29,308` binary `C3` rule triggers).
  - **Retrospective matched alert budgets (`10/h`, `50/h`, `100/h`, `100/M`, `500/M`, `1000/M`, `5000/M`)**: All four models achieved **`0/6` strict recall** (and `0/9` inclusive recall) under the frozen tie policy (top-score ties `5,348` for LogReg and `879` for XGBoost invalidated `10–100/h` and `100/M` budgets).
- **No retraining / no runtime authority**: Reopening `phase3c_test_81970c7366b2e8cee6fd0151` or training further LANL models is prohibited (`research_only = true`, `native_windows_deployment_allowed = false`). Closed research summary saved in [`ml/lanl_benchmark/PHASE3C_SUMMARY.md`](file:///P:/Trust-Governed-Adaptive-Multi-Agent-SOC/ml/lanl_benchmark/PHASE3C_SUMMARY.md); external completed receipt `execution_locks/phase3c_test_81970c7366b2e8cee6fd0151.completed.json` (`5f05af390b82f75160066f29be1b12ec034562ad1e83c2377e3dce1df8716c25`) and full report `PHASE3C_LANL_RESEARCH_REPORT_v1.1.0.md` (`470ea4076c08dd3efc0f5bac2756d5793e1f4ff7aaf910539282ccc4e7450c5e`) remain preserved untouched under `D:\TGAM-SOC-Datasets\lanl_cyber1\artifacts\phase3c_v1.0.0\`.

## Historical Qualification & Validation Baseline (Phase 3B-P2 / Pre-Evaluation Freeze, 2026-11-28)

**Phase 3B-P2 source freeze committed at `d8cfd6580e8d776aa6b090519806d6fbba74e16c` (`900` collected clean-worktree tests: `899 passed, 1 skipped`). Phase 3C exploratory LANL training, validation, and mandatory ablations A–E were completed prior to the single-shot test commit at `1f8d6fd17de12057ba08ada642cfa70eddfd62be`.** No native Windows model has been trained or deployed; probability calibration and operational deployment thresholds remain deferred.

### Phase 3C Exploratory LANL Validation Summary (`D:\TGAM-SOC-Datasets\lanl_cyber1\artifacts\phase3c_v1.0.0\`)

- **Reproducible CLI added (`python -m ml.lanl_benchmark`)**: `dataset_ops.py`, `protocol.py`, `metrics.py`, `models.py`, `experiment.py`, `cli.py`, and `__main__.py` eliminate dependence on `scratch/lanl_extract_blocks.py` and `scratch/lanl_build_pilot_and_subset.py` while keeping external datasets and model artifacts outside Git.
- **Frozen protocol & primary strict split**: `experiment_protocol_v1.0.0.json` (`sha256: 6e6363e802988d49c1a8b8d9a9b59b58cc046e2656a248c3730ac4c925b6bff0`) verified accepted manifest `f638bdc374cea96a01796730d0c9ca4cc84ccf0e546aaab3f363df371d9147ae`. Fitted strictly on complete `train_day8_h211_214` (`2,564,823` rows, `136` strict positives) and scored on complete strict `val_day13_h323_327` (`5,511,544` rows, `50` strict positives, prevalence `9.07e-6`, `3` ambiguous excluded from supervised scoring but kept in causal history).
- **Tier 1 (`lanl_count_threshold_v1`, NOT identical to Windows `BruteForceRule`)**: Fail-count rule `C1_fail_15m_ge_1` achieved `AP = 0.000008` (`1,525,587` alerts, `7/50` TP) because `50/50` validation positives are `Success` events. Best deterministic rule `C3_composite_causal_intensity` achieved `AP = 0.000017` (`ROC = 0.7295`, `0/50` recall at `100/h` and `100..5000/M` budgets).
- **Tier 2 (`logreg_lanl_v1`, sparse train-only scaling + OHE)**: All 4 candidates converged (`lbfgs`); best `LR_4_C1.0_cw_{0: 1.0, 1: 100.0}` achieved `Val AP = 0.000281` (`31.01x` base rate, `ROC = 0.9836`, `F1 = 0.000853` at `96,091` alerts catching `41/50`, `0/50` at `500/M`..`5000/M`).
- **Tier 3 (`xgb_lanl_v1`, CPU `hist`, `seed=42`)**: Best `X1_unweighted_d3` (`best_iter = 6`, `37` trees, `77.71s`, `3.59M` rows/s batch throughput) achieved `sklearn Val AP = 0.001648` (`181.62x` base rate; XGBoost `aucpr = 0.001656`, `ROC = 0.9884`), detecting `14/50` (`0.28` recall, `3,103` alerts, `F1 = 0.008880`) at Val F1-opt (`0.000534`), `8/50` at `500/M` (`1,980` alerts), `14/50` at `1000/M` (`3,770` alerts), and `23/50` at `5000/M` (`26,561` alerts) — with `0/50` under `<=500` alerts (`100/h`) due to top-score unannotated ties (`1,980` rows tied/higher). Severe train-to-val drop at consistent best iteration `best_iter = 6` (`train aucpr 0.327730 -> val aucpr 0.001656`; `0.630076` was the final stopping round `36`, and consistent-iteration shifts for the remaining candidates were `X2(iter 1): 0.461730 -> 0.001339`, `X3(iter 56): 0.566904 -> 0.001476`, `X4(iter 44): 0.435007 -> 0.001177`) confirms strong partition shift and low absolute annotation-relative precision (`0.45%` at F1-opt). Note: `sklearn.metrics.average_precision_score` (step AP: Rule `0.000017`, LogReg `0.000281`, XGB `0.001648`, Hybrid `0.000034`) differs slightly from XGBoost's interpolated `aucpr` (`0.001656`) under score ties.
- **Tier 4 (`hybrid_rule_plus_xgb_lanl_v1`)**: Blending `C3` rule score (`alpha = 0.05..0.30`) degraded XGBoost (`Val AP = 0.000034` at `alpha = 0.05`), and binary `C3` triggers at `train_p99_cap = 683.0` (`44,025` rows, `0` TP) exceeded the `5.0h` validation global interval-normalized caps (`10/h = 50`, `50/h = 250`, `100/h = 500`, `200/h = 1000`), rendering additive OR-union budgets infeasible (`infeasible_budget = true`, `comparison_valid = false`). Note: matched rate budgets (`floor(rate * interval_hours)` -> `50/250/500/1000` on `5.0h` val; `30/150/300/600` on `3.0h` held-out test) measure global partition alert caps rather than per-hour streaming rate limiters, and fixed validation-threshold operating points differ in semantics from split-level budget ranking. Negative hybrid result (`0.000034`) retained faithfully.
- **Mandatory Ablations A–E**: Context-only (`B`) reached only `LogReg 0.000203` / `XGB 0.000194` (`1.08x` lift inside `NTLM/Network/LogOn`); rolling-only (`C`) dropped overall (`0.000053` / `0.000153`) yet yielded **`9.49x` within-slice lift (`AP = 0.001698`) inside `NTLM/Network/LogOn`**, proving non-linear interaction between `NTLM/Network/LogOn` context and causal counts (`8.5x` XGBoost jump to `0.001648`). Excluding `lanl_rel_hour_mod24` (`D`) preserved performance (`LogReg 0.000287`, `XGB AP 0.001548` / `aucpr 0.001675`), ruling out relative-hour confounding. Inclusive sensitivity (`E`, `53` val pos, unchanged weights) produced `XGB AP = 0.001570`, `LogReg 0.000280`.
- **Saved external research-only bundles & immutable evaluation gate**: `lanl_count_threshold_v1`, `logreg_lanl_v1`, `xgb_lanl_v1` (`.ubj`, `best_iteration = 6`), and `hybrid_rule_plus_xgb_lanl_v1` remain preserved untouched (`experiment_protocol_v1.0.0.json` SHA-256 `6e6363e802988d49c1a8b8d9a9b59b58cc046e2656a248c3730ac4c925b6bff0`, `v1` training `source_tree_sha256: 284e48599a6f7b9309abba49c4afb9af9cf34855f40abd2b2e17b07dc2f1000a`, `phase3c_validation_results_v1.0.0.json` SHA-256 `1768f9c22ac2165f582fe7d8c9ba61dd45953ef556721ff8b9b57154f5eba280`). Tracked [`phase3c_evaluation_spec_v1.0.0.json`](file:///P:/Trust-Governed-Adaptive-Multi-Agent-SOC/ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json) pins external bundle hashes, frozen thresholds (`8.0` continuous F1-opt kept strictly distinct from `683.0` original `train_p99_cap` binary trigger for `lanl_count_threshold_v1`), single-shot `os.O_CREAT | os.O_EXCL` reservation locks (`evaluate-test`), and safe `--describe-scope` preflight. `verify-compat` links original `v1` training provenance (`284e4859...`) to the updated `v2` extended source tree in external `evaluation_compatibility_v1.1.0.json` and `phase3c_validation_compatibility_v1.1.0.json` while proving `0.0` validation prediction/metric drift. All unmatched `UNMATCHED_NON_REDTEAM` background rows remain unannotated traffic (never verified benign); `roc_auc_supplementary` remains secondary under `~9e-6` positive prevalence; no native Windows deployment or probability calibration is authorized. Held-out `test_day29_h708_710` (`6` strict positives, `C19932` only; `9` inclusive) remained locked in that pre-evaluation freeze and was subsequently evaluated and closed once under `phase3c_test_81970c7366b2e8cee6fd0151`.

## Earlier Qualification Baseline (Phase 3B-P2, 2026-11-28)

| Item | Observed baseline |
|---|---|
| Repository | `P:\Trust-Governed-Adaptive-Multi-Agent-SOC`, branch `feature/collector-outbox-robustness`, HEAD `f3b6feed99328d8d8648f479ec2875136c409158`. |
| Synchronization | One registered worktree. Local main and both cached origin branch refs matched HEAD. Live remote and hosted checks were not queried. |
| Implementation state | Windows Phase 2.4 freeze at `21a080d`, followed by reconciliation and the per-agent authentication/logger cleanup at HEAD. Production Windows detector is 1.1.0. The offline ML tree is untracked. The unstaged .gitignore change adds research exclusions. A clean checkout at HEAD omits the ML handoff. |
| Handoff | Owner reported Antigravity finished. Process inspection found the IDE running and no matching active qualification job. Two observations of 265 tracked/untracked source and qualification files, including generated evidence and external outputs, matched in path, size and modification time. No competing root document was present. |
| Regression evidence | Saved P2 JUnit reports in `scratch/phase3b_evidence/`. Current browser, external LLM, scientific efficacy and production-readiness claims remain open. |

| Saved report | Collected | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| windows_telemetry_p2.junit.xml | 540 | 539 | 0 | 1 | 0 |
| soc_backend_p2.junit.xml | 331 | 331 | 0 | 0 | 0 |
| ml_tests_p2.junit.xml | 25 | 25 | 0 | 0 | 0 |
| **Combined** | **896** | **895** | **0** | **1** | **0** |

The Windows integration case was denied access to the Security log. Record that skip explicitly. The prior November 27 baseline was 892 passed across the same three suite families. Ubuntu, dashboard and end-to-end harness counts are separate. These saved runs cannot identify the untracked ML source by Git SHA.

Fresh acceptance run on Python 3.12.7 and PyArrow 22.0.0: `python -B -m pytest -q --tb=short -p no:cacheprovider --basetemp <fresh-temporary-directory> ml/tests/test_lanl_benchmark_pipeline.py` returned **10 passed, 0 failed, 0 skipped, 0 errors**. Initial temp-directory restrictions prevented startup, then caused five fixture setup errors on a first run of the whole file (five passed). The isolated rerun resolved all five. The focused result is separate from the 895.

## Work delivered

- Committed sources include the normalized contract/schema, Windows and Ubuntu telemetry agents, central FastAPI/SQLite ingestion and workers, incident fusion, MITRE, assessment, reasoning, governed response bridge and React dashboard. The Ubuntu main pipeline wires auth-log collection. Dedicated Ubuntu server instrumentation and a separate SOC manager have reserved paths only.
- Windows milestones delivered canonical identities and revision manifests, durable outbox/backpressure, fenced checkpoint/recovery, witness/epoch governance, multichannel scheduling, Sysmon evidence handling, evaluation routing and production version enforcement. Windows and Ubuntu have different delivery semantics.
- Phase 3A/3B working-tree deliverables include the offline native authentication collector, causal extractor, scenario/label attribution, pseudonymization, builder, manifests, splitting, public-data screening, OTRF adapter and tests. The genuine native pilot contains 1,153 successes, zero 4625 failures, zero positives and no valid remote IP observations. It cannot support supervised training.
- Phase 3B-P established the registry and separate LANL contract. P2 delivered bounded extraction, incremental features, independent annotation joins, typed Parquet partitions and a measured pilot. The registry is now version 1.1.0 and records ACQUIRED_AND_QUALIFIED_SUBSET and PARTIAL_PASS_BENCHMARK_READY. Its earlier pending-acquisition status is superseded. The manual-download section at the end of ml/DATASET_SELECTION.md is historical guidance.
- OTRF's three audited captures are approved for parser/schema/rule fixtures only. Windows-APT v4 remains blocked by endpoint protection and attribution limitations. LANL Unified 2017 and UWF-ZeekData24 are rejected for supervised native authentication training. Keep raw data and forensic artifacts external to the commit.

## Independent P2 artifact acceptance

External root is `D:\TGAM-SOC-Datasets\lanl_cyber1`. The processed manifest `processed/lanl_research_subset_v1.0.0.manifest.json` and its evidence copy have SHA-256 `f638bdc374cea96a01796730d0c9ca4cc84ccf0e546aaab3f363df371d9147ae`. This comparison establishes local integrity. The recorded compressed auth origin is mirror `Taqui/lanl-cyber-datasets@b0a7c62188277218cec435d492ebc3d9b3cadbef`, with SHA-256 `9c6b0cc261b0edd19324f6fd1839743224938a7f644ed202ca70bd70a89bf672`. The small annotation archive, recorded as obtained from LANL, independently rehashed to `606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669`. The prior full-stream audit records 1,051,430,459 authentication rows and clean EOF. Acceptance read the three extracted blocks, the annotations and the closed outputs. It did not repeat the corpus scan or verify publisher infrastructure.

| Partition | Exported [start,end), relative seconds | Warm-up rows excluded | Exported rows | Exact positive | Ambiguous positive | Unmatched background |
|---|---|---:|---:|---:|---:|---:|
| Train, day 8 | [759600,774000) | 324,655 | 2,564,823 | 136 | 0 | 2,564,687 |
| Validation, day 13 | [1162800,1180800) | 576,054 | 5,511,547 | 50 | 3 | 5,511,494 |
| Test, day 29 | [2548800,2559600) | 471,869 | 2,963,455 | 6 | 3 | 2,963,446 |
| **Total** | Three chronological blocks | **1,372,578** | **11,039,825** | **192** | **6** | **11,039,627** |

| Closed output in processed/ | Bytes | SHA-256 verified against manifest and registry |
|---|---:|---|
| train_day8_h211_214_v1.0.0.parquet | 38,404,881 | be051227134e4b83187618fbfbe1d72d3b800912d344022dd82010f3771fe67c |
| val_day13_h323_327_v1.0.0.parquet | 86,071,594 | 5bf832b9b2ee609f8a126d05ea84e401ba7a99ebf39beae87371ff6bd0bbb45f |
| test_day29_h708_710_v1.0.0.parquet | 46,242,735 | 3ff7c87664929b12ebe4674691397cd815f1a38249316f97d600057aea0ae65f |

Reproduction inputs in `raw_blocks/` are train_day8.csv.gz (SHA-256 `60313ed183a5a0768ffe299722583fe0cee7c7a89ab21156794f856d4c53bc15`), val_day13.csv.gz (`a84af7a6e077dcbd7f24ac7549dd4b2b1d18349a5f1f61f3db5565c96eeea9cb`) and test_day29.csv.gz (`6337ef24cc8f1d4d2d96305df13d5314a3c68b52c07b03ef76e8a3f3e28f67ec`). The three extract starts are 757800, 1161000 and 2547000. Use separate freshly reset states, 900-second history and 1,800-second warm-up. Preserve ambiguous flags and the exact original order.

**Verification method.** PyArrow read all 223 row groups in batches of at most 32,768 streamed rows for the population audit. All three Arrow schemas matched get_lanl_pyarrow_schema() including field order, types and nullability. The 33 physical fields are 11 provenance, five observation context, eight features, eight masks and unavailable_reasons. Physical storage order differs from predictor order. Footer counts, actual row counts, sequential exported record_seq, mask/value consistency, timestamp order, min/max, label/status/multiplicity and recorded hashes were checked. A separate bounded pass reconstructed all nine authentication fields from the exports and compared ordered stream digests with the scored raw block lines. All matched. Exact-line sets scoped to one timestamp found zero duplicates in the ordered blocks, including warm-up. Disjoint extraction intervals exclude shared observations and window history. Measured gaps between scored intervals are 388,800 and 1,368,000 seconds.

**Predictor contract.** Use exactly these 21 LANL_MODEL_INPUT_COLUMNS in this order. Fit any categorical encoder on training data alone.

~~~text
lanl_fail_count_1m, lanl_fail_count_5m, lanl_fail_count_15m,
lanl_auth_count_15m, lanl_unique_dest_users_15m, lanl_unique_dst_hosts_per_src_15m,
lanl_logon_type_entropy_15m, lanl_rel_hour_mod24,
lanl_fail_1m_available, lanl_fail_5m_available, lanl_fail_15m_available,
lanl_auth_15m_available, lanl_unique_dest_users_15m_available,
lanl_unique_dst_hosts_per_src_15m_available, lanl_logon_type_entropy_15m_available,
lanl_rel_hour_available, is_auth_failure, is_cross_host, auth_type_cat,
logon_type_cat, auth_orientation_cat
~~~

Source/destination host and user IDs, record_seq, raw time, label/source, multiplicity, ambiguity, match status and unavailable_reasons are excluded. A blanket selection of numeric columns would leak outcome metadata.

**Independent labels.** Rejoined exported records at annotation seconds using (relative second, user, source host, destination host), considering both user fields and counting annotation and auth-hit multiplicity. Checked that every positive had an annotation and all matching rows had the correct label and ambiguity. The primary supervised view drops six ambiguous rows across fitting, selection and scoring, leaving 11,039,819 rows, including 192 exact positives. Keep all raw observations in the feature history. Report an additional flagged-inclusive analysis using 198 positives and document whether predictions were held fixed or fitting also changed. Unmatched activity is unannotated enterprise background. All 198 matched rows are NTLM/Network/LogOn. The sole matched failure is ambiguous.

**Causality.** An independent direct scan over [t-W,t) matched all eight feature values and masks on 437 ordered fixture events and six after explicit reset. Cases included ties, exact 60/300/900-second cutoffs, expiry, mixed hosts/users, missing identities/logon types, entropy and genuine zeros. Duplicate detection and malformed/missing parser inputs were checked. An independent raw-history calculation also matched all eight exported features on 36 selected rows from the three blocks, including positives. This is sample feature parity and exhaustive structural/label verification.

**Extractor limit (resolved 2026-11-28 corrective pass).** The ordinary ordered path incrementally inserts/expires each entry with amortized constant queue work, while entropy scans distinct logon types (and idle entity dictionaries have no global expiry). The prior unordered fallback paths (`has_out_of_order`, `_fallback_pair_window`) were removed in `ml/lanl_benchmark/features.py`: `LanlCausalFeatureExtractor` now enforces non-decreasing chronological input (`time_rel >= watermark`, allowing equal timestamps with strict `[t - W, t)` self/tie exclusion), rejects regressions (`ValueError`) before mutating state (verified on `(1, 1002, 901)` and a 1,001-row regression fixture), propagates errors cleanly through `iter_lanl_auth_lines(enforce_monotonic=True)`, `build_lanl_benchmark_dataset`, and `build_lanl_block_parquet_dataset` (unlinking aborted partial Parquet files), and enforces fixed `retention_seconds=900` across `LanlCausalFeatureExtractor`, `LanlBuildConfig`, and `LanlBlockSpec`. Ordered feature equivalence was verified across the first 20,000 `train_day8` evaluation rows after 324,655 warmup rows, preserving `lanl_research_subset_v1.0.0.manifest.json` (`f638bdc374cea96a01796730d0c9ca4cc84ccf0e546aaab3f363df371d9147ae`) untouched. See [BASELINE_METHODOLOGY.md](ml/lanl_benchmark/BASELINE_METHODOLOGY.md) for the preregistered Phase 3C exploratory evaluation protocol (`Day 12: 207`, `Days 13–15: 121`, `Days 26–29: 43` verified corpus exact matches).

## Phase 3C evaluation decision

| Proposed use | Readiness and gate |
|---|---|
| Exploratory training | Suitable for a bounded, reproducible LANL-only comparison of count thresholds, logistic regression and a conservatively specified XGBoost candidate, with a hybrid comparison if justified. Freeze schema, ambiguity policy and split hashes first. |
| Hyperparameter selection | Suitable only for a small predeclared comparison on development data. The 50 exact validation positives come from two hosts, 49 from C17693. Avoid large searches and repeated tuning against day 29. |
| Probability calibration | Insufficient evidence for transferable probabilities. Label-conditioned block selection alters prevalence and uncovered attacks can occur among the background. Require a separate representative calibration interval and report the precise annotation target. |
| Operational thresholds | Insufficient. Explore alert-volume tradeoffs descriptively. Select operational thresholds only with representative background periods, workload budgets, independently reviewed outcomes and separate validation. Native deployment requires native evidence. |
| Final scientific evaluation | Insufficient for broad effectiveness claims. Six exact test positives all come from C19932. One event changes recall by 16.7 percentage points, and same-host observations may be correlated. Publish support and uncertainty by block and host. |

The existing blocks were chosen with knowledge of annotation locations. Across selected blocks the inclusive match rate is 17.94 per million versus about 0.67 per million in the saved corpus join (702 matches), roughly 27-fold enrichment. Strict rates per million are 53.03, 9.07 and 2.02 for train, validation and test. The source host C17693 accounts for 701 of 749 publisher annotation lines and all 136 training positives. Inclusive positive host overlap differs from strict overlap: all six strict test positives are on a host with one strict validation positive and zero strict training positives. Identities are excluded from predictors, yet contextual proxies remain. The positive context also occurs among 137,299, 279,548 and 151,801 unmatched train/validation/test rows respectively.

**Better design using bounded blocks.** Use the existing annotation-second extract to budget collection without rescanning authentication data for this decision. A fresh join against it yields 689 exact matches across the corpus. Using relative day floor(t/86400), days 8 and 12 contain 261 and 207 exact matches. Days 13–15 contain 72, 23 and 26. Days 26–29 contain 26, 9, 1 and 7. These are full-day support counts, not guaranteed counts in shorter samples.

- Register a versioned block-selection protocol before inspecting model results. Use early periods through day 9 for training, several independent contiguous blocks around days 12–15 for rolling development folds, and later blocks such as days 20–29 for chronological evaluation. Set window length and external storage budget in advance. Keep selection probabilities or rules and population denominators. Event-rich blocks may support development. Add time-sampled, annotation-blind background periods, including quiet periods outside the annotated span, for alert-burden estimates. Keep deliberately enriched and time-sampled estimates separate.
- Provide fresh preceding warm-up, disjoint raw spans and at least a 900-second embargo at boundaries. Freeze a prospective held-out block schedule. Day 29 has already been inspected for support and context. Do not repeatedly consume it for decisions. The later period has few positives even at full-day coverage. If precision remains inadequate, narrow the claim or obtain independent data.
- Chronological evaluation measures later activity on the actual host mix. Separately hold out compromised source hosts when support permits, remove corresponding training rows according to the declared grouping, and report positives and background per fold. An hour-58 pilot includes rare C18025 activity and can be used as a small stress case after verifying exact labels. Do not require every chronological split to be host-disjoint or invent attack subclasses.
- Compare rolling-only, context-only and combined inputs, with/without relative hour, plus the deterministic baseline. Report performance within NTLM/Network/LogOn and on the full background. Report PR-AUC relative to observed prevalence, precision/recall and F1 at fixed validation thresholds, alerts per unit time and matched alert budget. Include per-block and per-host counts, and uncertainty at the independent group level where estimable. Treat probability calibration, threshold transfer and real-world false-positive rates as separate questions.

## Open findings in implementation order

| Priority / boundary | Confirmed evidence | Required closure |
|---|---|---|
| Before any operational containment | SOC/backend/app/response_bridge.py reserves governed leases. The manual dispatch path in app/main.py inserts a command separately. | Trace every command entry point, require appropriate authority and lease where applicable, then test denial, approval, concurrency and audit with safe simulated actions. Operational misuse was not tested. |
| Before runtime integration | windows-telemetry/config/settings.py directly accepts explicit DATA_DIR despite mode-specific defaults. | Enforce disjoint mode state or fail closed. Test explicit overlap, restart, existing data and all derived locations. No production-state collision was induced. |
| Before accepting replay-derived risk or active hybrid output | app/fusion.py can update maximum severity on historical attachment or reclassify an existing link. app/assessment.py uses primary-compatible evidence for trust and incident severity for risk. | Exercise duplicate and changed-revision ingestion through actual fusion and assessment. Preserve primary classification and agreed trust/risk invariants. No live score drift was measured. |
| General extractor monotonic & fixed-window enforcement | Prior fallback could emit false available zeros on late `(1, 1002, 901)` events, retain unpruned state, or allow `retention_seconds=1800`. | **Closed (2026-11-28 corrective pass):** Disordered fallback removed; non-decreasing chronological order and fixed `retention_seconds=900` enforced with fail-closed `ValueError` propagation and 4 targeted tests in `ml/tests/test_lanl_benchmark_pipeline.py`. Broad late-event out-of-order reconstruction remains intentionally out of scope. |
| Before claiming equivalent Ubuntu delivery | ubuntu-telemetry/transport/outbox.py returns at queue capacity and uses INSERT OR IGNORE by ID. Its caller can advance after a normal return. | **Closed in Phase B/C/D candidate (uncommitted):** Fail-closed `OutboxFullError`, `TGAM-RCC-v1` v2 identity & conflict auditing, matching HTTP ACK check, prefix-only checkpointing across 5 crash boundaries, and `test_ubuntu_e2e_integration.py` / `test_phase_d_ubuntu.py` verified (`88 passed` Ubuntu, `335 passed` SOC backend). Physical PC3 soak remains pending hardware access. |
| Before native inference | windows-telemetry/detection/features.py returns unavailable F1–F4. F5–F7 are conditional. xgboost_detector.py loads no model. | Accept native data, offline/serving parity and artifact validation and retain rule-only fallback. |
| Before current UI/provider claims | Later dashboard evidence is HTTP/API-level, the October browser report covers an older revision, and app/reasoning_provider.py selects the mock provider. | Obtain candidate-specific browser interactions and separate authorized external-provider verification with evidence validation and privacy controls. |
| Before release or reproducible publication | Native preparation is partly untracked; Phase 3B/P2 and the LANL benchmark source are committed. No tracked GitHub Actions workflow was found, and Ubuntu tests, dashboard contract test, local rules, simulation harnesses and most docs are ignored. | Commit a reviewed source candidate when authorized, identify missing test inputs, record versioned bounded extraction instructions, verify in a clean worktree and cite actual CI if configured. No production-readiness or ML effectiveness claim has been established. |

## Dependency and ownership gates

Antigravity is primary implementer. Codex independently verifies a fixed handoff and implements only a separately assigned scope. Copilot assists the writer inline. GitHub Actions supplies revision-specific automated evidence. The owner authorizes work, accepts milestones and approves commits and pushes.

| Phase | Depends on | Acceptance |
|---|---|---|
| 3B-P2 Authentic LANL qualification | Acquired inputs and LANL contract | Completed with the limited verdict and hashes above. |
| 3B-L.1 Native lab prep (source changes) | Accepted Phase 3B-P2 baseline and Python ML pipeline | Phase 3B-L.1 source changes: 8 tracked modified + 5 untracked new files (uncommitted). Included `OfflineCollectionSummary.truncated_by_max_batches`, atomic writes, `assess_readiness()`, `host_pseudonym` label scoping, `validate_v2_pilot_manifest`, `assess_pilot_and_training_readiness`, Phase 3B-L.1 regression suite (44 tests). |
| 3B-L.2A Physical four-PC lab preparation (research track) | Phase 3B-L.1 source acceptance and explicit owner authorization | Architecture corrected to physical four-PC topology (VirtualBox NOT required). Deliverables: `PHYSICAL_NETWORK_DESIGN.md`, `PC2_COLLECTION_METHODOLOGY.md`, `SETUP_CHECKLISTS.md` (four PCs), `PILOT_PROTOCOL_PHASE3B_L2A.md`, updated `LAB_SETUP_AND_COLLECTION_GUIDE.md`. **PCs 2–4 not inspected — physical access and owner authorization required before execution.** |
| 3B-L.2B Physical lab execution | Phase 3B-L.2A preparation accepted, all four PC setup checklists verified with physical access, explicit owner authorization per session | Genuine multi-host remote 4624/4625 sessions on PC 2, valid non-loopback `source_ip` from PC 3/PC 4, continuous ≥ 900 s warm-up, independently evidenced `label=1`, zero raw identifier leakage. Pilot acceptance: `pilot_minimum_met: true`. |
| 3B-L.3 Native dataset qualification | Accepted Phase 3B-L.2B pilot + multi-session expansion | Multi-host dataset: `host_pseudonym ≥ 2` (≥ 3 recommended), chronological splits with ≥ 900 s embargo, both business-hours and off-hours coverage, `assert_no_partition_leakage(..., require_disjoint_hosts=True)` passing, `training_structural_prerequisites_met: true`. |
| 3C-LANL Exploratory LANL training & test | Accepted LANL Parquet subset and spec | **Closed (2026-11-28, `phase3c_test_81970c7366b2e8cee6fd0151`, `status: COMPLETED`, `research_only = true`).** No further LANL retraining or held-out re-evaluation authorized. |
| 3C-Native XGBoost training and evaluation | Accepted `3B-L` native Windows dataset | Blocked waiting for authorized `3B-L.2` multi-host remote Windows collection. |
| 3D Runtime feature parity and model artifacts | Native 3C candidate and DATA_DIR correction | Native golden-stream parity for values, ordering and masks, with model hash, metadata, version and safe fallback tests. LANL artifacts have no deployment role. |
| 3E Shadow inference | Accepted 3D candidate | Measure availability, disagreement, failure and latency on authorized telemetry. Prove shadow outputs never create active detections or commands. |
| 3F Governed hybrid detection | Accepted shadow evidence, replay integrity and dispatch authorization | Verify revisioned alerts, independent evidence accounting, governance, leases, simulated response and rollback to rules. |
| 4 Transport security and mTLS | Accepted transport identity and rollout design | Prove peer identity, certificate trust, expiry/rotation/revocation, reconnect with queued work and preserved application authorization. |
| 5 Empirical research evaluation | Versioned system, data, safety gates and declared protocol | Report reproducible comparative results, uncertainty, sample support and limitations for the tested population. |

Reserve dedicated Ubuntu server instrumentation, separate manager implementation and external-provider expansion for approved scope. Federated learning, MapReduce and advanced adaptive learning remain disabled. No model promotion or operational change follows automatically from dataset acceptance.

## Commit preparation and definition of done

Phase 3A/3B source freeze (`29` paths) was committed at `d8cfd6580e8d776aa6b090519806d6fbba74e16c`. The Phase 3C comparative benchmark and locked evaluation infrastructure staging inventory consists of the **11 original Phase 3C files plus 1 justified tracked external-anchor spec (`ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json`) = 12 paths**, keeping external datasets, Parquet artifacts, virtual environments, databases, tokens, and `scratch/` evidence excluded via `.gitignore`. Review the staged diff when the owner separately authorizes staging. Do not stage by directory or wildcard.

Proposed Phase 3C commit message (awaiting explicit owner authorization):
`feat(ml): add reproducible LANL benchmarks and immutable comparative evaluation gate`

| Group | Proposed paths (11 original + 1 justified anchor spec = 12 total) |
|---|---|
| Root (Phase 3C plan updates) | `PLANS.md` |
| ML docs | `ml/README.md` |
| ML LANL benchmark modules | `ml/lanl_benchmark/__init__.py`, `ml/lanl_benchmark/__main__.py`, `ml/lanl_benchmark/cli.py`, `ml/lanl_benchmark/dataset_ops.py`, `ml/lanl_benchmark/experiment.py`, `ml/lanl_benchmark/metrics.py`, `ml/lanl_benchmark/models.py`, `ml/lanl_benchmark/protocol.py` |
| External anchor spec (added 12th tracked file) | `ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json` |
| Phase 3C tests | `ml/tests/test_phase3c_lanl_benchmark.py` |

**Phase 3B-L.1 + 3B-L.2A combined staging inventory (17 outstanding paths — awaiting explicit owner authorization):**

> [!IMPORTANT]
> The 12-path Phase 3C benchmark commit is already at HEAD. The 17 outstanding paths describe the incoming November 29 handoff.

Proposed Phase 3B-L combined commit message:
`feat(ml): native Windows lab preparation — physical four-PC architecture, pipeline infrastructure, v2 scenario schema, and collection guide`

| Group | Proposed paths (handoff inventory: 8 tracked modified + 9 untracked new = 17 total) |
|---|---|
| Root (plan + architecture update) | `PLANS.md` |
| ML docs | `ml/README.md` |
| Native ML pipeline source (Phase 3B-L.1 — 6 tracked modified) | `ml/auth_anomaly/__init__.py`, `ml/auth_anomaly/collector.py`, `ml/auth_anomaly/dataset_builder.py`, `ml/auth_anomaly/scenarios.py`, `ml/auth_anomaly/schema.py`, `ml/auth_anomaly/splitting.py` |
| Native ML CLI (Phase 3B-L.1 — 2 untracked new) | `ml/auth_anomaly/cli.py`, `ml/auth_anomaly/__main__.py` |
| Lab guides & methodology (Phase 3B-L.2A — 5 untracked new) | `ml/auth_anomaly/LAB_SETUP_AND_COLLECTION_GUIDE.md`, `ml/auth_anomaly/PHYSICAL_NETWORK_DESIGN.md`, `ml/auth_anomaly/PC2_COLLECTION_METHODOLOGY.md`, `ml/auth_anomaly/SETUP_CHECKLISTS.md`, `ml/auth_anomaly/PILOT_PROTOCOL_PHASE3B_L2A.md` |
| LANL research closure (one untracked summary) | `ml/lanl_benchmark/PHASE3C_SUMMARY.md`. The evaluation spec is already tracked at HEAD. |
| Phase 3B-L.1 regression tests (1 untracked new) | `ml/tests/test_phase3b_l1_native_prep.py` |

**Sensitive-data exclusions (confirmed via `.gitignore` — never stage these):**
- `D:\TGAM-SOC-Datasets\` raw JSONL, Parquet, model bundles (external, never in Git)
- `scratch/` directory (temporary evidence, Python envs, temp pytest outputs)
- `*.db` (SQLite databases including `outbox.db`, `soc_central.db`)
- `*.token`, `*.key`, `agent_identity.json` (credentials)
- Virtual environments (`venv*`, `.venv*`)
- `D:\TGAM-SOC-Datasets\native_windows_lab\evidence\` operator logs (raw lab evidence — pseudonymized manifests only in Git)

These 12 paths complete the reproducible Phase 3C benchmark and comparative locked test gate while keeping `experiment_protocol_v1.0.0.json`, `phase3c_validation_results_v1.0.0.json`, saved model bundles, `evaluation_compatibility_v1.1.0.json`, and external Parquet files outside Git. The extended `v2` source fingerprint hashes both the original `17` `v1` core files and the previously omitted `__main__.py`, `phase3c_evaluation_spec_v1.0.0.json`, documentation, and `ml/tests/` files.

For broader clean-checkout verification, `SOC/dashboard/test_client_contract.js`, root `tests/simulation/`, and historical `docs/WINDOWS_TELEMETRY_SUBSYSTEM.md` remain ignored (while `/ubuntu-telemetry/tests/` has been removed from `.gitignore` in the Phase B/C/D candidate).

**Ubuntu Phase B/C/D candidate staging inventory (41 explicit paths — uncommitted, awaiting explicit owner authorization):**
- Modified (23): `.gitignore`, `PLANS.md`, `SOC/backend/app/main.py`, `SOC/backend/tests/test_endpoints_management.py`, `SOC/backend/tests/test_ubuntu_e2e_integration.py`, `ubuntu-telemetry/collectors/auth_log_collector.py`, `ubuntu-telemetry/collectors/network_collector.py`, `ubuntu-telemetry/collectors/process_collector.py`, `ubuntu-telemetry/config/settings.py`, `ubuntu-telemetry/core/checkpoint.py`, `ubuntu-telemetry/core/health.py`, `ubuntu-telemetry/core/runtime.py`, `ubuntu-telemetry/detection/detector.py`, `ubuntu-telemetry/detection/rules.py`, `ubuntu-telemetry/normalizer/ubuntu_event_normalizer.py`, `ubuntu-telemetry/output/builder.py`, `ubuntu-telemetry/output/models.py`, `ubuntu-telemetry/pipeline.py`, `ubuntu-telemetry/response/executor.py`, `ubuntu-telemetry/transport/client.py`, `ubuntu-telemetry/transport/delivery.py`, `ubuntu-telemetry/transport/heartbeat.py`, `ubuntu-telemetry/transport/outbox.py`
- Untracked new / newly versioned (18): `ubuntu-telemetry/canonical.py` plus all 17 files under `ubuntu-telemetry/tests/` (`conftest.py`, `test_agent_identity.py`, `test_auth_log_collector.py`, `test_backend_contract_compatibility.py`, `test_checkpoint.py`, `test_detection.py`, `test_filter.py`, `test_heartbeat.py`, `test_main_and_pipeline.py`, `test_normalizer.py`, `test_output.py`, `test_phase_bc_ubuntu_safety.py`, `test_phase_d_ubuntu.py`, `test_pipeline.py`, `test_process_network_collectors.py`, `test_response_executor.py`, `test_transport.py`).
- Excluded / unchanged: Zero Windows telemetry or ML edits, zero `.db`/`.log`/state files, zero tokens/secrets.

A milestone is done when the assigned writer identifies the candidate revision and inputs, demonstrates each phase gate, supplies targeted regressions for established defects, and hands off the evidence and residual risks. Release acceptance additionally requires clean-worktree verification, exact suite results, genuine versus simulated provenance, privacy checks and owner approval. Keep the source tree, evidence outputs and writer assignments distinct. Do not stage, commit, push or start a downstream phase as part of this documentation handoff.
