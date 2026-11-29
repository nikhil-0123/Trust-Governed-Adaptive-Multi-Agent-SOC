# TGAM-SOC Offline ML Pipeline (`ml/`)

Phase 3A–3C establishes the reproducible offline dataset preparation, feature extraction, public-benchmark qualification, and comparative model evaluation pipeline (`auth_anomaly_features_v1` for native Windows; `lanl_auth_features_v1` strictly for offline LANL Cyber1 research).

## Scope & Strict Boundaries
- **Offline Only**: Scripts and tests under `ml/` operate offline over captured telemetry or benchmark Parquet files and never deploy runtime models into the frozen Phase 2 `windows-telemetry/` collector (`1.1.0`) or `SOC/backend/`.
- **Separate Feature Contracts**: Native Windows (`ml/auth_anomaly/`, `auth_anomaly_features_v1`) and LANL Cyber1 (`ml/lanl_benchmark/`, `lanl_auth_features_v1`) are strictly isolated. Research-only LANL models carry zero Windows runtime deployment authority.
- **No Unverified Labels**: Native ground-truth labels require explicit `LabelAssignment` provenance (`scenario_id`, `label_source`, `telemetry_origin`). Unmatched LANL rows mean unannotated enterprise background (`UNMATCHED_NON_REDTEAM`), never independently verified benign traffic.
- **Privacy & Sanitization**: Native hostnames, source IPs, and verified `target_account_id` fields are HMAC-SHA256 pseudonymized before dataset export. Raw passwords, tokens, and raw XML are never written into dataset rows.
- **No Large Binary Artifacts in Git**: `/ml/data/`, `/ml/artifacts/`, `*.parquet`, `*.xgb`, `*.model`, and `*.joblib` are ignored via `.gitignore`. Store trained LANL models, protocol freezes, and large exports under external `D:\TGAM-SOC-Datasets\`.

## Reproducible LANL Benchmark CLI (`ml.lanl_benchmark`)

Invoke from repository root in the isolated offline Python environment (`ml/requirements.txt`):

```text
python -m ml.lanl_benchmark verify-dataset     # Verify manifest/Parquet hashes, Arrow schemas, strict/inclusive counts
python -m ml.lanl_benchmark extract-blocks     # Extract bounded contiguous .csv.gz slices from auth.txt.gz (PyArrow CSV)
python -m ml.lanl_benchmark build-subset       # Build typed Zstd Parquet subset & manifest without scratch scripts
python -m ml.lanl_benchmark validate-config    # Freeze Phase 3C protocol JSON + SHA-256 and check input integrity
python -m ml.lanl_benchmark train              # Train/validate 4 tiers + A-E ablations on train/val; save verified bundles
python -m ml.lanl_benchmark evaluate-val       # Re-verify and score a saved artifact bundle on strict validation
python -m ml.lanl_benchmark evaluate-test      # Locked single-shot comparative test across 4 bundles (--artifacts-dir + --evaluation-spec + --authorize-locked-test; --describe-scope safe)
python -m ml.lanl_benchmark verify-compat      # Prove validation prediction/metric invariance & emit external compatibility records (never loads test)
python -m ml.lanl_benchmark generate-report    # Render comparative Markdown benchmark summary from results JSON
```

Held-out `test` evaluation (`phase3c_test_81970c7366b2e8cee6fd0151`) is permanently closed (`status: COMPLETED`) using [`phase3c_evaluation_spec_v1.0.0.json`](file:///P:/Trust-Governed-Adaptive-Multi-Agent-SOC/ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json) (`D:\TGAM-SOC-Datasets\lanl_cyber1\artifacts\phase3c_v1.0.0\`). Preserved non-sensitive results and limitations live in [`ml/lanl_benchmark/PHASE3C_SUMMARY.md`](file:///P:/Trust-Governed-Adaptive-Multi-Agent-SOC/ml/lanl_benchmark/PHASE3C_SUMMARY.md). No further LANL training or held-out re-evaluation is permitted.

## Native Windows Authentication Lab CLI (`ml.auth_anomaly`)

Invoke offline native lab readiness, read-only Security log export, scenario verification, dataset assembly, and pilot audits safely isolated from production `windows-telemetry/` and `SOC/` paths:

```text
python -m ml.auth_anomaly readiness           # Non-mutating host/VM audit, Security channel size, & clock check
python -m ml.auth_anomaly collect             # Incremental read-only Security 4624/4625 JSONL export (--dry-run supported)
python -m ml.auth_anomaly validate-scenarios  # Enforce v2 independent scenario ledger fields & positive evidence refs
python -m ml.auth_anomaly build-dataset       # Build HMAC-pseudonymized auth_anomaly_features_v1 JSONL/Parquet + quarantine
python -m ml.auth_anomaly audit-pilot         # Verify SHA-256, schema invariants, & pilot vs training readiness gates
```

See [`ml/auth_anomaly/LAB_SETUP_AND_COLLECTION_GUIDE.md`](file:///P:/Trust-Governed-Adaptive-Multi-Agent-SOC/ml/auth_anomaly/LAB_SETUP_AND_COLLECTION_GUIDE.md) for workstation sizing, VirtualBox isolation, disposable account rules, and owner-approval gates before running Phase 3B-L.2 captures.
