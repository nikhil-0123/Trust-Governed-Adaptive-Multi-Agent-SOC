# TGAM-SOC Phase 3C-LANL Final Research Summary

**Status:** Closed (`phase3c_test_81970c7366b2e8cee6fd0151`, `COMPLETED` 2026-11-28T13:19:53Z)  
**Scope Constraint:** Exploratory offline public benchmark only (`research_only = true`, `native_windows_deployment_allowed = false`)  
**Repository Baseline:** `feature/collector-outbox-robustness` @ `1f8d6fd17de12057ba08ada642cfa70eddfd62be`

---

## 1. Benchmark & Experimental Distinction

Completion of the single-shot held-out LANL evaluation (`phase3c_test_81970c7366b2e8cee6fd0151`) verifies protocol execution, frozen-artifact integrity, and out-of-sample model ranking behavior. It **does not** establish operational SOC detection efficacy, threshold calibration, or native Windows suitability.

---

## 2. Corpus & Partition Splits (`lanl_auth_features_v1`)

| Partition | Window (`time_rel`, s) | Duration | Strict Rows | Strict Positives (Prev.) | Inclusive Rows (Pos.) | Strict Positive Source Hosts |
|---|---|---:|---:|---:|---:|---|
| `train_day8_h211_214` | `[759600, 774000)` | 4.0 h | 2,564,823 | 136 (`5.30e-5`) | 2,564,823 (`136`) | `C17693` (136) |
| `val_day13_h323_327` | `[1162800, 1180800)` | 5.0 h | 5,511,544 | 50 (`9.07e-6`) | 5,511,547 (`53`) | `C17693` (49), `C19932` (1) |
| `test_day29_h708_710` | `[2548800, 2559600)` | 3.0 h | 2,963,452 | 6 (`2.02e-6`) | 2,963,455 (`9`) | `C19932` (6); incl. adds `C17693` (3) |

- Each partition uses an independent freshly reset extractor state, `1,800 s` discarded warm-up, fixed `900 s` causal history `[t - W, t)`, zero same-second tie inclusion, and chronological embargoes of `388,800 s` (`train` -> `val`) and `1,368,000 s` (`val` -> `test`).
- Unmatched background records (`UNMATCHED_NON_REDTEAM`) lack independent benign labels; precision figures are strictly annotation-relative.

---

## 3. Strict Validation & Held-Out Test Results

### 3.1 Strict Validation (`val_day13_h323_327`, `50` Strict Positives)

| Model | Frozen Thr | Val AP | AP Lift | Val ROC-AUC | Recall @ Frozen | Precision @ Frozen | Alerts @ Frozen |
|---|---:|---:|---:|---:|---:|---:|---:|
| Rule `C3` (cont. `8.0`) | `8.0` | `0.000017` | `1.93x` | `0.729514` | `0.3800` | `0.000025` | `759,720` |
| Rule `C3` (bin. `683.0`) | `683.0` | *(same `C3`)* | — | — | `0.0000` | `0.000000` | `44,025` |
| LogReg (`LR_4`) | `0.100659` | `0.000281` | `31.01x` | `0.983626` | `0.8200` | `0.000427` | `96,091` |
| XGBoost (`X1`, iter `6`) | `0.000534` | `0.001648` | `181.62x` | `0.988359` | `0.2800` | `0.004512` | `3,103` |
| Hybrid (`alpha=0.05`) | `0.001009` | `0.000034` | `3.70x` | `0.840039` | `0.3400` | `0.000048` | `353,997` |

### 3.2 Strict Held-Out Test (`test_day29_h708_710`, `6` Strict Positives on `C19932`)

| Model | Frozen Thr | Test AP | AP Lift | ROC-AUC | NTLM Slice AP | TP / FN | Unannot. Alerts | Recall @ Frozen | Prec @ Frozen |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| Rule `C3` (`8.0` cont.) | `8.0` | `0.000003` | `1.44x` | `0.576334` | `0.000029` | `0 / 6` | `388,390` | `0.0000` | `0.000000` |
| Rule `C3` (`683.0` bin.) | `683.0` | *(same `C3`)* | — | — | — | `0 / 6` | `29,308` | `0.0000` | `0.000000` |
| LogReg (`LR_4`) | `0.100659` | `0.000045` | `22.24x` | `0.967401` | `0.000063` | `3 / 3` | `44,366` | `0.5000` | `0.000068` |
| XGBoost (`X1`, iter `6`) | `0.000534` | `0.000084` | `41.37x` | `0.982748` | `0.000096` | `0 / 6` | `1,467` | `0.0000` | `0.000000` |
| Hybrid (`alpha=0.05`) | `0.001009` | `0.000004` | `2.02x` | `0.697083` | `0.000033` | `0 / 6` | `201,302` | `0.0000` | `0.000000` |

- **Inclusive Held-Out Sensitivity (`9` Positives: `6 C19932` + `3 C17693`):** XGBoost AP `0.000172` (`0/9`), LogReg AP `0.000060` (`5/9`), Rule `C3` AP `0.000003` (`0/9`), Hybrid AP `0.000006` (`0/9`).
- **Retrospective Matched Alert Budgets (`10/h`, `50/h`, `100/h`, `100/M`, `500/M`, `1000/M`, `5000/M`):** **All four models achieved `0/6` strict recall** (and `0/9` inclusive recall) under the frozen tie policy. Top-score ties (`5,348` rows for LogReg; `879` rows for XGBoost) invalidated `10–100/h` and `100/M` budget caps, and `29,308` deterministic binary `C3` triggers rendered all four `3.0 h` OR-union budgets (`30/150/300/600`) infeasible.
- **Validation Ablations Summary (`A`–`E`):** Removing context (`C_rolling_only` XGBoost AP `0.000153`, yet `0.001698` within `NTLM/Network/LogOn`) or removing rolling features (`B_context_only` XGBoost AP `0.000194`) dropped validation ranking materially below combined `A_full` (`0.001648`), while excluding `lanl_rel_hour_mod24` (`D`: `0.001548`) preserved most signal.

---

## 4. Key Scientific & Engineering Limitations

1. **Extreme Positive Scarcity & Single-Host Test Support:** Six strict test positives mean one event changes recall by `16.7 percentage points`, and all `6` come from one source host (`C19932`), precluding statistically powered cross-host generalization claims.
2. **Severe Cross-Split AP Drop & Threshold Non-Transfer:** XGBoost AP fell `19.6x` from validation (`0.001648`, predominantly `C17693`) to strict test (`0.000084`, `C19932`). Its frozen validation cutoff (`0.000534`) yielded `0/6` recall (`1,467` alerts) while LogReg reached `3/6` recall only with `44,366` unannotated alerts (`14,789.7/h`, precision `6.8e-5`).
3. **Negative Hybrid Result:** Continuous blending (`alpha=0.05`) degraded XGBoost test AP by `21x` (`0.000084 -> 0.000004`, `0/6` recall at `201,302` alerts), and naive OR-union flooded operator budgets.
4. **Domain Mismatch with Windows Endpoints:** `lanl_cyber1` lacks native Event `4624/4625`, Windows LogonTypes, `LOCAL_SAM` vs `DOMAIN` `target_account_id` isolation, and remote source IPs (`auth_anomaly_features_v1`). Zero LANL parameters or thresholds transfer to native Windows endpoints.

---

## 5. External Artifact Fingerprints (`D:\TGAM-SOC-Datasets\lanl_cyber1\artifacts\phase3c_v1.0.0\`)

| Artifact | SHA-256 Digest |
|---|---|
| `locked_test_evaluation_v1.1.0.json` | `84790ec17650d6f3448b58352a4dc02f3707556fd195e957e55eb2202306d455` |
| `PHASE3C_LANL_RESEARCH_REPORT_v1.1.0.md` | `470ea4076c08dd3efc0f5bac2756d5793e1f4ff7aaf910539282ccc4e7450c5e` |
| `execution_locks/phase3c_test_81970c7366b2e8cee6fd0151.completed.json` (`run_id: db53cea70e86498486ff769a6f7b5d5e`) | `5f05af390b82f75160066f29be1b12ec034562ad1e83c2377e3dce1df8716c25` |
| `experiment_protocol_v1.0.0.json` | `6e6363e802988d49c1a8b8d9a9b59b58cc046e2656a248c3730ac4c925b6bff0` |
| `phase3c_validation_results_v1.0.0.json` | `1768f9c22ac2165f582fe7d8c9ba61dd45953ef556721ff8b9b57154f5eba280` |
| `ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json` (LF) | `3b69159ee12493cb2787bfdee8439081afb9558316034c57445e799848a82cf9` |
| `evaluation_compatibility_v1.1.0.json` | `a6ce7950dad12db7a72de4800ea28b4c5c4430bbec34a538049c8aa0657a320f` |
| `phase3c_commit_provenance_v1.1.0.json` | `9247338547268701b857fc12643260862c99a2710866db97cfaab55953702f7f` |
