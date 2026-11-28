"""
Targeted Deterministic Unit & CLI Regression Tests for Phase 3C LANL Benchmark Pipeline:
- Dataset/manifest verification & reproducible extraction/building
- Feature allowlist, ordering, label exclusion, train-only preprocessing
- Locked held-out test access restrictions
- Deterministic metrics, matched alert budgets, tie handling, non-duplicative hybrid union
- Model serialization, SHA-256 integrity, schema/predictor rejection, and reproducible runs

Uses ONLY small synthetic deterministic fixtures (never mutates or depends on external D: datasets).
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import shutil

import numpy as np
import pandas as pd
import pytest

from ml.lanl_benchmark.cli import main as lanl_cli_main
from ml.lanl_benchmark.dataset_ops import (
    LanlExtractBlockBounds,
    build_reproducible_lanl_subset,
    extract_lanl_contiguous_blocks,
    verify_accepted_lanl_dataset,
)
from ml.lanl_benchmark.experiment import (
    LockedTestExecutionError,
    compute_locked_test_experiment_id,
    describe_comparative_test_scope,
    generate_benchmark_markdown_report,
    run_comparative_locked_test_evaluation,
    run_locked_test_evaluation,
    run_phase3c_training_and_validation,
    verify_validation_compatibility_and_write_records,
)
from ml.lanl_benchmark.metrics import (
    compute_comprehensive_metrics,
    evaluate_matched_alert_budgets,
)
from ml.lanl_benchmark.models import (
    ArtifactVerificationError,
    DEFAULT_DETERMINISTIC_CANDIDATES,
    LanlCountThresholdRule,
    LanlPreprocessor,
    evaluate_hybrid_combinations,
    load_and_verify_artifact_bundle,
    predict_with_loaded_artifact,
    save_research_artifact_bundle,
)
from ml.lanl_benchmark.pipeline import LanlBlockSpec
from ml.lanl_benchmark.protocol import (
    ABLATION_MODE_SPEC,
    EVALUATION_SOURCE_FILES_FOR_FINGERPRINT_V2,
    PartitionAccessError,
    TRACKED_ML_SOURCE_FILES_FOR_FINGERPRINT,
    build_frozen_protocol,
    compute_evaluation_source_fingerprint_v2,
    compute_source_tree_fingerprint,
    get_ablation_predictors,
    load_lanl_partition,
    validate_predictor_allowlist,
    verify_frozen_protocol,
)
from ml.lanl_benchmark.schema import LANL_MODEL_INPUT_COLUMNS, LANL_SCHEMA_VERSION


def _write_gz(path: Path, lines: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", newline="\n") as f:
        for ln in lines:
            f.write(ln + "\n")
    return path


def _build_synthetic_three_partition_dataset(base_dir: Path) -> tuple[Path, dict]:
    """
    Creates a tiny 3-block synthetic LANL `.csv.gz` + `redteam.txt.gz` corpus and builds
    schema-pinned Parquet partitions (`train`, `val`, `test`) inside `tmp_path`.
    """
    raw_auth = []
    # Train block: extract_start=1, eval_start=901, eval_end=1500
    t_vals_tr = list(range(1, 901, 20)) + list(range(901, 1450, 10))
    for i, t in enumerate(t_vals_tr):
        # Benign normal Kerberos traffic from C10 -> C20
        raw_auth.append(f"{t},U1@DOM1,U1@DOM1,C10,C20,Kerberos,Network,LogOn,Success")
        if i % 4 == 0:
            raw_auth.append(f"{t},U2@DOM1,U2@DOM1,C10,C21,?,Service,TGS,Success")
        # Occasional benign failures on C10
        if t in (921, 931, 1001):
            raw_auth.append(f"{t},U3@DOM1,U3@DOM1,C10,C22,NTLM,Interactive,LogOn,Fail")
    # Inject synthetic red-team compromise activity on train (C_ATK1 -> C_V1/C_V2)
    for t in (951, 961, 971, 981):
        raw_auth.append(f"{t},U9@DOM1,U9@DOM1,C_ATK1,C_V{t % 3 + 1},NTLM,Network,LogOn,Success")
        raw_auth.append(f"{t},U9@DOM1,U9@DOM1,C_ATK1,C_V{(t + 1) % 3 + 1},NTLM,Network,LogOn,Fail")

    # Val block (gap >= 900s): extract_start=2500, eval_start=3400, eval_end=4000
    for i, t in enumerate(range(2500, 3950, 10)):
        raw_auth.append(f"{t},U1@DOM1,U1@DOM1,C10,C20,Kerberos,Network,LogOn,Success")
        if t in (3450, 3550):
            # Include an unseen truncated auth_type in validation to test train-only OHE fallback
            raw_auth.append(f"{t},U4@DOM1,U4@DOM1,C12,C23,MICROSOFT_UNSEEN_TRUNC,Network,LogOn,Success")
    # Val strict + 1 ambiguous redteam match
    for t in (3500, 3510, 3520):
        raw_auth.append(f"{t},U9@DOM1,U9@DOM1,C_ATK1,C_V1,NTLM,Network,LogOn,Success")
    # Ambiguous multiplicity=2 at t=3600
    raw_auth.append("3600,U8@DOM1,U8@DOM1,C_ATK2,C_V2,NTLM,Network,LogOn,Success")
    raw_auth.append("3600,U8@DOM1,U8@DOM1,C_ATK2,C_V2,NTLM,Network,LogOn,Fail")

    # Test block (gap >= 900s): extract_start=5000, eval_start=5900, eval_end=6400
    for t in range(5000, 6350, 15):
        raw_auth.append(f"{t},U1@DOM1,U1@DOM1,C10,C20,Kerberos,Network,LogOn,Success")
    for t in (6005, 6020):
        raw_auth.append(f"{t},U7@DOM1,U7@DOM1,C_ATK2,C_V5,NTLM,Network,LogOn,Success")

    # Ensure strictly monotonic time ordering in synthetic stream
    raw_auth.sort(key=lambda ln: int(ln.split(",", 1)[0]))
    auth_gz = _write_gz(base_dir / "raw" / "auth.txt.gz", raw_auth)
    rt_gz = _write_gz(
        base_dir / "raw" / "redteam.txt.gz",
        [
            "951,U9@DOM1,C_ATK1,C_V1",
            "961,U9@DOM1,C_ATK1,C_V2",
            "971,U9@DOM1,C_ATK1,C_V3",
            "981,U9@DOM1,C_ATK1,C_V1",
            "3500,U9@DOM1,C_ATK1,C_V1",
            "3510,U9@DOM1,C_ATK1,C_V1",
            "3520,U9@DOM1,C_ATK1,C_V1",
            "3600,U8@DOM1,C_ATK2,C_V2",
            "6005,U7@DOM1,C_ATK2,C_V5",
            "6020,U7@DOM1,C_ATK2,C_V5",
        ],
    )

    bounds = (
        LanlExtractBlockBounds("b_train", "train", 1, 901, 1500),
        LanlExtractBlockBounds("b_val", "val", 2500, 3400, 4000),
        LanlExtractBlockBounds("b_test", "test", 5000, 5900, 6400),
    )
    blocks_dir = base_dir / "raw_blocks"
    extract_lanl_contiguous_blocks(auth_gz, bounds, blocks_dir)

    specs = [
        LanlBlockSpec(b.name, b.split_role, blocks_dir / f"{b.name}.csv.gz", b.extract_start, b.eval_start, b.eval_end, 900)
        for b in bounds
    ]
    proc_dir = base_dir / "processed"
    build_reproducible_lanl_subset(
        raw_blocks_dir=blocks_dir,
        redteam_path=rt_gz,
        output_dir=proc_dir,
        block_specs=specs,
        dataset_version="1.0.0",
        source_raw_metadata={"synthetic_fixture": True},
        created_at_utc_override="2026-11-28T00:00:00Z",
    )
    verified = verify_accepted_lanl_dataset(proc_dir, expected_manifest_sha256=None)
    return proc_dir, verified


def test_allowlist_and_predictor_ordering_enforcement():
    validate_predictor_allowlist(LANL_MODEL_INPUT_COLUMNS, expected_order=LANL_MODEL_INPUT_COLUMNS)
    assert len(get_ablation_predictors("full")) == 21
    assert len(get_ablation_predictors("context_only")) == 5
    assert len(get_ablation_predictors("rolling_only")) == 14
    assert len(get_ablation_predictors("full_no_rel_hour")) == 19
    assert "lanl_rel_hour_mod24" not in get_ablation_predictors("full_no_rel_hour")
    assert "lanl_rel_hour_available" not in get_ablation_predictors("full_no_rel_hour")

    for bad_col in ("label", "source_computer", "time_rel", "record_seq", "is_ambiguous_match", "windows_event_id"):
        with pytest.raises(ValueError, match="Forbidden|outside"):
            validate_predictor_allowlist(list(LANL_MODEL_INPUT_COLUMNS[:-1]) + [bad_col])

    reversed_order = list(reversed(LANL_MODEL_INPUT_COLUMNS))
    with pytest.raises(ValueError, match="ordering mismatch"):
        validate_predictor_allowlist(reversed_order, expected_order=LANL_MODEL_INPUT_COLUMNS)


def test_dataset_verification_tamper_rejection_and_no_overwrite(tmp_path: Path):
    proc_dir, verified = _build_synthetic_three_partition_dataset(tmp_path)
    assert verified["status"] == "VERIFIED"
    assert verified["ambiguous_total_rows"] == 2
    assert verified["strict_total_positives"] == 9  # 4 train + 3 val + 2 test (excl 2 ambig at t=3600)
    assert verified["inclusive_total_positives"] == 11

    # Refusing overwrite without flag
    with pytest.raises(FileExistsError):
        extract_lanl_contiguous_blocks(
            tmp_path / "raw" / "auth.txt.gz",
            (LanlExtractBlockBounds("b_train", "train", 1, 901, 1500),),
            tmp_path / "raw_blocks",
            overwrite=False,
        )

    # Corrupting a Parquet byte fails SHA-256 verification
    val_pq = proc_dir / "b_val_v1.0.0.parquet"
    raw_bytes = bytearray(val_pq.read_bytes())
    raw_bytes[10] ^= 0xFF
    val_pq.write_bytes(bytes(raw_bytes))
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_accepted_lanl_dataset(proc_dir, expected_manifest_sha256=verified["manifest_sha256"])


def test_label_exclusion_train_only_preprocessing_and_locked_test_guard(tmp_path: Path):
    proc_dir, verified = _build_synthetic_three_partition_dataset(tmp_path)

    # Locked test access must fail closed unless explicitly authorized
    with pytest.raises(PartitionAccessError, match="locked"):
        load_lanl_partition(proc_dir, verified, split_role="test", allow_locked_test=False)

    tr_part = load_lanl_partition(proc_dir, verified, split_role="train", exclude_ambiguous=True, allow_locked_test=False)
    va_strict = load_lanl_partition(proc_dir, verified, split_role="val", exclude_ambiguous=True, allow_locked_test=False)
    va_inc = load_lanl_partition(proc_dir, verified, split_role="val", exclude_ambiguous=False, allow_locked_test=False)

    assert list(tr_part.X_df.columns) == list(LANL_MODEL_INPUT_COLUMNS)
    assert va_strict.ambiguous_excluded_rows == 2
    assert va_inc.retained_rows - va_strict.retained_rows == 2
    assert va_strict.positive_rows == 3
    assert va_inc.positive_rows == 5

    # Verify preprocessor fits ONLY on train and maps unseen validation categories cleanly
    pp = LanlPreprocessor(LANL_MODEL_INPUT_COLUMNS, ablation_mode="full").fit(tr_part.X_df)
    assert "MICROSOFT_UNSEEN_TRUNC" not in pp.categories_by_col["auth_type_cat"]
    X_val_csr = pp.transform_linear_sparse(va_strict.X_df)
    assert X_val_csr.shape[0] == len(va_strict.X_df)
    X_val_xgb = pp.transform_xgb_frame(va_strict.X_df)
    # Unseen category in val transforms to NaN category without error
    assert X_val_xgb["auth_type_cat"].isna().sum() >= 2

    # Wrong column order raises immediately
    reordered = va_strict.X_df[list(reversed(LANL_MODEL_INPUT_COLUMNS))]
    with pytest.raises(ValueError, match="order mismatch"):
        pp.transform_xgb_frame(reordered)


def test_metrics_tie_handling_matched_budgets_and_non_duplicative_hybrid(tmp_path: Path):
    # Construct massive score tie at top so budget cap tests tie-safety cleanly
    n = 10_000
    y = np.zeros(n, dtype=np.int32)
    y[:10] = 1
    scores_tied = np.zeros(n, dtype=np.float64)
    scores_tied[:200] = 1.0  # 200 identical top scores!

    budgets = evaluate_matched_alert_budgets(
        y_true=y,
        scores=scores_tied,
        interval_hours=1.0,
        alerts_per_hour_budgets=(50.0, 250.0),
        alerts_per_million_budgets=(),
    )
    b50, b250 = budgets[0], budgets[1]
    # Tie group of 200 > budget 50 -> must stay strictly <= 50 (0 alerts) & flag tie block accurately!
    assert b50["achieved_alerts"] == 0
    assert b50["tie_blocked_exact_budget"] is True
    assert b50["next_tie_group_alerts"] == 200
    assert b50["next_tie_group_tp"] == 10
    # Budget 250 >= 200 -> captures full 200 tie group cleanly
    assert b250["achieved_alerts"] == 200
    assert b250["tp_redteam_matched"] == 10

    # Comprehensive metrics sanity check
    scores_grad = np.linspace(0.9, 0.1, n)
    scores_grad[:10] = np.linspace(1.0, 0.91, 10)
    ntlm_mask = np.ones(n, dtype=bool)
    hosts = np.array(["C1"] * n, dtype=object)
    comp = compute_comprehensive_metrics(
        y_true=y,
        scores=scores_grad,
        split_role="val",
        interval_hours=1.0,
        ntlm_network_logon_mask=ntlm_mask,
        source_computers=hosts,
        xgboost_aucpr_reported=0.99,
    )
    assert comp["sklearn_average_precision"] == pytest.approx(1.0, abs=1e-6)
    assert comp["xgboost_aucpr_reported"] == pytest.approx(0.99, abs=1e-6)
    assert comp["ntlm_network_logon_slice"]["positives"] == 10

    # Hybrid OR-union avoids double-counting observations triggered by both rule and XGB
    proc_dir, verified = _build_synthetic_three_partition_dataset(tmp_path)
    va_part = load_lanl_partition(proc_dir, verified, "val", exclude_ambiguous=True)
    rule_obj = LanlCountThresholdRule(DEFAULT_DETERMINISTIC_CANDIDATES[-1], score_cap_p99=5.0)
    fake_xgb = np.linspace(0.01, 0.99, len(va_part.y))
    hyb = evaluate_hybrid_combinations(va_part, rule_obj, fake_xgb, alphas=(0.15,))
    for item in hyb["or_union_deduplicated_budgets"]:
        # Unique alerted rows must never exceed total validation rows or configured cap unless rule itself already exceeded
        assert item["deduplicated_union_alerts"] <= max(item["budget_alerts_target"], item["rule_trigger_alerts"])


def test_reproducible_training_artifact_integrity_and_locked_test_cli(tmp_path: Path):
    proc_dir, verified = _build_synthetic_three_partition_dataset(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]
    art1 = tmp_path / "art1"
    art2 = tmp_path / "art2"

    small_lr = [{"id": "LR_test", "C": 1.0, "class_weight": None, "max_iter": 100}]
    small_xgb = [{"id": "X_test", "scale_pos_weight": 1.0, "max_depth": 2, "min_child_weight": 1, "reg_lambda": 1.0}]
    xgb_over = {"n_estimators": 8, "early_stopping_rounds": 4, "n_jobs": 1}

    res1 = run_phase3c_training_and_validation(
        processed_dir=proc_dir,
        artifacts_dir=art1,
        repo_root=repo_root,
        expected_manifest_sha256=verified["manifest_sha256"],
        logreg_configs=small_lr,
        xgb_candidates=small_xgb,
        xgb_base_override=xgb_over,
    )
    res2 = run_phase3c_training_and_validation(
        processed_dir=proc_dir,
        artifacts_dir=art2,
        repo_root=repo_root,
        expected_manifest_sha256=verified["manifest_sha256"],
        logreg_configs=small_lr,
        xgb_candidates=small_xgb,
        xgb_base_override=xgb_over,
    )

    # Bitwise/numeric reproducibility on identical seed & synthetic fixture
    ap1 = res1["tier3_xgboost"]["candidates"][0]["validation_metrics"]["sklearn_average_precision"]
    ap2 = res2["tier3_xgboost"]["candidates"][0]["validation_metrics"]["sklearn_average_precision"]
    assert ap1 == ap2
    assert res1["locked_test_gate"]["locked_test_authorized"] is False

    # Artifact tampering & schema/predictor mismatch rejection
    xgb_bundle_dir = art1 / "bundles" / "xgb_lanl_v1"
    loaded = load_and_verify_artifact_bundle(xgb_bundle_dir, expected_schema_version=LANL_SCHEMA_VERSION, expected_predictors=LANL_MODEL_INPUT_COLUMNS)
    assert loaded["metadata"]["research_only"] is True
    assert loaded["metadata"]["native_windows_deployment_allowed"] is False

    # Missing artifact fails closed
    with pytest.raises(ArtifactVerificationError, match="Missing artifact"):
        load_and_verify_artifact_bundle(art1 / "bundles" / "does_not_exist")

    # Wrong predictor order fails closed
    with pytest.raises(ArtifactVerificationError, match="Predictor column order mismatch"):
        load_and_verify_artifact_bundle(xgb_bundle_dir, expected_predictors=list(reversed(LANL_MODEL_INPUT_COLUMNS)))

    # SHA-256 tamper rejection
    ubj_file = xgb_bundle_dir / "xgb_lanl_v1.ubj"
    orig_ubj = ubj_file.read_bytes()
    ubj_file.write_bytes(orig_ubj + b"\x00")
    with pytest.raises(ArtifactVerificationError, match="SHA-256 mismatch"):
        load_and_verify_artifact_bundle(xgb_bundle_dir)
    ubj_file.write_bytes(orig_ubj)  # restore

    # CLI checks: verify-dataset, validate-config, evaluate-val, legacy single-bundle gate refusal, generate-report
    proto_path = art1 / "experiment_protocol_v1.0.0.json"
    assert lanl_cli_main(["verify-dataset", "--processed-dir", str(proc_dir), "--expected-manifest-sha256", "NONE"]) == 0
    assert lanl_cli_main(["validate-config", "--verify-existing", str(proto_path)]) == 0
    assert lanl_cli_main(["evaluate-val", "--processed-dir", str(proc_dir), "--bundle-dir", str(xgb_bundle_dir), "--expected-manifest-sha256", "NONE"]) == 0

    # Legacy single-bundle evaluator refuses execution without --authorize-locked-test
    with pytest.raises(PartitionAccessError, match="refused"):
        run_locked_test_evaluation(proc_dir, proto_path, xgb_bundle_dir, authorize_locked_test=False, expected_manifest_sha256=None)

    # Authorized single-bundle synthetic test helper writes atomic output + checksum sidecar
    test_out = tmp_path / "synthetic_locked_test_res.json"
    run_locked_test_evaluation(
        proc_dir,
        proto_path,
        xgb_bundle_dir,
        output_path=test_out,
        authorize_locked_test=True,
        expected_manifest_sha256=verified["manifest_sha256"],
    )
    assert test_out.exists()
    assert test_out.with_suffix(".json.sha256").exists()

    # Markdown report generation from results JSON
    rep_md = tmp_path / "report.md"
    assert lanl_cli_main(["generate-report", "--results-json", str(res1["results_json_path"]), "--report-md", str(rep_md)]) == 0
    assert "Locked Held-Out Test Gate" in rep_md.read_text(encoding="utf-8")

    # Verify all four bundle types load/predict identically & fail closed on incompatible metadata
    va_sample = load_lanl_partition(proc_dir, verified, split_role="val", exclude_ambiguous=True).X_df
    for bundle_name in ("lanl_count_threshold_v1", "logreg_lanl_v1", "xgb_lanl_v1", "hybrid_rule_plus_xgb_lanl_v1"):
        b_dir = art1 / "bundles" / bundle_name
        bundle = load_and_verify_artifact_bundle(b_dir, expected_schema_version=LANL_SCHEMA_VERSION)
        preds = predict_with_loaded_artifact(bundle["model"], bundle["preprocessor"], bundle["metadata"]["model_type"], va_sample)
        assert len(preds) == len(va_sample)
        assert np.all(np.isfinite(preds))

    # Reject wrong schema_version and research_only=False tampering cleanly via metadata test copy
    bad_dir = tmp_path / "bad_bundle"
    shutil.copytree(xgb_bundle_dir, bad_dir)
    meta_p = bad_dir / "artifact_metadata.json"
    meta_sha_p = bad_dir / "artifact_metadata.json.sha256"
    meta_obj = json.loads(meta_p.read_text(encoding="utf-8"))
    meta_obj["feature_schema_version"] = "auth_anomaly_features_v1"
    meta_p.write_text(json.dumps(meta_obj, indent=2), encoding="utf-8")
    meta_sha_p.unlink()  # bypass outer sha check to isolate schema rejection
    with pytest.raises(ArtifactVerificationError, match="Incompatible feature_schema_version"):
        load_and_verify_artifact_bundle(bad_dir, expected_schema_version=LANL_SCHEMA_VERSION)

    meta_obj["feature_schema_version"] = LANL_SCHEMA_VERSION
    meta_obj["research_only"] = False
    meta_p.write_text(json.dumps(meta_obj, indent=2), encoding="utf-8")
    with pytest.raises(ArtifactVerificationError, match="research_only"):
        load_and_verify_artifact_bundle(bad_dir, expected_schema_version=LANL_SCHEMA_VERSION)


def test_metrics_rejects_non_finite_scores_and_matches_sklearn_ap():
    from sklearn.metrics import average_precision_score

    y = np.array([1, 0, 1, 0, 0, 0], dtype=np.int32)
    s = np.array([0.9, 0.4, 0.4, 0.1, 0.05, 0.0], dtype=np.float64)
    comp = compute_comprehensive_metrics(y_true=y, scores=s, split_role="val", interval_hours=1.0)
    assert comp["sklearn_average_precision"] == pytest.approx(float(average_precision_score(y, s)), abs=1e-6)

    for bad_val in (np.nan, np.inf, -np.inf):
        s_bad = s.copy()
        s_bad[0] = bad_val
        with pytest.raises(ValueError, match="NaN or Inf"):
            compute_comprehensive_metrics(y_true=y, scores=s_bad, split_role="val")


def _build_comparative_eval_fixture(tmp_path: Path) -> dict:
    """
    Creates a synthetic 3-partition dataset WITH ambiguous matches in BOTH `val` and `test`,
    trains all 4 comparative bundles (`rule`, `logreg`, `xgb`, `hybrid`), and constructs an
    anchored evaluation spec in `tmp_path`. Never touches external D: datasets.
    """
    raw_auth = []
    for i, t in enumerate(list(range(1, 901, 20)) + list(range(901, 1450, 10))):
        raw_auth.append(f"{t},U1@DOM1,U1@DOM1,C10,C20,Kerberos,Network,LogOn,Success")
        if i % 4 == 0:
            raw_auth.append(f"{t},U2@DOM1,U2@DOM1,C10,C21,?,Service,TGS,Success")
        if t in (921, 931, 1001):
            raw_auth.append(f"{t},U3@DOM1,U3@DOM1,C10,C22,NTLM,Interactive,LogOn,Fail")
    for t in (951, 961, 971, 981):
        raw_auth.append(f"{t},U9@DOM1,U9@DOM1,C_ATK1,C_V{t % 3 + 1},NTLM,Network,LogOn,Success")
        raw_auth.append(f"{t},U9@DOM1,U9@DOM1,C_ATK1,C_V{(t + 1) % 3 + 1},NTLM,Network,LogOn,Fail")

    for t in range(2500, 3950, 10):
        raw_auth.append(f"{t},U1@DOM1,U1@DOM1,C10,C20,Kerberos,Network,LogOn,Success")
    for t in (3500, 3510, 3520):
        raw_auth.append(f"{t},U9@DOM1,U9@DOM1,C_ATK1,C_V1,NTLM,Network,LogOn,Success")
    raw_auth.append("3600,U8@DOM1,U8@DOM1,C_ATK2,C_V2,NTLM,Network,LogOn,Success")
    raw_auth.append("3600,U8@DOM1,U8@DOM1,C_ATK2,C_V2,NTLM,Network,LogOn,Fail")

    for t in range(5000, 6350, 15):
        raw_auth.append(f"{t},U1@DOM1,U1@DOM1,C10,C20,Kerberos,Network,LogOn,Success")
    for t in (6005, 6020):
        raw_auth.append(f"{t},U7@DOM1,U7@DOM1,C_ATK2,C_V5,NTLM,Network,LogOn,Success")
    # Ambiguous multiplicity=2 in test block (strict=2 positives, inclusive=4 positives)
    raw_auth.append("6100,U6@DOM1,U6@DOM1,C_ATK2,C_V6,NTLM,Network,LogOn,Success")
    raw_auth.append("6100,U6@DOM1,U6@DOM1,C_ATK2,C_V6,NTLM,Network,LogOn,Fail")

    raw_auth.sort(key=lambda ln: int(ln.split(",", 1)[0]))
    auth_gz = _write_gz(tmp_path / "raw" / "auth.txt.gz", raw_auth)
    rt_gz = _write_gz(
        tmp_path / "raw" / "redteam.txt.gz",
        [
            "951,U9@DOM1,C_ATK1,C_V1",
            "961,U9@DOM1,C_ATK1,C_V2",
            "971,U9@DOM1,C_ATK1,C_V3",
            "981,U9@DOM1,C_ATK1,C_V1",
            "3500,U9@DOM1,C_ATK1,C_V1",
            "3510,U9@DOM1,C_ATK1,C_V1",
            "3520,U9@DOM1,C_ATK1,C_V1",
            "3600,U8@DOM1,C_ATK2,C_V2",
            "6005,U7@DOM1,C_ATK2,C_V5",
            "6020,U7@DOM1,C_ATK2,C_V5",
            "6100,U6@DOM1,C_ATK2,C_V6",
        ],
    )
    bounds = (
        LanlExtractBlockBounds("b_train", "train", 1, 901, 1500),
        LanlExtractBlockBounds("b_val", "val", 2500, 3400, 4000),
        LanlExtractBlockBounds("b_test", "test", 5000, 5900, 6400),
    )
    blocks_dir = tmp_path / "raw_blocks"
    extract_lanl_contiguous_blocks(auth_gz, bounds, blocks_dir)
    specs = [
        LanlBlockSpec(b.name, b.split_role, blocks_dir / f"{b.name}.csv.gz", b.extract_start, b.eval_start, b.eval_end, 900)
        for b in bounds
    ]
    proc_dir = tmp_path / "processed"
    build_reproducible_lanl_subset(
        raw_blocks_dir=blocks_dir,
        redteam_path=rt_gz,
        output_dir=proc_dir,
        block_specs=specs,
        dataset_version="1.0.0",
        source_raw_metadata={"synthetic_fixture": True},
        created_at_utc_override="2026-11-28T00:00:00Z",
    )
    verified = verify_accepted_lanl_dataset(proc_dir, expected_manifest_sha256=None)

    art_dir = tmp_path / "artifacts"
    repo_root = Path(__file__).resolve().parents[2]
    res = run_phase3c_training_and_validation(
        processed_dir=proc_dir,
        artifacts_dir=art_dir,
        repo_root=repo_root,
        expected_manifest_sha256=verified["manifest_sha256"],
        logreg_configs=[{"id": "LR_test", "C": 1.0, "class_weight": None, "max_iter": 100}],
        xgb_candidates=[{"id": "X_test", "scale_pos_weight": 1.0, "max_depth": 2, "min_child_weight": 1, "reg_lambda": 1.0}],
        xgb_base_override={"n_estimators": 6, "early_stopping_rounds": 3, "n_jobs": 1},
    )

    from ml.lanl_benchmark.dataset_ops import compute_file_sha256
    import xgboost as xgb

    eval_bundles = []
    for name in ("lanl_count_threshold_v1", "logreg_lanl_v1", "xgb_lanl_v1", "hybrid_rule_plus_xgb_lanl_v1"):
        b_dir = art_dir / "bundles" / name
        meta_p = b_dir / "artifact_metadata.json"
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        entry = {
            "ablation_mode": meta["ablation_mode"],
            "bundle_subdir": f"bundles/{name}",
            "frozen_operating_threshold": float(meta["validation_summary"]["f1_optimal_val_operating_point"]["threshold"]),
            "hyperparameters": meta["hyperparameters"],
            "label_policy": meta["label_policy"],
            "metadata_sha256": compute_file_sha256(meta_p),
            "model_format": meta["model_format"],
            "model_name": meta["model_name"],
            "model_sha256": meta["model_sha256"],
            "model_type": meta["model_type"],
            "ordered_predictors": meta["ordered_predictors"],
            "preprocessor_sha256": meta.get("preprocessor_sha256"),
            "training_dataset_manifest_sha256": meta["training_dataset_manifest_sha256"],
        }
        if name == "lanl_count_threshold_v1":
            best_r = next(c for c in res["tier1_deterministic"]["candidates"] if c["rule_id"] == res["tier1_deterministic"]["best_candidate_id"])
            entry["original_binary_threshold"] = float(best_r["train_p99_cap"])
            entry["rule_score_cap_p99"] = float(best_r["train_p99_cap"])
        if name == "xgb_lanl_v1":
            clf = xgb.XGBClassifier()
            clf.load_model(b_dir / meta["model_file"])
            entry["expected_best_iteration"] = int(clf.best_iteration)
        if name == "hybrid_rule_plus_xgb_lanl_v1":
            entry["alpha_rule_weight"] = float(meta["hyperparameters"]["alpha_rule_weight"])
            entry["hybrid_xgb_ubj_sha256"] = compute_file_sha256(b_dir / "hybrid_rule_plus_xgb_lanl_v1_xgb.ubj")
            entry["expected_best_iteration"] = int(res["tier3_xgboost"]["candidates"][0]["best_iteration"])
            best_r = next(c for c in res["tier1_deterministic"]["candidates"] if c["rule_id"] == res["tier1_deterministic"]["best_candidate_id"])
            entry["rule_score_cap_p99"] = float(best_r["train_p99_cap"])
        eval_bundles.append(entry)

    part_map = {}
    for p in verified["partitions"]:
        part_map[p["split_role"]] = {
            "ambiguous_rows": p["ambiguous_rows"],
            "file": p["file"],
            "inclusive_positives": p["inclusive_positives"],
            "inclusive_rows": p["inclusive_rows"],
            "interval_hours": 3.0 if p["split_role"] == "test" else 5.0,
            "name": p["name"],
            "sha256": p["sha256"],
            "strict_positives": p["strict_positives"],
            "strict_rows": p["strict_rows"],
        }

    eval_spec = {
        "spec_version": "1.0.0",
        "schema_version": LANL_SCHEMA_VERSION,
        "research_only": True,
        "native_windows_deployment_allowed": False,
        "approved_dataset_manifest_sha256": verified["manifest_sha256"],
        "expected_protocol_sha256": res["protocol_sha256"],
        "expected_training_source_tree_sha256_v1": compute_source_tree_fingerprint(repo_root)["source_tree_sha256"],
        "expected_validation_results_sha256": res["results_json_sha256"],
        "expected_partitions": part_map,
        "evaluated_bundles": eval_bundles,
        "excluded_ablation_models": ["B_context_only", "C_rolling_only", "D_full_no_rel_hour"],
        "hybrid_or_union_rate_budgets_per_hour": [10.0, 50.0, 100.0, 200.0],
        "test_interval_hours": 3.0,
        "tie_handling_policy": "ties_grouped_conservative_budget_strictly_at_or_below_cap",
        "single_shot_protection_note": "Synthetic test fixture single-shot protection.",
    }
    eval_spec_path = tmp_path / "phase3c_eval_spec.json"
    eval_spec_path.write_text(json.dumps(eval_spec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "proc_dir": proc_dir,
        "verified": verified,
        "art_dir": art_dir,
        "proto_path": art_dir / "experiment_protocol_v1.0.0.json",
        "eval_spec_path": eval_spec_path,
        "eval_spec": eval_spec,
        "train_res": res,
        "repo_root": repo_root,
    }


def test_comparative_cli_describe_scope_and_locked_test_single_shot_gates(tmp_path: Path, monkeypatch):
    import ml.lanl_benchmark.experiment as exp_mod

    fx = _build_comparative_eval_fixture(tmp_path)
    proc_dir = fx["proc_dir"]
    art_dir = fx["art_dir"]
    proto_path = fx["proto_path"]
    eval_spec_path = fx["eval_spec_path"]
    eval_spec = fx["eval_spec"]

    # 14. --describe-scope must succeed WITHOUT loading test Parquet arrays or creating locks
    monkeypatch.setattr(exp_mod, "load_lanl_partition", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("test Parquet must not load during --describe-scope")))
    assert lanl_cli_main([
        "evaluate-test",
        "--processed-dir", str(proc_dir),
        "--artifacts-dir", str(art_dir),
        "--protocol", str(proto_path),
        "--evaluation-spec", str(eval_spec_path),
        "--describe-scope",
    ]) == 0
    scope = describe_comparative_test_scope(proc_dir, art_dir, proto_path, eval_spec_path)
    assert scope["test_arrays_loaded"] is False
    assert scope["lock_state"]["status"] == "UNLOCKED"
    assert not (art_dir / "execution_locks").exists()
    assert scope["test_or_union_budget_caps"] == {"10_per_hour": 30, "50_per_hour": 150, "100_per_hour": 300, "200_per_hour": 600}
    monkeypatch.undo()

    # 3. Missing --authorize-locked-test fails closed without creating a lock
    out1 = tmp_path / "locked_out_1.json"
    with pytest.raises(PartitionAccessError, match="authorize-locked-test"):
        lanl_cli_main([
            "evaluate-test",
            "--processed-dir", str(proc_dir),
            "--artifacts-dir", str(art_dir),
            "--protocol", str(proto_path),
            "--evaluation-spec", str(eval_spec_path),
            "--output", str(out1),
        ])
    assert not out1.exists()
    assert not (art_dir / "execution_locks").exists()

    # 2. Single authorized comparative CLI execution over all 4 frozen bundles (strict + inclusive + 8.0 vs 683.0)
    assert lanl_cli_main([
        "evaluate-test",
        "--processed-dir", str(proc_dir),
        "--artifacts-dir", str(art_dir),
        "--protocol", str(proto_path),
        "--evaluation-spec", str(eval_spec_path),
        "--output", str(out1),
        "--authorize-locked-test",
    ]) == 0
    assert out1.exists() and out1.with_suffix(".json.sha256").exists()
    res = json.loads(out1.read_text(encoding="utf-8"))
    assert res["evaluation_mode"] == "comparative_all_four_frozen_tiers"
    assert set(res["verified_bundles"].keys()) == {
        "lanl_count_threshold_v1",
        "logreg_lanl_v1",
        "xgb_lanl_v1",
        "hybrid_rule_plus_xgb_lanl_v1",
    }
    assert any("B_context_only" in s for s in res["excluded_ablation_models"])
    assert res["primary_strict_test"]["positive_rows"] == 2
    assert res["sensitivity_inclusive_test"]["positive_rows"] == 4
    assert res["sensitivity_inclusive_test"]["retained_rows"] - res["primary_strict_test"]["retained_rows"] == 2
    rule_eval = res["primary_strict_test"]["models"]["lanl_count_threshold_v1"]
    assert "continuous_threshold_8_0_eval" in rule_eval
    assert "binary_trigger_threshold_683_0_eval" in rule_eval
    assert (
        rule_eval["continuous_threshold_8_0_eval"]["selected_operating_point"]["threshold"]
        != rule_eval["binary_trigger_threshold_683_0_eval"]["operating_point"]["threshold"]
    )

    # 4. Existing --output refusal
    with pytest.raises(FileExistsError, match="overwrite"):
        run_comparative_locked_test_evaluation(
            proc_dir, art_dir, out1, proto_path, eval_spec_path, authorize_locked_test=True
        )

    # 5. Completed experiment ID refuses re-execution even when given a different --output path
    out_alt = tmp_path / "different_output_name.json"
    with pytest.raises(LockedTestExecutionError, match="COMPLETED"):
        run_comparative_locked_test_evaluation(
            proc_dir, art_dir, out_alt, proto_path, eval_spec_path, authorize_locked_test=True
        )
    assert not out_alt.exists()

    # Verify compatibility check works on val ONLY without touching test
    compat = verify_validation_compatibility_and_write_records(
        proc_dir, art_dir, fx["repo_root"], proto_path, eval_spec_path, write_compat_files=True
    )
    assert compat["status"] == "COMPATIBLE_INVARIANCE_VERIFIED"
    for mstats in compat["invariance_checks"].values():
        assert mstats["sklearn_ap_abs_diff"] == 0.0
        assert mstats["threshold_abs_diff"] == 0.0
        assert mstats["matched_alert_budgets_original_fields_exact_match"] is True
    assert (art_dir / "evaluation_compatibility_v1.1.0.json.sha256").exists()
    assert (art_dir / "phase3c_validation_compatibility_v1.1.0.json.sha256").exists()


def test_locked_test_concurrency_failed_recovery_and_external_tamper_gates(tmp_path: Path, monkeypatch):
    import joblib
    from ml.lanl_benchmark.dataset_ops import compute_file_sha256

    fx = _build_comparative_eval_fixture(tmp_path)
    proc_dir = fx["proc_dir"]
    art_dir = fx["art_dir"]
    proto_path = fx["proto_path"]
    eval_spec_path = fx["eval_spec_path"]
    eval_spec = fx["eval_spec"]

    exp_id = compute_locked_test_experiment_id(
        eval_spec["expected_protocol_sha256"],
        compute_file_sha256(eval_spec_path),
        eval_spec,
    )
    locks_dir = art_dir / "execution_locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    lock_path = locks_dir / f"{exp_id}.lock.json"

    # 6. Concurrent / active RESERVED lock refuses execution
    lock_path.write_text(json.dumps({"experiment_id": exp_id, "run_id": "run_active_1", "status": "RESERVED"}), encoding="utf-8")
    with pytest.raises(LockedTestExecutionError, match="RESERVED"):
        run_comparative_locked_test_evaluation(
            proc_dir, art_dir, tmp_path / "out_race.json", proto_path, eval_spec_path, authorize_locked_test=True
        )

    # 7a. Failed lock refuses retry without reviewed recovery authorization
    lock_path.write_text(json.dumps({"experiment_id": exp_id, "run_id": "run_failed_1", "status": "FAILED"}), encoding="utf-8")
    with pytest.raises(LockedTestExecutionError, match="FAILED"):
        run_comparative_locked_test_evaluation(
            proc_dir, art_dir, tmp_path / "out_fail.json", proto_path, eval_spec_path, authorize_locked_test=True
        )

    # 7b. Reviewed recovery authorization unlocks FAILED reservation cleanly, then blocks second reuse
    rec_path = tmp_path / "recovery_auth.json"
    rec_path.write_text(
        json.dumps(
            {
                "authorized_by_owner": True,
                "experiment_id": exp_id,
                "prior_run_id": "run_failed_1",
                "reason": "Simulated interrupted run recovery in synthetic unit test.",
                "reviewed_at_utc": "2026-11-28T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    out_rec = tmp_path / "out_recovered.json"
    run_comparative_locked_test_evaluation(
        proc_dir,
        art_dir,
        out_rec,
        proto_path,
        eval_spec_path,
        authorize_locked_test=True,
        recovery_authorization_path=rec_path,
    )
    assert out_rec.exists()
    with pytest.raises(LockedTestExecutionError, match="COMPLETED"):
        run_comparative_locked_test_evaluation(
            proc_dir,
            art_dir,
            tmp_path / "out_after_completed.json",
            proto_path,
            eval_spec_path,
            authorize_locked_test=True,
            recovery_authorization_path=rec_path,
        )

    # 7c. Alternate evaluation spec (modified interval/notes/format) computes identical experiment_id and cannot bypass COMPLETED lock
    from ml.lanl_benchmark.experiment import _enforce_canonical_spec_for_approved_protocol
    alt_spec = json.loads(eval_spec_path.read_text(encoding="utf-8"))
    alt_spec["test_interval_hours"] = 9.0
    alt_spec["single_shot_protection_note"] = "Alternate spec attempt"
    alt_spec_path = tmp_path / "alt_eval_spec.json"
    alt_spec_path.write_text(json.dumps(alt_spec, indent=4) + "\n", encoding="utf-8")
    assert compute_locked_test_experiment_id(
        eval_spec["expected_protocol_sha256"], compute_file_sha256(alt_spec_path), alt_spec
    ) == exp_id
    with pytest.raises(LockedTestExecutionError, match="COMPLETED"):
        run_comparative_locked_test_evaluation(
            proc_dir,
            art_dir,
            tmp_path / "out_via_alt_spec.json",
            proto_path,
            alt_spec_path,
            authorize_locked_test=True,
        )
    with pytest.raises(ArtifactVerificationError, match="Alternate evaluation specification rejected"):
        _enforce_canonical_spec_for_approved_protocol(
            compute_file_sha256(alt_spec_path),
            "6e6363e802988d49c1a8b8d9a9b59b58cc046e2656a248c3730ac4c925b6bff0",
        )

    # 8. External anchor hash mismatch happens BEFORE joblib.load() is ever invoked
    lr_anchor = next(b for b in eval_spec["evaluated_bundles"] if b["model_name"] == "logreg_lanl_v1")
    bad_anchor = dict(lr_anchor, preprocessor_sha256="0" * 64)
    monkeypatch.setattr(joblib, "load", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("joblib.load must NOT run on hash mismatch")))
    with pytest.raises(ArtifactVerificationError, match="anchor"):
        load_and_verify_artifact_bundle(art_dir / "bundles" / "logreg_lanl_v1", expected_anchors=bad_anchor)
    monkeypatch.undo()

    # 9. Replacing BOTH artifact file + metadata + sidecars is rejected by external anchor
    copy_dir = tmp_path / "replaced_lr_bundle"
    shutil.copytree(art_dir / "bundles" / "logreg_lanl_v1", copy_dir)
    m_p = copy_dir / "artifact_metadata.json"
    m_obj = json.loads(m_p.read_text(encoding="utf-8"))
    m_obj["hyperparameters"] = {"C": 99.0}
    new_m_text = json.dumps(m_obj, indent=2, sort_keys=True) + "\n"
    m_p.write_text(new_m_text, encoding="utf-8")
    (copy_dir / "artifact_metadata.json.sha256").write_text(f"{compute_file_sha256(m_p)}  artifact_metadata.json\n", encoding="utf-8")
    with pytest.raises(ArtifactVerificationError, match="External anchor mismatch"):
        load_and_verify_artifact_bundle(copy_dir, expected_anchors=lr_anchor)

    # 10 & 11. Dataset manifest mismatch & frozen threshold mismatch fail closed
    with pytest.raises(ArtifactVerificationError, match="training_dataset_manifest_sha256 mismatch"):
        load_and_verify_artifact_bundle(
            art_dir / "bundles" / "logreg_lanl_v1",
            expected_dataset_manifest_sha256="f" * 64,
        )
    bad_thr_anchor = dict(lr_anchor, frozen_operating_threshold=0.999999)
    with pytest.raises(ArtifactVerificationError, match="Frozen operating threshold mismatch"):
        load_and_verify_artifact_bundle(art_dir / "bundles" / "logreg_lanl_v1", expected_anchors=bad_thr_anchor)

    # 15. XGBoost best_iteration verification & prediction across best_iteration range
    xgb_anchor = next(b for b in eval_spec["evaluated_bundles"] if b["model_name"] == "xgb_lanl_v1")
    loaded_xgb = load_and_verify_artifact_bundle(art_dir / "bundles" / "xgb_lanl_v1", expected_anchors=xgb_anchor)
    bad_iter_anchor = dict(xgb_anchor, expected_best_iteration=int(xgb_anchor["expected_best_iteration"]) + 1)
    with pytest.raises(ArtifactVerificationError, match="best_iteration mismatch"):
        load_and_verify_artifact_bundle(art_dir / "bundles" / "xgb_lanl_v1", expected_anchors=bad_iter_anchor)
    va_df = load_lanl_partition(proc_dir, fx["verified"], "val", exclude_ambiguous=True).X_df
    p_default = loaded_xgb["model"].predict_proba(loaded_xgb["preprocessor"].transform_xgb_frame(va_df))[:, 1]
    p_explicit = loaded_xgb["model"].predict_proba(
        loaded_xgb["preprocessor"].transform_xgb_frame(va_df),
        iteration_range=(0, int(xgb_anchor["expected_best_iteration"]) + 1),
    )[:, 1]
    assert np.max(np.abs(p_default - p_explicit)) == 0.0


def test_hybrid_infeasible_budgets_interval_scaling_and_v2_fingerprint(tmp_path: Path):
    proc_dir, verified = _build_synthetic_three_partition_dataset(tmp_path)
    va_part = load_lanl_partition(proc_dir, verified, "val", exclude_ambiguous=True)
    # Trigger all cross-host rows using very low score_cap_p99 so rule fires > 150 times if needed;
    # or check synthetic cap small enough to force infeasible vs feasible cleanly.
    rule_low_cap = LanlCountThresholdRule(DEFAULT_DETERMINISTIC_CANDIDATES[-1], score_cap_p99=1.0)
    n_rule_fires = int(np.sum(rule_low_cap.predict_binary_trigger(va_part.X_df)))
    assert n_rule_fires >= 10
    fake_xgb = np.linspace(0.01, 0.99, len(va_part.y))

    # 12 & 13. 3.0h vs 5.0h budget calculation & infeasible budget flagging
    hyb_3h = evaluate_hybrid_combinations(
        va_part, rule_low_cap, fake_xgb, alphas=(0.05,), interval_hours=3.0, or_union_rate_budgets_per_hour=(10.0, 50.0, 100.0, 200.0)
    )
    caps_3h = [b["budget_alerts_target"] for b in hyb_3h["or_union_deduplicated_budgets"]]
    assert caps_3h == [30, 150, 300, 600]
    b10 = hyb_3h["or_union_deduplicated_budgets"][0]
    assert b10["budget_type"] == "global_interval_normalized_alert_cap"
    if n_rule_fires > 30:
        assert b10["infeasible_budget"] is True
        assert b10["comparison_valid"] is False
        assert b10["budget_overrun"] == n_rule_fires - 30
        assert b10["infeasibility_reason"]

    hyb_5h = evaluate_hybrid_combinations(
        va_part, rule_low_cap, fake_xgb, alphas=(0.05,), interval_hours=5.0, or_union_rate_budgets_per_hour=(10.0, 50.0, 100.0, 200.0)
    )
    caps_5h = [b["budget_alerts_target"] for b in hyb_5h["or_union_deduplicated_budgets"]]
    assert caps_5h == [50, 250, 500, 1000]

    # Force a guaranteed small-cap infeasibility using tiny rate threshold (1/h * 3h = 3 alerts)
    hyb_tiny = evaluate_hybrid_combinations(
        va_part, rule_low_cap, fake_xgb, alphas=(0.05,), interval_hours=3.0, or_union_rate_budgets_per_hour=(1.0, 100.0)
    )
    tiny_b, big_b = hyb_tiny["or_union_deduplicated_budgets"]
    assert tiny_b["budget_alerts_target"] == 3
    assert tiny_b["infeasible_budget"] is True
    assert tiny_b["comparison_valid"] is False
    assert tiny_b["budget_overrun"] == n_rule_fires - 3
    assert "exceeding" in tiny_b["infeasibility_reason"]
    if n_rule_fires <= 300:
        assert big_b["infeasible_budget"] is False
        assert big_b["comparison_valid"] is True
        assert big_b["budget_overrun"] == 0

    # 16. Extended v2 fingerprint preserves v1 17-file algorithm and captures __main__.py, tests, docs, spec
    repo_root = Path(__file__).resolve().parents[2]
    fp_v1 = compute_source_tree_fingerprint(repo_root)
    fp_v2 = compute_evaluation_source_fingerprint_v2(repo_root)
    assert fp_v1["files_hashed"] == len(TRACKED_ML_SOURCE_FILES_FOR_FINGERPRINT) == 17
    assert fp_v2["fingerprint_version"] == "v2_evaluation_extended"
    assert fp_v2["files_hashed"] == len(EVALUATION_SOURCE_FILES_FOR_FINGERPRINT_V2)
    assert "ml/lanl_benchmark/__main__.py" in fp_v2["file_sha256s"]
    assert "ml/lanl_benchmark/phase3c_evaluation_spec_v1.0.0.json" in fp_v2["file_sha256s"]
    assert "ml/tests/test_phase3c_lanl_benchmark.py" in fp_v2["file_sha256s"]
