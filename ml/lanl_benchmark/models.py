"""
Baseline Rules, Logistic Regression, Conservative XGBoost, Hybrid Combination,
and Verified Research-Only Model Serialization (`lanl_auth_features_v1`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import gc
import json
import math
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import warnings

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.exceptions import ConvergenceWarning
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import OneHotEncoder, StandardScaler
import xgboost as xgb

from .dataset_ops import compute_file_sha256
from .metrics import compute_comprehensive_metrics, confusion_at_threshold, measure_batch_scoring_latency
from .protocol import (
    ABLATION_MODE_SPEC,
    LANL_CATEGORICAL_COLUMNS,
    RANDOM_SEED,
    LoadedLanlPartition,
    collect_software_versions,
    measure_process_memory_mb,
    validate_predictor_allowlist,
)
from .schema import LANL_SCHEMA_VERSION


class ArtifactVerificationError(ValueError):
    """Raised when a model artifact bundle is missing, corrupted, or schema-incompatible."""


class LanlPreprocessor:
    """
    Train-only preprocessing container supporting both sparse linear design matrices
    (median imputation + z-score scaling + OneHotEncoder) and XGBoost categorical DataFrames
    (native NaN preserved + train-only CategoricalDtype).
    """

    def __init__(self, predictor_columns: Sequence[str], ablation_mode: str = "full") -> None:
        self.ablation_mode = ablation_mode
        expected = ABLATION_MODE_SPEC[ablation_mode] if ablation_mode in ABLATION_MODE_SPEC else None
        validate_predictor_allowlist(predictor_columns, expected_order=expected)
        self.predictor_columns: Tuple[str, ...] = tuple(predictor_columns)
        self.cat_columns: Tuple[str, ...] = tuple(c for c in self.predictor_columns if c in LANL_CATEGORICAL_COLUMNS)
        self.num_columns: Tuple[str, ...] = tuple(c for c in self.predictor_columns if c not in LANL_CATEGORICAL_COLUMNS)
        self.categories_by_col: Dict[str, Tuple[str, ...]] = {}
        self.imputer: Optional[SimpleImputer] = None
        self.scaler: Optional[StandardScaler] = None
        self.ohe: Optional[OneHotEncoder] = None
        self.linear_feature_names: Tuple[str, ...] = ()
        self.is_fitted: bool = False

    def _check_input_frame(self, X_df: pd.DataFrame) -> None:
        if list(X_df.columns) != list(self.predictor_columns):
            raise ValueError(
                f"Input predictor order mismatch: expected {list(self.predictor_columns)}, got {list(X_df.columns)}"
            )

    def fit(self, X_train_df: pd.DataFrame) -> "LanlPreprocessor":
        self._check_input_frame(X_train_df)
        for col in self.cat_columns:
            vals = sorted({str(v) for v in X_train_df[col].dropna().unique()})
            self.categories_by_col[col] = tuple(vals)

        if self.num_columns:
            num_np = X_train_df[list(self.num_columns)].to_numpy(dtype=np.float32, copy=False)
            self.imputer = SimpleImputer(strategy="median")
            num_imp = self.imputer.fit_transform(num_np)
            self.scaler = StandardScaler()
            self.scaler.fit(num_imp)

        if self.cat_columns:
            self.ohe = OneHotEncoder(handle_unknown="ignore", sparse_output=True, dtype=np.float32)
            cat_np = X_train_df[list(self.cat_columns)].fillna("MISSING").to_numpy(dtype=object)
            self.ohe.fit(cat_np)

        names: List[str] = list(self.num_columns)
        if self.ohe is not None:
            names.extend(self.ohe.get_feature_names_out(list(self.cat_columns)).tolist())
        self.linear_feature_names = tuple(names)
        self.is_fitted = True
        return self

    def transform_linear_sparse(self, X_df: pd.DataFrame) -> sp.csr_matrix:
        if not self.is_fitted:
            raise RuntimeError("LanlPreprocessor must be fitted on training data before transform")
        self._check_input_frame(X_df)

        blocks: List[sp.csr_matrix] = []
        if self.num_columns:
            assert self.imputer is not None and self.scaler is not None
            num_np = X_df[list(self.num_columns)].to_numpy(dtype=np.float32, copy=False)
            num_imp = self.imputer.transform(num_np)
            num_scaled = self.scaler.transform(num_imp).astype(np.float32, copy=False)
            blocks.append(sp.csr_matrix(num_scaled))
        if self.cat_columns:
            assert self.ohe is not None
            cat_np = X_df[list(self.cat_columns)].fillna("MISSING").to_numpy(dtype=object)
            cat_sparse = self.ohe.transform(cat_np)
            blocks.append(cat_sparse.tocsr())
        if len(blocks) == 1:
            return blocks[0]
        return sp.hstack(blocks, format="csr", dtype=np.float32)

    def transform_xgb_frame(self, X_df: pd.DataFrame) -> pd.DataFrame:
        if not self.is_fitted:
            raise RuntimeError("LanlPreprocessor must be fitted on training data before transform")
        self._check_input_frame(X_df)

        cols: Dict[str, Any] = {}
        for col in self.predictor_columns:
            if col in self.cat_columns:
                cats = list(self.categories_by_col[col])
                cols[col] = pd.Categorical(X_df[col].astype("string"), categories=cats)
            else:
                cols[col] = X_df[col].to_numpy(dtype=np.float32, copy=False)
        return pd.DataFrame(cols, columns=list(self.predictor_columns))

    def describe(self) -> Dict[str, Any]:
        return {
            "ablation_mode": self.ablation_mode,
            "predictor_columns": list(self.predictor_columns),
            "num_columns": list(self.num_columns),
            "cat_columns": list(self.cat_columns),
            "categories_by_col": {k: list(v) for k, v in self.categories_by_col.items()},
            "linear_feature_count": len(self.linear_feature_names),
            "linear_feature_names": list(self.linear_feature_names),
            "numeric_medians": (
                [round(float(x), 6) for x in self.imputer.statistics_] if self.imputer is not None else []
            ),
        }


@dataclass(frozen=True)
class DeterministicRuleSpec:
    """
    Interpretable count-based baseline specification (`lanl_count_threshold_v1`).
    Explicitly distinct from native Windows `BruteForceRule`.
    """

    rule_id: str
    trigger_description: str
    fail_15m_threshold: Optional[float] = None
    fail_5m_threshold: Optional[float] = None
    require_cross_host: bool = False
    min_auth_15m: Optional[float] = None
    min_dst_hosts_per_src_15m: Optional[float] = None
    mode: str = "fail_threshold"  # "fail_threshold", "cross_host_lateral", "composite_score"
    score_cap_p99: float = 10.0


DEFAULT_DETERMINISTIC_CANDIDATES: Tuple[DeterministicRuleSpec, ...] = (
    DeterministicRuleSpec(
        rule_id="C1_fail_15m_ge_1",
        trigger_description="(lanl_fail_15m_available == 1) & (lanl_fail_count_15m >= 1)",
        fail_15m_threshold=1.0,
        mode="fail_threshold",
    ),
    DeterministicRuleSpec(
        rule_id="C1b_fail_15m_ge_3",
        trigger_description="(lanl_fail_15m_available == 1) & (lanl_fail_count_15m >= 3)",
        fail_15m_threshold=3.0,
        mode="fail_threshold",
    ),
    DeterministicRuleSpec(
        rule_id="C1c_fail_15m_ge_5",
        trigger_description="(lanl_fail_15m_available == 1) & (lanl_fail_count_15m >= 5)",
        fail_15m_threshold=5.0,
        mode="fail_threshold",
    ),
    DeterministicRuleSpec(
        rule_id="C2_cross_host_auth15m_ge10_dsthosts_ge3",
        trigger_description=(
            "(is_cross_host == 1) & (lanl_auth_15m_available == 1) & "
            "(lanl_unique_dst_hosts_per_src_15m_available == 1) & "
            "(lanl_unique_dst_hosts_per_src_15m >= 3) & (lanl_auth_count_15m >= 10)"
        ),
        require_cross_host=True,
        min_auth_15m=10.0,
        min_dst_hosts_per_src_15m=3.0,
        mode="cross_host_lateral",
    ),
    DeterministicRuleSpec(
        rule_id="C2b_cross_host_dsthosts_ge10",
        trigger_description=(
            "(is_cross_host == 1) & (lanl_unique_dst_hosts_per_src_15m_available == 1) & "
            "(lanl_unique_dst_hosts_per_src_15m >= 10)"
        ),
        require_cross_host=True,
        min_auth_15m=1.0,
        min_dst_hosts_per_src_15m=10.0,
        mode="cross_host_lateral",
    ),
    DeterministicRuleSpec(
        rule_id="C3_composite_causal_intensity",
        trigger_description=(
            "is_cross_host * (2.0 * fail_count_15m + 1.0 * unique_dst_hosts_per_src_15m + 0.25 * log1p(auth_count_15m))"
        ),
        require_cross_host=True,
        mode="composite_score",
    ),
)


class LanlCountThresholdRule:
    """
    Vectorized deterministic baseline (`lanl_count_threshold_v1`) operating over
    permitted `lanl_auth_features_v1` rolling counts and availability masks.
    """

    def __init__(self, spec: DeterministicRuleSpec, score_cap_p99: float = 10.0) -> None:
        self.spec = spec
        self.score_cap_p99 = max(1e-6, float(score_cap_p99))

    @staticmethod
    def _available_vals(X_df: pd.DataFrame, val_col: str, avail_col: str) -> Tuple[np.ndarray, np.ndarray]:
        vals = X_df[val_col].to_numpy(dtype=np.float32, copy=False)
        av = X_df[avail_col].to_numpy(dtype=np.float32, copy=False) == 1.0
        safe_vals = np.where(av & np.isfinite(vals), vals, 0.0).astype(np.float32)
        return safe_vals, av

    def score_continuous(self, X_df: pd.DataFrame) -> np.ndarray:
        """
        Produces deterministic continuous ranking scores matching the rule semantics so PR curves
        and alert budgets can be evaluated fairly alongside continuous models.
        """
        n = len(X_df)
        if self.spec.mode == "fail_threshold":
            f15, av15 = self._available_vals(X_df, "lanl_fail_count_15m", "lanl_fail_15m_available")
            return np.where(av15, f15, -1.0).astype(np.float64)

        cross = (X_df["is_cross_host"].to_numpy(dtype=np.float32, copy=False) == 1.0)
        dst_h, av_dh = self._available_vals(
            X_df, "lanl_unique_dst_hosts_per_src_15m", "lanl_unique_dst_hosts_per_src_15m_available"
        )
        auth15, av_a15 = self._available_vals(X_df, "lanl_auth_count_15m", "lanl_auth_15m_available")

        if self.spec.mode == "cross_host_lateral":
            gate = cross & av_dh & av_a15
            # Monotonic score reflecting joint host fanout + auth volume
            raw = np.where(gate, dst_h + 0.01 * np.minimum(auth15, 500.0), 0.0)
            return raw.astype(np.float64)

        if self.spec.mode == "composite_score":
            f15, av_f15 = self._available_vals(X_df, "lanl_fail_count_15m", "lanl_fail_15m_available")
            any_av = av_dh | av_a15 | av_f15
            gate = cross & any_av
            raw = np.where(
                gate,
                2.0 * np.where(av_f15, f15, 0.0)
                + 1.0 * np.where(av_dh, dst_h, 0.0)
                + 0.25 * np.log1p(np.maximum(0.0, np.where(av_a15, auth15, 0.0))),
                0.0,
            )
            return raw.astype(np.float64)

        return np.zeros(n, dtype=np.float64)

    def predict_binary_trigger(self, X_df: pd.DataFrame) -> np.ndarray:
        if self.spec.mode == "fail_threshold":
            f15, av15 = self._available_vals(X_df, "lanl_fail_count_15m", "lanl_fail_15m_available")
            thr = self.spec.fail_15m_threshold if self.spec.fail_15m_threshold is not None else 1.0
            return av15 & (f15 >= thr)
        if self.spec.mode == "cross_host_lateral":
            cross = X_df["is_cross_host"].to_numpy(dtype=np.float32, copy=False) == 1.0
            dst_h, av_dh = self._available_vals(
                X_df, "lanl_unique_dst_hosts_per_src_15m", "lanl_unique_dst_hosts_per_src_15m_available"
            )
            auth15, av_a15 = self._available_vals(X_df, "lanl_auth_count_15m", "lanl_auth_15m_available")
            d_thr = self.spec.min_dst_hosts_per_src_15m or 1.0
            a_thr = self.spec.min_auth_15m or 1.0
            return cross & av_dh & av_a15 & (dst_h >= d_thr) & (auth15 >= a_thr)
        scores = self.score_continuous(X_df)
        return scores >= self.score_cap_p99


def evaluate_deterministic_candidates(
    train_part: LoadedLanlPartition,
    val_part: LoadedLanlPartition,
    candidates: Sequence[DeterministicRuleSpec] = DEFAULT_DETERMINISTIC_CANDIDATES,
) -> Dict[str, Any]:
    """
    Evaluates predefined interpretable `lanl_count_threshold_v1` candidate rules on validation,
    fitting any score scaling strictly on training data.
    """
    if train_part.ablation_mode != "full" or val_part.ablation_mode != "full":
        raise ValueError("Deterministic rule baseline requires full LANL_MODEL_INPUT_COLUMNS")

    rows: List[Dict[str, Any]] = []
    best_rule_obj: Optional[LanlCountThresholdRule] = None
    best_scores_val: Optional[np.ndarray] = None
    best_ap = -1.0

    for spec in candidates:
        t0 = time.perf_counter()
        tmp_rule = LanlCountThresholdRule(spec)
        tr_scores = tmp_rule.score_continuous(train_part.X_df)
        pos_mask = tr_scores > 0.0
        cap = float(np.percentile(tr_scores[pos_mask], 99)) if np.any(pos_mask) else 10.0
        rule = LanlCountThresholdRule(spec, score_cap_p99=max(1.0, cap))

        val_scores = rule.score_continuous(val_part.X_df)
        trig = rule.predict_binary_trigger(val_part.X_df)
        trig_metrics = confusion_at_threshold(val_part.y, trig.astype(np.float64), 1.0)
        cont_metrics = compute_comprehensive_metrics(
            y_true=val_part.y,
            scores=val_scores,
            split_role="val",
            ntlm_network_logon_mask=val_part.ntlm_network_logon_mask,
            source_computers=val_part.source_computers,
        )
        dt = time.perf_counter() - t0
        print(
            f"[phase3c]   Rule {spec.rule_id}: AP={cont_metrics['sklearn_average_precision']:.6f}, "
            f"bin_alerts={trig_metrics['total_alerts']}, bin_tp={trig_metrics['tp_redteam_matched']} ({dt:.2f}s)",
            flush=True,
        )
        entry = {
            "rule_id": spec.rule_id,
            "mode": spec.mode,
            "trigger_description": spec.trigger_description,
            "train_p99_cap": round(rule.score_cap_p99, 4),
            "binary_trigger_eval": trig_metrics,
            "continuous_ranking_eval": cont_metrics,
            "eval_seconds": round(dt, 3),
        }
        rows.append(entry)
        if cont_metrics["sklearn_average_precision"] > best_ap:
            best_ap = cont_metrics["sklearn_average_precision"]
            best_rule_obj = rule
            best_scores_val = val_scores

    return {
        "candidates": rows,
        "best_candidate_id": max(rows, key=lambda r: r["continuous_ranking_eval"]["sklearn_average_precision"])["rule_id"],
        "best_rule_obj": best_rule_obj,
        "best_val_scores": best_scores_val,
    }


def train_logreg_candidates(
    train_part: LoadedLanlPartition,
    val_part: LoadedLanlPartition,
    preproc: LanlPreprocessor,
    configs: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Fits sparse Logistic Regression candidates strictly on `train_part` with train-fitted
    preprocessing and evaluates on `val_part`. Records convergence status explicitly.
    """
    X_tr_csr = preproc.transform_linear_sparse(train_part.X_df)
    X_val_csr = preproc.transform_linear_sparse(val_part.X_df)

    results: List[Dict[str, Any]] = []
    best_model: Optional[LogisticRegression] = None
    best_val_scores: Optional[np.ndarray] = None
    best_config: Optional[Dict[str, Any]] = None
    best_ap = -1.0

    for idx, cfg in enumerate(configs):
        cand_id = cfg.get("id") or f"LR_{idx + 1}_C{cfg['C']}_cw_{cfg['class_weight']}"
        t0 = time.perf_counter()
        converged = True
        warn_msgs: List[str] = []
        clf = LogisticRegression(
            C=float(cfg["C"]),
            class_weight=cfg.get("class_weight"),
            solver="lbfgs",
            max_iter=int(cfg.get("max_iter", 300)),
            tol=1e-4,
            random_state=RANDOM_SEED,
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ConvergenceWarning)
            clf.fit(X_tr_csr, train_part.y)
            for w in caught:
                if issubclass(w.category, ConvergenceWarning):
                    converged = False
                warn_msgs.append(f"{w.category.__name__}: {w.message}")
        train_dt = time.perf_counter() - t0
        mem = measure_process_memory_mb()

        val_probs = clf.predict_proba(X_val_csr)[:, 1]
        metrics = compute_comprehensive_metrics(
            y_true=val_part.y,
            scores=val_probs,
            split_role="val",
            ntlm_network_logon_mask=val_part.ntlm_network_logon_mask,
            source_computers=val_part.source_computers,
        )
        print(
            f"[phase3c]   LogReg {cand_id}: converged={converged} n_iter={clf.n_iter_.tolist()} "
            f"AP={metrics['sklearn_average_precision']:.6f} ({train_dt:.2f}s)",
            flush=True,
        )
        lat = measure_batch_scoring_latency(lambda m: clf.predict_proba(m)[:, 1], X_val_csr)
        coef_vals = clf.coef_[0]
        top_coef_idx = np.argsort(-np.abs(coef_vals))[:10]
        top_coefs = [
            {
                "feature": preproc.linear_feature_names[i],
                "coef": round(float(coef_vals[i]), 6),
            }
            for i in top_coef_idx
        ]

        results.append(
            {
                "candidate_id": cand_id,
                "config": {k: (str(v) if isinstance(v, dict) else v) for k, v in cfg.items()},
                "converged": converged,
                "n_iter": [int(x) for x in clf.n_iter_],
                "warnings": warn_msgs,
                "fitted_feature_order": list(preproc.linear_feature_names),
                "top_abs_coefficients": top_coefs,
                "training_duration_seconds": round(train_dt, 3),
                "memory_after_fit_mb": mem,
                "latency": lat,
                "validation_metrics": metrics,
            }
        )
        if metrics["sklearn_average_precision"] > best_ap:
            best_ap = metrics["sklearn_average_precision"]
            best_model = clf
            best_val_scores = val_probs
            best_config = results[-1]

    del X_tr_csr, X_val_csr
    gc.collect()
    return {
        "candidates": results,
        "best_candidate_id": best_config["candidate_id"] if best_config else None,
        "best_model": best_model,
        "best_val_scores": best_val_scores,
        "best_summary": best_config,
    }


def train_xgb_candidates(
    train_part: LoadedLanlPartition,
    val_part: LoadedLanlPartition,
    preproc: LanlPreprocessor,
    base_params: Dict[str, Any],
    candidates: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Trains conservative CPU histogram XGBoost candidates over train/val with early stopping
    on `aucpr`, returning curve logs, exact sklearn AP vs XGBoost aucpr, and resource stats.
    """
    X_tr_xgb = preproc.transform_xgb_frame(train_part.X_df)
    X_val_xgb = preproc.transform_xgb_frame(val_part.X_df)

    results: List[Dict[str, Any]] = []
    best_model: Optional[xgb.XGBClassifier] = None
    best_val_scores: Optional[np.ndarray] = None
    best_summary: Optional[Dict[str, Any]] = None
    best_ap = -1.0

    for cand in candidates:
        cand_id = cand["id"]
        params = dict(base_params)
        for k, v in cand.items():
            if k != "id":
                params[k] = v

        status = "SUCCEEDED"
        err_msg: Optional[str] = None
        t0 = time.perf_counter()
        clf = xgb.XGBClassifier(**params)
        try:
            clf.fit(
                X_tr_xgb,
                train_part.y,
                eval_set=[(X_tr_xgb, train_part.y), (X_val_xgb, val_part.y)],
                verbose=False,
            )
            train_dt = time.perf_counter() - t0
            mem = measure_process_memory_mb()

            evals = clf.evals_result()
            tr_curve = [round(float(x), 6) for x in evals.get("validation_0", {}).get("aucpr", [])]
            val_curve = [round(float(x), 6) for x in evals.get("validation_1", {}).get("aucpr", [])]
            best_iter = int(getattr(clf, "best_iteration", len(val_curve) - 1))
            xgb_val_aucpr = float(val_curve[best_iter]) if 0 <= best_iter < len(val_curve) else float(clf.best_score)

            val_probs = clf.predict_proba(X_val_xgb)[:, 1]
            metrics = compute_comprehensive_metrics(
                y_true=val_part.y,
                scores=val_probs,
                split_role="val",
                ntlm_network_logon_mask=val_part.ntlm_network_logon_mask,
                source_computers=val_part.source_computers,
                xgboost_aucpr_reported=xgb_val_aucpr,
            )
            print(
                f"[phase3c]   XGB {cand_id}: best_iter={best_iter} aucpr={xgb_val_aucpr:.6f} "
                f"AP={metrics['sklearn_average_precision']:.6f} ({train_dt:.2f}s)",
                flush=True,
            )
            lat = measure_batch_scoring_latency(lambda m: clf.predict_proba(m)[:, 1], X_val_xgb)

            booster = clf.get_booster()
            gain_scores = booster.get_score(importance_type="gain")
            sorted_gains = sorted(gain_scores.items(), key=lambda kv: -kv[1])

            entry = {
                "candidate_id": cand_id,
                "status": status,
                "hyperparameters": params,
                "best_iteration": best_iter,
                "trees_fitted": len(val_curve),
                "xgboost_aucpr_val_best": round(xgb_val_aucpr, 6),
                "train_aucpr_curve_sampled": tr_curve[:: max(1, len(tr_curve) // 30)] + ([tr_curve[-1]] if tr_curve else []),
                "val_aucpr_curve_sampled": val_curve[:: max(1, len(val_curve) // 30)] + ([val_curve[-1]] if val_curve else []),
                "training_duration_seconds": round(train_dt, 3),
                "memory_after_fit_mb": mem,
                "latency": lat,
                "feature_importance_gain": [(k, round(float(v), 4)) for k, v in sorted_gains],
                "validation_metrics": metrics,
            }
            if best_iter == 0:
                entry["degraded_early_stop_note"] = "Early stopping peaked at iteration 0; candidate retained for transparent comparison."
            results.append(entry)

            if metrics["sklearn_average_precision"] > best_ap:
                best_ap = metrics["sklearn_average_precision"]
                best_model = clf
                best_val_scores = val_probs
                best_summary = entry
        except Exception as exc:
            results.append(
                {
                    "candidate_id": cand_id,
                    "status": "FAILED",
                    "error": f"{type(exc).__name__}: {exc}",
                    "hyperparameters": params,
                    "training_duration_seconds": round(time.perf_counter() - t0, 3),
                }
            )

    del X_tr_xgb, X_val_xgb
    gc.collect()
    return {
        "candidates": results,
        "best_candidate_id": best_summary["candidate_id"] if best_summary else None,
        "best_model": best_model,
        "best_val_scores": best_val_scores,
        "best_summary": best_summary,
    }


@dataclass(frozen=True)
class HybridCombinationSpec:
    alpha_rule_weight: float
    rule_score_cap: float
    xgb_weight: float
    semantics_note: str = (
        "Convex score blend (1 - alpha) * p_xgb + alpha * min(1.0, max(0.0, rule_score) / rule_cap) "
        "plus deduplicated OR-union comparison counting each row at most once. Research-only offline comparison."
    )


def evaluate_hybrid_combinations(
    val_part: LoadedLanlPartition,
    rule_obj: LanlCountThresholdRule,
    xgb_val_probs: np.ndarray,
    alphas: Sequence[float] = (0.05, 0.15, 0.30),
    interval_hours: float = 5.0,
    or_union_rate_budgets_per_hour: Sequence[float] = (10.0, 50.0, 100.0, 200.0),
) -> Dict[str, Any]:
    """
    Evaluates non-duplicative rule + XGBoost combination candidates on validation/test rows,
    alongside deduplicated OR-union sets vs interval-normalized global alert caps.
    """
    if float(interval_hours) <= 0.0:
        raise ValueError(f"interval_hours must be > 0, got {interval_hours!r}")
    rule_scores = rule_obj.score_continuous(val_part.X_df)
    rule_norm = np.clip(np.maximum(0.0, rule_scores) / rule_obj.score_cap_p99, 0.0, 1.0)
    rule_bin_trig = rule_obj.predict_binary_trigger(val_part.X_df)

    blend_results: List[Dict[str, Any]] = []
    best_alpha = float(alphas[0])
    best_blend_scores: Optional[np.ndarray] = None
    best_ap = -1.0

    for alpha in alphas:
        blended = (1.0 - alpha) * xgb_val_probs + alpha * rule_norm
        metrics = compute_comprehensive_metrics(
            y_true=val_part.y,
            scores=blended,
            split_role=val_part.split_role,
            interval_hours=float(interval_hours),
            ntlm_network_logon_mask=val_part.ntlm_network_logon_mask,
            source_computers=val_part.source_computers,
        )
        blend_results.append({"alpha_rule_weight": float(alpha), "validation_metrics": metrics})
        if metrics["sklearn_average_precision"] > best_ap:
            best_ap = metrics["sklearn_average_precision"]
            best_alpha = float(alpha)
            best_blend_scores = blended

    # Deduplicated OR-union: rule_bin_trig OR (xgb_val_probs >= tau_xgb) evaluated at target budgets
    n_rows = len(val_part.y)
    n_pos = int(np.sum(val_part.y == 1))
    or_union_budgets: List[Dict[str, Any]] = []
    rule_only_alerts = int(np.sum(rule_bin_trig))
    rule_only_tp = int(np.sum(rule_bin_trig & (val_part.y == 1)))

    for target_hr_raw in or_union_rate_budgets_per_hour:
        target_hr = float(target_hr_raw)
        budget_alerts = max(1, int(math.floor(target_hr * float(interval_hours))))
        remaining_budget = budget_alerts - rule_only_alerts
        if remaining_budget <= 0:
            # Rule trigger alone already consumes or exceeds budget -> deduplicated union equals rule set
            union_mask = rule_bin_trig
            xgb_tau_used = float("inf")
        else:
            # Fill remaining slots strictly from rows NOT already triggered by rule (zero double-counting!)
            untriggered_idx = np.flatnonzero(~rule_bin_trig)
            rem_scores = xgb_val_probs[untriggered_idx]
            if len(rem_scores) == 0:
                xgb_tau_used = float("inf")
                union_mask = rule_bin_trig
            else:
                sorted_rem = np.sort(rem_scores)[::-1]
                change_idx = np.flatnonzero(np.diff(sorted_rem) != 0)
                group_ends = np.append(change_idx, len(sorted_rem) - 1)
                fit_groups = np.flatnonzero((group_ends + 1) <= remaining_budget)
                if len(fit_groups) > 0:
                    xgb_tau_used = float(sorted_rem[group_ends[int(fit_groups[-1])]])
                    union_mask = rule_bin_trig | (xgb_val_probs >= xgb_tau_used)
                else:
                    xgb_tau_used = float(sorted_rem[0]) + 1.0
                    union_mask = rule_bin_trig

        u_alerts = int(np.sum(union_mask))
        u_tp = int(np.sum(union_mask & (val_part.y == 1)))
        u_rec = (u_tp / n_pos) if n_pos > 0 else 0.0
        u_prec = (u_tp / u_alerts) if u_alerts > 0 else 0.0
        overrun = max(0, u_alerts - budget_alerts)
        infeasible = bool((rule_only_alerts > budget_alerts) or (u_alerts > budget_alerts))
        comparison_valid = bool((not infeasible) and (u_alerts <= budget_alerts))
        infeasibility_reason: Optional[str] = None
        if rule_only_alerts > budget_alerts:
            infeasibility_reason = (
                f"Deterministic binary rule trigger alone emitted {rule_only_alerts} alerts, "
                f"exceeding the {target_hr:g}/h interval cap ({budget_alerts} alerts over {float(interval_hours):g}h "
                f"by +{rule_only_alerts - budget_alerts}); additive OR-union budget is infeasible."
            )
        or_union_budgets.append(
            {
                "budget_type": "global_interval_normalized_alert_cap",
                "interval_hours": float(interval_hours),
                "budget_alerts_target": budget_alerts,
                "target_alerts_per_hour": target_hr,
                "rule_trigger_alerts": rule_only_alerts,
                "rule_trigger_tp": rule_only_tp,
                "xgb_union_threshold": xgb_tau_used,
                "deduplicated_union_alerts": u_alerts,
                "budget_overrun": overrun,
                "infeasible_budget": infeasible,
                "comparison_valid": comparison_valid,
                "infeasibility_reason": infeasibility_reason,
                "union_tp_redteam_matched": u_tp,
                "union_unannotated_alerts": u_alerts - u_tp,
                "union_recall": round(u_rec, 6),
                "union_annotation_precision": round(u_prec, 6),
                "alerts_per_million": round((u_alerts / n_rows) * 1_000_000.0, 4) if n_rows > 0 else 0.0,
            }
        )

    best_spec = HybridCombinationSpec(alpha_rule_weight=best_alpha, rule_score_cap=rule_obj.score_cap_p99, xgb_weight=1.0 - best_alpha)
    return {
        "combination_spec": {
            "alpha_rule_weight": best_spec.alpha_rule_weight,
            "xgb_weight": best_spec.xgb_weight,
            "rule_id": rule_obj.spec.rule_id,
            "rule_score_cap_p99": best_spec.rule_score_cap,
            "semantics_note": best_spec.semantics_note,
        },
        "blend_candidates": blend_results,
        "or_union_deduplicated_budgets": or_union_budgets,
        "best_blend_scores": best_blend_scores,
        "best_blend_metrics": next(b["validation_metrics"] for b in blend_results if b["alpha_rule_weight"] == best_alpha),
    }


def save_research_artifact_bundle(
    bundle_dir: Path,
    model_name: str,
    model_type: str,  # "xgboost", "logreg", "rule", "hybrid"
    model_obj: Any,
    preproc: Optional[LanlPreprocessor],
    ablation_mode: str,
    label_policy: str,
    hyperparameters: Dict[str, Any],
    training_duration_seconds: float,
    peak_memory_mb: float,
    validation_summary: Dict[str, Any],
    verified_dataset: Dict[str, Any],
    source_provenance: Dict[str, Any],
    consistency_sample_X: Optional[pd.DataFrame] = None,
) -> Dict[str, Any]:
    """
    Saves a research-only model + preprocessor + cryptographic SHA-256 manifest strictly
    outside Git tracking (`D:\\TGAM-SOC-Datasets\\lanl_cyber1\\artifacts\\...` or temp path).
    Verifies immediate save/load prediction equivalence when `consistency_sample_X` is given.
    """
    bundle_dir.mkdir(parents=True, exist_ok=True)
    if model_type == "xgboost":
        model_path = bundle_dir / f"{model_name}.ubj"
        model_obj.save_model(model_path)
        model_format = "xgboost_ubj"
    elif model_type == "hybrid":
        xgb_clf, xgb_pp, rule_obj, alpha = model_obj
        xgb_part_path = bundle_dir / f"{model_name}_xgb.ubj"
        xgb_clf.save_model(xgb_part_path)
        model_path = bundle_dir / f"{model_name}.joblib"
        joblib.dump(
            {
                "xgb_ubj_file": xgb_part_path.name,
                "xgb_ubj_sha256": compute_file_sha256(xgb_part_path),
                "rule_obj": rule_obj,
                "alpha": float(alpha),
            },
            model_path,
        )
        if preproc is None:
            preproc = xgb_pp
        model_format = "hybrid_ubj_plus_rule_joblib"
    else:
        model_path = bundle_dir / f"{model_name}.joblib"
        joblib.dump(model_obj, model_path)
        model_format = "joblib_pickle"

    model_sha = compute_file_sha256(model_path)
    (model_path.with_suffix(model_path.suffix + ".sha256")).write_text(
        f"{model_sha}  {model_path.name}\n", encoding="utf-8", newline="\n"
    )

    preproc_sha = None
    preproc_filename = None
    if preproc is not None:
        preproc_path = bundle_dir / f"{model_name}_preprocessor.joblib"
        joblib.dump(preproc, preproc_path)
        preproc_sha = compute_file_sha256(preproc_path)
        preproc_filename = preproc_path.name
        (preproc_path.with_suffix(preproc_path.suffix + ".sha256")).write_text(
            f"{preproc_sha}  {preproc_path.name}\n", encoding="utf-8", newline="\n"
        )

    ordered_predictors = list(preproc.predictor_columns) if preproc is not None else list(ABLATION_MODE_SPEC[ablation_mode])
    metadata = {
        "model_name": model_name,
        "model_type": model_type,
        "model_format": model_format,
        "model_file": model_path.name,
        "model_bytes": model_path.stat().st_size,
        "model_sha256": model_sha,
        "preprocessor_file": preproc_filename,
        "preprocessor_sha256": preproc_sha,
        "feature_schema_version": LANL_SCHEMA_VERSION,
        "ordered_predictors": ordered_predictors,
        "ablation_mode": ablation_mode,
        "preprocessing_spec": preproc.describe() if preproc is not None else {"mode": "deterministic_raw_allowlist"},
        "training_dataset_manifest_sha256": verified_dataset["manifest_sha256"],
        "partition_definitions": verified_dataset["partitions"],
        "label_policy": label_policy,
        "software_versions": collect_software_versions(),
        "source_provenance": source_provenance,
        "hyperparameters": hyperparameters,
        "training_duration_seconds": training_duration_seconds,
        "peak_memory_mb": peak_memory_mb,
        "validation_summary": validation_summary,
        "research_only": True,
        "native_windows_deployment_allowed": False,
        "saved_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    meta_path = bundle_dir / "artifact_metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    if consistency_sample_X is not None and len(consistency_sample_X) > 0:
        loaded_bundle = load_and_verify_artifact_bundle(
            bundle_dir=bundle_dir,
            expected_schema_version=LANL_SCHEMA_VERSION,
            expected_predictors=ordered_predictors,
        )
        p_orig = predict_with_loaded_artifact(model_obj, preproc, model_type, consistency_sample_X)
        p_load = predict_with_loaded_artifact(
            loaded_bundle["model"], loaded_bundle["preprocessor"], loaded_bundle["metadata"]["model_type"], consistency_sample_X
        )
        max_abs_diff = float(np.max(np.abs(p_orig - p_load)))
        if max_abs_diff > 1e-6:
            raise ArtifactVerificationError(
                f"Save/load consistency failure for {model_name}: max_abs_diff={max_abs_diff}"
            )
        metadata["save_load_consistency_max_abs_diff"] = max_abs_diff
        metadata["save_load_consistency_rows"] = int(len(consistency_sample_X))
        meta_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    meta_sha = compute_file_sha256(meta_path)
    (bundle_dir / "artifact_metadata.json.sha256").write_text(
        f"{meta_sha}  artifact_metadata.json\n", encoding="utf-8", newline="\n"
    )
    metadata["metadata_sha256"] = meta_sha
    return metadata


def load_and_verify_artifact_bundle(
    bundle_dir: Path,
    expected_schema_version: str = LANL_SCHEMA_VERSION,
    expected_predictors: Optional[Sequence[str]] = None,
    expected_anchors: Optional[Dict[str, Any]] = None,
    expected_dataset_manifest_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Fail-closed loader verifying external provenance anchors, existence, SHA-256 digests,
    `research_only=True`, schema version, hyperparameters, frozen threshold, and ordered
    predictor allowlist strictly BEFORE any deserialization (`joblib.load` / XGBoost load).
    """
    meta_path = bundle_dir / "artifact_metadata.json"
    if not meta_path.exists():
        raise ArtifactVerificationError(f"Missing artifact metadata: {meta_path}")
    actual_meta_sha = compute_file_sha256(meta_path)
    meta_sha_file = bundle_dir / "artifact_metadata.json.sha256"
    if meta_sha_file.exists():
        expected_meta_sha = meta_sha_file.read_text(encoding="utf-8").strip().split()[0]
        if actual_meta_sha != expected_meta_sha:
            raise ArtifactVerificationError(
                f"Artifact metadata SHA-256 mismatch in {bundle_dir}: {actual_meta_sha} != {expected_meta_sha}"
            )
    if expected_anchors is not None and expected_anchors.get("metadata_sha256") is not None:
        if actual_meta_sha != expected_anchors["metadata_sha256"]:
            raise ArtifactVerificationError(
                f"External anchor mismatch for {meta_path.name} in {bundle_dir}: "
                f"{actual_meta_sha} != {expected_anchors['metadata_sha256']}"
            )

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not meta.get("research_only", False) or meta.get("native_windows_deployment_allowed", True):
        raise ArtifactVerificationError("Artifact violates mandatory research_only / non-deployment classification")
    if meta.get("feature_schema_version") != expected_schema_version:
        raise ArtifactVerificationError(
            f"Incompatible feature_schema_version: expected {expected_schema_version!r}, "
            f"got {meta.get('feature_schema_version')!r}"
        )

    recorded_preds = tuple(meta.get("ordered_predictors", ()))
    validate_predictor_allowlist(recorded_preds)
    if expected_predictors is not None and recorded_preds != tuple(expected_predictors):
        raise ArtifactVerificationError(
            f"Predictor column order mismatch: expected {tuple(expected_predictors)}, got {recorded_preds}"
        )

    manifest_sha_expected = expected_dataset_manifest_sha256
    if expected_anchors is not None and expected_anchors.get("training_dataset_manifest_sha256") is not None:
        manifest_sha_expected = expected_anchors["training_dataset_manifest_sha256"]
    if manifest_sha_expected is not None and meta.get("training_dataset_manifest_sha256") != manifest_sha_expected:
        raise ArtifactVerificationError(
            f"Bundle training_dataset_manifest_sha256 mismatch: {meta.get('training_dataset_manifest_sha256')!r} "
            f"!= {manifest_sha_expected!r}"
        )

    if expected_anchors is not None:
        for field in ("model_name", "model_type", "model_format", "ablation_mode", "label_policy"):
            if field in expected_anchors and expected_anchors[field] is not None:
                if meta.get(field) != expected_anchors[field]:
                    raise ArtifactVerificationError(
                        f"External anchor mismatch for {field}: expected {expected_anchors[field]!r}, "
                        f"got {meta.get(field)!r}"
                    )
        if expected_anchors.get("ordered_predictors") is not None:
            if recorded_preds != tuple(expected_anchors["ordered_predictors"]):
                raise ArtifactVerificationError(
                    f"External anchor predictor mismatch: expected {tuple(expected_anchors['ordered_predictors'])}, "
                    f"got {recorded_preds}"
                )
        if expected_anchors.get("hyperparameters") is not None:
            if meta.get("hyperparameters") != expected_anchors["hyperparameters"]:
                raise ArtifactVerificationError(
                    f"External anchor hyperparameters mismatch for {meta.get('model_name')}: "
                    f"{meta.get('hyperparameters')!r} != {expected_anchors['hyperparameters']!r}"
                )
        if expected_anchors.get("frozen_operating_threshold") is not None:
            meta_thr = float(meta["validation_summary"]["f1_optimal_val_operating_point"]["threshold"])
            anc_thr = float(expected_anchors["frozen_operating_threshold"])
            if not math.isclose(meta_thr, anc_thr, rel_tol=0.0, abs_tol=1e-12):
                raise ArtifactVerificationError(
                    f"Frozen operating threshold mismatch for {meta.get('model_name')}: "
                    f"{meta_thr!r} != {anc_thr!r}"
                )
        if expected_anchors.get("model_sha256") is not None and meta.get("model_sha256") != expected_anchors["model_sha256"]:
            raise ArtifactVerificationError(
                f"External anchor model_sha256 metadata mismatch for {meta.get('model_name')}: "
                f"{meta.get('model_sha256')} != {expected_anchors['model_sha256']}"
            )
        if (
            "preprocessor_sha256" in expected_anchors
            and meta.get("preprocessor_sha256") != expected_anchors["preprocessor_sha256"]
        ):
            raise ArtifactVerificationError(
                f"External anchor preprocessor_sha256 metadata mismatch for {meta.get('model_name')}: "
                f"{meta.get('preprocessor_sha256')} != {expected_anchors['preprocessor_sha256']}"
            )

    model_path = bundle_dir / meta["model_file"]
    if not model_path.exists():
        raise ArtifactVerificationError(f"Missing serialized model file: {model_path}")
    actual_model_sha = compute_file_sha256(model_path)
    if actual_model_sha != meta.get("model_sha256"):
        raise ArtifactVerificationError(
            f"Model SHA-256 mismatch for {model_path.name}: {actual_model_sha} != {meta.get('model_sha256')}"
        )
    model_sha_file = model_path.with_suffix(model_path.suffix + ".sha256")
    if model_sha_file.exists():
        sidecar_model_sha = model_sha_file.read_text(encoding="utf-8").strip().split()[0]
        if actual_model_sha != sidecar_model_sha:
            raise ArtifactVerificationError(
                f"Model sidecar SHA-256 mismatch for {model_path.name}: {actual_model_sha} != {sidecar_model_sha}"
            )
    if expected_anchors is not None and expected_anchors.get("model_sha256") is not None:
        if actual_model_sha != expected_anchors["model_sha256"]:
            raise ArtifactVerificationError(
                f"External anchor model SHA-256 mismatch for {model_path.name}: "
                f"{actual_model_sha} != {expected_anchors['model_sha256']}"
            )

    preproc_obj: Optional[LanlPreprocessor] = None
    if meta.get("preprocessor_file"):
        pp_path = bundle_dir / meta["preprocessor_file"]
        if not pp_path.exists():
            raise ArtifactVerificationError(f"Missing serialized preprocessor file: {pp_path}")
        actual_pp_sha = compute_file_sha256(pp_path)
        if actual_pp_sha != meta.get("preprocessor_sha256"):
            raise ArtifactVerificationError(
                f"Preprocessor SHA-256 mismatch for {pp_path.name}: {actual_pp_sha} != {meta.get('preprocessor_sha256')}"
            )
        pp_sha_file = pp_path.with_suffix(pp_path.suffix + ".sha256")
        if pp_sha_file.exists():
            sidecar_pp_sha = pp_sha_file.read_text(encoding="utf-8").strip().split()[0]
            if actual_pp_sha != sidecar_pp_sha:
                raise ArtifactVerificationError(
                    f"Preprocessor sidecar SHA-256 mismatch for {pp_path.name}: {actual_pp_sha} != {sidecar_pp_sha}"
                )
        if expected_anchors is not None and "preprocessor_sha256" in expected_anchors:
            if actual_pp_sha != expected_anchors["preprocessor_sha256"]:
                raise ArtifactVerificationError(
                    f"External anchor preprocessor SHA-256 mismatch for {pp_path.name}: "
                    f"{actual_pp_sha} != {expected_anchors['preprocessor_sha256']}"
                )
        preproc_obj = joblib.load(pp_path)
    elif expected_anchors is not None and expected_anchors.get("preprocessor_sha256") is not None:
        raise ArtifactVerificationError(
            f"Expected preprocessor anchored at {expected_anchors['preprocessor_sha256']} but bundle has none"
        )

    def _verify_xgb_best_iteration(xgb_model: xgb.XGBClassifier, label: str) -> None:
        if expected_anchors is None or expected_anchors.get("expected_best_iteration") is None:
            return
        exp_iter = int(expected_anchors["expected_best_iteration"])
        attr_iter = getattr(xgb_model, "best_iteration", None)
        booster_iter = xgb_model.get_booster().attributes().get("best_iteration")
        if attr_iter is None or int(attr_iter) != exp_iter:
            raise ArtifactVerificationError(
                f"{label} best_iteration mismatch: expected {exp_iter}, got {attr_iter!r}"
            )
        if booster_iter is None or int(booster_iter) != exp_iter:
            raise ArtifactVerificationError(
                f"{label} booster attribute best_iteration mismatch: expected {exp_iter}, got {booster_iter!r}"
            )

    mtype = meta.get("model_type")
    if mtype == "xgboost":
        model_obj = xgb.XGBClassifier()
        model_obj.load_model(model_path)
        _verify_xgb_best_iteration(model_obj, meta.get("model_name", "xgboost"))
    elif mtype == "hybrid":
        hybrid_payload = joblib.load(model_path)
        xgb_part_path = bundle_dir / hybrid_payload["xgb_ubj_file"]
        if not xgb_part_path.exists():
            raise ArtifactVerificationError(f"Missing hybrid XGB component: {xgb_part_path}")
        actual_xgb_part_sha = compute_file_sha256(xgb_part_path)
        if actual_xgb_part_sha != hybrid_payload["xgb_ubj_sha256"]:
            raise ArtifactVerificationError(f"Hybrid XGB component SHA-256 mismatch: {xgb_part_path.name}")
        if expected_anchors is not None and expected_anchors.get("hybrid_xgb_ubj_sha256") is not None:
            if actual_xgb_part_sha != expected_anchors["hybrid_xgb_ubj_sha256"]:
                raise ArtifactVerificationError(
                    f"External anchor hybrid XGB component SHA-256 mismatch for {xgb_part_path.name}: "
                    f"{actual_xgb_part_sha} != {expected_anchors['hybrid_xgb_ubj_sha256']}"
                )
        xgb_clf = xgb.XGBClassifier()
        xgb_clf.load_model(xgb_part_path)
        _verify_xgb_best_iteration(xgb_clf, f"{meta.get('model_name', 'hybrid')}.xgb_clf")
        rule_obj = hybrid_payload["rule_obj"]
        alpha = float(hybrid_payload["alpha"])
        if expected_anchors is not None and expected_anchors.get("rule_score_cap_p99") is not None:
            if not math.isclose(float(rule_obj.score_cap_p99), float(expected_anchors["rule_score_cap_p99"]), rel_tol=0.0, abs_tol=1e-9):
                raise ArtifactVerificationError(
                    f"Hybrid rule score_cap_p99 mismatch: {rule_obj.score_cap_p99} != {expected_anchors['rule_score_cap_p99']}"
                )
        if expected_anchors is not None and expected_anchors.get("alpha_rule_weight") is not None:
            if not math.isclose(alpha, float(expected_anchors["alpha_rule_weight"]), rel_tol=0.0, abs_tol=1e-12):
                raise ArtifactVerificationError(
                    f"Hybrid alpha_rule_weight mismatch: {alpha} != {expected_anchors['alpha_rule_weight']}"
                )
        model_obj = (xgb_clf, preproc_obj, rule_obj, alpha)
    else:
        model_obj = joblib.load(model_path)
        if mtype == "rule" and expected_anchors is not None and expected_anchors.get("rule_score_cap_p99") is not None:
            if not math.isclose(float(model_obj.score_cap_p99), float(expected_anchors["rule_score_cap_p99"]), rel_tol=0.0, abs_tol=1e-9):
                raise ArtifactVerificationError(
                    f"Rule score_cap_p99 mismatch: {model_obj.score_cap_p99} != {expected_anchors['rule_score_cap_p99']}"
                )

    return {"metadata": meta, "metadata_sha256": actual_meta_sha, "model": model_obj, "preprocessor": preproc_obj}


def predict_with_loaded_artifact(
    model_obj: Any,
    preproc: Optional[LanlPreprocessor],
    model_type: str,
    X_df: pd.DataFrame,
) -> np.ndarray:
    if model_type == "xgboost":
        assert preproc is not None
        return model_obj.predict_proba(preproc.transform_xgb_frame(X_df))[:, 1]
    if model_type == "logreg":
        assert preproc is not None
        return model_obj.predict_proba(preproc.transform_linear_sparse(X_df))[:, 1]
    if model_type == "rule":
        return model_obj.score_continuous(X_df)
    if model_type == "hybrid":
        xgb_clf, xgb_pp, rule_obj, alpha = model_obj
        p_xgb = xgb_clf.predict_proba(xgb_pp.transform_xgb_frame(X_df))[:, 1]
        r_scores = rule_obj.score_continuous(X_df)
        r_norm = np.clip(np.maximum(0.0, r_scores) / rule_obj.score_cap_p99, 0.0, 1.0)
        return (1.0 - alpha) * p_xgb + alpha * r_norm
    raise ValueError(f"Unsupported model_type {model_type!r}")
