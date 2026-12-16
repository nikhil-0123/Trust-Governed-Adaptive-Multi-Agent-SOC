"""
Phase 3D-2: Native Windows and Ubuntu Dataset Qualification Pipelines.

Strictly separates:
- VERIFIED_POSITIVE
- VERIFIED_BENIGN
- UNLABELED_BACKGROUND (never assumed benign)
- AMBIGUOUS
- SYNTHETIC_OR_FIXTURE (excluded from real-world claims)

Refuses rule-derived pseudo-labels, enforces chronological embargo separation
and optional host-disjoint checks, and produces explicit QUALIFIED / NOT_QUALIFIED
qualification reports without manufacturing labels.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from .features import (
    create_native_extractor,
    get_schema_spec,
    sort_windows_events_deterministically,
)

FORBIDDEN_RULE_LABEL_RE = re.compile(
    r"\b(?:bruteforce_rule|windows_bruteforce_rule|linux_ssh_bruteforce_rule|"
    r"linux_suspicious_sudo_rule|linux_suspicious_process_rule|linux_suspicious_network_rule|"
    r"rule_output|detector_output|rule_triggered|model_prediction|auto_rule)\b",
    re.IGNORECASE,
)
FORBIDDEN_EVENT_TYPE_LABEL_RE = re.compile(
    r"(?:(?<![a-z0-9])(?:windows_)?event(?:_id)?[=:_\s-]*462[45](?:_|\b)|"
    r"\b(?:4624_only|4624_workstation_baseline|ssh_login_success|successful_logon|"
    r"auth_success_only|no_alert|zero_alerts)\b)",
    re.IGNORECASE,
)
QUALIFIED_TELEMETRY_ORIGINS = frozenset(
    {"genuine_windows", "genuine_ubuntu", "authorized_controlled_test"}
)


class LabelCategory(str, Enum):
    VERIFIED_POSITIVE = "VERIFIED_POSITIVE"
    VERIFIED_BENIGN = "VERIFIED_BENIGN"
    UNLABELED_BACKGROUND = "UNLABELED_BACKGROUND"
    AMBIGUOUS = "AMBIGUOUS"
    SYNTHETIC_OR_FIXTURE = "SYNTHETIC_OR_FIXTURE"


class QualificationStatus(str, Enum):
    QUALIFIED = "QUALIFIED"
    NOT_QUALIFIED = "NOT_QUALIFIED"


@dataclass(frozen=True)
class NativeScenarioLabel:
    """Explicit ground-truth scenario assignment for native Windows or Ubuntu data."""

    scenario_id: str
    os_name: str  # "windows" | "ubuntu"
    start_epoch: float
    end_epoch: float
    label_category: LabelCategory
    label_source: str
    telemetry_origin: str  # "genuine_windows" | "genuine_ubuntu" | "authorized_controlled_test" | "simulated_test_fixture"
    hostname: Optional[str] = None
    agent_id: Optional[str] = None
    channel: Optional[str] = None
    event_ids: Optional[Tuple[str, ...]] = None
    independent_evidence_ref: Optional[str] = None

    def __post_init__(self):
        if FORBIDDEN_RULE_LABEL_RE.search(self.label_source or ""):
            raise ValueError(
                f"Circular rule-derived label_source rejected: {self.label_source!r}. "
                "Detector rule output cannot act as independent ground truth."
            )
        if FORBIDDEN_EVENT_TYPE_LABEL_RE.search(self.label_source or ""):
            raise ValueError(
                f"Event-type / logon-outcome pseudo-label rejected: {self.label_source!r}. "
                "Event ID 4624 / SSH success alone cannot manufacture verified benign labels."
            )
        if not self.label_source or not self.label_source.strip():
            raise ValueError("label_source must be non-empty")
        if self.end_epoch < self.start_epoch:
            raise ValueError("end_epoch cannot be less than start_epoch")


@dataclass(frozen=True)
class NativeDatasetRecord:
    """Single canonical native feature row with full provenance and separation tags."""

    os_name: str
    agent_id: str
    hostname: str
    channel: str
    channel_epoch: Optional[int]
    source_event_id: str
    detection_event_id: Optional[str]
    observed_at_utc: str
    observed_epoch: float
    feature_schema_version: str
    event_family: str
    can_predict: bool
    data_quality_status: str  # "CLEAN" | "DUPLICATE" | "LATE_OUT_OF_ORDER" | "COLD_START_PARTIAL"
    label_category: str
    label: Optional[int]  # 1, 0, or None for unlabeled/ambiguous
    label_source: str
    scenario_id: str
    telemetry_origin: str
    rule_detected: bool
    ordered_features: Dict[str, Optional[float]]
    unavailable_reasons: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class QualificationPolicy:
    """Acceptance thresholds for dataset qualification (baseline vs supervised)."""

    min_baseline_rows: int = 200
    min_supervised_positives_per_split: int = 5
    min_supervised_benign_per_split: int = 10
    min_distinct_hosts_supervised: int = 2
    min_time_span_seconds: float = 900.0
    embargo_seconds: float = 900.0
    require_real_non_synthetic: bool = True


@dataclass(frozen=True)
class QualificationReport:
    """Explicit dataset qualification verdict without fabricated labels."""

    os_name: str
    feature_schema_version: str
    task_type: str  # "baseline_unsupervised" | "supervised"
    status: str  # "QUALIFIED" | "NOT_QUALIFIED"
    evaluated_at_utc: str
    total_records: int
    predictable_clean_records: int
    label_category_counts: Dict[str, int]
    split_counts: Dict[str, Any]
    host_breakdown: Dict[str, int]
    channel_breakdown: Dict[str, int]
    time_range_utc: Tuple[Optional[str], Optional[str]]
    time_span_seconds: float
    missingness_rates: Dict[str, float]
    host_disjoint_feasible: bool
    deficiencies: Tuple[str, ...]
    data_sha256: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _match_native_label(
    record_ts: float,
    hostname: str,
    agent_id: str,
    channel: str,
    source_event_id: str,
    scenarios: Sequence[NativeScenarioLabel],
) -> Tuple[LabelCategory, Optional[int], str, str, str]:
    matched: List[NativeScenarioLabel] = []
    for sc in scenarios:
        if sc.event_ids is not None:
            if source_event_id in sc.event_ids:
                matched.append(sc)
            continue
        if not (sc.start_epoch <= record_ts <= sc.end_epoch):
            continue
        if sc.hostname and sc.hostname.lower() != hostname.lower():
            continue
        if sc.agent_id and sc.agent_id != agent_id:
            continue
        if sc.channel and sc.channel != channel:
            continue
        matched.append(sc)

    if not matched:
        return (
            LabelCategory.UNLABELED_BACKGROUND,
            None,
            "unannotated_background",
            "unlabeled",
            "unknown",
        )

    categories = {m.label_category for m in matched}
    if len(categories) > 1 or LabelCategory.AMBIGUOUS in categories:
        return (
            LabelCategory.AMBIGUOUS,
            None,
            "conflicting_or_ambiguous_annotations",
            "|".join(sorted({m.scenario_id for m in matched})),
            matched[0].telemetry_origin,
        )

    chosen = matched[0]
    cat = chosen.label_category
    if cat == LabelCategory.SYNTHETIC_OR_FIXTURE or chosen.telemetry_origin == "simulated_test_fixture":
        # Preserve underlying synthetic 0/1 flag ONLY segregated as SYNTHETIC_OR_FIXTURE
        lbl_val = 1 if "attack" in chosen.scenario_id.lower() or "pos" in chosen.label_source.lower() else 0
        return (
            LabelCategory.SYNTHETIC_OR_FIXTURE,
            lbl_val,
            chosen.label_source,
            chosen.scenario_id,
            chosen.telemetry_origin,
        )
    if cat == LabelCategory.VERIFIED_POSITIVE:
        return cat, 1, chosen.label_source, chosen.scenario_id, chosen.telemetry_origin
    if cat == LabelCategory.VERIFIED_BENIGN:
        return cat, 0, chosen.label_source, chosen.scenario_id, chosen.telemetry_origin
    return cat, None, chosen.label_source, chosen.scenario_id, chosen.telemetry_origin


def build_native_dataset(
    os_name: str,
    normalized_events: Sequence[Mapping[str, Any]],
    scenarios: Sequence[NativeScenarioLabel] = (),
    retention_seconds: float = 900.0,
) -> List[NativeDatasetRecord]:
    """
    Deterministically replay raw/normalized native events in chronological order
    into ordered `windows_native_features_v1` or `ubuntu_native_features_v1` rows.
    """
    extractor = create_native_extractor(os_name, retention_seconds=retention_seconds)
    norm_os = "windows" if os_name.strip().lower() == "windows" else "ubuntu"

    # Sort deterministically using identical timestamp/identity/tie-break order as runtime
    if norm_os == "windows":
        ordered_events = sort_windows_events_deterministically(normalized_events)
    else:
        def _sort_key(ev: Mapping[str, Any]) -> Tuple[str, str, str, str]:
            return (
                str(ev.get("timestamp") or ""),
                str(ev.get("agent_id") or ""),
                str(ev.get("source_event_id") or ev.get("event_id") or ""),
                str(ev.get("detection_event_id") or ""),
            )

        ordered_events = sorted(normalized_events, key=_sort_key)
    records: List[NativeDatasetRecord] = []

    for ev in ordered_events:
        vec = extractor.process_event(dict(ev))
        is_sim_flag = bool(
            ev.get("is_simulated")
            or (isinstance(ev.get("evidence"), Mapping) and ev["evidence"].get("is_simulated"))
        )
        cat, lbl, lbl_src, sc_id, origin = _match_native_label(
            vec.observed_epoch,
            vec.hostname,
            vec.agent_id,
            vec.channel,
            vec.source_event_id,
            scenarios,
        )
        if is_sim_flag and cat != LabelCategory.SYNTHETIC_OR_FIXTURE:
            cat = LabelCategory.SYNTHETIC_OR_FIXTURE
            origin = "simulated_test_fixture"

        if "DUPLICATE_EVENT" in vec.unavailable_reasons.values():
            dq_status = "DUPLICATE"
        elif "LATE_OUT_OF_ORDER_EVENT" in vec.unavailable_reasons.values():
            dq_status = "LATE_OUT_OF_ORDER"
        elif not vec.can_predict:
            dq_status = "UNPREDICTABLE"
        elif "INSUFFICIENT_HISTORICAL_COVERAGE" in vec.unavailable_reasons.values():
            dq_status = "COLD_START_PARTIAL"
        else:
            dq_status = "CLEAN"

        records.append(
            NativeDatasetRecord(
                os_name=norm_os,
                agent_id=vec.agent_id,
                hostname=vec.hostname,
                channel=vec.channel,
                channel_epoch=vec.channel_epoch,
                source_event_id=vec.source_event_id,
                detection_event_id=vec.detection_event_id,
                observed_at_utc=vec.observed_at_utc,
                observed_epoch=vec.observed_epoch,
                feature_schema_version=vec.feature_schema_version,
                event_family=vec.event_family,
                can_predict=vec.can_predict,
                data_quality_status=dq_status,
                label_category=cat.value,
                label=lbl,
                label_source=lbl_src,
                scenario_id=sc_id,
                telemetry_origin=origin,
                rule_detected=ev.get("detection_type") is not None,
                ordered_features=vec.to_ordered_feature_dict(),
                unavailable_reasons=dict(vec.unavailable_reasons),
            )
        )
    return records


def records_to_feature_matrix(
    records: Sequence[NativeDatasetRecord],
    os_name: str,
) -> Tuple[np.ndarray, np.ndarray, List[NativeDatasetRecord]]:
    """Extract strict float32 X matrix (with NaN for unavailable/inapplicable) and integer labels."""
    _, cols = get_schema_spec(os_name)
    vectors: List[List[float]] = []
    labels: List[int] = []
    kept: List[NativeDatasetRecord] = []

    for rec in records:
        row_vals: List[float] = []
        for col in cols:
            raw = rec.ordered_features.get(col)
            if raw is None:
                row_vals.append(float("nan"))
            else:
                fval = float(raw)
                if math.isinf(fval):
                    raise ValueError(f"Non-finite infinite feature '{col}' in {rec.source_event_id}")
                row_vals.append(fval)
        vectors.append(row_vals)
        labels.append(-1 if rec.label is None else int(rec.label))
        kept.append(rec)

    if not vectors:
        return (
            np.empty((0, len(cols)), dtype=np.float32),
            np.empty((0,), dtype=np.int64),
            kept,
        )
    return np.asarray(vectors, dtype=np.float32), np.asarray(labels, dtype=np.int64), kept


def chronological_split_native(
    records: Sequence[NativeDatasetRecord],
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    embargo_seconds: float = 900.0,
) -> Dict[str, Any]:
    """
    Strictly chronological 3-way split with hard boundary embargo >= embargo_seconds
    and zero scenario leakage across train/val/test.
    When records carry scenario_id assignments ( != 'unlabeled'), assigns whole
    chronological scenario blocks rather than slicing mid-scenario.
    """
    if not (0.0 < train_ratio < 1.0) or not (0.0 < val_ratio < 1.0) or (train_ratio + val_ratio >= 1.0):
        raise ValueError("train_ratio and val_ratio must be > 0 and sum to < 1.0")
    if not records:
        return {
            "train": [],
            "val": [],
            "test": [],
            "embargo_dropped": [],
            "sufficient_3way": False,
            "reason": "No records supplied",
        }

    ordered = sorted(records, key=lambda r: (r.observed_epoch, r.hostname, r.source_event_id))
    has_scenarios = any(r.scenario_id and r.scenario_id != "unlabeled" for r in ordered)

    def source_ids_are_disjoint(
        train_rows: Sequence[NativeDatasetRecord],
        val_rows: Sequence[NativeDatasetRecord],
        test_rows: Sequence[NativeDatasetRecord],
    ) -> bool:
        train_ids = {r.source_event_id for r in train_rows}
        val_ids = {r.source_event_id for r in val_rows}
        test_ids = {r.source_event_id for r in test_rows}
        return (
            train_ids.isdisjoint(val_ids)
            and train_ids.isdisjoint(test_ids)
            and val_ids.isdisjoint(test_ids)
        )

    if has_scenarios:
        by_sc: Dict[str, List[NativeDatasetRecord]] = {}
        for r in ordered:
            by_sc.setdefault(r.scenario_id, []).append(r)
        blocks = sorted(
            [
                (min(x.observed_epoch for x in sc_rows), max(x.observed_epoch for x in sc_rows), sc_id, sc_rows)
                for sc_id, sc_rows in by_sc.items()
            ],
            key=lambda b: (b[0], b[1], b[2]),
        )
        if len(blocks) < 3:
            return {
                "train": ordered,
                "val": [],
                "test": [],
                "embargo_dropped": [],
                "sufficient_3way": False,
                "reason": f"Need >= 3 chronological scenario blocks for 3-way split, found {len(blocks)}",
            }

        total_rows = len(ordered)
        train_target = total_rows * train_ratio
        val_target = total_rows * val_ratio
        train_rows: List[NativeDatasetRecord] = []
        val_rows: List[NativeDatasetRecord] = []
        test_rows: List[NativeDatasetRecord] = []
        embargo_dropped: List[NativeDatasetRecord] = []

        phase = "train"
        train_max_t: Optional[float] = None
        val_max_t: Optional[float] = None

        for idx, (min_t, max_t, _sc_id, sc_rows) in enumerate(blocks):
            rem = len(blocks) - idx
            if phase == "train":
                if (not train_rows or len(train_rows) < train_target) and rem >= 3:
                    train_rows.extend(sc_rows)
                    train_max_t = max_t if train_max_t is None else max(train_max_t, max_t)
                    continue
                phase = "val"

            if phase == "val":
                if train_max_t is not None and min_t < train_max_t + embargo_seconds:
                    embargo_dropped.extend(sc_rows)
                    continue
                if (not val_rows or len(val_rows) < val_target) and rem >= 2:
                    val_rows.extend(sc_rows)
                    val_max_t = max_t if val_max_t is None else max(val_max_t, max_t)
                    continue
                phase = "test"

            if phase == "test":
                boundary_t = val_max_t if val_max_t is not None else train_max_t
                if boundary_t is not None and min_t < boundary_t + embargo_seconds:
                    embargo_dropped.extend(sc_rows)
                    continue
                test_rows.extend(sc_rows)

        sufficient = bool(train_rows and val_rows and test_rows)
        if sufficient and not source_ids_are_disjoint(train_rows, val_rows, test_rows):
            sufficient = False
            reason = "Duplicate source event IDs overlap chronological partitions"
        else:
            reason = None if sufficient else "Insufficient non-overlapping scenarios after embargo enforcement"
        return {
            "train": train_rows,
            "val": val_rows,
            "test": test_rows,
            "embargo_dropped": embargo_dropped,
            "sufficient_3way": sufficient,
            "reason": reason,
        }

    # Unlabeled contiguous chronological stream fallback
    n = len(ordered)
    i_train_end = max(1, int(n * train_ratio))
    train_candidates = ordered[:i_train_end]
    train_max_t = train_candidates[-1].observed_epoch
    val_candidates: List[NativeDatasetRecord] = []
    embargo_dropped = []
    idx = i_train_end
    while idx < n and len(val_candidates) < max(1, int(n * val_ratio)):
        rec = ordered[idx]
        if rec.observed_epoch < train_max_t + embargo_seconds:
            embargo_dropped.append(rec)
        else:
            val_candidates.append(rec)
        idx += 1

    boundary_t = val_candidates[-1].observed_epoch if val_candidates else train_max_t
    test_candidates: List[NativeDatasetRecord] = []
    while idx < n:
        rec = ordered[idx]
        if rec.observed_epoch < boundary_t + embargo_seconds:
            embargo_dropped.append(rec)
        else:
            test_candidates.append(rec)
        idx += 1

    sufficient = bool(train_candidates and val_candidates and test_candidates)
    if sufficient and not source_ids_are_disjoint(train_candidates, val_candidates, test_candidates):
        sufficient = False
        reason = "Duplicate source event IDs overlap chronological partitions"
    else:
        reason = None if sufficient else "Insufficient records separated by >= embargo_seconds for train/val/test"
    return {
        "train": train_candidates,
        "val": val_candidates,
        "test": test_candidates,
        "embargo_dropped": embargo_dropped,
        "sufficient_3way": sufficient,
        "reason": reason,
    }


def qualify_native_dataset(
    records: Sequence[NativeDatasetRecord],
    os_name: str,
    task_type: str = "supervised",
    policy: Optional[QualificationPolicy] = None,
    data_sha256: Optional[str] = None,
) -> QualificationReport:
    """
    Evaluate whether a native dataset qualifies for baseline IsolationForest or
    supervised XGBoost training. Reports exact deficiencies rather than inventing labels.
    """
    if task_type not in ("baseline_unsupervised", "supervised"):
        raise ValueError(f"Unsupported task_type '{task_type}'")
    pol = policy or QualificationPolicy()
    schema_ver, cols = get_schema_spec(os_name)
    now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    predictable = [r for r in records if r.can_predict]
    cat_counts = dict(Counter(r.label_category for r in records))
    host_counts = dict(Counter(r.hostname for r in predictable))
    chan_counts = dict(Counter(r.channel for r in predictable))

    times = [r.observed_epoch for r in predictable]
    t_min_utc = min((r.observed_at_utc for r in predictable), default=None)
    t_max_utc = max((r.observed_at_utc for r in predictable), default=None)
    time_span = (max(times) - min(times)) if len(times) >= 2 else 0.0

    missing_rates: Dict[str, float] = {}
    if predictable:
        for col in cols:
            miss = sum(1 for r in predictable if r.ordered_features.get(col) is None)
            missing_rates[col] = round(miss / len(predictable), 6)

    deficiencies: List[str] = []
    if not predictable:
        deficiencies.append("no_predictable_records")

    real_non_synth = [
        r
        for r in predictable
        if r.label_category != LabelCategory.SYNTHETIC_OR_FIXTURE.value
        and str(r.telemetry_origin).lower() in QUALIFIED_TELEMETRY_ORIGINS
    ]
    if pol.require_real_non_synthetic and not real_non_synth:
        deficiencies.append("no_real_non_synthetic_records")

    if time_span < pol.min_time_span_seconds:
        deficiencies.append(
            f"insufficient_time_span_{round(time_span, 2)}s_below_{pol.min_time_span_seconds}s"
        )

    split_summary: Dict[str, Any] = {}
    host_disjoint_ok = len(host_counts) >= pol.min_distinct_hosts_supervised

    if task_type == "baseline_unsupervised":
        eligible_baseline = [
            r
            for r in real_non_synth
            if r.label_category == LabelCategory.VERIFIED_BENIGN.value
        ]
        if not eligible_baseline:
            deficiencies.append("zero_verified_benign_baseline_records")
        elif len(eligible_baseline) < pol.min_baseline_rows:
            deficiencies.append(
                f"insufficient_verified_benign_baseline_rows_{len(eligible_baseline)}_below_{pol.min_baseline_rows}"
            )
        # Unsupervised baseline must have remote/multi-source signal, not trivially constant single-event noise
        has_attack_or_var = any(
            r.ordered_features.get("is_auth_failure") == 1.0
            or r.ordered_features.get("is_ssh_failure") == 1.0
            or r.event_family in ("sysmon_proc", "sysmon_net", "sysmon_dns", "proc", "net_socket", "sudo")
            for r in eligible_baseline
        )
        if eligible_baseline and not has_attack_or_var:
            deficiencies.append("baseline_lacks_failure_or_process_network_diversity")
        split = chronological_split_native(
            eligible_baseline,
            embargo_seconds=pol.embargo_seconds,
        )
        if not split["sufficient_3way"]:
            deficiencies.append(f"insufficient_baseline_3way_split: {split['reason']}")
        split_summary = {
            "eligible_verified_benign_baseline_rows": len(eligible_baseline),
            "unlabeled_background_rows": cat_counts.get(LabelCategory.UNLABELED_BACKGROUND.value, 0),
            "sufficient_3way": split["sufficient_3way"],
            "train_rows": len(split["train"]),
            "val_rows": len(split["val"]),
            "test_rows": len(split["test"]),
            "embargo_dropped_count": len(split["embargo_dropped"]),
        }
    else:
        labeled_pool = [
            r
            for r in real_non_synth
            if r.label_category
            in (LabelCategory.VERIFIED_POSITIVE.value, LabelCategory.VERIFIED_BENIGN.value)
            and r.label in (0, 1)
        ]
        if not labeled_pool:
            deficiencies.append("zero_independently_labeled_records")
        else:
            pos_total = sum(1 for r in labeled_pool if r.label == 1)
            neg_total = sum(1 for r in labeled_pool if r.label == 0)
            if pos_total == 0:
                deficiencies.append("zero_verified_positive_examples")
            if neg_total == 0:
                deficiencies.append("zero_verified_benign_examples")

        split = chronological_split_native(labeled_pool, embargo_seconds=pol.embargo_seconds)
        split_summary = {
            "sufficient_3way": split["sufficient_3way"],
            "embargo_dropped_count": len(split["embargo_dropped"]),
        }
        for part in ("train", "val", "test"):
            part_rows = split[part]
            p_cnt = sum(1 for r in part_rows if r.label == 1)
            n_cnt = sum(1 for r in part_rows if r.label == 0)
            split_summary[f"{part}_total"] = len(part_rows)
            split_summary[f"{part}_pos"] = p_cnt
            split_summary[f"{part}_benign"] = n_cnt
            if p_cnt < pol.min_supervised_positives_per_split:
                deficiencies.append(
                    f"{part}_positives_{p_cnt}_below_{pol.min_supervised_positives_per_split}"
                )
            if n_cnt < pol.min_supervised_benign_per_split:
                deficiencies.append(
                    f"{part}_benign_{n_cnt}_below_{pol.min_supervised_benign_per_split}"
                )
        if not host_disjoint_ok:
            deficiencies.append(
                f"distinct_hosts_{len(host_counts)}_below_{pol.min_distinct_hosts_supervised}"
            )

    status = (
        QualificationStatus.QUALIFIED.value
        if not deficiencies
        else QualificationStatus.NOT_QUALIFIED.value
    )
    return QualificationReport(
        os_name=os_name.strip().lower(),
        feature_schema_version=schema_ver,
        task_type=task_type,
        status=status,
        evaluated_at_utc=now_utc,
        total_records=len(records),
        predictable_clean_records=len(predictable),
        label_category_counts=cat_counts,
        split_counts=split_summary,
        host_breakdown=host_counts,
        channel_breakdown=chan_counts,
        time_range_utc=(t_min_utc, t_max_utc),
        time_span_seconds=round(time_span, 3),
        missingness_rates=missing_rates,
        host_disjoint_feasible=host_disjoint_ok,
        deficiencies=tuple(deficiencies),
        data_sha256=data_sha256,
    )


def _adapt_pilot_raw_row(raw_obj: Mapping[str, Any]) -> Dict[str, Any]:
    """Adapt raw read-only collector row into Contract-v1 event dict preserving original host/agent provenance."""
    hostname = raw_obj.get("hostname") or raw_obj.get("computer") or "unknown-host"
    agent_id = raw_obj.get("agent_id") or str(hostname)
    win_eid = raw_obj.get("windows_event_id") or raw_obj.get("event_id")
    eid = hashlib.sha256(
        f"{agent_id}|{hostname}|{raw_obj.get('record_id')}".encode("utf-8")
    ).hexdigest()
    return {
        "event_id": eid,
        "timestamp": raw_obj.get("timestamp"),
        "agent_id": agent_id,
        "hostname": hostname,
        "os": "Windows",
        "event_type": "windows_security_event",
        "source_ip": raw_obj.get("source_ip"),
        "username": raw_obj.get("username") or raw_obj.get("target_user"),
        "severity": "low",
        "detection_type": None,
        "confidence": None,
        "evidence": {
            "windows_event_id": win_eid,
            "record_id": raw_obj.get("record_id"),
            "log_name": raw_obj.get("channel") or raw_obj.get("log_name") or "Security",
            "logon_type": raw_obj.get("logon_type"),
            "target_user": raw_obj.get("target_user"),
            "target_domain": raw_obj.get("target_domain"),
            "channel_epoch": int(raw_obj.get("channel_epoch") or 1),
        },
    }


def audit_actual_repo_collections(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """
    Evaluate actual native Windows & Ubuntu dataset collections in the repository.
    Reports authentic QUALIFIED / NOT_QUALIFIED status without fabricating labels:
    Event 4624 or passive unverified sessions without explicit independent_evidence_ref
    are strictly classified as UNLABELED_BACKGROUND.
    """
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]
    reports: Dict[str, Any] = {}

    # 1. Windows host pilot collection (ml/data/pilot_read_only/)
    pilot_raw = root / "ml" / "data" / "pilot_read_only" / "raw" / "security_auth_host_baseline_01.jsonl"
    pilot_man_path = root / "ml" / "data" / "pilot_read_only" / "scenario_manifest.json"
    if pilot_raw.is_file() and pilot_man_path.is_file():
        raw_lines = [json.loads(line) for line in pilot_raw.read_text(encoding="utf-8").splitlines() if line.strip()]
        man_items = json.loads(pilot_man_path.read_text(encoding="utf-8"))
        adapted = [_adapt_pilot_raw_row(r) for r in raw_lines]
        scenarios: List[NativeScenarioLabel] = []
        for item in man_items:
            t_start = datetime.fromisoformat(item["start_timestamp_utc"].replace("Z", "+00:00")).timestamp()
            t_end = datetime.fromisoformat(item["end_timestamp_utc"].replace("Z", "+00:00")).timestamp()
            ind_ref = str(item.get("independent_evidence_ref") or "").strip() or None
            # Require explicit independent evidence and forbid inferring benignity solely from 4624 passive logs
            if ind_ref is None:
                cat = LabelCategory.UNLABELED_BACKGROUND
                src = "missing_independent_evidence_ref"
            elif int(item.get("ground_truth_label", -1)) == 1:
                cat = LabelCategory.VERIFIED_POSITIVE
                src = str(item.get("label_justification") or "pilot_scenario_manifest")
            elif int(item.get("ground_truth_label", -1)) == 0:
                cat = LabelCategory.VERIFIED_BENIGN
                src = str(item.get("label_justification") or "pilot_scenario_manifest")
            else:
                cat = LabelCategory.UNLABELED_BACKGROUND
                src = "unverified_label"
            scenarios.append(
                NativeScenarioLabel(
                    scenario_id=str(item["scenario_id"]),
                    os_name="windows",
                    start_epoch=t_start,
                    end_epoch=t_end,
                    label_category=cat,
                    label_source=src,
                    telemetry_origin=str(item.get("telemetry_origin") or "genuine_windows"),
                    agent_id=item.get("authorized_endpoint_id"),
                    independent_evidence_ref=ind_ref,
                )
            )
        win_records = build_native_dataset("windows", adapted, scenarios)
        raw_sha = hashlib.sha256(pilot_raw.read_bytes()).hexdigest()
        reports["windows_pilot_baseline"] = qualify_native_dataset(
            win_records, "windows", task_type="baseline_unsupervised", data_sha256=raw_sha
        ).to_dict()
        reports["windows_pilot_supervised"] = qualify_native_dataset(
            win_records, "windows", task_type="supervised", data_sha256=raw_sha
        ).to_dict()
    else:
        reports["windows_pilot_baseline"] = qualify_native_dataset(
            [], "windows", task_type="baseline_unsupervised"
        ).to_dict()
        reports["windows_pilot_supervised"] = qualify_native_dataset([], "windows", task_type="supervised").to_dict()

    # 2. Ubuntu native collections (none captured yet in ml/data/)
    reports["ubuntu_native_baseline"] = qualify_native_dataset([], "ubuntu", task_type="baseline_unsupervised").to_dict()
    reports["ubuntu_native_supervised"] = qualify_native_dataset([], "ubuntu", task_type="supervised").to_dict()

    # 3. Blocked / public supplementary collections provenance status
    apt_blocked = (root / "ml" / "data" / "windows_apt_v4" / "combined.csv").is_file()
    reports["supplementary_public_inventory"] = {
        "otrf_atomic_samples_present": (root / "ml" / "data" / "otrf_samples" / "download_manifest.json").is_file(),
        "otrf_note": "Atomic/synthetic purple-team simulations (cannot count as genuine production telemetry).",
        "windows_apt_2025_v4_combined_csv_present": apt_blocked,
        "windows_apt_2025_v4_note": "Quarantined/blocked by Defender Real-Time Protection; untouched per security policy.",
    }
    return reports
