"""
Leakage-Prevention Partitioning Utilities for Time-Series Endpoint Telemetry.

Prohibits random row-level splits over overlapping sliding feature windows.
Enforces chronological splitting with explicit embargo gaps (>= retention horizon),
scenario-grouped assignment, and combined chronological + scenario partition checks.
"""

from typing import Any, Dict, List, Optional, Sequence, Tuple
from .schema import AuthDatasetRow


def chronological_split_with_embargo(
    rows: Sequence[AuthDatasetRow],
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    embargo_seconds: float = 900.0,
) -> Dict[str, List[AuthDatasetRow]]:
    """
    Splits chronologically ordered rows into train / val / test with hard temporal
    embargo zones (>= 900s) between splits so no sliding window [t - 900, t)
    shares observations across split boundaries.

    Rows falling inside embargo gaps are dropped from both adjacent partitions.
    """
    if not (0.0 < train_ratio < 1.0) or not (0.0 < val_ratio < 1.0) or (train_ratio + val_ratio >= 1.0):
        raise ValueError("train_ratio and val_ratio must be > 0 and sum to < 1.0")
    if embargo_seconds < 0.0:
        raise ValueError("embargo_seconds must be non-negative")

    ordered = sorted(rows, key=lambda r: (r.timestamp_epoch, r.raw_record_id, r.event_id))
    if not ordered:
        return {"train": [], "val": [], "test": [], "embargo_dropped": []}

    n = len(ordered)
    train_cut_idx = max(0, min(n - 1, int(n * train_ratio) - 1))

    train_end_t = ordered[train_cut_idx].timestamp_epoch
    val_start_t = train_end_t + embargo_seconds

    train_rows: List[AuthDatasetRow] = []
    val_candidates: List[AuthDatasetRow] = []
    embargo_dropped: List[AuthDatasetRow] = []

    for r in ordered:
        if r.timestamp_epoch <= train_end_t:
            train_rows.append(r)
        elif r.timestamp_epoch < val_start_t:
            embargo_dropped.append(r)
        else:
            val_candidates.append(r)

    if not val_candidates:
        return {"train": train_rows, "val": [], "test": [], "embargo_dropped": embargo_dropped}

    rel_val_share = val_ratio / (1.0 - train_ratio)
    val_rel_idx = max(0, min(len(val_candidates) - 1, int(len(val_candidates) * rel_val_share) - 1))
    val_end_t = val_candidates[val_rel_idx].timestamp_epoch
    test_start_t = val_end_t + embargo_seconds

    val_rows: List[AuthDatasetRow] = []
    test_rows: List[AuthDatasetRow] = []
    for r in val_candidates:
        if r.timestamp_epoch <= val_end_t:
            val_rows.append(r)
        elif r.timestamp_epoch < test_start_t:
            embargo_dropped.append(r)
        else:
            test_rows.append(r)

    return {
        "train": train_rows,
        "val": val_rows,
        "test": test_rows,
        "embargo_dropped": embargo_dropped,
    }


def scenario_grouped_split(
    rows: Sequence[AuthDatasetRow],
    scenario_to_partition: Dict[str, str],
) -> Dict[str, List[AuthDatasetRow]]:
    """
    Assigns entire scenario_ids exclusively to one partition ('train', 'val', 'test')
    and validates that no scenario spans multiple splits.
    """
    valid_parts = {"train", "val", "test"}
    splits: Dict[str, List[AuthDatasetRow]] = {"train": [], "val": [], "test": []}

    for r in sorted(rows, key=lambda x: (x.timestamp_epoch, x.raw_record_id, x.event_id)):
        part = scenario_to_partition.get(r.scenario_id)
        if part not in valid_parts:
            raise ValueError(
                f"Scenario '{r.scenario_id}' has invalid/missing partition assignment '{part}'. "
                f"Expected one of {sorted(valid_parts)}."
            )
        splits[part].append(r)

    return splits


def combined_chronological_scenario_split(
    rows: Sequence[AuthDatasetRow],
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    embargo_seconds: float = 900.0,
) -> Dict[str, Any]:
    """
    Combined scenario-grouped + chronological split with hard temporal embargo >= 900s.
    Whole scenario_ids are assigned monotonically in chronological scenario blocks;
    scenarios overlapping an embargo boundary are placed into 'embargo_dropped' so no
    scenario is split and no sliding window overlaps across train/val/test.
    """
    if not (0.0 < train_ratio < 1.0) or not (0.0 < val_ratio < 1.0) or (train_ratio + val_ratio >= 1.0):
        raise ValueError("train_ratio and val_ratio must be > 0 and sum to < 1.0")
    if embargo_seconds < 0.0:
        raise ValueError("embargo_seconds must be non-negative")

    by_scenario: Dict[str, List[AuthDatasetRow]] = {}
    for r in rows:
        by_scenario.setdefault(r.scenario_id, []).append(r)

    scenario_blocks = []
    for sc_id, sc_rows in by_scenario.items():
        min_t = min(x.timestamp_epoch for x in sc_rows)
        max_t = max(x.timestamp_epoch for x in sc_rows)
        scenario_blocks.append((min_t, max_t, sc_id, sorted(sc_rows, key=lambda x: (x.timestamp_epoch, x.raw_record_id, x.event_id))))
    scenario_blocks.sort(key=lambda b: (b[0], b[1], b[2]))

    total_rows = len(rows)
    if total_rows == 0 or len(scenario_blocks) < 3:
        return {
            "train": list(rows) if len(scenario_blocks) > 0 else [],
            "val": [],
            "test": [],
            "embargo_dropped": [],
            "sufficient_for_3way_split": False,
            "reason": f"Need at least 3 disjoint chronological scenarios for 3-way split, found {len(scenario_blocks)}.",
        }

    train_target = total_rows * train_ratio
    val_target = total_rows * val_ratio

    train_rows: List[AuthDatasetRow] = []
    val_rows: List[AuthDatasetRow] = []
    test_rows: List[AuthDatasetRow] = []
    embargo_dropped: List[AuthDatasetRow] = []

    phase = "train"
    train_max_t: Optional[float] = None
    val_max_t: Optional[float] = None

    for idx, (min_t, max_t, sc_id, sc_rows) in enumerate(scenario_blocks):
        remaining_scenarios = len(scenario_blocks) - idx
        if phase == "train":
            if len(train_rows) < train_target and remaining_scenarios >= 3:
                train_rows.extend(sc_rows)
                train_max_t = max_t if train_max_t is None else max(train_max_t, max_t)
                continue
            elif not train_rows:
                train_rows.extend(sc_rows)
                train_max_t = max_t
                continue
            else:
                phase = "val"

        if phase == "val":
            if train_max_t is not None and min_t < train_max_t + embargo_seconds:
                embargo_dropped.extend(sc_rows)
                continue
            if len(val_rows) < val_target and remaining_scenarios >= 2:
                val_rows.extend(sc_rows)
                val_max_t = max_t if val_max_t is None else max(val_max_t, max_t)
                continue
            elif not val_rows:
                val_rows.extend(sc_rows)
                val_max_t = max_t
                continue
            else:
                phase = "test"

        if phase == "test":
            boundary_t = val_max_t if val_max_t is not None else train_max_t
            if boundary_t is not None and min_t < boundary_t + embargo_seconds:
                embargo_dropped.extend(sc_rows)
                continue
            test_rows.extend(sc_rows)

    sufficient = bool(train_rows and val_rows and test_rows)
    return {
        "train": train_rows,
        "val": val_rows,
        "test": test_rows,
        "embargo_dropped": embargo_dropped,
        "sufficient_for_3way_split": sufficient,
        "reason": None if sufficient else "Insufficient non-overlapping scenarios after enforcing embargo separation.",
    }


def assert_no_partition_leakage(
    splits: Dict[str, Sequence[AuthDatasetRow]],
    require_disjoint_scenarios: bool = True,
    min_chronological_embargo_seconds: float = 0.0,
    require_disjoint_hosts: bool = False,
) -> None:
    """
    Programmatically verifies partition hygiene:
    - Zero duplicate event_id across train/val/test.
    - Optional zero shared scenario_id across train/val/test.
    - Optional zero shared host_pseudonym across train/val/test.
    - Optional chronological embargo gap between train -> val -> test.
    """
    seen_event_ids: Dict[str, str] = {}
    seen_scenarios: Dict[str, str] = {}
    seen_hosts: Dict[str, str] = {}

    for part_name in ("train", "val", "test"):
        for r in splits.get(part_name, ()):
            if r.event_id in seen_event_ids:
                raise AssertionError(
                    f"Data leakage: event_id '{r.event_id}' appears in both '{seen_event_ids[r.event_id]}' and '{part_name}'"
                )
            seen_event_ids[r.event_id] = part_name

            if require_disjoint_scenarios:
                if r.scenario_id in seen_scenarios and seen_scenarios[r.scenario_id] != part_name:
                    raise AssertionError(
                        f"Scenario leakage: scenario_id '{r.scenario_id}' split across '{seen_scenarios[r.scenario_id]}' and '{part_name}'"
                    )
                seen_scenarios[r.scenario_id] = part_name

            if require_disjoint_hosts:
                if r.host_pseudonym in seen_hosts and seen_hosts[r.host_pseudonym] != part_name:
                    raise AssertionError(
                        f"Host leakage: host_pseudonym '{r.host_pseudonym}' split across '{seen_hosts[r.host_pseudonym]}' and '{part_name}'"
                    )
                seen_hosts[r.host_pseudonym] = part_name

    if min_chronological_embargo_seconds > 0.0:
        pairs: List[Tuple[str, str]] = [("train", "val"), ("val", "test")]
        for earlier, later in pairs:
            early_rows = splits.get(earlier, ())
            late_rows = splits.get(later, ())
            if early_rows and late_rows:
                max_early = max(r.timestamp_epoch for r in early_rows)
                min_late = min(r.timestamp_epoch for r in late_rows)
                gap = min_late - max_early
                if gap < min_chronological_embargo_seconds:
                    raise AssertionError(
                        f"Temporal window overlap: gap between '{earlier}' max ({max_early}) and "
                        f"'{later}' min ({min_late}) is {gap:.2f}s < required {min_chronological_embargo_seconds:.2f}s"
                    )


def assess_pilot_and_training_readiness(
    rows: Sequence[AuthDatasetRow],
    min_embargo_seconds: float = 900.0,
) -> Dict[str, Any]:
    """
    Distinguishes minimum Phase 3B-L.2 pilot acceptance criteria (verifying genuine
    4624/4625 remote collection and F1-F7 availability) from downstream supervised
    training prerequisites (independent multi-host/multi-scenario/chronological support).
    Does NOT claim arbitrary sample counts establish statistical sufficiency.
    """
    n_rows = len(rows)
    n_4624 = sum(1 for r in rows if r.windows_event_id == 4624)
    n_4625 = sum(1 for r in rows if r.windows_event_id == 4625)
    n_pos = sum(1 for r in rows if r.label == 1)
    n_neg = sum(1 for r in rows if r.label == 0)

    f1_f5_ready_rows = sum(
        1
        for r in rows
        if r.f1_available == 1
        and r.f2_available == 1
        and r.f3_available == 1
        and r.f4_available == 1
        and r.f5_available == 1
    )
    f6_f7_ready_rows = sum(1 for r in rows if r.f6_available == 1 and r.f7_available == 1)

    non_sim_rows = sum(1 for r in rows if r.telemetry_origin != "simulated_test_fixture")
    distinct_hosts = sorted({r.host_pseudonym for r in rows})
    distinct_ips = sorted({r.source_ip_pseudonym for r in rows if r.source_ip_pseudonym})
    distinct_accounts = sorted({r.account_pseudonym for r in rows if r.account_pseudonym})
    benign_scenarios = sorted({r.scenario_id for r in rows if r.label == 0})
    positive_scenarios = sorted({r.scenario_id for r in rows if r.label == 1})
    positive_hosts = sorted({r.host_pseudonym for r in rows if r.label == 1})
    off_hours_rows = sum(1 for r in rows if r.f7_available == 1 and r.f7_is_off_hours == 1.0)
    biz_hours_rows = sum(1 for r in rows if r.f7_available == 1 and r.f7_is_off_hours == 0.0)

    pilot_blockers: List[str] = []
    if n_rows == 0:
        pilot_blockers.append("No exported rows")
    if non_sim_rows == 0:
        pilot_blockers.append("Only simulated_test_fixture rows present; genuine/authorized lab telemetry required")
    if n_4624 == 0:
        pilot_blockers.append("Missing EventID 4624 remote success records")
    if n_4625 == 0:
        pilot_blockers.append("Missing EventID 4625 failed authentication records")
    if f1_f5_ready_rows == 0:
        pilot_blockers.append("Zero rows with concurrent F1-F5 availability (requires remote non-loopback IP, verified target identity, and >=900s continuous coverage)")
    if not distinct_ips:
        pilot_blockers.append("Zero valid non-loopback source_ip_pseudonym observations")
    if n_neg == 0:
        pilot_blockers.append("Missing benign background rows (label=0)")
    if n_pos == 0:
        pilot_blockers.append("Missing independently documented suspicious scenario rows (label=1)")

    pilot_minimum_passed = len(pilot_blockers) == 0

    split_res = combined_chronological_scenario_split(
        rows,
        train_ratio=0.6,
        val_ratio=0.2,
        embargo_seconds=min_embargo_seconds,
    )
    partition_class_coverage: Dict[str, Dict[str, int]] = {}
    all_parts_both_classes = bool(split_res.get("sufficient_for_3way_split"))
    for p in ("train", "val", "test"):
        sub = split_res.get(p, ())
        pos_c = sum(1 for r in sub if r.label == 1)
        neg_c = sum(1 for r in sub if r.label == 0)
        partition_class_coverage[p] = {"rows": len(sub), "label_0": neg_c, "label_1": pos_c}
        if pos_c == 0 or neg_c == 0:
            all_parts_both_classes = False

    training_blockers: List[str] = list(pilot_blockers)
    if len(distinct_hosts) < 2:
        training_blockers.append(
            f"Only {len(distinct_hosts)} distinct target host(s); require >=2 independent endpoint hosts for cross-host generalization evaluation"
        )
    if len(positive_scenarios) < 3:
        training_blockers.append(
            f"Only {len(positive_scenarios)} independent positive scenario(s); need distinct scenarios across train/val/test"
        )
    if len(benign_scenarios) < 3:
        training_blockers.append(
            f"Only {len(benign_scenarios)} independent benign scenario(s); need separate benign time blocks across train/val/test"
        )
    if not all_parts_both_classes:
        training_blockers.append(
            split_res.get("reason")
            or "3-way chronological/scenario split with >=900s embargo lacks both classes (0 and 1) in train/val/test"
        )
    if off_hours_rows == 0 or biz_hours_rows == 0:
        training_blockers.append(
            "Both business-hours (f7=0.0) and off-hours (f7=1.0) background sessions are needed to assess off-hours confounding"
        )

    return {
        "total_rows": n_rows,
        "non_simulated_rows": non_sim_rows,
        "event_4624_count": n_4624,
        "event_4625_count": n_4625,
        "label_0_count": n_neg,
        "label_1_count": n_pos,
        "f1_f5_all_available_rows": f1_f5_ready_rows,
        "f6_f7_available_rows": f6_f7_ready_rows,
        "distinct_host_count": len(distinct_hosts),
        "distinct_source_ip_count": len(distinct_ips),
        "distinct_account_count": len(distinct_accounts),
        "benign_scenario_count": len(benign_scenarios),
        "positive_scenario_count": len(positive_scenarios),
        "positive_host_count": len(positive_hosts),
        "business_hours_rows": biz_hours_rows,
        "off_hours_rows": off_hours_rows,
        "pilot_minimum_accepted": pilot_minimum_passed,
        "pilot_blockers": pilot_blockers,
        "training_structural_prerequisites_met": len(training_blockers) == 0,
        "training_blockers": training_blockers,
        "chronological_3way_split_preview": {
            "sufficient_for_3way_split": bool(split_res.get("sufficient_for_3way_split")),
            "embargo_seconds": min_embargo_seconds,
            "embargo_dropped_rows": len(split_res.get("embargo_dropped", ())),
            "partitions": partition_class_coverage,
        },
        "statistical_sufficiency_note": (
            "Structural and group-independence checks alone do not establish statistical sufficiency; "
            "supervised training readiness requires independent positive/benign support across hosts and time blocks."
        ),
    }
