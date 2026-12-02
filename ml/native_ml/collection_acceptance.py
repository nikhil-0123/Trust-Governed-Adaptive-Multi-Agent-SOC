"""
Phase 3D Task 9: Physical Data Collection Quality & Acceptance Manifest Builder
for PC2 (Windows) and PC3 (Ubuntu).

Explicitly distinguishes:
1. source_observed_unlabeled
2. verified_benign
3. verified_positive_controlled_attack
4. synthetic_fixture
5. ambiguous_excluded

Enforces provenance capture (timestamps, host identities, agent IDs, available/missing
channels & features, source/detection event IDs, ground_truth_provenance) and prevents
generalization claims from small controlled demonstrations.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .qualification import LabelCategory, NativeDatasetRecord

PHYSICAL_ACCEPTANCE_CLASSES = (
    "source_observed_unlabeled",
    "verified_benign",
    "verified_positive_controlled_attack",
    "synthetic_fixture",
    "ambiguous_excluded",
)


@dataclass(frozen=True)
class PhysicalSessionSpec:
    """Explicit operator-authored ground truth and scope for one PC2 or PC3 capture session."""

    session_id: str
    os_name: str  # "windows" | "ubuntu"
    host_identity: str
    agent_id: str
    activity_class: str  # one of PHYSICAL_ACCEPTANCE_CLASSES
    start_timestamp_utc: str
    end_timestamp_utc: str
    expected_channels: Sequence[str]
    ground_truth_provenance: str
    independent_evidence_ref: Optional[str] = None
    attacker_source_ip_pseudonym: Optional[str] = None
    agent_version: Optional[str] = None
    normalizer_version: Optional[str] = None
    clock_offset_seconds: Optional[float] = None
    notes: str = ""

    def __post_init__(self):
        if self.activity_class not in PHYSICAL_ACCEPTANCE_CLASSES:
            raise ValueError(
                f"Invalid activity_class '{self.activity_class}'; expected one of {PHYSICAL_ACCEPTANCE_CLASSES}"
            )
        if self.activity_class in ("verified_benign", "verified_positive_controlled_attack"):
            if not self.independent_evidence_ref or not str(self.independent_evidence_ref).strip():
                raise ValueError(
                    f"activity_class '{self.activity_class}' requires explicit non-empty independent_evidence_ref"
                )
        if self.clock_offset_seconds is not None:
            if isinstance(self.clock_offset_seconds, bool) or not math.isfinite(float(self.clock_offset_seconds)):
                raise ValueError("clock_offset_seconds must be a finite numeric value when provided")


def build_physical_acceptance_manifest(
    *,
    os_name: str,
    sessions: Sequence[PhysicalSessionSpec],
    records: Sequence[NativeDatasetRecord],
    output_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Construct and validate a Phase 3D Task 9 physical data-quality acceptance manifest
    for PC2 (Windows) or PC3 (Ubuntu) strictly preserving all provenance metadata.
    """
    norm_os = os_name.strip().lower()
    if norm_os not in ("windows", "ubuntu"):
        raise ValueError(f"os_name must be 'windows' or 'ubuntu', got {os_name!r}")

    os_records = [r for r in records if r.os_name == norm_os]
    hosts = sorted({r.hostname for r in os_records})
    agents = sorted({r.agent_id for r in os_records})
    channels = sorted({r.channel for r in os_records})
    source_ids = [r.source_event_id for r in os_records]
    detection_ids = [r.detection_event_id for r in os_records if r.detection_event_id]

    available_features: List[str] = []
    missing_features: List[str] = []
    if os_records:
        all_keys = list(os_records[0].ordered_features.keys())
        for k in all_keys:
            non_null = sum(1 for r in os_records if r.ordered_features.get(k) is not None)
            if non_null > 0:
                available_features.append(k)
            else:
                missing_features.append(k)

    class_counts = dict(Counter(s.activity_class for s in sessions))
    row_cat_counts = dict(Counter(r.label_category for r in os_records))
    pos_sessions = sum(1 for s in sessions if s.activity_class == "verified_positive_controlled_attack")

    generalization_warning = (
        "Controlled scenario captures verify pipeline telemetry and schema mechanics only; "
        "do not claim generalizable supervised efficacy or production readiness from <= 2 hosts "
        "or a few positive demonstrations."
    )

    manifest: Dict[str, Any] = {
        "schema_version": "native_collection_acceptance_v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "os": norm_os,
        "target_host_role": "PC2 (Windows Employee)" if norm_os == "windows" else "PC3 (Ubuntu Employee)",
        "distinct_hosts_observed": hosts,
        "distinct_agents_observed": agents,
        "channels_observed": channels,
        "channel_epochs_observed": sorted({f"{r.channel}:{r.channel_epoch}" for r in os_records}),
        "collection_time_range_utc": [
            min((r.observed_at_utc for r in os_records), default=None),
            max((r.observed_at_utc for r in os_records), default=None),
        ],
        "total_records_observed": len(os_records),
        "source_event_id_count": len(set(source_ids)),
        "detection_event_id_count": len(set(detection_ids)),
        "sample_source_event_ids": source_ids[:10],
        "sample_detection_event_ids": detection_ids[:10],
        "available_features_count": len(available_features),
        "always_missing_features": missing_features,
        "session_class_counts": class_counts,
        "record_label_category_counts": row_cat_counts,
        "sessions": [asdict(s) for s in sessions],
        "supervised_multi_host_ready": bool(len(hosts) >= 2 and pos_sessions >= 3),
        "security_policy_compliance": "host_security_policies_unchanged_owner_approval_required",
        "generalization_scope_notice": generalization_warning,
    }

    if output_path is not None:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return manifest
