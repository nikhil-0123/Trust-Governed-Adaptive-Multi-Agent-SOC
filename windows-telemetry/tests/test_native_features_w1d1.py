"""
Targeted Slice W1-D.1 tests for gap-scoped WindowsNativeFeatureExtractor,
observation identity separation, deterministic tie-break sorting, extractor
revision provenance, and 53-feature domain/invariant validation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import math

import pytest

from detection.native_features import (
    DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    WINDOWS_NATIVE_EXTRACTOR_VERSION,
    WINDOWS_NATIVE_SCHEMA_VERSION,
    WindowsNativeFeatureExtractor,
    build_windows_native_extractor_revision,
    compute_windows_observation_id,
    sort_windows_events_deterministically,
    validate_native_feature_types_and_invariants,
)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _auth_ev(eid: str, ts: float, win_id: int = 4625, *, det_id: str | None = None):
    return {
        "event_id": eid,
        "source_event_id": eid,
        "detection_event_id": det_id,
        "timestamp": _iso(ts),
        "agent_id": "agt-win-w1d1",
        "hostname": "WIN-HOST-01",
        "os": "Windows",
        "event_type": "windows_security_event",
        "source_ip": "198.51.100.44",
        "username": "alice",
        "severity": "medium" if det_id else "low",
        "detection_type": "windows_bruteforce_rule" if det_id else None,
        "confidence": 0.9 if det_id else None,
        "evidence": {
            "windows_event_id": win_id,
            "record_id": 100,
            "log_name": "Security",
            "logon_type": 3,
            "target_user": "alice",
            "target_domain": "CORP",
            "channel_epoch": 1,
        },
    }


def _sysmon_proc_ev(eid: str, ts: float, proc_name: str = r"C:\Windows\System32\whoami.exe"):
    return {
        "event_id": eid,
        "source_event_id": eid,
        "timestamp": _iso(ts),
        "agent_id": "agt-win-w1d1",
        "hostname": "WIN-HOST-01",
        "os": "Windows",
        "event_type": "windows_process_event",
        "source_ip": None,
        "username": "alice",
        "severity": "low",
        "detection_type": None,
        "confidence": None,
        "evidence": {
            "windows_event_id": 1,
            "sysmon_event_id": 1,
            "record_id": 200,
            "log_name": "Microsoft-Windows-Sysmon/Operational",
            "process_name": proc_name,
            "command_line": "whoami.exe /all",
            "channel_epoch": 1,
        },
    }


class TestW1D1NativeFeaturesAndGaps:
    def test_scoped_source_gap_preserves_unaffected_channel_windows(self):
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_000_000.0
        ext.process_event(_auth_ev("s0", t0, win_id=4624))
        ext.process_event(_auth_ev("s1", t0 + 910.0, win_id=4625))

        # Sysmon collector gap between t0+920 and t0+930 must invalidate sysmon_* only, not Security auth
        ext.notify_source_gap(
            "WIN-HOST-01",
            t0 + 920.0,
            t0 + 930.0,
            reason="collector_error:sysmon_timeout",
            channel="Microsoft-Windows-Sysmon/Operational",
        )

        vec_proc = ext.process_event(_sysmon_proc_ev("p1", t0 + 940.0))
        assert vec_proc.availability_flags["win_proc_exec_5m_available"] == 0
        assert vec_proc.unavailable_reasons["win_proc_exec_5m"] == "TELEMETRY_GAP_DETECTED"
        assert vec_proc.availability_flags["win_new_proc_15m_available"] == 0
        assert vec_proc.unavailable_reasons["win_new_proc_15m"] == "TELEMETRY_GAP_DETECTED"

        # Healthy Security auth rolling window remains valid (Sysmon channel gap does NOT nuke auth)
        vec_auth = ext.process_event(_auth_ev("s2", t0 + 945.0, win_id=4625))
        assert vec_auth.availability_flags["win_fail_5m_available"] == 1
        assert vec_auth.feature_values["win_fail_5m"] == 1.0
        assert vec_auth.availability_flags["win_prior_detections_15m_available"] == 0
        assert vec_auth.unavailable_reasons["win_prior_detections_15m"] == "TELEMETRY_GAP_DETECTED"

        # Separate non-gapped host stays completely unaffected
        other_ev = _sysmon_proc_ev("p-other", t0 + 950.0)
        other_ev["hostname"] = "WIN-HOST-02"
        ext.process_event({**_auth_ev("s-other0", t0), "hostname": "WIN-HOST-02"})
        vec_other = ext.process_event(other_ev)
        assert vec_other.availability_flags["win_proc_exec_5m_available"] == 1

    def test_memory_truncation_dedup_eviction_and_bounded_gaps(self):
        ext = WindowsNativeFeatureExtractor(
            max_events_per_host=3,
            max_dedup_cache=4,
            retention_seconds=900.0,
            max_gap_records_per_host=2,
        )
        t0 = 1_701_000_000.0
        for i in range(5):
            ext.notify_source_gap("WIN-HOST-01", t0 + i, t0 + i + 0.5, channel="System")
        assert len(ext._source_gaps["WIN-HOST-01"]) == 2

        for i in range(6):
            ext.process_event(_auth_ev(f"m_{i}", t0 + i * 200.0, win_id=4625))

        vec = ext.process_event(_auth_ev("m_final", t0 + 1250.0, win_id=4625))
        assert vec.availability_flags["win_fail_5m_available"] == 0
        assert vec.unavailable_reasons["win_fail_5m"] in (
            "DEDUPLICATION_COMPLETENESS_LOST",
            "HISTORY_TRUNCATED_MEMORY_LIMIT",
        )

    def test_observation_identity_distinguishes_routine_vs_multiple_detections(self):
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_701_000_000.0
        ext.process_event(_auth_ev("src-shared-1", t0 - 950.0, win_id=4624))

        v_routine = ext.process_event(_auth_ev("src-shared-1", t0, win_id=4625, det_id=None))
        v_det_a = ext.process_event(_auth_ev("src-shared-1", t0, win_id=4625, det_id="det-rule-a"))
        v_det_b = ext.process_event(_auth_ev("src-shared-1", t0, win_id=4625, det_id="det-rule-b"))

        assert v_routine.observation_kind == "routine_source"
        assert v_det_a.observation_kind == "derived_detection"
        assert v_det_b.observation_kind == "derived_detection"
        assert len({v_routine.observation_id, v_det_a.observation_id, v_det_b.observation_id}) == 3
        assert (
            compute_windows_observation_id("agt-win-w1d1", "src-shared-1", "det-rule-a")
            == v_det_a.observation_id
        )
        # Replaying routine observation stays duplicate while derived detection was NOT collapsed with routine
        v_routine_dup = ext.process_event(_auth_ev("src-shared-1", t0, win_id=4625, det_id=None))
        assert v_routine_dup.can_predict is False
        assert v_routine_dup.unavailable_reasons["win_fail_5m"] == "DUPLICATE_EVENT"
        assert v_det_a.can_predict is True
        assert v_det_b.can_predict is True

    def test_extractor_revision_deterministic_and_sensitive_to_config(self):
        rev_default = build_windows_native_extractor_revision()
        assert rev_default == DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION
        assert WINDOWS_NATIVE_SCHEMA_VERSION == "windows_native_features_v1"
        assert WINDOWS_NATIVE_EXTRACTOR_VERSION == "1.1.0"
        rev_diff = build_windows_native_extractor_revision(retention_seconds=600.0)
        assert rev_diff != rev_default

    def test_deterministic_sorting_and_domain_validation(self):
        t0 = 1_701_000_000.0
        evs = [
            _auth_ev("src-2", t0 + 10.0, det_id="det-2"),
            _auth_ev("src-2", t0 + 10.0, det_id=None),
            _auth_ev("src-1", t0 + 5.0, det_id=None),
        ]
        sorted_evs = sort_windows_events_deterministically(evs)
        assert [
            (e["source_event_id"], e.get("detection_event_id")) for e in sorted_evs
        ] == [("src-1", None), ("src-2", None), ("src-2", "det-2")]

        ext = WindowsNativeFeatureExtractor()
        vec = ext.process_event(sorted_evs[0])
        validate_native_feature_types_and_invariants(
            vec.feature_values, vec.availability_flags, vec.unavailable_reasons
        )

        # Bool & NaN & mismatch rejections
        bad_vals = dict(vec.feature_values)
        bad_vals["win_fail_5m"] = math.nan
        with pytest.raises(ValueError, match="finite"):
            validate_native_feature_types_and_invariants(bad_vals, vec.availability_flags)

        bool_vals = dict(vec.feature_values)
        bool_vals["is_auth_failure"] = True
        with pytest.raises(ValueError, match="boolean"):
            validate_native_feature_types_and_invariants(bool_vals, vec.availability_flags)

        bad_avail = dict(vec.availability_flags)
        bad_avail["win_fail_5m_available"] = 1
        with pytest.raises(ValueError, match="invariant"):
            validate_native_feature_types_and_invariants(vec.feature_values, bad_avail)

        with pytest.raises(ValueError, match="Unsupported unavailable reason"):
            validate_native_feature_types_and_invariants(
                vec.feature_values,
                vec.availability_flags,
                {"win_fail_5m": "INVENTED_REASON"},
            )
