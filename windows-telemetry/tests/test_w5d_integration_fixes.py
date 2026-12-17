import logging
import unittest

from detection.correlation import CorrelationStateStore, PasswordSprayRule
from detection.detector import DetectionEngine
from detection.models import DetectionResult
from detection.native_features import (
    DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    WINDOWS_NATIVE_EXTRACTOR_VERSION,
    WINDOWS_NATIVE_SEMANTICS_TAG,
    build_windows_native_extractor_revision,
)
from output.builder import DetectionEventBuilder


class TestW5DIntegrationFixes(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("test_w5d_integration")

    def _norm_proc(
        self,
        *,
        record_id: int,
        ts: str,
        proc_path: str,
        cmd: str,
        pid: int = 1001,
        logon_id: str = "0x3e7",
        pcreat: str = "",
        pguid: str = "",
        log_name: str = "Security",
        eid: int = 4688,
    ):
        return {
            "event_id": f"src-{record_id}",
            "timestamp": ts,
            "agent_id": "win-ep-1",
            "hostname": "HOST-1",
            "os": "Windows",
            "event_type": "process_creation",
            "evidence": {
                "schema_version": "2.0",
                "channel_epoch": 1,
                "log_name": log_name,
                "channel": log_name,
                "windows_event_id": eid,
                "record_id": record_id,
                "process_id": pid,
                "process_name": proc_path,
                "parent_process_name": "C:\\Windows\\explorer.exe",
                "command_line": cmd,
                "subject_logon_id": logon_id,
                "process_creation_time": pcreat,
                "process_guid": pguid,
            },
        }

    def test_cross_source_preserves_conflicting_paths_logons_pid_reuse_and_escalation(self):
        engine = DetectionEngine(self.logger, detector_version="1.1.0", ml_mode="disabled")

        # 1. Conflicting full paths with same basename -> NOT suppressed
        ev1 = self._norm_proc(
            record_id=1,
            ts="2026-12-17T10:00:00.000Z",
            proc_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmd="powershell.exe -enc SQBFAFgA",
            pid=5555,
        )
        ev2 = self._norm_proc(
            record_id=2,
            ts="2026-12-17T10:00:00.100Z",
            proc_path="C:\\Temp\\powershell.exe",
            cmd="powershell.exe -enc SQBFAFgA",
            pid=5555,
            pguid="{GUID-TEMP}",
            log_name="Microsoft-Windows-Sysmon/Operational",
            eid=1,
        )
        self.assertEqual(len(engine.process_deduplicator.suppression_log), 0)
        self.assertEqual(len(engine.process_event(ev1)), 1)
        self.assertEqual(len(engine.process_event(ev2)), 1)

        # 2. Conflicting logon IDs -> NOT suppressed
        ev3 = self._norm_proc(
            record_id=3,
            ts="2026-12-17T10:01:00.000Z",
            proc_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmd="powershell.exe -enc SQBFAFgA",
            pid=6666,
            logon_id="0x1111",
        )
        ev4 = self._norm_proc(
            record_id=4,
            ts="2026-12-17T10:01:00.100Z",
            proc_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmd="powershell.exe -enc SQBFAFgA",
            pid=6666,
            logon_id="0x2222",
            pguid="{GUID-6666}",
            log_name="Microsoft-Windows-Sysmon/Operational",
            eid=1,
        )
        self.assertEqual(len(engine.process_event(ev3)), 1)
        self.assertEqual(len(engine.process_event(ev4)), 1)

        # 3. PID reuse (conflicting process_creation_time) -> NOT suppressed
        ev5 = self._norm_proc(
            record_id=5,
            ts="2026-12-17T10:02:00.000Z",
            proc_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmd="powershell.exe -enc SQBFAFgA",
            pid=7777,
            pcreat="2026-12-17T10:02:00.000Z",
        )
        ev6 = self._norm_proc(
            record_id=6,
            ts="2026-12-17T10:02:00.500Z",
            proc_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmd="powershell.exe -enc SQBFAFgA",
            pid=7777,
            pcreat="2026-12-17T10:02:00.400Z",
            pguid="{GUID-7777}",
            log_name="Microsoft-Windows-Sysmon/Operational",
            eid=1,
        )
        self.assertEqual(len(engine.process_event(ev5)), 1)
        self.assertEqual(len(engine.process_event(ev6)), 1)

        # 4. Severity/confidence escalation -> NOT suppressed
        weak = DetectionResult(
            detected=True,
            detection_type="windows_powershell_execution",
            confidence=0.70,
            severity="medium",
            detector_name="windows_powershell_rule",
            detector_version="1.1.0",
        )
        strong = DetectionResult(
            detected=True,
            detection_type="windows_powershell_execution",
            confidence=0.95,
            severity="high",
            detector_name="windows_powershell_rule",
            detector_version="1.1.0",
        )
        self.assertIsNone(engine.process_deduplicator.should_suppress(ev1, weak))
        self.assertIsNone(engine.process_deduplicator.should_suppress(ev1, strong))

    def test_correlation_id_in_detection_identity_and_scoped_eviction(self):
        norm = {
            "event_id": "anchor-1",
            "timestamp": "2026-12-17T10:00:00Z",
            "agent_id": "win-ep-1",
            "hostname": "HOST-1",
            "os": "Windows",
            "evidence": {"schema_version": "2.0"},
        }
        res_a = DetectionResult(
            detected=True,
            detection_type="windows_process_network_correlation",
            confidence=0.85,
            severity="medium",
            detector_name="windows_process_network_correlation_rule",
            source_event_id="anchor-1",
            detector_version="1.1.0",
            evidence={"correlation_id": "a" * 64},
        )
        res_b = DetectionResult(
            detected=True,
            detection_type="windows_process_network_correlation",
            confidence=0.85,
            severity="medium",
            detector_name="windows_process_network_correlation_rule",
            source_event_id="anchor-1",
            detector_version="1.1.0",
            evidence={"correlation_id": "b" * 64},
        )
        ev_a = DetectionEventBuilder.build(norm, res_a)
        ev_b = DetectionEventBuilder.build(norm, res_b)
        self.assertNotEqual(ev_a.detection_event_id, ev_b.detection_event_id)

        # Scoped eviction: eviction in group A does not poison group B
        store = CorrelationStateStore(max_observations_per_group=2)
        g_a = store.groups.setdefault(("a",), {"observations": [1, 2, 3]})
        store.enforce_bounds(active_key=("a",))
        g_b = store.groups.setdefault(("b",), {"observations": [1]})
        self.assertEqual(store.group_coverage_status(g_a), "PARTIAL_EVICTION_OCCURRED")
        self.assertEqual(store.group_coverage_status(g_b), "COMPLETE_WINDOW")

    def test_native_feature_semantic_revision_incompatibility_with_pre_w5(self):
        import detection.native_features as nf
        orig_tag = nf.WINDOWS_NATIVE_SEMANTICS_TAG
        try:
            nf.WINDOWS_NATIVE_SEMANTICS_TAG = "strict_causal_t_minus_W_before_t_utc_scoped_gap_aware"
            pre_w5_rev = nf.build_windows_native_extractor_revision(
                extractor_version=WINDOWS_NATIVE_EXTRACTOR_VERSION,
            )
        finally:
            nf.WINDOWS_NATIVE_SEMANTICS_TAG = orig_tag
        self.assertIn("w5_channel_aware_v2", WINDOWS_NATIVE_SEMANTICS_TAG)
        self.assertNotEqual(pre_w5_rev, DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION)


if __name__ == "__main__":
    unittest.main()
