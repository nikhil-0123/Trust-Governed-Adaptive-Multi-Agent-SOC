import logging
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.agent_identity import AgentIdentity
from detection.detector import DetectionEngine, ProcessAlertDeduplicator
from detection.native_features import (
    DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    WINDOWS_NATIVE_EXTRACTOR_VERSION,
    WINDOWS_NATIVE_SEMANTICS_TAG,
    build_windows_native_extractor_revision,
)
from detection.rules import (
    DnsAnomalyRule,
    ReconnaissanceCommandsRule,
    SuspiciousPowerShellRule,
    SuspiciousProcessRelationshipRule,
)
from normalizer.windows_event_normalizer import WindowsEventNormalizer
from transport.filter import ImportantEventFilter


class TestW5CBehavioralAndDeduplication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logger = logging.getLogger("TestW5C")
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.identity = AgentIdentity(data_dir=cls.temp_dir.name)
        cls.normalizer = WindowsEventNormalizer(cls.identity, cls.logger)

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def _norm_proc(self, rec_id: int, ts: str, parent: str, child: str, cmd: str, pid: int = 1000, pguid: str = "", log_name: str = "Microsoft-Windows-Sysmon/Operational", eid: int = 1):
        prov = "Microsoft-Windows-Sysmon" if "Sysmon" in log_name else "Microsoft-Windows-Security-Auditing"
        raw = {
            "record_id": rec_id,
            "event_id": eid,
            "timestamp": ts,
            "provider": prov,
            "channel": log_name,
            "computer": "WIN-LAB-01",
            "parent_process_name": parent,
            "process_name": child,
            "command_line": cmd,
            "process_id": pid,
        }
        if pguid:
            raw["process_guid"] = pguid
            raw["utc_time"] = "2026-12-17 10:00:00.000"
        return self.normalizer.normalize(raw, log_name=log_name, epoch=1)

    # ------------------------------------------------------------------
    # 1. SuspiciousProcessRelationshipRule
    # ------------------------------------------------------------------

    def test_suspicious_process_relationship_positives_and_negatives(self):
        rule = SuspiciousProcessRelationshipRule(detector_version="1.1.0")

        # Office -> PowerShell with encoded command (high, 0.84)
        ev_pos = self._norm_proc(
            1, "2026-12-17T10:00:00Z",
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc SQBFAFgA",
            pguid="{REL-1}",
        )
        res = rule.evaluate(ev_pos)
        self.assertIsNotNone(res)
        self.assertEqual(res.detection_type, "windows_suspicious_process_relationship")
        self.assertEqual(res.severity, "high")
        self.assertEqual(res.confidence, 0.84)

        # Office -> cmd without suspicious CLI (medium, 0.72)
        ev_med = self._norm_proc(
            2, "2026-12-17T10:00:05Z",
            "excel.exe",
            "cmd.exe",
            "cmd.exe /c whoami",
            pguid="{REL-2}",
        )
        res_med = rule.evaluate(ev_med)
        self.assertIsNotNone(res_med)
        self.assertEqual(res_med.severity, "medium")
        self.assertEqual(res_med.confidence, 0.72)

        # Browser native helper / benign wrapper must NOT alert
        ev_browser_ok = self._norm_proc(
            3, "2026-12-17T10:00:10Z",
            "chrome.exe",
            "cmd.exe",
            "cmd.exe /c native-host.exe --parent-window=12345 chrome-extension://abcdef",
            pguid="{REL-3}",
        )
        self.assertIsNone(rule.evaluate(ev_browser_ok))

        # Missing parent identity -> None
        ev_no_parent = self._norm_proc(
            4, "2026-12-17T10:00:15Z",
            "",
            "powershell.exe",
            "powershell.exe -enc SQBFAFgA",
            pguid="{REL-4}",
        )
        self.assertIsNone(rule.evaluate(ev_no_parent))

    # ------------------------------------------------------------------
    # 2. Process-Instance & Cross-Source 4688 <-> Sysmon 1 Deduplication
    # ------------------------------------------------------------------

    def test_exact_process_guid_and_cross_source_4688_sysmon1_deduplication(self):
        engine = DetectionEngine(self.logger, detector_version="1.1.0", ml_mode="disabled")

        # Cross-source 4688 + Sysmon 1 within 2.0s for SAME process instance -> 2nd suppressed
        ev_4688 = self._norm_proc(
            10, "2026-12-17T10:05:00.000Z",
            "explorer.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc SQBFAFgA",
            pid=27084,
            log_name="Security",
            eid=4688,
        )
        ev_sys1 = self._norm_proc(
            11, "2026-12-17T10:05:00.030Z",
            "explorer.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc SQBFAFgA",
            pid=27084,
            pguid="{GUID-27084}",
            log_name="Microsoft-Windows-Sysmon/Operational",
            eid=1,
        )
        r1 = engine.process_event(ev_4688)
        r2 = engine.process_event(ev_sys1)
        self.assertEqual(len(r1), 1)
        self.assertEqual(len(r2), 0)
        self.assertEqual(engine.process_deduplicator.metrics["cross_source_suppressed"], 1)

        # Exact process_guid duplicate -> suppressed
        r3 = engine.process_event(ev_sys1)
        self.assertEqual(len(r3), 0)
        self.assertEqual(engine.process_deduplicator.metrics["exact_instance_suppressed"], 1)

        # Different process instance sharing SAME PID (>2.0s later or different GUID) -> NOT suppressed
        ev_new_proc = self._norm_proc(
            12, "2026-12-17T10:05:10.000Z",
            "explorer.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc SQBFAFgA",
            pid=27084,
            pguid="{GUID-NEW-999}",
            log_name="Microsoft-Windows-Sysmon/Operational",
            eid=1,
        )
        r4 = engine.process_event(ev_new_proc)
        self.assertEqual(len(r4), 1)

        # Different detection_type on SAME process_guid -> NOT merged
        ev_office_ps = self._norm_proc(
            13, "2026-12-17T10:06:00.000Z",
            "winword.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -enc SQBFAFgA",
            pid=30001,
            pguid="{GUID-OFFICE-PS}",
        )
        r5 = engine.process_event(ev_office_ps)
        types = {r.detection_type for r in r5}
        self.assertIn("windows_powershell_execution", types)
        self.assertIn("windows_suspicious_process_relationship", types)

    # ------------------------------------------------------------------
    # 3. Context-Aware PowerShell, Recon & DNS Suffix Boundaries
    # ------------------------------------------------------------------

    def test_powershell_recon_and_dns_boundary_refinements(self):
        ps_rule = SuspiciousPowerShellRule(detector_version="1.1.0")
        ev_single = self._norm_proc(20, "2026-12-17T10:10:00Z", "code.exe", "powershell.exe", "powershell.exe -Command iwr https://example.com")
        ev_multi = self._norm_proc(21, "2026-12-17T10:10:05Z", "code.exe", "powershell.exe", "powershell.exe -ep bypass -Command iex (iwr https://example.com)")
        self.assertEqual(ps_rule.evaluate(ev_single).confidence, 0.85)
        self.assertEqual(ps_rule.evaluate(ev_multi).confidence, 0.95)
        self.assertEqual(ps_rule.evaluate(ev_multi).evidence["context_tier"], "corroborated_multi_indicator")

        recon_rule = ReconnaissanceCommandsRule(detector_version="1.1.0")
        ev_sysinfo = self._norm_proc(22, "2026-12-17T10:11:00Z", "cmd.exe", "systeminfo.exe", "systeminfo.exe")
        res_sysinfo = recon_rule.evaluate(ev_sysinfo)
        self.assertEqual(res_sysinfo.confidence, 0.75)
        self.assertFalse(ImportantEventFilter.should_forward({"severity": res_sysinfo.severity, "confidence": res_sysinfo.confidence}))

        # DNS suffix boundary: suspicious long high-entropy subdomain under cloudfront.net MUST NOT be bypassed
        dns_rule = DnsAnomalyRule(detector_version="1.1.0")
        ev_dns_bypass = self.normalizer.normalize(
            {
                "record_id": 30,
                "event_id": 22,
                "timestamp": "2026-12-17T10:12:00Z",
                "provider": "Microsoft-Windows-Sysmon",
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "query_name": "a9f8k2m4p7q1z3x5c8v2b6n9m1k4j7h3g5f2d8s6a4.sub.cloudfront.net",
                "query_status": 0,
            },
            log_name="Microsoft-Windows-Sysmon/Operational",
            epoch=1,
        )
        self.assertIsNotNone(dns_rule.evaluate(ev_dns_bypass))

    # ------------------------------------------------------------------
    # 4. Native ML Semantic Revision Correction
    # ------------------------------------------------------------------

    def test_native_ml_semantic_revision_updated_for_w5(self):
        self.assertEqual(WINDOWS_NATIVE_EXTRACTOR_VERSION, "1.1.0")
        self.assertIn("w5_channel_aware_v2", WINDOWS_NATIVE_SEMANTICS_TAG)
        legacy_rev = build_windows_native_extractor_revision()
        self.assertEqual(legacy_rev, DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION)


if __name__ == "__main__":
    unittest.main()
