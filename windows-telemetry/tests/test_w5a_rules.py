import logging
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from collectors.windows_event_collector import WindowsEventCollector
from core.agent_identity import AgentIdentity
from detection.detector import DetectionEngine
from detection.native_features import WindowsNativeFeatureExtractor
from detection.rules import (
    DnsAnomalyRule,
    PersistenceExecutionRule,
    PrivilegeAccountChangeRule,
    SecurityLogClearedRule,
)
from normalizer.windows_event_normalizer import WindowsEventNormalizer
from output.builder import DetectionEventBuilder
from transport.filter import ImportantEventFilter


class TestW5AChannelAwareNormalizationAndRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logger = logging.getLogger("TestW5A")
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.identity = AgentIdentity(data_dir=cls.temp_dir.name)
        cls.normalizer = WindowsEventNormalizer(cls.identity, cls.logger)
        cls.collector = WindowsEventCollector(cls.logger, log_name="Security", agent_id=cls.identity.agent_id)

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    # ------------------------------------------------------------------
    # 1. Normalization
    # ------------------------------------------------------------------

    def test_system_event_id_1_not_misclassified_as_sysmon(self):
        raw_sys = {
            "record_id": 1001,
            "event_id": 1,
            "timestamp": "2026-12-17T10:00:00Z",
            "provider": "Microsoft-Windows-Power-Troubleshooter",
            "channel": "System",
            "computer": "WIN-LAB-01",
            "level": 4,
        }
        norm = self.normalizer.normalize(raw_sys, log_name="System", epoch=1)
        self.assertEqual(norm["event_type"], "windows_security_event")
        self.assertNotIn("sysmon_event_id", norm["evidence"])
        self.assertEqual(norm["evidence"]["windows_event_id"], 1)
        self.assertEqual(norm["evidence"]["channel"], "System")

        extractor = WindowsNativeFeatureExtractor()
        vec = extractor.process_event(norm)
        self.assertEqual(vec.event_family, "other")

    def test_unrelated_provider_matching_sysmon_event_id_fails_closed(self):
        raw_ev = {
            "record_id": 1002,
            "event_id": 22,
            "timestamp": "2026-12-17T10:00:01Z",
            "provider": "Microsoft-Windows-DNS-Client",
            "channel": "System",
            "computer": "WIN-LAB-01",
            "query_name": "example.com",
        }
        norm = self.normalizer.normalize(raw_ev, log_name="System", epoch=1)
        self.assertEqual(norm["event_type"], "windows_security_event")
        self.assertNotIn("sysmon_event_id", norm["evidence"])
        self.assertNotIn("dns_query_entropy", norm["evidence"])

    def test_genuine_sysmon_events_and_process_creation_time(self):
        raw_proc = {
            "record_id": 2001,
            "event_id": 1,
            "timestamp": "2026-12-17T10:01:00Z",
            "provider": "Microsoft-Windows-Sysmon",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": "WIN-LAB-01",
            "utc_time": "2026-12-17 10:00:59.500",
            "process_name": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "cmd.exe /c echo ok",
            "process_guid": "{11111111-1111-1111-1111-111111111111}",
        }
        norm = self.normalizer.normalize(raw_proc, log_name="Microsoft-Windows-Sysmon/Operational", epoch=1)
        self.assertEqual(norm["event_type"], "windows_process_event")
        self.assertEqual(norm["evidence"]["sysmon_event_id"], 1)
        self.assertEqual(norm["evidence"]["process_creation_time"], "2026-12-17 10:00:59.500")

    def test_security_4688_does_not_fabricate_process_creation_time(self):
        raw_4688 = {
            "record_id": 2002,
            "event_id": 4688,
            "timestamp": "2026-12-17T10:01:05Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "computer": "WIN-LAB-01",
            "process_name": "C:\\Windows\\System32\\notepad.exe",
            "command_line": "notepad.exe",
        }
        norm = self.normalizer.normalize(raw_4688, log_name="Security", epoch=1)
        self.assertEqual(norm["event_type"], "windows_security_event")
        self.assertNotIn("process_creation_time", norm["evidence"])
        self.assertEqual(norm["evidence"]["schema_version"], "2.0")
        self.assertEqual(norm["evidence"]["channel_epoch"], 1)

    def test_xml_extraction_for_account_and_privilege_fields(self):
        xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>4732</EventID>
            <EventRecordID>9001</EventRecordID>
            <TimeCreated SystemTime="2026-12-17T10:02:00.000Z"/>
            <Computer>WIN-LAB-01</Computer>
            <Channel>Security</Channel>
          </System>
          <EventData>
            <Data Name="SubjectUserSid">S-1-5-21-100-500</Data>
            <Data Name="SubjectUserName">admin1</Data>
            <Data Name="SubjectDomainName">CORP</Data>
            <Data Name="SubjectLogonId">0x3e7</Data>
            <Data Name="TargetUserName">Administrators</Data>
            <Data Name="TargetDomainName">Builtin</Data>
            <Data Name="TargetSid">S-1-5-32-544</Data>
            <Data Name="MemberName">CN=alice,CN=Users,DC=corp,DC=local</Data>
            <Data Name="MemberSid">S-1-5-21-100-1001</Data>
            <Data Name="PrivilegeList">SeDebugPrivilege SeBackupPrivilege</Data>
          </EventData>
        </Event>
        """
        parsed = self.collector._parse_wevtutil_xml(xml)
        self.assertEqual(len(parsed), 1)
        norm = self.normalizer.normalize(parsed[0], log_name="Security", epoch=1)
        ev = norm["evidence"]
        self.assertEqual(ev["target_sid"], "S-1-5-32-544")
        self.assertEqual(ev["member_sid"], "S-1-5-21-100-1001")
        self.assertEqual(ev["subject_user_sid"], "S-1-5-21-100-500")
        self.assertEqual(ev["subject_logon_id"], "0x3e7")
        self.assertEqual(ev["privilege_list"], ["SeDebugPrivilege", "SeBackupPrivilege"])

    # ------------------------------------------------------------------
    # 2. SecurityLogClearedRule
    # ------------------------------------------------------------------

    def test_security_log_cleared_1102_and_dedup(self):
        rule = SecurityLogClearedRule(detector_version="1.1.0")
        raw = {
            "record_id": 501,
            "event_id": 1102,
            "timestamp": "2026-12-17T10:05:00Z",
            "provider": "Microsoft-Windows-Eventlog",
            "channel": "Security",
            "subject_user": "alice",
            "subject_domain": "CORP",
            "subject_user_sid": "S-1-5-21-1-1001",
        }
        norm = self.normalizer.normalize(raw, log_name="Security", epoch=2)
        res = rule.evaluate(norm)
        self.assertIsNotNone(res)
        self.assertEqual(res.detection_type, "windows_log_cleared")
        self.assertEqual(res.severity, "high")
        self.assertEqual(res.confidence, 0.90)
        self.assertEqual(res.evidence["affected_log"], "Security")
        # Duplicate witness suppressed
        self.assertIsNone(rule.evaluate(norm))

    def test_system_104_eventlog_vs_unrelated_and_missing_channel(self):
        rule = SecurityLogClearedRule(detector_version="1.1.0")
        raw_sys = {
            "record_id": 601,
            "event_id": 104,
            "timestamp": "2026-12-17T10:06:00Z",
            "provider": "Microsoft-Windows-Eventlog",
            "channel": "System",
            "affected_channel": "System",
        }
        norm_sys = self.normalizer.normalize(raw_sys, log_name="System", epoch=1)
        res = rule.evaluate(norm_sys)
        self.assertIsNotNone(res)
        self.assertEqual(res.severity, "medium")
        self.assertEqual(res.confidence, 0.75)

        raw_unrelated = {
            "record_id": 602,
            "event_id": 104,
            "timestamp": "2026-12-17T10:06:05Z",
            "provider": "Microsoft-Windows-UnrelatedProvider",
            "channel": "System",
            "affected_channel": "System",
        }
        self.assertIsNone(rule.evaluate(self.normalizer.normalize(raw_unrelated, log_name="System", epoch=1)))

        raw_missing_aff = {
            "record_id": 603,
            "event_id": 104,
            "timestamp": "2026-12-17T10:06:10Z",
            "provider": "Microsoft-Windows-Eventlog",
            "channel": "System",
        }
        self.assertIsNone(rule.evaluate(self.normalizer.normalize(raw_missing_aff, log_name="System", epoch=1)))

    # ------------------------------------------------------------------
    # 3. PrivilegeAccountChangeRule
    # ------------------------------------------------------------------

    def test_privilege_account_change_tiers_and_4672_exclusion(self):
        rule = PrivilegeAccountChangeRule(detector_version="1.1.0")

        # 4672 alone must NEVER emit a detection
        raw_4672 = {
            "record_id": 700,
            "event_id": 4672,
            "timestamp": "2026-12-17T10:10:00Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "subject_user": "admin1",
            "privilege_list": "SeDebugPrivilege",
        }
        self.assertIsNone(rule.evaluate(self.normalizer.normalize(raw_4672, log_name="Security", epoch=1)))

        # 4720 account creation without SID -> sid_status == MISSING
        raw_4720 = {
            "record_id": 701,
            "event_id": 4720,
            "timestamp": "2026-12-17T10:10:05Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "target_user": "tempuser",
            "target_domain": "WIN-LAB-01",
            "subject_user": "admin1",
        }
        res_4720 = rule.evaluate(self.normalizer.normalize(raw_4720, log_name="Security", epoch=1))
        self.assertIsNotNone(res_4720)
        self.assertEqual(res_4720.severity, "medium")
        self.assertEqual(res_4720.evidence["change_category"], "account_creation")
        self.assertEqual(res_4720.evidence["sid_status"], "MISSING")

        # 4732 privileged group
        raw_4732_priv = {
            "record_id": 702,
            "event_id": 4732,
            "timestamp": "2026-12-17T10:10:10Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "target_user": "Administrators",
            "target_domain": "Builtin",
            "target_sid": "S-1-5-32-544",
            "member_sid": "S-1-5-21-100-1001",
        }
        res_priv = rule.evaluate(self.normalizer.normalize(raw_4732_priv, log_name="Security", epoch=1))
        self.assertEqual(res_priv.severity, "high")
        self.assertEqual(res_priv.evidence["change_category"], "privileged_group_membership_change")

        # 4732 ordinary group -> low severity, stays local-only
        raw_4732_ord = {
            "record_id": 703,
            "event_id": 4732,
            "timestamp": "2026-12-17T10:10:15Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "target_user": "LabReaders",
            "target_domain": "Builtin",
            "target_sid": "S-1-5-21-100-2001",
        }
        res_ord = rule.evaluate(self.normalizer.normalize(raw_4732_ord, log_name="Security", epoch=1))
        self.assertEqual(res_ord.severity, "low")
        self.assertEqual(res_ord.evidence["change_category"], "ordinary_group_membership_change")

    # ------------------------------------------------------------------
    # 4. PersistenceExecutionRule
    # ------------------------------------------------------------------

    def test_persistence_execution_positive_and_negative(self):
        rule = PersistenceExecutionRule(detector_version="1.1.0")

        positives = [
            ("C:\\Windows\\System32\\schtasks.exe", "schtasks.exe /create /tn LabCheck /tr cmd.exe /sc onlogon"),
            ("C:\\Windows\\System32\\sc.exe", "sc.exe create LabSvc binPath= C:\\temp\\noop.exe"),
            ("C:\\Windows\\System32\\reg.exe", "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Test /d calc.exe"),
        ]
        for idx, (proc, cmd) in enumerate(positives):
            norm = self.normalizer.normalize(
                {
                    "record_id": 800 + idx,
                    "event_id": 4688,
                    "timestamp": "2026-12-17T10:15:00Z",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "channel": "Security",
                    "process_name": proc,
                    "command_line": cmd,
                },
                log_name="Security",
                epoch=1,
            )
            res = rule.evaluate(norm)
            self.assertIsNotNone(res, f"Expected detection for {cmd}")
            self.assertEqual(res.detection_type, "windows_persistence_execution")
            self.assertEqual(res.severity, "medium")

        negatives = [
            ("C:\\Windows\\System32\\schtasks.exe", "schtasks.exe /query /fo LIST"),
            ("C:\\Windows\\System32\\sc.exe", "sc.exe query wuauserv"),
            ("C:\\Windows\\System32\\reg.exe", "reg.exe query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            ("C:\\Windows\\System32\\notepad.exe", "notepad.exe /create /tn fake"),
            ("C:\\Windows\\System32\\schtasks.exe", ""),
        ]
        for idx, (proc, cmd) in enumerate(negatives):
            norm = self.normalizer.normalize(
                {
                    "record_id": 850 + idx,
                    "event_id": 4688,
                    "timestamp": "2026-12-17T10:16:00Z",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "channel": "Security",
                    "process_name": proc,
                    "command_line": cmd,
                },
                log_name="Security",
                epoch=1,
            )
            self.assertIsNone(rule.evaluate(norm), f"Expected no detection for {proc} {cmd}")

    # ------------------------------------------------------------------
    # 5. DnsAnomalyRule
    # ------------------------------------------------------------------

    def test_dns_anomaly_rule_boundaries_and_exclusions(self):
        rule = DnsAnomalyRule(detector_version="1.1.0")

        # High-entropy synthetic query
        high_ent = "a9f8k2m4p7q1z3x5c8v2b6n9m1k4j7h3g5f2d8s6a4.example.org"
        norm_pos = self.normalizer.normalize(
            {
                "record_id": 901,
                "event_id": 22,
                "timestamp": "2026-12-17T10:20:00Z",
                "provider": "Microsoft-Windows-Sysmon",
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "query_name": high_ent,
                "query_status": 0,
                "process_name": "C:\\Windows\\System32\\powershell.exe",
            },
            log_name="Microsoft-Windows-Sysmon/Operational",
            epoch=1,
        )
        res = rule.evaluate(norm_pos)
        self.assertIsNotNone(res)
        self.assertEqual(res.detection_type, "windows_dns_anomaly")
        self.assertEqual(res.confidence, 0.65)

        # Ordinary short domain, reverse DNS, and benign CDN
        for idx, qname in enumerate([
            "portal.office.com",
            "10.100.168.192.in-addr.arpa",
            "_ldap._tcp.dc._msdcs.corp.local",
            "d111111abcdef8.cloudfront.net",
        ]):
            norm_neg = self.normalizer.normalize(
                {
                    "record_id": 910 + idx,
                    "event_id": 22,
                    "timestamp": "2026-12-17T10:21:00Z",
                    "provider": "Microsoft-Windows-Sysmon",
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "query_name": qname,
                    "query_status": 0,
                },
                log_name="Microsoft-Windows-Sysmon/Operational",
                epoch=1,
            )
            self.assertIsNone(rule.evaluate(norm_neg), f"Expected exclusion for {qname}")

    # ------------------------------------------------------------------
    # 6. Integration & Determinism
    # ------------------------------------------------------------------

    def test_engine_integration_revision_determinism_and_forwarding(self):
        engine = DetectionEngine(self.logger, detector_version="1.1.0", ml_mode="disabled")
        self.assertGreaterEqual(len(engine.rules), 9)

        norm = self.normalizer.normalize(
            {
                "record_id": 950,
                "event_id": 4720,
                "timestamp": "2026-12-17T10:25:00Z",
                "provider": "Microsoft-Windows-Security-Auditing",
                "channel": "Security",
                "target_user": "newlabacct",
                "target_domain": "WIN-LAB-01",
                "target_sid": "S-1-5-21-100-3001",
            },
            log_name="Security",
            epoch=1,
        )
        r1 = engine.process_event(norm)
        r2 = engine.process_event(norm)
        self.assertEqual(len(r1), 1)
        det1 = DetectionEventBuilder.build(norm, r1[0])
        det2 = DetectionEventBuilder.build(norm, r2[0])
        self.assertEqual(det1.detection_event_id, det2.detection_event_id)
        self.assertEqual(det1.detector_revision, det2.detector_revision)
        self.assertEqual(det1.evidence["target_sid"], "S-1-5-21-100-3001")

        # Forwarding behaviour: low-severity ordinary group change stays local-only
        ord_norm = self.normalizer.normalize(
            {
                "record_id": 951,
                "event_id": 4732,
                "timestamp": "2026-12-17T10:26:00Z",
                "provider": "Microsoft-Windows-Security-Auditing",
                "channel": "Security",
                "target_user": "LabUsers",
                "target_domain": "Builtin",
                "target_sid": "S-1-5-21-100-2002",
            },
            log_name="Security",
            epoch=1,
        )
        ord_res = engine.process_event(ord_norm)
        ord_det = DetectionEventBuilder.build(ord_norm, ord_res[0])
        self.assertFalse(
            ImportantEventFilter.should_forward(
                {"severity": ord_det.severity, "confidence": ord_det.confidence}
            )
        )


if __name__ == "__main__":
    unittest.main()
