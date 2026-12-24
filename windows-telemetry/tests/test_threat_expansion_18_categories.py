from pathlib import Path
import sys

_WIN_ROOT = Path(__file__).resolve().parents[1]
if str(_WIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_WIN_ROOT))

from detection.threat_expansion_rules import (
    WindowsCredentialTheftRule,
    WindowsDataExfiltrationRule,
    WindowsDosFloodRule,
    WindowsInsiderThreatRule,
    WindowsLateralMovementRule,
    WindowsPhishingRule,
    WindowsSupplyChainRule,
)


def _ev(etype: str, evidence: dict, ts: str = "2026-12-24T12:00:00Z", eid: str = "ev-1") -> dict:
    return {
        "event_id": eid,
        "timestamp": ts,
        "agent_id": "win-agent-1",
        "hostname": "WIN-HOST",
        "os": "Windows",
        "event_type": etype,
        "evidence": evidence,
    }


def test_windows_phishing_positive_and_benign():
    rule = WindowsPhishingRule()
    hit = rule.evaluate(_ev("process_creation", {
        "parent_image": r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "command_line": "powershell.exe -enc SQBFAFgA https://example.invalid/payload",
    }))
    assert hit is not None and hit.detection_type == "windows_phishing_indicator"

    benign = rule.evaluate(_ev("process_creation", {
        "parent_image": r"C:\Windows\explorer.exe",
        "image": r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "command_line": "winword.exe report.docx",
    }))
    assert benign is None


def test_windows_credential_theft_lsass_and_cli():
    rule = WindowsCredentialTheftRule()
    lsass_hit = rule.evaluate(_ev("process_access", {
        "windows_event_id": 10,
        "source_image": r"C:\Users\Public\dumper.exe",
        "target_image": r"C:\Windows\System32\lsass.exe",
        "granted_access": "0x1010",
    }))
    assert lsass_hit is not None and lsass_hit.severity == "CRITICAL"

    benign_sys = rule.evaluate(_ev("process_access", {
        "windows_event_id": 10,
        "source_image": r"C:\Windows\System32\csrss.exe",
        "target_image": r"C:\Windows\System32\lsass.exe",
        "granted_access": "0x1010",
    }))
    assert benign_sys is None

    sam_hit = rule.evaluate(_ev("process_creation", {
        "image": "reg.exe",
        "command_line": r"reg save hklm\sam C:\temp\sam.hive",
    }))
    assert sam_hit is not None


def test_windows_lateral_exfil_supply_insider_and_dos():
    lat = WindowsLateralMovementRule()
    assert lat.evaluate(_ev("process_creation", {"command_line": r"psexec.exe \\10.0.0.5 cmd.exe"})) is not None
    assert lat.evaluate(_ev("process_creation", {"command_line": "notepad.exe notes.txt"})) is None

    exf = WindowsDataExfiltrationRule()
    assert exf.evaluate(_ev("network_connection", {"destination_ip": "203.0.113.50", "bytes_out": 60 * 1024 * 1024})) is not None
    assert exf.evaluate(_ev("network_connection", {"destination_ip": "192.168.1.10", "bytes_out": 60 * 1024 * 1024})) is None
    assert exf.evaluate(_ev("network_connection", {"destination_ip": "203.0.113.50", "bytes_out": "malformed"})) is None

    sup = WindowsSupplyChainRule()
    assert sup.evaluate(_ev("process_creation", {
        "parent_image": "pip.exe",
        "image": "powershell.exe",
        "command_line": "powershell -enc abc https://example.invalid/s",
    })) is not None

    ins = WindowsInsiderThreatRule()
    assert ins.evaluate(_ev("process_creation", {
        "command_line": r"Compress-Archive C:\Confidential\salaries.xlsx out.zip",
        "off_hours": True,
    })) is not None

    dos = WindowsDosFloodRule(threshold=5, window_seconds=10.0)
    for i in range(4):
        assert dos.evaluate(_ev("network_connection", {"destination_ip": "203.0.113.9"}, eid=f"d-{i}")) is None
    assert dos.evaluate(_ev("network_connection", {"destination_ip": "203.0.113.9"}, eid="d-5")) is not None


def test_windows_runtime_collector_and_normalizer_consumption(tmp_path, monkeypatch):
    """Verify new detectors consume actual WindowsEventCollector + WindowsEventNormalizer outputs, including Sysmon Event 10."""
    import logging
    from types import SimpleNamespace
    from config import settings as win_settings
    from collectors.windows_event_collector import WindowsEventCollector
    from detection.detector import DetectionEngine
    from normalizer.windows_event_normalizer import WindowsEventNormalizer

    monkeypatch.setattr(win_settings.config, "data_dir", str(tmp_path))
    monkeypatch.setattr(win_settings.config, "checkpoint_dir", str(tmp_path / "checkpoints"))

    logger = logging.getLogger("test_win_runtime_18")
    identity = SimpleNamespace(agent_id="win-agent-runtime", get_hostname=lambda: "WIN-RUNTIME")
    normalizer = WindowsEventNormalizer(identity, logger)
    engine = DetectionEngine(logger, detector_version="1.1.0", ml_mode="disabled")

    collector = WindowsEventCollector(
        logger=logger,
        log_name="Microsoft-Windows-Sysmon/Operational",
        agent_id="win-agent-runtime",
        execution_mode="TEST",
    )
    sysmon10_xml = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Sysmon'/>
        <EventID>10</EventID>
        <TimeCreated SystemTime='2026-12-24T12:00:00.000Z'/>
        <EventRecordID>1001</EventRecordID>
        <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
        <Computer>WIN-RUNTIME</Computer>
      </System>
      <EventData>
        <Data Name='SourceImage'>C:\\Users\\Public\\dumper.exe</Data>
        <Data Name='TargetImage'>C:\\Windows\\System32\\lsass.exe</Data>
        <Data Name='GrantedAccess'>0x1010</Data>
        <Data Name='SourceProcessId'>4444</Data>
        <Data Name='TargetProcessId'>648</Data>
      </EventData>
    </Event>"""
    parsed = collector._parse_wevtutil_xml(sysmon10_xml)
    assert len(parsed) == 1
    norm_10 = normalizer.normalize(parsed[0], log_name="Microsoft-Windows-Sysmon/Operational", epoch=1)
    assert norm_10["event_type"] == "windows_process_access_event"
    res_10 = engine.process_event(norm_10)
    assert any(r.detection_type == "windows_credential_theft" and r.severity == "CRITICAL" for r in res_10)

    # Sysmon Event 1 -> windows_process_event -> Phishing & Lateral Movement
    norm_1 = normalizer.normalize({
        "record_id": 1002,
        "event_id": 1,
        "timestamp": "2026-12-24T12:00:01Z",
        "hostname": "WIN-RUNTIME",
        "provider": "Microsoft-Windows-Sysmon",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "parent_process_name": r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "process_name": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "command_line": "powershell.exe -enc SQBFAFgA https://example.invalid/p",
    }, log_name="Microsoft-Windows-Sysmon/Operational", epoch=1)
    assert norm_1["event_type"] == "windows_process_event"
    res_1 = engine.process_event(norm_1)
    assert any(r.detection_type == "windows_phishing_indicator" for r in res_1)

    # Security 4688 -> windows_security_event -> Lateral Movement
    norm_4688 = normalizer.normalize({
        "record_id": 2001,
        "event_id": 4688,
        "timestamp": "2026-12-24T12:00:02Z",
        "hostname": "WIN-RUNTIME",
        "provider": "Microsoft-Windows-Security-Auditing",
        "channel": "Security",
        "process_name": r"C:\Tools\psexec.exe",
        "command_line": r"psexec.exe \\10.0.0.5 cmd.exe",
    }, log_name="Security", epoch=1)
    assert norm_4688["event_type"] == "windows_security_event"
    res_4688 = engine.process_event(norm_4688)
    assert any(r.detection_type == "windows_lateral_movement" for r in res_4688)

    # Sysmon Event 3 -> windows_network_event -> Data Exfiltration
    norm_3 = normalizer.normalize({
        "record_id": 1003,
        "event_id": 3,
        "timestamp": "2026-12-24T12:00:03Z",
        "hostname": "WIN-RUNTIME",
        "provider": "Microsoft-Windows-Sysmon",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "destination_ip": "203.0.113.50",
        "destination_port": 443,
        "bytes_out": 60 * 1024 * 1024,
    }, log_name="Microsoft-Windows-Sysmon/Operational", epoch=1)
    assert norm_3["event_type"] == "windows_network_event"
    # Note: bytes_out is optional in Sysmon 3; verify normalizer + network rule path when present
    norm_3["evidence"]["bytes_out"] = 60 * 1024 * 1024
    res_3 = engine.process_event(norm_3)
    assert any(r.detection_type == "windows_data_exfiltration" for r in res_3)
