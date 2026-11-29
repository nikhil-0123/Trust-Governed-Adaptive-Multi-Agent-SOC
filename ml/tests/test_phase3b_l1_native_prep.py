"""
Synthetic unit and CLI regression tests for Phase 3B-L.1 native Windows lab preparation.

Verifies offline readiness assessment, collector crash-safe atomicity, versioned
Task 6 scenario manifests, ambiguous/bystander quarantine preserving [t - W, t)
causal history, host-scoped label matching, pilot vs training readiness separation,
and `python -m ml.auth_anomaly` CLI entrypoints.
Does NOT access live Security Event Logs or assert real-world model performance.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ml.auth_anomaly import (
    SCENARIO_SCHEMA_VERSION,
    CollectorIsolationError,
    CoverageStatus,
    DatasetBuildConfig,
    LabelUncertainty,
    OfflineSecurityAuthCollector,
    ScenarioFamily,
    TelemetryOrigin,
    assess_pilot_and_training_readiness,
    assert_no_partition_leakage,
    build_auth_feature_dataset,
    create_pseudonymized_scenario,
    load_scenario_manifest,
    pseudonymize_identifier,
    save_scenario_manifest,
    scenario_manifest_to_label_assignments,
    validate_v2_pilot_manifest,
)
from ml.auth_anomaly.cli import main as auth_cli_main
from detection.features import BusinessHoursConfig  # noqa: E402


def _raw_ev(
    rec_id: int,
    eid: int,
    ts_epoch: float,
    ip: str = "192.168.56.101",
    user: str = "lab_alice",
    domain: str = ".",
    host: str = "LAB-WIN-01",
    logon_type: int = 3,
    seq: int = 1,
    origin: str = TelemetryOrigin.SIMULATED_TEST_FIXTURE.value,
) -> dict:
    ts_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "event_id": eid,
        "record_id": rec_id,
        "timestamp": ts_iso,
        "computer": host,
        "source_ip": ip,
        "target_user": user,
        "target_domain": domain,
        "logon_type": logon_type,
        "channel_epoch": 1,
        "collection_seq": seq,
        "telemetry_origin": origin,
        "is_simulated": origin == TelemetryOrigin.SIMULATED_TEST_FIXTURE.value,
    }


def _row_at(
    idx: int,
    t_epoch: float,
    host_p: str,
    scenario_id: str,
    label: int,
    eid: int = 4624,
    ip_p: str = "ip_remote1",
    avail_f1_f5: int = 1,
    off_hours: float = 0.0,
    origin: str = TelemetryOrigin.GENUINE_WINDOWS.value,
):
    from ml.auth_anomaly.schema import AuthDatasetRow

    val = 1.0 if avail_f1_f5 else None
    val_ent = 0.0 if avail_f1_f5 else None
    return AuthDatasetRow(
        event_id=f"ev-{idx}-{scenario_id}",
        raw_record_id=idx,
        timestamp_utc=datetime.fromtimestamp(t_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
        timestamp_epoch=t_epoch,
        host_pseudonym=host_p,
        source_ip_pseudonym=ip_p,
        account_pseudonym=f"acct_{idx % 3}",
        can_predict=True,
        telemetry_origin=origin,
        scenario_id=scenario_id,
        label=label,
        label_source="independent_lab_ledger",
        baseline_rule_bruteforce_detected=False,
        windows_event_id=eid,
        is_auth_failure=1 if eid == 4625 else 0,
        logon_type=3.0,
        f1_failed_logins_1m=val,
        f2_failed_logins_5m=val,
        f3_failed_logins_15m=val,
        f4_unique_users_per_ip_15m=val,
        f5_logon_type_entropy_15m=val_ent,
        f6_hour_of_day=22.0 if off_hours else 10.0,
        f7_is_off_hours=off_hours,
        f1_available=avail_f1_f5,
        f2_available=avail_f1_f5,
        f3_available=avail_f1_f5,
        f4_available=avail_f1_f5,
        f5_available=avail_f1_f5,
        f6_available=1,
        f7_available=1,
    )


class TestCollectorReadinessAndBatchFlag:

    def test_assess_readiness_handles_denied_queries_and_flags_log_size_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            def restricted_runner(args, capture_output=True, timeout=30.0):
                if args[:2] == ["wevtutil", "gl"]:
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        b"name: Security\nenabled: true\nretention: false\nautoBackup: false\nmaxSize: 20971520\n",
                        b"",
                    )
                if args[:2] == ["wevtutil", "qe"]:
                    return subprocess.CompletedProcess(args, 5, b"", b"Access is denied.")
                if args[0] == "auditpol":
                    return subprocess.CompletedProcess(args, 5, b"", b"Error 0x00000522 occurred")
                if args[0] == "tzutil":
                    return subprocess.CompletedProcess(args, 0, b"India Standard Time\n", b"")
                if args[0] == "w32tm":
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        b"Leap Indicator: 3(not synchronized)\nSource: Local CMOS Clock\n",
                        b"",
                    )
                raise AssertionError(f"Unexpected command {args}")

            collector = OfflineSecurityAuthCollector(base / "st", base / "out", runner=restricted_runner)
            rep = collector.assess_readiness(min_recommended_log_bytes=134_217_728)
            assert rep["paths_isolated"] is True
            assert rep["channel_config"]["max_size_bytes"] == 20971520
            assert rep["log_size_adequate"] is False
            assert rep["security_log_readable"] is False
            assert rep["audit_policy_readable"] is False
            assert rep["timezone"] == "India Standard Time"
            assert rep["clock_synchronized"] is False
            assert rep["ready_for_collection"] is False
            assert len(rep["blockers"]) >= 4

    def test_collect_incremental_reports_truncation_at_max_batches(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            def full_batch_runner(args, capture_output=True, timeout=30.0):
                cmd = " ".join(args)
                if args[:2] == ["wevtutil", "gl"]:
                    return subprocess.CompletedProcess(args, 0, b"name: Security\nenabled: true\nretention: false\nmaxSize: 134217728\n", b"")
                if args[0] == "auditpol":
                    return subprocess.CompletedProcess(args, 0, b"Logon/Logoff\n  Logon  Success and Failure\n", b"")
                xml_one = (
                    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                    "<System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
                    "<EventID>{eid}</EventID><TimeCreated SystemTime='2026-11-28T10:00:00Z'/>"
                    "<EventRecordID>{rec}</EventRecordID><Channel>Security</Channel>"
                    "<Computer>LAB-WIN-01</Computer></System>"
                    "<EventData><Data Name='TargetUserName'>u</Data><Data Name='TargetDomainName'>.</Data>"
                    "<Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.168.56.101</Data></EventData></Event>"
                )
                if "/c:1" in args and "/rd:true" not in args:
                    return subprocess.CompletedProcess(args, 0, xml_one.format(eid=4624, rec=10).encode("utf-8"), b"")
                if "/c:1" in args and "/rd:true" in args:
                    return subprocess.CompletedProcess(args, 0, xml_one.format(eid=4625, rec=50).encode("utf-8"), b"")
                if "EventRecordID >" in cmd:
                    # Return full batch_size=2 on each call with rec <= 12 < 50
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        (xml_one.format(eid=4624, rec=11) + xml_one.format(eid=4625, rec=12)).encode("utf-8"),
                        b"",
                    )
                raise AssertionError(f"Unexpected cmd {args}")

            collector = OfflineSecurityAuthCollector(base / "st", base / "out", batch_size=2, runner=full_batch_runner)
            summary = collector.collect_incremental("trunc_test", max_batches=1)
            assert summary.truncated_by_max_batches is True
            assert Path(summary.output_jsonl_path).exists()


class TestV2ScenarioManifestAndQuarantine:

    def test_v2_manifest_requires_independent_evidence_and_narrow_positive_scope(self):
        salt = "native-lab-salt-2026"
        missing_ev_pos = create_pseudonymized_scenario(
            scenario_id="sc_bad_pos",
            scenario_family=ScenarioFamily.CONTROLLED_BRUTE_FORCE,
            authorized_endpoint_id="lab-win-01",
            raw_source_ip="192.168.56.101",
            pseudonymization_salt=salt,
            start_timestamp_utc="2026-11-28T10:00:00Z",
            end_timestamp_utc="2026-11-28T10:05:00Z",
            ground_truth_label=1,
            label_justification="Authorized PowerShell failure burst run from isolated client VM",
            telemetry_origin=TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST,
            collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
            expected_event_category="4625_remote_burst",
            authorized_test_purpose="Measure F1-F4 behavior under controlled failed logons",
            raw_hostname="LAB-WIN-01",
            expected_observations="Sequential 4625 Type 3 events from Kali client against lab_alice",
            actual_observed_outcome="6 failed Type 3 logons recorded with status 0xC000006A",
            independent_evidence_ref=None,
            label_uncertainty=LabelUncertainty.CONFIRMED,
        )
        with pytest.raises(ValueError, match="independent_evidence_ref"):
            validate_v2_pilot_manifest([missing_ev_pos])

        broad_pos = create_pseudonymized_scenario(
            scenario_id="sc_broad_pos",
            scenario_family=ScenarioFamily.CONTROLLED_BRUTE_FORCE,
            authorized_endpoint_id="lab-win-01",
            raw_source_ip=None,
            pseudonymization_salt=salt,
            start_timestamp_utc="2026-11-28T10:00:00Z",
            end_timestamp_utc="2026-11-28T10:05:00Z",
            ground_truth_label=1,
            label_justification="Authorized PowerShell failure burst run from isolated client VM",
            telemetry_origin=TelemetryOrigin.AUTHORIZED_CONTROLLED_TEST,
            collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
            expected_event_category="4625_remote_burst",
            authorized_test_purpose="Measure F1-F4 behavior under controlled failed logons",
            raw_hostname="LAB-WIN-01",
            expected_observations="Sequential 4625 Type 3 events",
            actual_observed_outcome="Recorded failed logons",
            independent_evidence_ref="lab_ledger/20261128/run_01.json#sha256=abc123",
            label_uncertainty=LabelUncertainty.CONFIRMED,
        )
        with pytest.raises(ValueError, match="must scope source_ip_pseudonym or event_ids"):
            validate_v2_pilot_manifest([broad_pos])

    def test_quarantine_retains_causal_history_while_excluding_ambiguous_and_bystanders(self):
        salt = "native-lab-salt-2026"
        t0 = 1_700_000_000.0
        # Warm-up (t0..t0+100), benign client 192.168.56.102, controlled client 192.168.56.101,
        # and ambiguous bystander 192.168.56.199 during the controlled suspicious interval on same host!
        raw_records = [
            _raw_ev(1, 4624, t0, ip="192.168.56.101", user="lab_alice", seq=1),
            _raw_ev(2, 4625, t0 + 910.0, ip="192.168.56.199", user="bystander", seq=2),
            _raw_ev(3, 4625, t0 + 920.0, ip="192.168.56.101", user="lab_alice", seq=3),
            _raw_ev(4, 4624, t0 + 1900.0, ip="192.168.56.102", user="lab_bob", host="LAB-WIN-02", seq=4),
        ]
        sc_warm = create_pseudonymized_scenario(
            scenario_id="sc_warm",
            scenario_family=ScenarioFamily.BENIGN_NORMAL_LOGON,
            authorized_endpoint_id="lab-win-01",
            raw_source_ip="192.168.56.101",
            pseudonymization_salt=salt,
            start_timestamp_utc=datetime.fromtimestamp(t0 - 1, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            end_timestamp_utc=datetime.fromtimestamp(t0 + 10, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            ground_truth_label=0,
            label_justification="Authorized baseline remote logon before scenario run",
            telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
            collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
            expected_event_category="4624_remote_type3",
            authorized_test_purpose="Establish warm-up remote logon history",
            raw_hostname="LAB-WIN-01",
            expected_observations="Single 4624 event from .101",
            actual_observed_outcome="Observed 1 remote logon",
            independent_evidence_ref="ledger/warm.txt",
            label_uncertainty=LabelUncertainty.CONFIRMED,
        )
        sc_pos = create_pseudonymized_scenario(
            scenario_id="sc_pos_01",
            scenario_family=ScenarioFamily.CONTROLLED_BRUTE_FORCE,
            authorized_endpoint_id="lab-win-01",
            raw_source_ip="192.168.56.101",
            pseudonymization_salt=salt,
            start_timestamp_utc=datetime.fromtimestamp(t0 + 905, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            end_timestamp_utc=datetime.fromtimestamp(t0 + 950, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            ground_truth_label=1,
            label_justification="Controlled manual wrong-password test from Kali VM documented with stopwatch",
            telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
            collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
            expected_event_category="4625_remote_type3",
            authorized_test_purpose="Exercise F1-F3 on single controlled IP",
            raw_hostname="LAB-WIN-01",
            expected_observations="4625 failure strictly from .101",
            actual_observed_outcome="1 remote 4625 from .101; unrelated .199 bystander must stay quarantined",
            independent_evidence_ref="ledger/pos_01.json",
            label_uncertainty=LabelUncertainty.CONFIRMED,
        )
        sc_host2 = create_pseudonymized_scenario(
            scenario_id="sc_host2_benign",
            scenario_family=ScenarioFamily.BENIGN_NORMAL_LOGON,
            authorized_endpoint_id="lab-win-02",
            raw_source_ip="192.168.56.102",
            pseudonymization_salt=salt,
            start_timestamp_utc=datetime.fromtimestamp(t0 + 1890, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            end_timestamp_utc=datetime.fromtimestamp(t0 + 1950, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            ground_truth_label=0,
            label_justification="Authorized routine SMB logon on secondary VM host",
            telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
            collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
            expected_event_category="4624_remote_type3",
            authorized_test_purpose="Multi-host baseline on LAB-WIN-02",
            raw_hostname="LAB-WIN-02",
            expected_observations="Routine 4624 on LAB-WIN-02",
            actual_observed_outcome="Observed 1 event on LAB-WIN-02",
            independent_evidence_ref="ledger/host2.json",
            label_uncertainty=LabelUncertainty.CONFIRMED,
        )
        assignments = scenario_manifest_to_label_assignments([sc_warm, sc_pos, sc_host2], require_v2_evidence=True)
        assert len(assignments) == 3

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            raw_p = base / "raw.jsonl"
            q_p = base / "quarantine" / "unlabeled.jsonl"
            raw_p.write_text("\n".join(json.dumps(x) for x in raw_records) + "\n", encoding="utf-8")
            cfg = DatasetBuildConfig(
                dataset_name="quarantine_test",
                dataset_version="1.0.0",
                business_hours=BusinessHoursConfig(iana_timezone="Asia/Kolkata"),
                pseudonymization_salt=salt,
            )
            rows, _ = build_auth_feature_dataset(
                [raw_p],
                assignments,
                base / "out",
                cfg,
                quarantine_unlabeled_path=q_p,
            )
            assert [r.raw_record_id for r in rows] == [1, 3, 4]
            assert rows[1].label == 1
            assert rows[1].f1_available == 1
            assert rows[1].host_pseudonym == pseudonymize_identifier("LAB-WIN-01", salt, "host")
            assert rows[2].label == 0
            assert rows[2].host_pseudonym == pseudonymize_identifier("LAB-WIN-02", salt, "host")

            q_lines = [json.loads(l) for l in q_p.read_text(encoding="utf-8").splitlines() if l.strip()]
            assert len(q_lines) == 1
            assert q_lines[0]["raw_record_id"] == 2
            assert q_lines[0]["quarantine_reason"] == "AMBIGUOUS_OR_UNSCOPED_OBSERVATION"
            assert "192.168.56.199" not in q_p.read_text(encoding="utf-8")


class TestPilotVsTrainingReadinessAndCLI:

    def test_readiness_separates_pilot_minimum_from_training_sufficiency(self):
        t0 = 1_700_000_000.0
        # Host-only 4624 with missing F1-F5 fails pilot minimum
        bad_rows = [_row_at(1, t0, "host_a", "sc_0", label=0, eid=4624, ip_p=None, avail_f1_f5=0)]
        rep_bad = assess_pilot_and_training_readiness(bad_rows)
        assert rep_bad["pilot_minimum_accepted"] is False
        assert rep_bad["training_structural_prerequisites_met"] is False

        # Single-host genuine 4624+4625 + label 0/1 passes minimum pilot check, NOT training readiness
        pilot_ok_rows = [
            _row_at(1, t0, "host_a", "sc_0", label=0, eid=4624, avail_f1_f5=1, off_hours=0.0),
            _row_at(2, t0 + 100, "host_a", "sc_1", label=1, eid=4625, avail_f1_f5=1, off_hours=1.0),
        ]
        rep_pilot = assess_pilot_and_training_readiness(pilot_ok_rows)
        assert rep_pilot["pilot_minimum_accepted"] is True
        assert rep_pilot["training_structural_prerequisites_met"] is False
        assert "statistical sufficiency" in rep_pilot["statistical_sufficiency_note"]

        # Multi-host, >=3 benign + >=3 positive disjoint scenarios spaced >= 1000s passes structural check
        # Pair (0, 1) scenarios across 3 time-disjoint blocks -> train (sc 0..5), val (sc 6..7), test (sc 8..9)
        train_rows = []
        idx = 0
        for block in range(5):
            block_t = t0 + block * 1500.0
            host = "host_a" if block < 3 else "host_b"
            train_rows.append(
                _row_at(
                    idx + 1,
                    block_t,
                    host,
                    f"sc_benign_{block}",
                    label=0,
                    eid=4624,
                    avail_f1_f5=1,
                    off_hours=0.0,
                )
            )
            idx += 1
            train_rows.append(
                _row_at(
                    idx + 1,
                    block_t + 100.0,
                    host,
                    f"sc_pos_{block}",
                    label=1,
                    eid=4625,
                    avail_f1_f5=1,
                    off_hours=1.0,
                )
            )
            idx += 1
        rep_train = assess_pilot_and_training_readiness(train_rows, min_embargo_seconds=900.0)
        assert rep_train["pilot_minimum_accepted"] is True
        assert rep_train["training_structural_prerequisites_met"] is True
        assert rep_train["chronological_3way_split_preview"]["sufficient_for_3way_split"] is True

        # Host-disjoint check in assert_no_partition_leakage catches host leakage when requested
        with pytest.raises(AssertionError, match="Host leakage"):
            assert_no_partition_leakage(
                {"train": [train_rows[0]], "val": [train_rows[-1]], "test": [train_rows[1]]},
                require_disjoint_hosts=True,
            )

    def test_cli_entrypoints_enforce_isolation_and_run_offline_workflow(self, monkeypatch, capsys):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            st = base / "state"
            raw_d = base / "raw"
            proc_d = base / "proc"

            # Isolation refusal inside CLI collect --dry-run
            with pytest.raises(CollectorIsolationError):
                auth_cli_main([
                    "collect",
                    "--session-id", "bad",
                    "--state-dir", str(_REPO_ROOT / "windows-telemetry" / "tmp_ml"),
                    "--output-dir", str(raw_d),
                    "--dry-run",
                ])

            # Dry-run readiness succeeds cleanly without touching Windows event logs
            rc = auth_cli_main([
                "readiness",
                "--state-dir", str(st),
                "--output-dir", str(raw_d),
                "--dry-run",
            ])
            assert rc == 0
            out_ready = json.loads(capsys.readouterr().out)
            assert out_ready["dry_run"] is True
            assert out_ready["paths_isolated"] is True

            # End-to-end validate-scenarios -> build-dataset -> audit-pilot via CLI
            salt = "cli-test-salt-2026"
            t0 = 1_700_000_000.0
            raw_file = raw_d / "session_cli.jsonl"
            raw_d.mkdir(parents=True, exist_ok=True)
            recs = [
                _raw_ev(1, 4624, t0, ip="192.168.56.101", user="u1", seq=1),
                _raw_ev(2, 4625, t0 + 910.0, ip="192.168.56.101", user="u1", seq=2),
            ]
            raw_file.write_text("\n".join(json.dumps(x) for x in recs) + "\n", encoding="utf-8")

            manifest_file = base / "scenarios.json"
            s0 = create_pseudonymized_scenario(
                scenario_id="sc_cli_0",
                scenario_family=ScenarioFamily.BENIGN_NORMAL_LOGON,
                authorized_endpoint_id="lab-win-01",
                raw_source_ip="192.168.56.101",
                pseudonymization_salt=salt,
                start_timestamp_utc=datetime.fromtimestamp(t0 - 1, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                end_timestamp_utc=datetime.fromtimestamp(t0 + 5, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                ground_truth_label=0,
                label_justification="Synthetic benign baseline record for CLI verification",
                telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
                collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
                expected_event_category="4624_remote_type3",
                authorized_test_purpose="Warmup CLI fixture",
                raw_hostname="LAB-WIN-01",
                expected_observations="4624 event",
                actual_observed_outcome="1 event",
                independent_evidence_ref="fixture://cli_0",
                label_uncertainty=LabelUncertainty.CONFIRMED,
            )
            s1 = create_pseudonymized_scenario(
                scenario_id="sc_cli_1",
                scenario_family=ScenarioFamily.CONTROLLED_BRUTE_FORCE,
                authorized_endpoint_id="lab-win-01",
                raw_source_ip="192.168.56.101",
                pseudonymization_salt=salt,
                start_timestamp_utc=datetime.fromtimestamp(t0 + 905, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                end_timestamp_utc=datetime.fromtimestamp(t0 + 920, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                ground_truth_label=1,
                label_justification="Synthetic controlled positive event for CLI verification",
                telemetry_origin=TelemetryOrigin.SIMULATED_TEST_FIXTURE,
                collection_coverage_status=CoverageStatus.CONTINUOUS_COMPLETE,
                expected_event_category="4625_remote_type3",
                authorized_test_purpose="Positive CLI fixture",
                raw_hostname="LAB-WIN-01",
                expected_observations="4625 event",
                actual_observed_outcome="1 event",
                independent_evidence_ref="fixture://cli_1",
                label_uncertainty=LabelUncertainty.CONFIRMED,
            )
            save_scenario_manifest([s0, s1], manifest_file)

            assert auth_cli_main(["validate-scenarios", "--manifest", str(manifest_file)]) == 0
            out_val = json.loads(capsys.readouterr().out)
            assert out_val["supervised_label_1"] == 1

            monkeypatch.setenv("TGAM_ML_PSEUDONYM_SALT", salt)
            assert auth_cli_main([
                "build-dataset",
                "--raw-jsonl", str(raw_file),
                "--scenario-manifest", str(manifest_file),
                "--output-dir", str(proc_d),
                "--dataset-name", "cli_pilot",
                "--dataset-version", "1.0.0",
            ]) == 0
            out_build = json.loads(capsys.readouterr().out)
            assert out_build["manifest"]["total_rows_exported"] == 2
            # r1 at t0 is warm-up start (f1_available=0); r2 at t0+910 has >=900s coverage (f1_available=1) -> 0.5 rate
            assert out_build["manifest"]["feature_availability_rates"]["f1_available"] == 0.5

            ds_file = proc_d / "cli_pilot_v1.0.0.jsonl"
            mf_file = proc_d / "cli_pilot_v1.0.0.manifest.json"
            assert auth_cli_main(["audit-pilot", "--dataset", str(ds_file), "--manifest", str(mf_file)]) == 0
            out_audit = json.loads(capsys.readouterr().out)
            assert out_audit["statistics"]["class_distributions"]["1"]["count"] == 1

def test_interrupted_publication_recovers_manifest_before_checkpoint(tmp_path, monkeypatch):
    import hashlib
    from ml.auth_anomaly.collector import OfflineSecurityAuthCollector
    collector = OfflineSecurityAuthCollector(tmp_path / "state", tmp_path / "out")
    output = collector.output_dir / "capture.jsonl"
    pending = output.with_suffix(".jsonl.tmp")
    pending.write_bytes(b'{}\n')
    journal = collector.state_dir / "pending_collection.json"
    state = {"last_record_id": 7, "collection_seq": 1}
    entry = {"summary": {"session_id": "one", "output_jsonl_path": str(output),
                         "output_jsonl_sha256": hashlib.sha256(pending.read_bytes()).hexdigest()},
             "state": state}
    collector._write_json_atomic(journal, entry)
    original = collector._write_json_atomic
    def interrupt(path, data):
        if path.name.startswith("collection_session"):
            raise OSError("interrupted")
        original(path, data)
    monkeypatch.setattr(collector, "_write_json_atomic", interrupt)
    with pytest.raises(OSError, match="interrupted"):
        collector._finish_publication(journal)
    assert output.exists() and journal.exists() and not collector.state_file.exists()
    monkeypatch.setattr(collector, "_write_json_atomic", original)
    collector._finish_publication(journal)
    assert json.loads(collector.state_file.read_text()) == state
    assert json.loads((collector.output_dir / "collection_session_one.json").read_text()) == entry["summary"]
    assert not journal.exists()
