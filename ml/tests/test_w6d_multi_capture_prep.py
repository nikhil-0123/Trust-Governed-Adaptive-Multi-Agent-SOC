import hashlib
import json
from pathlib import Path
import pytest

from ml.native_ml.capture_workflow import prepare_multi_capture_for_native_training


def _write_norm_export(path: Path, events: list[dict]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(ev) for ev in events]
    content = ("\n".join(lines) + "\n").encode("utf-8")
    path.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def test_multi_capture_preparation_isolation_and_qualification(tmp_path: Path):
    # Create two synthetic captures on same host NIKHIL with different agent IDs
    ev_b3 = []
    # Train: 120 events (0..119 * 10s = 20m)
    for i in range(120):
        ts = f"2026-12-17T10:{i // 6:02d}:{(i % 6) * 10:02d}Z"
        ev_b3.append(
            {
                "event_id": f"b3-tr-{i}",
                "timestamp": ts,
                "agent_id": "ag-b3",
                "hostname": "NIKHIL",
                "os": "windows",
                "event_type": "windows_process_event",
                "evidence": {"channel": "Microsoft-Windows-Sysmon/Operational", "sysmon_event_id": 1, "record_id": i + 1, "process_name": "cmd.exe"},
            }
        )
    # Val: 120 events after >15m embargo (10:40:00Z .. 10:59:50Z)
    for i in range(120):
        ts = f"2026-12-17T10:{40 + i // 6:02d}:{(i % 6) * 10:02d}Z"
        ev_b3.append(
            {
                "event_id": f"b3-va-{i}",
                "timestamp": ts,
                "agent_id": "ag-b3",
                "hostname": "NIKHIL",
                "os": "windows",
                "event_type": "windows_process_event",
                "evidence": {"channel": "Microsoft-Windows-Sysmon/Operational", "sysmon_event_id": 1, "record_id": 200 + i, "process_name": "cmd.exe"},
            }
        )
    # Unlabeled background between train and val
    ev_b3.append(
        {
            "event_id": "b3-unlab-1",
            "timestamp": "2026-12-17T10:25:00Z",
            "agent_id": "ag-b3",
            "hostname": "NIKHIL",
            "os": "windows",
            "event_type": "windows_process_event",
            "evidence": {"channel": "Microsoft-Windows-Sysmon/Operational", "sysmon_event_id": 1, "record_id": 199, "process_name": "cmd.exe"},
        }
    )

    ev_b4 = []
    # Test: 120 events after >15m embargo (11:20:00Z .. 11:39:50Z)
    for i in range(120):
        ts = f"2026-12-17T11:{20 + i // 6:02d}:{(i % 6) * 10:02d}Z"
        ev_b4.append(
            {
                "event_id": f"b4-te-{i}",
                "timestamp": ts,
                "agent_id": "ag-b4",
                "hostname": "NIKHIL",
                "os": "windows",
                "event_type": "windows_process_event",
                "evidence": {"channel": "Microsoft-Windows-Sysmon/Operational", "sysmon_event_id": 1, "record_id": i + 1, "process_name": "cmd.exe"},
            }
        )

    b3_jsonl = tmp_path / "b3" / "normalized_events.jsonl"
    b4_jsonl = tmp_path / "b4" / "normalized_events.jsonl"
    sha_b3 = _write_norm_export(b3_jsonl, ev_b3)
    sha_b4 = _write_norm_export(b4_jsonl, ev_b4)

    b3_sess = tmp_path / "b3_sessions.json"
    b3_sess.write_text(
        json.dumps(
            [
                {
                    "session_id": "B3_train",
                    "os_name": "windows",
                    "host_identity": "NIKHIL",
                    "agent_id": "ag-b3",
                    "activity_class": "verified_benign",
                    "start_timestamp_utc": "2026-12-17T10:00:00Z",
                    "end_timestamp_utc": "2026-12-17T10:19:50Z",
                    "expected_channels": ["Microsoft-Windows-Sysmon/Operational"],
                    "ground_truth_provenance": "operator_log_b3_train",
                    "independent_evidence_ref": "operator_log_b3.txt",
                },
                {
                    "session_id": "B3_val",
                    "os_name": "windows",
                    "host_identity": "NIKHIL",
                    "agent_id": "ag-b3",
                    "activity_class": "verified_benign",
                    "start_timestamp_utc": "2026-12-17T10:40:00Z",
                    "end_timestamp_utc": "2026-12-17T10:59:50Z",
                    "expected_channels": ["Microsoft-Windows-Sysmon/Operational"],
                    "ground_truth_provenance": "operator_log_b3_val",
                    "independent_evidence_ref": "operator_log_b3.txt",
                },
            ]
        ),
        encoding="utf-8",
    )
    b4_sess = tmp_path / "b4_sessions.json"
    b4_sess.write_text(
        json.dumps(
            [
                {
                    "session_id": "B4_test",
                    "os_name": "windows",
                    "host_identity": "NIKHIL",
                    "agent_id": "ag-b4",
                    "activity_class": "verified_benign",
                    "start_timestamp_utc": "2026-12-17T11:20:00Z",
                    "end_timestamp_utc": "2026-12-17T11:39:50Z",
                    "expected_channels": ["Microsoft-Windows-Sysmon/Operational"],
                    "ground_truth_provenance": "operator_log_b4_test",
                    "independent_evidence_ref": "operator_log_b4.txt",
                }
            ]
        ),
        encoding="utf-8",
    )

    b3_acc = tmp_path / "b3_acc.json"
    b3_acc.write_text(
        json.dumps(
            {
                "capture_completeness": {"interval_completeness_status": "COMPLETE"},
                "input_provenance": {
                    "dataset_sha256": sha_b3,
                    "sessions_json_sha256": hashlib.sha256(b3_sess.read_bytes()).hexdigest(),
                },
            }
        ),
        encoding="utf-8",
    )

    out_man = tmp_path / "composite_prep.json"
    res = prepare_multi_capture_for_native_training(
        [
            {"capture_id": "B3", "events_jsonl_path": b3_jsonl, "sessions_json_path": b3_sess, "acceptance_manifest_path": b3_acc},
            {"capture_id": "B4", "events_jsonl_path": b4_jsonl, "sessions_json_path": b4_sess},
        ],
        os_name="windows",
        output_manifest_path=out_man,
    )
    m = res["manifest"]
    assert m["qualification_baseline"]["status"] == "QUALIFIED"
    assert m["qualification_supervised"]["status"] == "NOT_QUALIFIED"
    assert "distinct_hosts_1_below_2" in m["qualification_supervised"]["deficiencies"]
    assert m["split_scenario_ids"] == {"train": ["B3_train"], "val": ["B3_val"], "test": ["B4_test"]}
    assert m["unlabeled_background_excluded_count"] == 1
    assert out_man.is_file()

    # Tampered acceptance hash must fail closed
    b3_acc.write_text(
        json.dumps(
            {
                "capture_completeness": {"interval_completeness_status": "COMPLETE"},
                "input_provenance": {"dataset_sha256": "0" * 64, "sessions_json_sha256": "0" * 64},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="dataset_sha256 mismatch"):
        prepare_multi_capture_for_native_training(
            [
                {"capture_id": "B3", "events_jsonl_path": b3_jsonl, "sessions_json_path": b3_sess, "acceptance_manifest_path": b3_acc},
                {"capture_id": "B4", "events_jsonl_path": b4_jsonl, "sessions_json_path": b4_sess},
            ],
            os_name="windows",
        )
