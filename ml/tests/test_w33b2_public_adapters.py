from pathlib import Path

from ml.public_datasets.native_adapters import (
    adapt_ait_auth_line_to_ubuntu_normalized,
    adapt_lmd2023_row_to_windows_normalized,
    extract_public_ubuntu_feature_rows,
    extract_public_windows_feature_rows,
    iter_extract_public_windows_feature_rows,
    iter_lmd2023_csv_as_windows_normalized,
    iter_lmd2023_csv_sorted_by_host_time,
    iter_otrf_zip_as_windows_normalized,
    parse_windows_timestamp_utc,
)


def test_w33b2_otrf_zip_to_windows_native_features():
    otrf_zip = Path("ml/data/otrf_samples/SDWIN-190319131123/empire_over_pth_patch_lsass.zip")
    assert otrf_zip.is_file()
    sample = []
    for idx, ev in enumerate(iter_otrf_zip_as_windows_normalized(otrf_zip)):
        sample.append(ev)
        if idx >= 19:
            break
    assert len(sample) == 20
    assert sample[0]["os"] == "windows"
    assert sample[0]["evidence"]["telemetry_origin"] == "public_security_dataset"
    assert sample[0]["evidence"]["host_kind"] == "public_dataset_host"
    assert sample[0]["evidence"]["label"] is None

    rows = extract_public_windows_feature_rows(sample)
    assert len(rows) == 20
    assert rows[0]["feature_schema_version"] == "windows_native_features_v1"
    assert len(rows[0]["features"]) > 20


def test_w33b2_lmd2023_and_ait_adapters():
    lmd_benign = adapt_lmd2023_row_to_windows_normalized({"EventID": "1", "Computer": "LMD-PC1", "UtcTime": "2023-05-01T10:00:00Z", "Label": "0"})
    lmd_eors = adapt_lmd2023_row_to_windows_normalized({"EventID": "1", "Computer": "LMD-PC1", "UtcTime": "2023-05-01T10:00:05Z", "Label": "1"})
    lmd_eoht = adapt_lmd2023_row_to_windows_normalized({"EventID": "10", "Computer": "LMD-PC1", "UtcTime": "2023-05-01T10:00:06Z", "Label": "EoHT"})
    lmd_ambig = adapt_lmd2023_row_to_windows_normalized({"EventID": "1", "Computer": "LMD-PC1", "UtcTime": "2023-05-01T10:00:10Z", "Label": "unknown"})
    assert lmd_benign["evidence"]["label"] == 0
    assert lmd_benign["evidence"]["original_label_class"] == "Normal"
    assert lmd_eors["evidence"]["label"] == 1
    assert lmd_eors["evidence"]["original_label_class"] == "EoRS"
    assert lmd_eoht["evidence"]["label"] == 1
    assert lmd_eoht["evidence"]["original_label_class"] == "EoHT"
    assert lmd_ambig["evidence"]["label"] is None

    ait_ev = adapt_ait_auth_line_to_ubuntu_normalized(
        "Jan 10 04:12:01 ait-host sshd[1234]: Failed password for invalid user admin from 198.51.100.10 port 4444 ssh2",
        hostname="ait-host",
        line_no=1,
        label=1,
        label_provenance="ait_v2_annotated",
    )
    assert ait_ev["os"] == "ubuntu"
    assert ait_ev["event_type"] == "ssh_login_failure"
    assert ait_ev["source_ip"] == "198.51.100.10"
    u_rows = extract_public_ubuntu_feature_rows([ait_ev])
    assert len(u_rows) == 1
    assert u_rows[0]["feature_schema_version"] == "ubuntu_native_features_v1"
    assert u_rows[0]["host_kind"] == "public_dataset_host"


def test_w33b2_train_public_windows_xgboost_end_to_end(tmp_path):
    import json
    import sys
    sys.path.insert(0, "windows-telemetry")
    from detection.local_ml_engine import WindowsLocalMLEngine
    from scripts.run_w33b2_public_datasets import train_public_windows_xgboost

    events = []
    for i in range(90):
        # 0 = Normal, 1 = EoRS, 2 = EoHT (every 3rd row malicious)
        lbl = "0" if (i % 3 != 0) else ("1" if (i % 2 == 0) else "2")
        eid = "1" if lbl == "0" else "10"
        ev = adapt_lmd2023_row_to_windows_normalized({
            "EventID": eid,
            "Computer": "LMD-HOST-1",
            "UtcTime": f"2023-05-01T10:{i // 60:02d}:{i % 60:02d}Z",
            "Label": lbl,
            "Image": "svchost.exe" if lbl == "0" else "mimikatz.exe",
        })
        events.append(ev)

    feat_rows = extract_public_windows_feature_rows(events)
    jsonl_path = tmp_path / "lmd_feats.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(r) for r in feat_rows), encoding="utf-8")

    out_dir = tmp_path / "model_out"
    res = train_public_windows_xgboost(jsonl_path, out_dir, n_estimators=5, max_depth=2)
    m = res["manifest"]
    assert m["validation_status"] == "NOT_QUALIFIED"
    assert m["lifecycle_state"] == "EXPERIMENTAL"
    assert m["permitted_execution_mode"] == "shadow"
    assert m["distinct_physical_native_hosts"] == 0
    assert "Normal" in m["label_distribution"]
    assert "EoRS" in m["label_distribution"]
    assert "EoHT" in m["label_distribution"]

    eng = WindowsLocalMLEngine(xgb_manifest=res["manifest_path"])
    assert eng.xgb_status == "LOADED_SHADOW_ONLY"


def test_w33b4_external_sort_eliminates_late_exclusions_and_obeys_fpr(tmp_path):
    import numpy as np
    from scripts.run_w33b2_public_datasets import _select_fpr_constrained_threshold

    csv_file = tmp_path / "lmd_unsorted.csv"
    csv_file.write_text(
        "SystemTime,EventID,EventRecordID,Computer,Label\n"
        "2022-10-10 10:00:30.000000,1,3,HOST-A,0\n"
        "2022-10-10 10:00:10.000000,1,1,HOST-A,0\n"
        "2022-10-10 10:00:20.000000,1,2,HOST-A,1\n"
        "2022-10-10 10:00:05.000000,1,0,HOST-A,0\n",
        encoding="utf-8",
    )
    unsorted_stats = {}
    _ = list(iter_extract_public_windows_feature_rows(iter_lmd2023_csv_as_windows_normalized(csv_file), stats=unsorted_stats))
    assert unsorted_stats["can_predict_false"] == 3  # 3 out of 4 late!

    sorted_stats = {}
    rows_sorted = list(iter_extract_public_windows_feature_rows(
        iter_lmd2023_csv_sorted_by_host_time(csv_file, stats=sorted_stats, chunk_size=2, temp_dir=tmp_path),
        stats=sorted_stats,
    ))
    assert sorted_stats["external_sort_shards"] == 2
    assert sorted_stats["can_predict_true"] == 4
    assert sorted_stats["can_predict_false"] == 0
    assert [r["observed_at_utc"] for r in rows_sorted] == sorted(r["observed_at_utc"] for r in rows_sorted)

    y_val = np.array([0] * 100 + [1] * 20)
    p_val = np.array([0.1] * 94 + [0.6] * 6 + [0.7] * 15 + [0.05] * 5)
    sel = _select_fpr_constrained_threshold(y_val, p_val, target_max_fpr=0.05)
    assert sel["target_max_fpr_feasible"] is True
    assert sel["validation_metrics_at_threshold"]["fpr"] <= 0.05


def test_w33b2_lmd2023_real_timestamp_recovery_and_rejection(tmp_path):
    # 1. Supported Windows timestamp formats
    assert parse_windows_timestamp_utc("2022-10-10 10:35:33.000000") == "2022-10-10T10:35:33Z"
    assert parse_windows_timestamp_utc("2022-10-10 10:35:49.417052") == "2022-10-10T10:35:49.417052Z"
    assert parse_windows_timestamp_utc("10/10/2022 10:35:33 AM") == "2022-10-10T10:35:33Z"
    assert parse_windows_timestamp_utc("30:32.4") is None
    assert parse_windows_timestamp_utc("0") is None

    # 2. Real LMD-2023 row: truncated UtcTime='30:32.4', complete SystemTime
    row_proc = adapt_lmd2023_row_to_windows_normalized({
        "SystemTime": "2022-10-10 10:35:33.000000",
        "UtcTime": "30:32.4",
        "EventID": "1",
        "EventRecordID": "5382",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Computer": "LAPTOP-ROPR18AK",
        "Image": r"C:\Windows\System32\cmd.exe",
        "ParentImage": r"C:\Windows\explorer.exe",
        "CommandLine": "cmd.exe /c whoami",
        "SourceIp": "0",
        "DestinationIp": "0",
        "DestinationPort": "0.0",
        "QueryName": "0",
        "Label": "0",
    })
    assert row_proc is not None
    assert row_proc["timestamp"] == "2022-10-10T10:35:33Z"
    assert row_proc["source_ip"] is None
    assert row_proc["evidence"]["destination_ip"] is None
    assert row_proc["evidence"]["destination_port"] is None
    assert row_proc["evidence"]["query_name"] is None
    assert row_proc["evidence"]["event_record_id"] == 5382

    # 3. Network (EventID 3) and DNS (EventID 22) mappings
    row_net = adapt_lmd2023_row_to_windows_normalized({
        "SystemTime": "2022-10-10 10:35:35.000000",
        "UtcTime": "30:34.0",
        "EventID": "3",
        "Computer": "LAPTOP-ROPR18AK",
        "Image": r"C:\Windows\System32\powershell.exe",
        "SourceIp": "192.168.1.5",
        "DestinationIp": "20.62.223.48",
        "DestinationPort": "443.0",
        "Label": "1",
    })
    row_dns = adapt_lmd2023_row_to_windows_normalized({
        "SystemTime": "2022-10-10 10:35:36.000000",
        "UtcTime": "30:35.0",
        "EventID": "22",
        "Computer": "LAPTOP-ROPR18AK",
        "Image": r"C:\Windows\System32\nslookup.exe",
        "QueryName": "win-dc-128.attackrange.local",
        "QueryResults": "::ffff:10.0.1.14;",
        "Label": "2",
    })
    feats = extract_public_windows_feature_rows([row_proc, row_net, row_dns])
    assert len(feats) == 3
    assert feats[0]["features"]["event_family_code"] == 3.0  # sysmon_proc
    assert feats[0]["features"]["has_process_metadata"] == 1.0
    assert feats[0]["features"]["has_network_metadata"] == 0.0
    assert feats[1]["features"]["event_family_code"] == 4.0  # sysmon_net
    assert feats[1]["features"]["has_network_metadata"] == 1.0
    assert feats[2]["features"]["event_family_code"] == 5.0  # sysmon_dns
    assert feats[2]["features"]["win_dns_max_entropy"] is not None

    # 4. CSV iteration with irrecoverable timestamp rejection counter
    csv_file = tmp_path / "lmd_mixed_ts.csv"
    csv_file.write_text(
        "SystemTime,UtcTime,EventID,Computer,Label\n"
        "2022-10-10 10:35:33.000000,30:32.4,1,PC-1,0\n"
        ",30:35.0,1,PC-1,1\n",
        encoding="utf-8",
    )
    stats = {}
    accepted = list(iter_lmd2023_csv_as_windows_normalized(csv_file, stats=stats))
    assert len(accepted) == 1
    assert stats["total_rows"] == 2
    assert stats["accepted_rows"] == 1
    assert stats["rejected_invalid_timestamp"] == 1


def test_w33b3_host_disjoint_split_on_skewed_multi_host_public_data(tmp_path):
    import json
    import sys
    sys.path.insert(0, "windows-telemetry")
    from detection.local_ml_engine import WindowsLocalMLEngine
    from scripts.run_w33b2_public_datasets import train_public_windows_xgboost

    # Mirror real LMD-2023 6-host structure: 2 mixed hosts + 4 skewed hosts
    events = []
    # Host A: mostly benign
    for i in range(40):
        events.append(adapt_lmd2023_row_to_windows_normalized({
            "EventID": "1", "Computer": "HOST-BENIGN", "SystemTime": f"2022-10-10 10:00:{i:02d}.000000", "Label": "0", "Image": "svchost.exe",
        }))
    # Host B & C: mostly malicious
    for h, eid in (("HOST-DC1", "3"), ("HOST-DC2", "10")):
        for i in range(20):
            events.append(adapt_lmd2023_row_to_windows_normalized({
                "EventID": eid, "Computer": h, "SystemTime": f"2022-10-10 10:01:{i:02d}.000000", "Label": "1", "Image": "mimikatz.exe",
            }))
    # Host D & E: mixed-class hosts
    for h in ("HOST-MIX1", "HOST-MIX2"):
        for i in range(25):
            lbl = "0" if i < 15 else "2"
            events.append(adapt_lmd2023_row_to_windows_normalized({
                "EventID": "1" if lbl == "0" else "10",
                "Computer": h,
                "SystemTime": f"2022-10-10 10:02:{i:02d}.000000",
                "Label": lbl,
                "Image": "explorer.exe" if lbl == "0" else "psexec.exe",
            }))

    feat_rows = extract_public_windows_feature_rows(events)
    jsonl_path = tmp_path / "lmd_multi_host.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(r) for r in feat_rows), encoding="utf-8")

    res = train_public_windows_xgboost(jsonl_path, tmp_path / "xgb_host_disjoint", n_estimators=5, max_depth=2)
    m = res["manifest"]
    assert m["split_protocol"] == "cross_host_experimental_host_disjoint"
    assert m["evaluation_scope"] == "cross_host_experimental_not_prospective_temporal"
    assert m["leakage_checks"]["host_disjoint"] is True
    assert set(m["split_hosts"]["train"]).isdisjoint(set(m["split_hosts"]["val"]))
    assert set(m["split_hosts"]["train"]).isdisjoint(set(m["split_hosts"]["test"]))
    assert set(m["split_hosts"]["val"]).isdisjoint(set(m["split_hosts"]["test"]))
    for part in ("train", "val", "test"):
        assert m["split_class_counts"][part]["0"] > 0
        assert m["split_class_counts"][part]["1"] > 0
    assert len(m["evaluation_report"]["per_host_test"]) == len(m["split_hosts"]["test"])

    eng = WindowsLocalMLEngine(xgb_manifest=res["manifest_path"])
    assert eng.xgb_status == "LOADED_SHADOW_ONLY"


def test_w33b4_external_sort_eliminates_late_exclusions_and_obeys_fpr(tmp_path):
    import numpy as np
    from scripts.run_w33b2_public_datasets import _select_fpr_constrained_threshold

    csv_file = tmp_path / "lmd_unsorted.csv"
    csv_file.write_text(
        "SystemTime,EventID,EventRecordID,Computer,Label\n"
        "2022-10-10 10:00:30.000000,1,3,HOST-A,0\n"
        "2022-10-10 10:00:10.000000,1,1,HOST-A,0\n"
        "2022-10-10 10:00:20.000000,1,2,HOST-A,1\n"
        "2022-10-10 10:00:05.000000,1,0,HOST-A,0\n",
        encoding="utf-8",
    )
    unsorted_stats = {}
    _ = list(iter_extract_public_windows_feature_rows(iter_lmd2023_csv_as_windows_normalized(csv_file), stats=unsorted_stats))
    assert unsorted_stats["can_predict_false"] == 3  # 3 out of 4 late!

    sorted_stats = {}
    rows_sorted = list(iter_extract_public_windows_feature_rows(
        iter_lmd2023_csv_sorted_by_host_time(csv_file, stats=sorted_stats, chunk_size=2, temp_dir=tmp_path),
        stats=sorted_stats,
    ))
    assert sorted_stats["external_sort_shards"] == 2
    assert sorted_stats["can_predict_true"] == 4
    assert sorted_stats["can_predict_false"] == 0
    assert [r["observed_at_utc"] for r in rows_sorted] == sorted(r["observed_at_utc"] for r in rows_sorted)

    y_val = np.array([0] * 100 + [1] * 20)
    p_val = np.array([0.1] * 94 + [0.6] * 6 + [0.7] * 15 + [0.05] * 5)
    sel = _select_fpr_constrained_threshold(y_val, p_val, target_max_fpr=0.05)
    assert sel["target_max_fpr_feasible"] is True
    assert sel["validation_metrics_at_threshold"]["fpr"] <= 0.05
