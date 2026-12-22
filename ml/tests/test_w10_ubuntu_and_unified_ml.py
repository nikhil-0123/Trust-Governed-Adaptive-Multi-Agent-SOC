import math
import unittest

from ml.native_ml.features import (
    DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION,
    DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
    UBUNTU_NATIVE_AVAILABILITY_COLUMNS,
    UBUNTU_NATIVE_FEATURE_COLUMNS,
    UBUNTU_NATIVE_MODEL_INPUT_COLUMNS,
    UBUNTU_NATIVE_SCHEMA_VERSION,
    UbuntuNativeFeatureExtractor,
    build_ubuntu_native_extractor_revision,
    compute_ubuntu_observation_id,
    get_extractor_revision,
    get_schema_spec,
    validate_ubuntu_native_feature_types_and_invariants,
)


class TestW10UbuntuAndUnifiedML(unittest.TestCase):
    def test_separate_windows_and_ubuntu_schema_specs_and_revisions(self):
        win_schema, win_cols = get_schema_spec("windows")
        ubu_schema, ubu_cols = get_schema_spec("ubuntu")
        self.assertNotEqual(win_schema, ubu_schema)
        self.assertEqual(ubu_schema, UBUNTU_NATIVE_SCHEMA_VERSION)
        self.assertEqual(ubu_cols, UBUNTU_NATIVE_MODEL_INPUT_COLUMNS)
        self.assertEqual(len(ubu_cols), 53)
        self.assertNotEqual(win_cols, ubu_cols)

        win_rev = get_extractor_revision("windows")
        ubu_rev = get_extractor_revision("ubuntu")
        self.assertEqual(win_rev, DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION)
        self.assertEqual(ubu_rev, DEFAULT_UBUNTU_NATIVE_EXTRACTOR_REVISION)
        self.assertNotEqual(win_rev, ubu_rev)
        self.assertEqual(len(ubu_rev), 64)
        self.assertNotEqual(
            ubu_rev,
            build_ubuntu_native_extractor_revision(retention_seconds=1800.0),
        )

    def test_ubuntu_observation_id_separates_routine_and_detection(self):
        id_routine = compute_ubuntu_observation_id(
            agent_id="ubu-1",
            channel="auth.log",
            source_event_id="src-1",
            observation_role="routine_source",
        )
        id_routine_dup = compute_ubuntu_observation_id(
            agent_id="ubu-1",
            channel="auth.log",
            source_event_id="src-1",
            observation_role="routine_source",
        )
        id_det = compute_ubuntu_observation_id(
            agent_id="ubu-1",
            channel="auth.log",
            source_event_id="src-1",
            detection_event_id="det-1",
            observation_role="derived_detection",
        )
        self.assertEqual(id_routine, id_routine_dup)
        self.assertNotEqual(id_routine, id_det)

    def test_ubuntu_process_visibility_distinguishes_unavailable_and_resolved(self):
        extractor = UbuntuNativeFeatureExtractor()
        for idx, vis in enumerate(
            (None, "unavailable", "unavailable_permission_denied", "unmatched", "ambiguous_shared_inode")
        ):
            vec = extractor.process_event({
                "agent_id": "ubu-1",
                "hostname": "vm1",
                "event_id": f"sock-unavail-{idx}",
                "timestamp": f"2026-12-21T10:00:0{idx}Z",
                "event_type": "linux_network_socket",
                "evidence": {
                    "source": "net_proc",
                    "state": "LISTEN",
                    "local_port": 9001,
                    "process_visibility": vis,
                },
            })
            self.assertEqual(vec.feature_values["has_proc_visibility"], 0.0)
            self.assertFalse(vec.source_visibility["has_proc_visibility"])

        vec_res = extractor.process_event({
            "agent_id": "ubu-1",
            "hostname": "vm1",
            "event_id": "sock-resolved",
            "timestamp": "2026-12-21T10:00:10Z",
            "event_type": "linux_network_socket",
            "evidence": {
                "source": "net_proc",
                "state": "LISTEN",
                "local_port": 9001,
                "process_visibility": "resolved",
            },
        })
        self.assertEqual(vec_res.feature_values["has_proc_visibility"], 1.0)
        self.assertTrue(vec_res.source_visibility["has_proc_visibility"])

    def test_ubuntu_missingness_parity_validator(self):
        extractor = UbuntuNativeFeatureExtractor()
        vec = extractor.process_event({
            "agent_id": "ubu-1",
            "hostname": "vm1",
            "event_id": "ssh-cold-1",
            "timestamp": "2026-12-21T10:00:00Z",
            "event_type": "linux_auth_event",
            "username": "alice",
            "source_ip": "198.51.100.5",
            "evidence": {
                "source": "auth.log",
                "process": "sshd",
                "auth_status": "failed",
                "event_subtype": "ssh_login_failure",
                "port": 51234,
            },
        })
        ok, err = validate_ubuntu_native_feature_types_and_invariants(
            vec.feature_values, vec.availability_flags
        )
        self.assertTrue(ok, err)

        # Fabricated zero on unavailable feature must fail
        bad_vals = dict(vec.feature_values)
        bad_vals["ubu_ssh_fail_1m"] = 0.0
        ok_bad, err_bad = validate_ubuntu_native_feature_types_and_invariants(
            bad_vals, vec.availability_flags
        )
        self.assertFalse(ok_bad)
        self.assertIn("UNAVAILABLE_FEATURE_NON_NULL", err_bad)

        # Non-finite value on available feature must fail
        bad_avail = {col: 1 for col in UBUNTU_NATIVE_AVAILABILITY_COLUMNS}
        bad_vals2 = {col: 0.0 for col in UBUNTU_NATIVE_FEATURE_COLUMNS}
        bad_vals2["ubu_ssh_fail_1m"] = math.nan
        ok_nan, err_nan = validate_ubuntu_native_feature_types_and_invariants(bad_vals2, bad_avail)
        self.assertFalse(ok_nan)
        self.assertIn("INVALID_AVAILABLE_FEATURE_VALUE", err_nan)


if __name__ == "__main__":
    unittest.main()
