import pytest
import unittest
from unittest.mock import patch
import os
import tempfile
from config.settings import Settings

class TestConfig(unittest.TestCase):
    def test_default_config(self):
        settings = Settings()
        self.assertTrue(settings.app_name)
        self.assertTrue(settings.version)
        self.assertTrue(settings.log_level)
        self.assertTrue(settings.data_dir)
        self.assertIsInstance(settings.data_dir, str)
        self.assertGreater(len(settings.data_dir), 0)
        self.assertEqual(settings.medium_confidence_threshold, 0.8)
        self.assertEqual(settings.windows_detection_max_state_keys, 10000)
        self.assertEqual(settings.windows_detection_cleanup_interval_seconds, 5.0)
        self.assertEqual(settings.windows_security_poll_interval, 5.0)
        self.assertEqual(settings.windows_system_poll_interval, 5.0)
        self.assertEqual(settings.windows_sysmon_poll_interval, 5.0)
        self.assertEqual(settings.windows_security_batch_size, 100)
        self.assertEqual(settings.windows_system_batch_size, 100)
        self.assertEqual(settings.windows_sysmon_batch_size, 100)
        self.assertEqual(settings.wevtutil_subprocess_timeout_seconds, 30.0)
        self.assertEqual(settings.channel_max_consecutive_failures, 5)
        self.assertEqual(settings.channel_retry_backoff_base_seconds, 2.0)
        self.assertEqual(settings.channel_retry_backoff_max_seconds, 60.0)

    @patch.dict(os.environ, {"EXECUTION_MODE": "PRODUCTION"})
    def test_settings_initialization_has_no_filesystem_side_effects(self):
        with tempfile.TemporaryDirectory() as base_tmp:
            dummy_target = os.path.join(base_tmp, "non_existent_telemetry_dir")
            os.environ["DATA_DIR"] = dummy_target
            try:
                settings = Settings()
                self.assertEqual(settings.data_dir, dummy_target)
                self.assertFalse(os.path.exists(dummy_target), "Settings.__init__ must not create directories")
            finally:
                os.environ.pop("DATA_DIR", None)

    def test_ensure_directories_with_temp_dir(self):
        with tempfile.TemporaryDirectory() as base_tmp:
            settings = Settings()
            settings.data_dir = os.path.join(base_tmp, "telemetry")
            settings.checkpoint_dir = os.path.join(settings.data_dir, "state")
            settings.detection_output_dir = os.path.join(settings.data_dir, "detections")
            settings.outbox_db_path = os.path.join(settings.data_dir, "outbox.db")

            self.assertFalse(os.path.exists(settings.data_dir))
            settings.ensure_directories()
            self.assertTrue(os.path.exists(settings.data_dir))
            self.assertTrue(os.path.exists(settings.checkpoint_dir))
            self.assertTrue(os.path.exists(settings.detection_output_dir))
            self.assertTrue(os.path.exists(os.path.dirname(os.path.abspath(settings.outbox_db_path))))

    def test_invalid_max_state_keys_env_var(self):
        os.environ["WINDOWS_DETECTION_MAX_STATE_KEYS"] = "1"
        try:
            with self.assertRaises(ValueError):
                Settings()
        finally:
            os.environ.pop("WINDOWS_DETECTION_MAX_STATE_KEYS", None)

    def test_invalid_cleanup_interval_env_var(self):
        os.environ["WINDOWS_DETECTION_CLEANUP_INTERVAL_SECONDS"] = "0"
        try:
            with self.assertRaises(ValueError):
                Settings()
        finally:
            os.environ.pop("WINDOWS_DETECTION_CLEANUP_INTERVAL_SECONDS", None)

    def test_invalid_channel_timeout_env_var(self):
        os.environ["WEVTUTIL_SUBPROCESS_TIMEOUT_SECONDS"] = "2.0"
        try:
            with self.assertRaises(ValueError):
                Settings()
        finally:
            os.environ.pop("WEVTUTIL_SUBPROCESS_TIMEOUT_SECONDS", None)

    def test_invalid_channel_max_failures_env_var(self):
        os.environ["CHANNEL_MAX_CONSECUTIVE_FAILURES"] = "0"
        try:
            with self.assertRaises(ValueError):
                Settings()
        finally:
            os.environ.pop("CHANNEL_MAX_CONSECUTIVE_FAILURES", None)

    def test_invalid_channel_backoff_max_less_than_base(self):
        os.environ["CHANNEL_RETRY_BACKOFF_BASE_SECONDS"] = "10.0"
        os.environ["CHANNEL_RETRY_BACKOFF_MAX_SECONDS"] = "5.0"
        try:
            with self.assertRaises(ValueError):
                Settings()
        finally:
            os.environ.pop("CHANNEL_RETRY_BACKOFF_BASE_SECONDS", None)
            os.environ.pop("CHANNEL_RETRY_BACKOFF_MAX_SECONDS", None)

    def test_invalid_batch_size_upper_and_lower_bounds(self):
        with patch.dict(os.environ, {"WINDOWS_SECURITY_BATCH_SIZE": "1001"}):
            with self.assertRaises(ValueError):
                Settings()
        with patch.dict(os.environ, {"WINDOWS_SECURITY_BATCH_SIZE": "0"}):
            with self.assertRaises(ValueError):
                Settings()

    def test_invalid_poll_interval_bounds(self):
        with patch.dict(os.environ, {"WINDOWS_SECURITY_POLL_INTERVAL_SECONDS": "0.05"}):
            with self.assertRaises(ValueError):
                Settings()
        with patch.dict(os.environ, {"WINDOWS_SECURITY_POLL_INTERVAL_SECONDS": "301.0"}):
            with self.assertRaises(ValueError):
                Settings()

if __name__ == "__main__":
    unittest.main()

def test_state_modes_and_collision_rejection(tmp_path, monkeypatch):
    from core.agent_identity import AgentIdentity
    from pathlib import Path

    base = tmp_path / "employee"
    monkeypatch.setenv("DATA_DIR", str(base))
    roots, identities = set(), set()
    for mode in ("PRODUCTION", "TEST", "EVALUATION", "SIMULATION", "DEMONSTRATION"):
        monkeypatch.setenv("EXECUTION_MODE", mode)
        settings = Settings()
        settings.ensure_directories()
        roots.add(settings.data_dir)
        identity = AgentIdentity(settings.data_dir).agent_id
        identities.add(identity)
        assert AgentIdentity(Settings().data_dir).agent_id == identity
        assert all(Path(settings.data_dir) in Path(path).parents for path in
                   (settings.checkpoint_dir, settings.outbox_db_path, settings.detection_output_dir))
    assert str(base) in roots and len(roots) == len(identities) == 5
    for key in ("OUTBOX_DB_PATH", "WINDOWS_CHECKPOINT_DIR", "DETECTION_OUTPUT_DIR"):
        with patch.dict(os.environ, {key: str(base / "shared")}):
            with pytest.raises(ValueError, match="escapes"):
                Settings()
    with patch.dict(os.environ, {"DATA_DIR": str(base.with_name("employee.tgam-mode-test"))}):
        with pytest.raises(ValueError, match="reserved"):
            Settings()
    with pytest.raises(ValueError, match="differs"):
        settings.require_mode("PRODUCTION")


def test_existing_unowned_demo_state_fails_closed(tmp_path, monkeypatch):
    from pathlib import Path
    monkeypatch.setenv("EXECUTION_MODE", "DEMONSTRATION")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "employee"))
    settings = Settings()
    root = Path(settings.data_dir)
    root.mkdir()
    identity = root / "agent_identity.json"
    identity.write_text("legacy")
    with pytest.raises(ValueError, match="unowned"):
        settings.ensure_directories()
    assert identity.read_text() == "legacy"

def test_mode_alias_and_derived_path_collisions_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "employee"))
    monkeypatch.setenv("EXECUTION_MODE", "DEMONSTRATION")
    with patch.dict(os.environ, {"TGAM_EXECUTION_MODE": "PRODUCTION"}):
        with pytest.raises(ValueError, match="Conflicting"):
            Settings()
    root = Settings().data_dir
    with patch.dict(os.environ, {"OUTBOX_DB_PATH": os.path.join(root, "state", "outbox.db")}):
        with pytest.raises(ValueError, match="overlap"):
            Settings()
    assert not os.path.exists(root)

def test_per_agent_event_and_transition_credential_without_soc_shared_secret(monkeypatch):
    from transport.client import TransitionTransportClient
    import logging
    monkeypatch.delenv("SOC_API_TOKEN", raising=False)
    monkeypatch.setenv("SOC_ENDPOINT_API_TOKEN", "fixture-agent-only")
    monkeypatch.setenv("SOC_AGENT_API_TOKEN", "fixture-agent-only")
    settings = Settings()
    assert settings.soc_api_token == "fixture-agent-only"
    client = TransitionTransportClient(settings.soc_transition_api_url, settings.soc_agent_api_token,
                                       logging.getLogger("pc2"), agent_id="fixture")
    assert client.token == settings.soc_api_token
