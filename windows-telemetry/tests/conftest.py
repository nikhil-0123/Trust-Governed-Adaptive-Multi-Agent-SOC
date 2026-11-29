import os
import pytest
from config.settings import config

@pytest.fixture(autouse=True)
def configure_test_mode(monkeypatch, tmp_path):
    """
    Enforces strict test execution mode across all tests in windows-telemetry.
    Prevents unit tests from probing or mutating genuine live host Windows Event Logs.
    """
    monkeypatch.delenv("TGAM_EXECUTION_MODE", raising=False)
    monkeypatch.setenv("EXECUTION_MODE", "TEST")
    monkeypatch.setattr(config, "execution_mode", "TEST")
    monkeypatch.setattr(config, "data_dir", str(tmp_path / "endpoint"))
    for field in ("_checkpoint_dir", "_detection_output_dir", "_outbox_db_path"):
        monkeypatch.setattr(config, field, None)
