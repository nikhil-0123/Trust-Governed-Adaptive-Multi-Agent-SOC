import pytest
from config.settings import config


@pytest.fixture(autouse=True)
def configure_test_mode(monkeypatch, tmp_path):
    """Isolates all Ubuntu tests into temporary directories under TEST execution mode."""
    for env_key in (
        "TGAM_EXECUTION_MODE",
        "DATA_DIR",
        "UBUNTU_CHECKPOINT_DIR",
        "DETECTION_OUTPUT_DIR",
        "OUTBOX_DB_PATH",
    ):
        monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setenv("EXECUTION_MODE", "TEST")
    monkeypatch.setattr(config, "execution_mode", "TEST")
    monkeypatch.setattr(config, "data_dir", str(tmp_path / "ubuntu_endpoint"))
    for field in ("_checkpoint_dir", "_detection_output_dir", "_outbox_db_path"):
        monkeypatch.setattr(config, field, None)
