import os
from pathlib import Path

def _load_env_file():
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"),
        os.path.join(os.getcwd(), ".env")
    ]
    for env_path in candidates:
        if os.path.isfile(env_path):
            try:
                with open(env_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip("'\"")
                        if k not in os.environ:
                            os.environ[k] = v
                break
            except Exception:
                pass

_load_env_file()

VALID_EXECUTION_MODES = {"PRODUCTION", "SIMULATION", "TEST", "EVALUATION", "DEMONSTRATION"}

class Settings:
    def __init__(self):
        self.app_name = os.getenv("APP_NAME", "TGAM-SOC Ubuntu Telemetry")
        self.version = os.getenv("APP_VERSION", "0.1.0")
        self.environment = os.getenv("ENVIRONMENT", "development")
        raw_mode = os.getenv("EXECUTION_MODE", os.getenv("TGAM_EXECUTION_MODE", "PRODUCTION"))
        self.execution_mode = raw_mode.strip().upper()
        if self.execution_mode not in VALID_EXECUTION_MODES:
            raise ValueError(f"Invalid execution mode '{self.execution_mode}'. Allowed modes: {sorted(VALID_EXECUTION_MODES)}")
        alias = os.getenv("TGAM_EXECUTION_MODE")
        if alias and alias.strip().upper() != self.execution_mode:
            raise ValueError("Conflicting EXECUTION_MODE and TGAM_EXECUTION_MODE")
        self.log_level = os.getenv("LOG_LEVEL", "INFO")

        # Collector Configuration
        self.auth_log_path = os.getenv("AUTH_LOG_PATH", "/var/log/auth.log")
        self.auth_channel_name = os.getenv("UBUNTU_AUTH_CHANNEL_NAME", "auth.log")
        self.ubuntu_event_batch_size = int(os.getenv("UBUNTU_EVENT_BATCH_SIZE", "100"))
        self.ubuntu_event_poll_interval = int(os.getenv("UBUNTU_EVENT_POLL_INTERVAL_SECONDS", "5"))
        self.enable_process_collection = os.getenv("ENABLE_PROCESS_COLLECTION", "true").lower() == "true"
        self.enable_network_collection = os.getenv("ENABLE_NETWORK_COLLECTION", "true").lower() == "true"
        self.proc_dir = os.getenv("UBUNTU_PROC_DIR", "/proc")
        raw_net_tcp_paths = os.getenv("UBUNTU_NET_TCP_PATHS", "")
        self.net_tcp_paths = [p.strip() for p in raw_net_tcp_paths.split(",") if p.strip()] or None

        # State and Data directories (isolated per execution mode without touching filesystem at init)
        default_base = Path.home() / ".tgam_soc" / "ubuntu_telemetry"
        raw_data_dir = os.environ.get("DATA_DIR")
        base = Path(raw_data_dir if raw_data_dir else str(default_base)).expanduser().resolve()
        if raw_data_dir is not None and not raw_data_dir.strip():
            raise ValueError("DATA_DIR requires a named state directory")
        other_modes = sorted(VALID_EXECUTION_MODES - {"PRODUCTION"})
        default_roots = {default_base.with_name("ubuntu_telemetry_" + mode.lower()).resolve() for mode in other_modes}
        if any(part in default_roots or ".tgam-mode-" in part.name.lower() for part in (base, *base.parents)):
            raise ValueError("DATA_DIR overlaps a reserved execution-mode directory")
        root = base
        if self.execution_mode != "PRODUCTION":
            suffix = "_" if base == default_base.resolve() else ".tgam-mode-"
            root = base.with_name(base.name + suffix + self.execution_mode.lower())
        self.data_dir = str(root)
        self._configured_root = root

        self._checkpoint_dir = os.getenv("UBUNTU_CHECKPOINT_DIR")
        self._detection_output_dir = os.getenv("DETECTION_OUTPUT_DIR")
        self._outbox_db_path = os.getenv("OUTBOX_DB_PATH")
        self.ubuntu_normalized_export_enabled = (
            os.getenv("UBUNTU_NORMALIZED_EXPORT_ENABLED", "false").strip().lower() == "true"
        )
        self._normalized_export_dir = os.getenv("UBUNTU_NORMALIZED_EXPORT_DIR")
        self.normalized_export_max_bytes = max(
            4096, int(os.getenv("UBUNTU_NORMALIZED_EXPORT_MAX_BYTES", str(5 * 1024 * 1024)))
        )
        self.normalized_export_max_files = max(
            1, min(int(os.getenv("UBUNTU_NORMALIZED_EXPORT_MAX_FILES", "5")), 50)
        )
        self.normalized_export_max_total_bytes = max(
            self.normalized_export_max_bytes,
            int(os.getenv("UBUNTU_NORMALIZED_EXPORT_MAX_TOTAL_BYTES", str(20 * 1024 * 1024))),
        )

        # Validate explicit overrides stay inside execution-mode directory without overlaps
        children = [
            Path(p).resolve()
            for p in (self.checkpoint_dir, self.detection_output_dir, self.outbox_db_path, self.normalized_export_dir)
        ]
        reserved = [root / name for name in ("agent_identity.json", "logs")]
        for path in [*children, *reserved]:
            if root not in path.parents:
                raise ValueError("Effective state path escapes the execution-mode directory")
            if any(mr in (path, *path.parents) and mr != root for mr in default_roots):
                raise ValueError("Effective state path overlaps a reserved execution mode")
        all_paths = [*children, *reserved]
        for idx, path in enumerate(all_paths):
            if any(path == other or path in other.parents or other in path.parents for other in all_paths[:idx]):
                raise ValueError("Effective state paths overlap")

        # Central SOC Transport
        self.soc_api_url = os.getenv("SOC_API_URL", "http://127.0.0.1:8000/api/v1/detection-events")
        self.soc_transition_api_url = os.getenv("SOC_TRANSITION_API_URL", "http://127.0.0.1:8000/api/v1/events/transition")
        self.soc_ml_observations_api_url = os.getenv(
            "SOC_ML_OBSERVATIONS_API_URL", "http://127.0.0.1:8000/api/v1/ml/observations"
        )
        self.ubuntu_ml_transport_enabled = (
            os.getenv("UBUNTU_ML_TRANSPORT_ENABLED", "false").strip().lower() == "true"
        )
        self.experimental_ml_demo_enabled = (
            os.getenv("UBUNTU_EXPERIMENTAL_ML_DEMO_ENABLED", "false").strip().lower() == "true"
            and self.execution_mode in {"DEMONSTRATION", "SIMULATION", "TEST"}
        )
        self.ubuntu_ml_outbox_max_pending = max(
            1, int(os.getenv("UBUNTU_ML_OUTBOX_MAX_PENDING", "5000"))
        )
        self._ml_outbox_db_path = os.getenv("UBUNTU_ML_OUTBOX_DB_PATH")
        self.soc_api_token = (
            os.getenv("SOC_ENDPOINT_API_TOKEN", "").strip()
            or os.getenv("SOC_API_TOKEN", "dev-token-123")
        )
        self.soc_agent_api_token = os.getenv("SOC_AGENT_API_TOKEN", "").strip()
        self.outbox_max_pending_records = int(os.getenv("OUTBOX_MAX_PENDING_RECORDS", "10000"))
        self.medium_confidence_threshold = float(os.getenv("MEDIUM_CONFIDENCE_THRESHOLD", "0.8"))
        self.ubuntu_detection_max_state_keys = int(os.getenv("UBUNTU_DETECTION_MAX_STATE_KEYS", "10000"))
        self.ubuntu_detection_max_events_per_group = int(os.getenv("UBUNTU_DETECTION_MAX_EVENTS_PER_GROUP", "256"))
        self.ubuntu_detection_max_total_events = int(os.getenv("UBUNTU_DETECTION_MAX_TOTAL_EVENTS", "50000"))
        self.ubuntu_detection_max_seen_event_ids = int(os.getenv("UBUNTU_DETECTION_MAX_SEEN_EVENT_IDS", "10000"))
        self.ubuntu_detection_max_alerted_keys = int(os.getenv("UBUNTU_DETECTION_MAX_ALERTED_KEYS", "10000"))
        self.ubuntu_detection_cleanup_interval_seconds = float(os.getenv("UBUNTU_DETECTION_CLEANUP_INTERVAL_SECONDS", "5.0"))
        self.ubuntu_detection_max_future_skew_seconds = float(os.getenv("UBUNTU_DETECTION_MAX_FUTURE_SKEW_SECONDS", "300.0"))

    @property
    def checkpoint_dir(self) -> str:
        return self._checkpoint_dir or os.path.join(self.data_dir, "state")

    @checkpoint_dir.setter
    def checkpoint_dir(self, value: str):
        self._checkpoint_dir = value

    @property
    def detection_output_dir(self) -> str:
        return self._detection_output_dir or os.path.join(self.data_dir, "detections")

    @detection_output_dir.setter
    def detection_output_dir(self, value: str):
        self._detection_output_dir = value

    @property
    def outbox_db_path(self) -> str:
        return self._outbox_db_path or os.path.join(self.data_dir, "outbox.db")

    @outbox_db_path.setter
    def outbox_db_path(self, value: str):
        self._outbox_db_path = value

    @property
    def ml_outbox_db_path(self) -> str:
        return self._ml_outbox_db_path or os.path.join(self.data_dir, "ml_outbox.db")

    @ml_outbox_db_path.setter
    def ml_outbox_db_path(self, value: str):
        self._ml_outbox_db_path = value

    @property
    def normalized_export_dir(self) -> str:
        return self._normalized_export_dir or os.path.join(self.data_dir, "research_normalized")

    @normalized_export_dir.setter
    def normalized_export_dir(self, value: str):
        self._normalized_export_dir = value

    def require_mode(self, requested: str | None = None) -> str:
        if requested is not None and requested.strip().upper() != self.execution_mode:
            raise ValueError("Requested execution mode differs from configured state")
        return self.execution_mode

    def claim_state_directory(self) -> None:
        root = Path(self.data_dir)
        marker = root / (".tgam-owner-" + self.execution_mode.lower())
        for parent in (root, *root.parents):
            for owner in parent.glob(".tgam-owner-*"):
                if owner != marker:
                    raise ValueError("State directory overlaps an existing mode owner")
        root.mkdir(parents=True, exist_ok=True)
        if not marker.is_dir():
            if self.execution_mode != "PRODUCTION" and root == self._configured_root and any(root.iterdir()):
                raise ValueError("Refusing unowned nonempty non-production state")
            marker.mkdir(exist_ok=True)

    def ensure_directories(self):
        """Provisions required application directories cleanly."""
        self.claim_state_directory()
        os.makedirs(self.checkpoint_dir, exist_ok=True)
        os.makedirs(self.detection_output_dir, exist_ok=True)
        outbox_dir = os.path.dirname(os.path.abspath(self.outbox_db_path))
        if outbox_dir:
            os.makedirs(outbox_dir, exist_ok=True)

config = Settings()
