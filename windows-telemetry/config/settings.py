import os
from pathlib import Path
import math
import re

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

class Settings:
    def __init__(self):
        self.app_name = os.getenv("APP_NAME", "TGAM-SOC Windows Telemetry")
        self.version = os.getenv("APP_VERSION", "0.1.0")
        self.environment = os.getenv("ENVIRONMENT", "development")
        raw_mode = os.getenv("EXECUTION_MODE", os.getenv("TGAM_EXECUTION_MODE", "PRODUCTION"))
        self.execution_mode = raw_mode.strip().upper()
        valid_modes = {"PRODUCTION", "SIMULATION", "TEST", "EVALUATION", "DEMONSTRATION"}
        if self.execution_mode not in valid_modes:
            raise ValueError(f"Invalid execution mode '{self.execution_mode}'. Allowed modes: {sorted(valid_modes)}")
        alias = os.getenv("TGAM_EXECUTION_MODE")
        if alias and alias.strip().upper() != self.execution_mode:
            raise ValueError("Conflicting EXECUTION_MODE and TGAM_EXECUTION_MODE")
        self.log_level = os.getenv("LOG_LEVEL", "INFO")
        self.experimental_ml_demo_enabled = (
            os.getenv("WINDOWS_EXPERIMENTAL_ML_DEMO_ENABLED", "false").strip().lower() == "true"
            and self.execution_mode in {"DEMONSTRATION", "SIMULATION", "TEST"}
        )

        # Step 2: Collector Configuration
        self.windows_security_log_name = os.getenv("WINDOWS_SECURITY_LOG_NAME", "Security")
        self.windows_system_log_name = os.getenv("WINDOWS_SYSTEM_LOG_NAME", "System")
        self.windows_sysmon_log_name = os.getenv("WINDOWS_SYSMON_LOG_NAME", "Microsoft-Windows-Sysmon/Operational")
        self.enable_system_collection = os.getenv("ENABLE_SYSTEM_COLLECTION", "true").lower() == "true"
        self.enable_sysmon_collection = os.getenv("ENABLE_SYSMON_COLLECTION", "true").lower() == "true"
        val_batch = int(os.getenv("WINDOWS_EVENT_BATCH_SIZE", "100"))
        if val_batch < 1 or val_batch > 1000:
            raise ValueError(f"WINDOWS_EVENT_BATCH_SIZE must be an integer between 1 and 1000, got {val_batch}")
        self.windows_event_batch_size = val_batch
        self.windows_event_poll_interval = int(os.getenv("WINDOWS_EVENT_POLL_INTERVAL_SECONDS", "5"))
        self.windows_initial_lookback_minutes = int(os.getenv("WINDOWS_INITIAL_LOOKBACK_MINUTES", "10"))

        # Step 2a: Per-Channel Scheduling & Resilience Configuration (Phase 2.2)
        val_sec_poll = float(os.getenv("WINDOWS_SECURITY_POLL_INTERVAL_SECONDS", str(self.windows_event_poll_interval)))
        if not math.isfinite(val_sec_poll) or val_sec_poll < 0.1 or val_sec_poll > 300.0:
            raise ValueError(f"WINDOWS_SECURITY_POLL_INTERVAL_SECONDS must be finite and between 0.1 and 300.0, got {val_sec_poll}")
        self.windows_security_poll_interval = val_sec_poll

        val_sys_poll = float(os.getenv("WINDOWS_SYSTEM_POLL_INTERVAL_SECONDS", str(self.windows_event_poll_interval)))
        if not math.isfinite(val_sys_poll) or val_sys_poll < 0.1 or val_sys_poll > 300.0:
            raise ValueError(f"WINDOWS_SYSTEM_POLL_INTERVAL_SECONDS must be finite and between 0.1 and 300.0, got {val_sys_poll}")
        self.windows_system_poll_interval = val_sys_poll

        val_sysmon_poll = float(os.getenv("WINDOWS_SYSMON_POLL_INTERVAL_SECONDS", str(self.windows_event_poll_interval)))
        if not math.isfinite(val_sysmon_poll) or val_sysmon_poll < 0.1 or val_sysmon_poll > 300.0:
            raise ValueError(f"WINDOWS_SYSMON_POLL_INTERVAL_SECONDS must be finite and between 0.1 and 300.0, got {val_sysmon_poll}")
        self.windows_sysmon_poll_interval = val_sysmon_poll

        val_sec_batch = int(os.getenv("WINDOWS_SECURITY_BATCH_SIZE", str(self.windows_event_batch_size)))
        if val_sec_batch < 1 or val_sec_batch > 1000:
            raise ValueError(f"WINDOWS_SECURITY_BATCH_SIZE must be an integer between 1 and 1000, got {val_sec_batch}")
        self.windows_security_batch_size = val_sec_batch

        val_sys_batch = int(os.getenv("WINDOWS_SYSTEM_BATCH_SIZE", str(self.windows_event_batch_size)))
        if val_sys_batch < 1 or val_sys_batch > 1000:
            raise ValueError(f"WINDOWS_SYSTEM_BATCH_SIZE must be an integer between 1 and 1000, got {val_sys_batch}")
        self.windows_system_batch_size = val_sys_batch

        val_sysmon_batch = int(os.getenv("WINDOWS_SYSMON_BATCH_SIZE", str(self.windows_event_batch_size)))
        if val_sysmon_batch < 1 or val_sysmon_batch > 1000:
            raise ValueError(f"WINDOWS_SYSMON_BATCH_SIZE must be an integer between 1 and 1000, got {val_sysmon_batch}")
        self.windows_sysmon_batch_size = val_sysmon_batch

        val_timeout = float(os.getenv("WEVTUTIL_SUBPROCESS_TIMEOUT_SECONDS", "30.0"))
        if not math.isfinite(val_timeout) or val_timeout < 5.0 or val_timeout > 120.0:
            raise ValueError(f"WEVTUTIL_SUBPROCESS_TIMEOUT_SECONDS must be finite and between 5.0 and 120.0, got {val_timeout}")
        self.wevtutil_subprocess_timeout_seconds = val_timeout

        val_max_failures = int(os.getenv("CHANNEL_MAX_CONSECUTIVE_FAILURES", "5"))
        if val_max_failures < 1 or val_max_failures > 50:
            raise ValueError(f"CHANNEL_MAX_CONSECUTIVE_FAILURES must be an integer between 1 and 50, got {val_max_failures}")
        self.channel_max_consecutive_failures = val_max_failures

        val_backoff_base = float(os.getenv("CHANNEL_RETRY_BACKOFF_BASE_SECONDS", "2.0"))
        if not math.isfinite(val_backoff_base) or val_backoff_base < 0.5 or val_backoff_base > 60.0:
            raise ValueError(f"CHANNEL_RETRY_BACKOFF_BASE_SECONDS must be finite and between 0.5 and 60.0, got {val_backoff_base}")
        self.channel_retry_backoff_base_seconds = val_backoff_base

        val_backoff_max = float(os.getenv("CHANNEL_RETRY_BACKOFF_MAX_SECONDS", "60.0"))
        if not math.isfinite(val_backoff_max) or val_backoff_max < 1.0 or val_backoff_max > 300.0 or val_backoff_max < val_backoff_base:
            raise ValueError(f"CHANNEL_RETRY_BACKOFF_MAX_SECONDS must be finite, between 1.0 and 300.0, and >= base ({val_backoff_base}), got {val_backoff_max}")
        self.channel_retry_backoff_max_seconds = val_backoff_max

        default_base = Path.home() / ".tgam_soc" / "telemetry"
        base = Path(os.environ.get("DATA_DIR", str(default_base))).expanduser().resolve()
        if not base.name or not os.environ.get("DATA_DIR", "default").strip():
            raise ValueError("DATA_DIR requires a named state directory")
        other_modes = sorted(valid_modes - {"PRODUCTION"})
        default_roots = {default_base.with_name("telemetry_" + mode.lower()).resolve()
                         for mode in other_modes}
        ancestry = (base, *base.parents)
        if any(part in default_roots or ".tgam-mode-" in part.name.lower() for part in ancestry):
            raise ValueError("DATA_DIR overlaps a reserved execution-mode directory")
        root = base
        if self.execution_mode != "PRODUCTION":
            suffix = "_" if base == default_base.resolve() else ".tgam-mode-"
            root = base.with_name(base.name + suffix + self.execution_mode.lower())
        if root.resolve() != root:
            raise ValueError("Execution-mode directory redirects to another location")
        self.data_dir = str(root)
        self._checkpoint_dir = os.getenv("WINDOWS_CHECKPOINT_DIR")
        self._detection_output_dir = os.getenv("DETECTION_OUTPUT_DIR")
        self._outbox_db_path = os.getenv("OUTBOX_DB_PATH")
        self._ml_outbox_db_path = os.getenv("WINDOWS_ML_OUTBOX_DB_PATH")
        self.windows_normalized_export_enabled = (
            os.getenv("WINDOWS_NORMALIZED_EXPORT_ENABLED", "false").strip().lower() == "true"
        )
        self._normalized_export_dir = os.getenv("WINDOWS_NORMALIZED_EXPORT_DIR")
        self.normalized_export_max_bytes = max(
            4096, int(os.getenv("WINDOWS_NORMALIZED_EXPORT_MAX_BYTES", str(5 * 1024 * 1024)))
        )
        self.normalized_export_max_files = max(
            1, min(int(os.getenv("WINDOWS_NORMALIZED_EXPORT_MAX_FILES", "5")), 50)
        )
        self.normalized_export_max_total_bytes = max(
            self.normalized_export_max_bytes,
            int(os.getenv("WINDOWS_NORMALIZED_EXPORT_MAX_TOTAL_BYTES", str(20 * 1024 * 1024))),
        )
        # Validate environment overrides before the logger or identity store opens a file.
        children = [Path(path).resolve() for path in (self.checkpoint_dir,
                    self.detection_output_dir, self.outbox_db_path,
                    self.ml_outbox_db_path, self.normalized_export_dir)]
        reserved = [root / name for name in ("agent_identity.json", "transitions", "journals",
                    "simulated_events", "logs")]
        for path in [*children, *reserved]:
            if root not in path.resolve().parents:
                raise ValueError("Effective state path escapes the execution-mode directory")
            if any(mode_root in (path, *path.parents) and mode_root != root
                   for mode_root in default_roots):
                raise ValueError("Effective state path overlaps a reserved execution mode")
            if any(".tgam-mode-" in part.lower() or part.lower().startswith(".tgam-owner-")
                   for part in path.relative_to(root).parts):
                raise ValueError("State path uses a reserved mode namespace")
        for file in (root / "agent_identity.json", Path(self.outbox_db_path), Path(self.ml_outbox_db_path)):
            if file.exists() and file.stat().st_nlink > 1:
                raise ValueError("State file is shared through a hard link")
        paths = [*children, *reserved]
        for i, path in enumerate(paths):
            if any(path == other or path in other.parents or other in path.parents
                   for other in paths[:i]):
                raise ValueError("Effective state paths overlap")
        self._configured_root = root

        # Step 4: Detection Engine Configuration (Phase 1 & Phase 2)
        raw_det_ver = os.getenv("WINDOWS_DETECTOR_VERSION")
        if raw_det_ver is not None:
            stripped = raw_det_ver.strip()
            if not stripped:
                self.detector_version = "1.1.0"
            elif not re.match(r"^\d+\.\d+\.\d+$", stripped):
                raise ValueError(f"WINDOWS_DETECTOR_VERSION must be valid SemVer 'X.Y.Z', got '{raw_det_ver}'")
            else:
                self.detector_version = stripped
        else:
            self.detector_version = "1.1.0"
        val_max_keys = int(os.getenv("WINDOWS_DETECTION_MAX_STATE_KEYS", "10000"))
        if val_max_keys < 2:
            raise ValueError(f"WINDOWS_DETECTION_MAX_STATE_KEYS must be an integer >= 2, got {val_max_keys}")
        self.windows_detection_max_state_keys = val_max_keys

        val_cleanup_sec = float(os.getenv("WINDOWS_DETECTION_CLEANUP_INTERVAL_SECONDS", "5.0"))
        if not math.isfinite(val_cleanup_sec) or val_cleanup_sec <= 0:
            raise ValueError(f"WINDOWS_DETECTION_CLEANUP_INTERVAL_SECONDS must be finite and > 0, got {val_cleanup_sec}")
        self.windows_detection_cleanup_interval_seconds = val_cleanup_sec

        # Step 4b: Native Windows ML / XGBoost Configuration (Shadow by default)
        raw_ml_mode = os.getenv("WINDOWS_ML_MODE", "shadow").strip().lower()
        if raw_ml_mode not in ("disabled", "shadow", "hybrid"):
            raise ValueError(
                f"WINDOWS_ML_MODE must be 'disabled', 'shadow', or 'hybrid', got '{raw_ml_mode}'"
            )
        self.windows_ml_mode = raw_ml_mode
        self.windows_xgboost_model_path = os.getenv("WINDOWS_XGBOOST_MODEL_PATH", "").strip() or None
        self.windows_xgboost_manifest_path = os.getenv("WINDOWS_XGBOOST_MANIFEST_PATH", "").strip() or None
        self.windows_business_hours_tz = os.getenv("WINDOWS_BUSINESS_HOURS_TZ", "Asia/Kolkata").strip() or "Asia/Kolkata"

        raw_workdays = os.getenv("WINDOWS_BUSINESS_HOURS_WORKDAYS", "0,1,2,3,4").strip()
        workday_parts = [p.strip() for p in raw_workdays.split(",") if p.strip()]
        workdays_tuple = tuple(int(p) for p in workday_parts)
        if not workdays_tuple or any(d not in range(7) for d in workdays_tuple):
            raise ValueError(f"WINDOWS_BUSINESS_HOURS_WORKDAYS must contain comma-separated ints in 0..6, got '{raw_workdays}'")
        self.windows_business_hours_workdays = workdays_tuple

        bh_start = int(os.getenv("WINDOWS_BUSINESS_HOURS_START", "8"))
        bh_end = int(os.getenv("WINDOWS_BUSINESS_HOURS_END", "18"))
        if not (0 <= bh_start < bh_end <= 24):
            raise ValueError(f"Invalid WINDOWS_BUSINESS_HOURS_START/END: {bh_start}..{bh_end}")
        self.windows_business_hours_start = bh_start
        self.windows_business_hours_end = bh_end

        # Step 6: Central SOC Transport
        self.soc_api_url = os.getenv("SOC_API_URL", "http://127.0.0.1:8000/api/v1/detection-events")
        self.soc_transition_api_url = os.getenv("SOC_TRANSITION_API_URL", "http://127.0.0.1:8000/api/v1/events/transition")
        # The endpoint-specific bearer authenticates ordinary events and heartbeats on PC2.
        # Keep SOC_API_TOKEN available to older installations and the shared-token rejection guard.
        self.soc_api_token = (os.getenv("SOC_ENDPOINT_API_TOKEN", "").strip()
                              or os.getenv("SOC_API_TOKEN", "dev-token-123"))
        self.soc_agent_api_token = os.getenv("SOC_AGENT_API_TOKEN", "").strip()
        self.medium_confidence_threshold = float(os.getenv("MEDIUM_CONFIDENCE_THRESHOLD", "0.8"))

        # Step 7: Outbox Storage & WAL Configuration (WP-2-D)
        val_sync = os.getenv("OUTBOX_SYNCHRONOUS_MODE", "NORMAL").strip().upper()
        if val_sync not in ("NORMAL", "FULL"):
            raise ValueError(f"OUTBOX_SYNCHRONOUS_MODE must be 'NORMAL' or 'FULL', got '{val_sync}'")
        self.outbox_synchronous_mode = val_sync

        val_busy_timeout = int(os.getenv("OUTBOX_BUSY_TIMEOUT_MS", "5000"))
        if val_busy_timeout < 1000:
            raise ValueError(f"OUTBOX_BUSY_TIMEOUT_MS must be an integer >= 1000, got {val_busy_timeout}")
        self.outbox_busy_timeout_ms = val_busy_timeout

        val_autocheckpoint = int(os.getenv("OUTBOX_WAL_AUTOCHECKPOINT", "1000"))
        if val_autocheckpoint < 10:
            raise ValueError(f"OUTBOX_WAL_AUTOCHECKPOINT must be an integer >= 10, got {val_autocheckpoint}")
        self.outbox_wal_autocheckpoint = val_autocheckpoint

        # Step 8: Outbox Retention & Compaction (Phase 1)
        val_retention = int(os.getenv("OUTBOX_RETENTION_HOURS", "72"))
        if val_retention < 1:
            raise ValueError(f"OUTBOX_RETENTION_HOURS must be an integer >= 1, got {val_retention}")
        self.outbox_retention_hours = val_retention

        val_purge_interval = float(os.getenv("OUTBOX_PURGE_INTERVAL_SECONDS", "3600.0"))
        if not math.isfinite(val_purge_interval) or val_purge_interval < 1.0:
            raise ValueError(f"OUTBOX_PURGE_INTERVAL_SECONDS must be finite and >= 1.0, got {val_purge_interval}")
        self.outbox_purge_interval_seconds = val_purge_interval

        val_freelist_thresh = int(os.getenv("OUTBOX_VACUUM_FREELIST_THRESHOLD", "50"))
        if val_freelist_thresh < 1:
            raise ValueError(f"OUTBOX_VACUUM_FREELIST_THRESHOLD must be an integer >= 1, got {val_freelist_thresh}")
        self.outbox_vacuum_freelist_threshold = val_freelist_thresh

        val_vacuum_interval = float(os.getenv("OUTBOX_VACUUM_MIN_INTERVAL_SECONDS", "86400.0"))
        if not math.isfinite(val_vacuum_interval) or val_vacuum_interval < 60.0:
            raise ValueError(f"OUTBOX_VACUUM_MIN_INTERVAL_SECONDS must be finite and >= 60.0, got {val_vacuum_interval}")
        self.outbox_vacuum_min_interval_seconds = val_vacuum_interval

        self.outbox_vacuum_enabled = os.getenv("OUTBOX_VACUUM_ENABLED", "true").lower() == "true"

        # Step 9: Outbox Backpressure Quotas & Auto-Vacuum Policy (Phase 1 Remediation)
        val_max_pending = int(os.getenv("OUTBOX_MAX_PENDING_RECORDS", "50000"))
        if val_max_pending < 100:
            raise ValueError(f"OUTBOX_MAX_PENDING_RECORDS must be an integer >= 100, got {val_max_pending}")
        self.outbox_max_pending_records = val_max_pending

        val_disk_watermark = int(os.getenv("OUTBOX_DISK_WATERMARK_MB", "500"))
        if val_disk_watermark < 10:
            raise ValueError(f"OUTBOX_DISK_WATERMARK_MB must be an integer >= 10, got {val_disk_watermark}")
        self.outbox_disk_watermark_mb = val_disk_watermark

        self.outbox_backpressure_enabled = os.getenv("OUTBOX_BACKPRESSURE_ENABLED", "true").lower() == "true"

        val_auto_vacuum = os.getenv("OUTBOX_AUTO_VACUUM_MODE", "NONE").strip().upper()
        if val_auto_vacuum not in ("NONE", "FULL", "INCREMENTAL"):
            raise ValueError(f"OUTBOX_AUTO_VACUUM_MODE must be NONE, FULL, or INCREMENTAL, got {val_auto_vacuum}")
        self.outbox_auto_vacuum_mode = val_auto_vacuum

        # Step 10: Isolated Native ML Vector Transport & Feature Extractor Configuration (W1-D.2, Disabled by default)
        self.windows_ml_transport_enabled = (
            os.getenv("WINDOWS_ML_TRANSPORT_ENABLED", "false").strip().lower() == "true"
        )
        self.soc_ml_observations_url = os.getenv(
            "SOC_ML_OBSERVATIONS_URL", "http://127.0.0.1:8000/api/v1/ml/observations"
        ).strip()

        raw_telemetry_origin = os.getenv("WINDOWS_ML_TELEMETRY_ORIGIN", "").strip().lower()
        allowed_origins = {"genuine_windows", "authorized_controlled_test", "simulated_test_fixture"}
        if raw_telemetry_origin:
            if raw_telemetry_origin not in allowed_origins:
                raise ValueError(
                    f"WINDOWS_ML_TELEMETRY_ORIGIN must be one of {sorted(allowed_origins)}, got '{raw_telemetry_origin}'"
                )
            self.windows_ml_telemetry_origin = raw_telemetry_origin
        else:
            if self.execution_mode == "PRODUCTION":
                self.windows_ml_telemetry_origin = "genuine_windows"
            elif self.execution_mode == "DEMONSTRATION":
                self.windows_ml_telemetry_origin = "authorized_controlled_test"
            else:
                self.windows_ml_telemetry_origin = "simulated_test_fixture"

        ml_batch = int(os.getenv("WINDOWS_ML_TRANSPORT_BATCH_SIZE", "50"))
        if ml_batch < 1 or ml_batch > 100:
            raise ValueError(f"WINDOWS_ML_TRANSPORT_BATCH_SIZE must be between 1 and 100, got {ml_batch}")
        self.windows_ml_transport_batch_size = ml_batch

        ml_gap_batch = int(os.getenv("WINDOWS_ML_TRANSPORT_GAP_BATCH_SIZE", "25"))
        if ml_gap_batch < 1 or ml_gap_batch > 50:
            raise ValueError(f"WINDOWS_ML_TRANSPORT_GAP_BATCH_SIZE must be between 1 and 50, got {ml_gap_batch}")
        self.windows_ml_transport_gap_batch_size = ml_gap_batch

        ml_poll = float(os.getenv("WINDOWS_ML_TRANSPORT_POLL_INTERVAL_SECONDS", "2.0"))
        if not math.isfinite(ml_poll) or ml_poll < 0.1 or ml_poll > 60.0:
            raise ValueError(f"WINDOWS_ML_TRANSPORT_POLL_INTERVAL_SECONDS must be finite and in [0.1, 60.0], got {ml_poll}")
        self.windows_ml_transport_poll_interval_seconds = ml_poll

        ml_timeout = float(os.getenv("WINDOWS_ML_TRANSPORT_TIMEOUT_SECONDS", "10.0"))
        if not math.isfinite(ml_timeout) or ml_timeout < 1.0 or ml_timeout > 60.0:
            raise ValueError(f"WINDOWS_ML_TRANSPORT_TIMEOUT_SECONDS must be finite and in [1.0, 60.0], got {ml_timeout}")
        self.windows_ml_transport_timeout_seconds = ml_timeout

        ml_retries = int(os.getenv("WINDOWS_ML_TRANSPORT_MAX_RETRIES", "10"))
        if ml_retries < 1 or ml_retries > 50:
            raise ValueError(f"WINDOWS_ML_TRANSPORT_MAX_RETRIES must be between 1 and 50, got {ml_retries}")
        self.windows_ml_transport_max_retries = ml_retries

        ml_min_send = float(os.getenv("WINDOWS_ML_TRANSPORT_MIN_SEND_INTERVAL_SECONDS", "0.1"))
        if not math.isfinite(ml_min_send) or ml_min_send < 0.0 or ml_min_send > 60.0:
            raise ValueError(f"WINDOWS_ML_TRANSPORT_MIN_SEND_INTERVAL_SECONDS must be finite and in [0.0, 60.0], got {ml_min_send}")
        self.windows_ml_transport_min_send_interval_seconds = ml_min_send

        ml_max_pending = int(os.getenv("WINDOWS_ML_OUTBOX_MAX_PENDING", "10000"))
        if ml_max_pending < 10 or ml_max_pending > 200000:
            raise ValueError(f"WINDOWS_ML_OUTBOX_MAX_PENDING must be between 10 and 200000, got {ml_max_pending}")
        self.windows_ml_outbox_max_pending = ml_max_pending

        ml_max_db_bytes = int(os.getenv("WINDOWS_ML_OUTBOX_MAX_DB_BYTES", str(64 * 1024 * 1024)))
        if ml_max_db_bytes < 262144 or ml_max_db_bytes > 536870912:
            raise ValueError(f"WINDOWS_ML_OUTBOX_MAX_DB_BYTES must be between 262144 and 536870912, got {ml_max_db_bytes}")
        self.windows_ml_outbox_max_db_bytes = ml_max_db_bytes

        ml_max_gaps = int(os.getenv("WINDOWS_ML_OUTBOX_MAX_GAPS", "2000"))
        if ml_max_gaps < 5 or ml_max_gaps > 50000:
            raise ValueError(f"WINDOWS_ML_OUTBOX_MAX_GAPS must be between 5 and 50000, got {ml_max_gaps}")
        self.windows_ml_outbox_max_gaps = ml_max_gaps

        ml_ret_hours = int(os.getenv("WINDOWS_ML_OUTBOX_RETENTION_HOURS", "24"))
        if ml_ret_hours < 1 or ml_ret_hours > 720:
            raise ValueError(f"WINDOWS_ML_OUTBOX_RETENTION_HOURS must be between 1 and 720, got {ml_ret_hours}")
        self.windows_ml_outbox_retention_hours = ml_ret_hours

        ml_max_del = int(os.getenv("WINDOWS_ML_OUTBOX_MAX_DELIVERED_ROWS", "10000"))
        if ml_max_del < 50 or ml_max_del > 500000:
            raise ValueError(f"WINDOWS_ML_OUTBOX_MAX_DELIVERED_ROWS must be between 50 and 500000, got {ml_max_del}")
        self.windows_ml_outbox_max_delivered_rows = ml_max_del

        ml_max_quar = int(os.getenv("WINDOWS_ML_OUTBOX_MAX_QUARANTINED_ROWS", "2000"))
        if ml_max_quar < 10 or ml_max_quar > 50000:
            raise ValueError(f"WINDOWS_ML_OUTBOX_MAX_QUARANTINED_ROWS must be between 10 and 50000, got {ml_max_quar}")
        self.windows_ml_outbox_max_quarantined_rows = ml_max_quar

        ml_wal_auto = int(os.getenv("WINDOWS_ML_OUTBOX_WAL_AUTOCHECKPOINT", "500"))
        if ml_wal_auto < 10 or ml_wal_auto > 10000:
            raise ValueError(f"WINDOWS_ML_OUTBOX_WAL_AUTOCHECKPOINT must be between 10 and 10000, got {ml_wal_auto}")
        self.windows_ml_outbox_wal_autocheckpoint = ml_wal_auto

        ml_max_wal = int(os.getenv("WINDOWS_ML_OUTBOX_MAX_WAL_BYTES", str(8 * 1024 * 1024)))
        if ml_max_wal < 65536 or ml_max_wal > 67108864:
            raise ValueError(f"WINDOWS_ML_OUTBOX_MAX_WAL_BYTES must be between 65536 and 67108864, got {ml_max_wal}")
        self.windows_ml_outbox_max_wal_bytes = ml_max_wal

        ext_ret = float(os.getenv("WINDOWS_ML_EXTRACTOR_RETENTION_SECONDS", "900.0"))
        if not math.isfinite(ext_ret) or ext_ret < 60.0 or ext_ret > 86400.0:
            raise ValueError(f"WINDOWS_ML_EXTRACTOR_RETENTION_SECONDS must be finite and in [60.0, 86400.0], got {ext_ret}")
        self.windows_ml_extractor_retention_seconds = ext_ret

        ext_max_ev = int(os.getenv("WINDOWS_ML_EXTRACTOR_MAX_EVENTS_PER_HOST", "20000"))
        if ext_max_ev < 10 or ext_max_ev > 200000:
            raise ValueError(f"WINDOWS_ML_EXTRACTOR_MAX_EVENTS_PER_HOST must be between 10 and 200000, got {ext_max_ev}")
        self.windows_ml_extractor_max_events_per_host = ext_max_ev

        ext_max_dedup = int(os.getenv("WINDOWS_ML_EXTRACTOR_MAX_DEDUP_CACHE", "50000"))
        if ext_max_dedup < 10 or ext_max_dedup > 500000:
            raise ValueError(f"WINDOWS_ML_EXTRACTOR_MAX_DEDUP_CACHE must be between 10 and 500000, got {ext_max_dedup}")
        self.windows_ml_extractor_max_dedup_cache = ext_max_dedup

        ext_max_gaps = int(os.getenv("WINDOWS_ML_EXTRACTOR_MAX_GAPS_PER_HOST", "256"))
        if ext_max_gaps < 1 or ext_max_gaps > 10000:
            raise ValueError(f"WINDOWS_ML_EXTRACTOR_MAX_GAPS_PER_HOST must be between 1 and 10000, got {ext_max_gaps}")
        self.windows_ml_extractor_max_gaps_per_host = ext_max_gaps

        raw_reorder_holdback = os.getenv("WINDOWS_ML_REORDER_HOLDBACK_SECONDS", "").strip()
        if raw_reorder_holdback:
            ml_holdback = float(raw_reorder_holdback)
        else:
            ml_holdback = 2.0 if self.execution_mode in ("PRODUCTION", "DEMONSTRATION") else 0.0
        if not math.isfinite(ml_holdback) or ml_holdback < 0.0 or ml_holdback > 30.0:
            raise ValueError(f"WINDOWS_ML_REORDER_HOLDBACK_SECONDS must be finite and in [0.0, 30.0], got {ml_holdback}")
        self.windows_ml_reorder_holdback_seconds = ml_holdback

        ml_reorder_max = int(os.getenv("WINDOWS_ML_REORDER_BUFFER_MAX_ITEMS", "2000"))
        if ml_reorder_max < 10 or ml_reorder_max > 50000:
            raise ValueError(f"WINDOWS_ML_REORDER_BUFFER_MAX_ITEMS must be between 10 and 50000, got {ml_reorder_max}")
        self.windows_ml_reorder_buffer_max_items = ml_reorder_max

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
        if root.resolve() != root.absolute():
            raise ValueError("State directory redirects to another location")
        marker = root / (".tgam-owner-" + self.execution_mode.lower())
        for parent in (root, *root.parents):
            for owner in parent.glob(".tgam-owner-*"):
                if owner != marker:
                    raise ValueError("State directory overlaps an existing mode owner")
        root.mkdir(parents=True, exist_ok=True)
        if not marker.is_dir():
            if (self.execution_mode != "PRODUCTION" and root == self._configured_root
                    and any(root.iterdir()) and not marker.is_dir()):
                raise ValueError("Refusing unowned nonempty non-production state")
            marker.mkdir(exist_ok=True)

    def ensure_directories(self):
        """Explicitly provisions required application directories without side effects during initialization."""
        self.claim_state_directory()
        os.makedirs(self.checkpoint_dir, exist_ok=True)
        os.makedirs(self.detection_output_dir, exist_ok=True)
        outbox_dir = os.path.dirname(os.path.abspath(self.outbox_db_path))
        if outbox_dir:
            os.makedirs(outbox_dir, exist_ok=True)
        ml_outbox_dir = os.path.dirname(os.path.abspath(self.ml_outbox_db_path))
        if ml_outbox_dir:
            os.makedirs(ml_outbox_dir, exist_ok=True)

config = Settings()
