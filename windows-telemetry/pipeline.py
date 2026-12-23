import os
import logging
import socket
import time
import dataclasses
from typing import List, Optional, Dict, Any
from config.settings import config
from normalizer.windows_event_normalizer import WindowsEventNormalizer
from detection.detector import DetectionEngine
from detection.native_features import (
    WindowsNativeFeatureExtractor,
    sort_windows_events_deterministically,
)
from output.builder import DetectionEventBuilder
from output.writer import DetectionEventWriter, NormalizedObservationExporter
from core.agent_identity import AgentIdentity
from collectors.windows_event_collector import (
    WindowsEventCollector,
    ChannelQueryError,
    UnverifiedDiscontinuityError
)
from transport.outbox import Outbox, OutboxPayloadConflictError, TransitionOutbox
from transport.client import TransportClient, TransitionTransportClient
from transport.delivery import DeliveryManager
from transport.filter import ImportantEventFilter
from transport.worker import DeliveryWorker
from transport.heartbeat import HeartbeatWorker
from transport.ml_outbox import MLOutbox, build_wire_observation, utc_now_iso
from transport.ml_client import (
    MLTransportClient,
    MLDeliveryManager,
    MLDeliveryWorker,
    sanitize_ml_error,
)


@dataclasses.dataclass
class ChannelScheduleState:
    """Tracks per-channel polling intervals, execution timestamps, and exponential backoff states."""
    channel_name: str
    collector: Any
    poll_interval: float
    last_poll_monotonic: float = 0.0
    backoff_until_monotonic: float = 0.0
    consecutive_failures: int = 0
    last_error: Optional[str] = None


class WindowsDetectionPipeline:
    """
    Orchestrates the local endpoint pipeline:
    Collect -> Normalize -> Detect -> Build -> Write -> Checkpoint.
    Supports multichannel collection across Windows Security, System, and Sysmon operational logs
    with fair round-robin scheduling, channel-level failure isolation, and graceful recovery.
    """
    def __init__(self, logger: logging.Logger, execution_mode: Optional[str] = None, detector_version: Optional[str] = None):
        self.logger = logger
        self.execution_mode = config.require_mode(execution_mode)
        config.claim_state_directory()
        self.identity = AgentIdentity(config.data_dir)
        self.normalizer = WindowsEventNormalizer(self.identity, logger)
        det_ver = detector_version or os.getenv("WINDOWS_DETECTOR_VERSION") or getattr(config, "detector_version", "1.1.0")
        self.engine = DetectionEngine(logger, detector_version=det_ver)

        # Explicit Production Compatibility Policy (Task 1)
        if self.execution_mode in ("PRODUCTION", "DEMONSTRATION") and self.engine.detector_version != "1.1.0":
            raise ValueError(
                f"Production pipeline requires detector version 1.1.0; "
                f"historical version {self.engine.detector_version} is incompatible with Phase 2.1 payload schema."
            )

        writer_filename = "detections_eval.jsonl" if self.execution_mode == "EVALUATION" else "detections.jsonl"
        self.writer = DetectionEventWriter(config.detection_output_dir, logger, filename=writer_filename)
        self.shadow_writer = DetectionEventWriter(
            config.detection_output_dir, logger, filename="detections_shadow.jsonl"
        )
        norm_export_enabled = (
            os.getenv(
                "WINDOWS_NORMALIZED_EXPORT_ENABLED",
                str(getattr(config, "windows_normalized_export_enabled", False)),
            )
            .strip()
            .lower()
            == "true"
        )
        norm_export_dir = os.getenv(
            "WINDOWS_NORMALIZED_EXPORT_DIR",
            getattr(config, "normalized_export_dir", os.path.join(config.data_dir, "research_normalized")),
        )
        self.normalized_exporter = NormalizedObservationExporter(
            norm_export_dir,
            logger,
            enabled=norm_export_enabled,
            max_file_bytes=int(getattr(config, "normalized_export_max_bytes", 5 * 1024 * 1024)),
            max_retained_files=int(getattr(config, "normalized_export_max_files", 5)),
            max_total_bytes=int(getattr(config, "normalized_export_max_total_bytes", 20 * 1024 * 1024)),
        )
        
        # Primary Security Collector (retains self.collector for backward compatibility)
        self.collector = WindowsEventCollector(
            logger,
            log_name=config.windows_security_log_name,
            agent_id=self.identity.agent_id,
            execution_mode=self.execution_mode,
        )
        self.security_collector = self.collector

        # Multichannel System Collector
        self.system_collector = None
        if config.enable_system_collection:
            self.system_collector = WindowsEventCollector(
                logger,
                log_name=config.windows_system_log_name,
                agent_id=self.identity.agent_id,
                execution_mode=self.execution_mode,
            )

        # Multichannel Sysmon Collector
        self.sysmon_collector = None
        if config.enable_sysmon_collection:
            self.sysmon_collector = WindowsEventCollector(
                logger,
                log_name=config.windows_sysmon_log_name,
                agent_id=self.identity.agent_id,
                execution_mode=self.execution_mode,
            )

        # Per-channel fair schedule states (Phase 2.2)
        self.schedules: Dict[str, ChannelScheduleState] = {}
        if self.system_collector:
            self.schedules["System"] = ChannelScheduleState(
                "System", self.system_collector, getattr(config, "windows_system_poll_interval", 5.0)
            )
        self.schedules["Security"] = ChannelScheduleState(
            "Security", self.collector, getattr(config, "windows_security_poll_interval", 5.0)
        )
        if self.sysmon_collector:
            self.schedules["Sysmon"] = ChannelScheduleState(
                "Sysmon", self.sysmon_collector, getattr(config, "windows_sysmon_poll_interval", 5.0)
            )
        self._shutdown_requested = False

        mode_str = getattr(config, "outbox_auto_vacuum_mode", "NONE")
        auto_vac_mode_int = 1 if mode_str == "FULL" else (2 if mode_str == "INCREMENTAL" else 0)

        self.outbox = Outbox(
            config.outbox_db_path,
            logger,
            busy_timeout_ms=config.outbox_busy_timeout_ms,
            synchronous_mode=config.outbox_synchronous_mode,
            wal_autocheckpoint=config.outbox_wal_autocheckpoint,
            initial_auto_vacuum_mode=auto_vac_mode_int
        )
        self.transition_outbox = TransitionOutbox(
            config.outbox_db_path,
            logger,
            busy_timeout_ms=config.outbox_busy_timeout_ms,
            synchronous_mode=config.outbox_synchronous_mode,
            wal_autocheckpoint=config.outbox_wal_autocheckpoint
        )
        self.backpressure_enabled = getattr(config, "outbox_backpressure_enabled", True)
        self.max_pending_records = getattr(config, "outbox_max_pending_records", 50000)
        self.disk_watermark_mb = getattr(config, "outbox_disk_watermark_mb", 500)
        self.client = TransportClient(config.soc_api_url, config.soc_api_token, logger)
        self.transition_client = None
        if getattr(config, "soc_agent_api_token", None):
            try:
                self.transition_client = TransitionTransportClient(
                    config.soc_transition_api_url,
                    config.soc_agent_api_token,
                    logger,
                    agent_id=getattr(config, "agent_id", None) or self.identity.agent_id
                )
            except Exception as ce:
                self.logger.warning(f"Failed to initialize TransitionTransportClient: {ce}")
        else:
            self.logger.warning("SOC_AGENT_API_TOKEN is not configured; transition transport client is uninitialized.")
        self.delivery_manager = DeliveryManager(
            self.outbox,
            self.client,
            logger,
            retention_hours=config.outbox_retention_hours,
            purge_interval_seconds=config.outbox_purge_interval_seconds,
            vacuum_freelist_threshold=config.outbox_vacuum_freelist_threshold,
            vacuum_min_interval_seconds=config.outbox_vacuum_min_interval_seconds,
            vacuum_enabled=config.outbox_vacuum_enabled,
            transition_outbox=self.transition_outbox,
            transition_client=self.transition_client
        )
        # Daemon delivery worker
        self.delivery_worker = DeliveryWorker(self.delivery_manager, logger, poll_interval=1.0)
        # Daemon heartbeat worker - initialized with effective capabilities and channel health provider
        self.heartbeat_worker = HeartbeatWorker(
            agent_id=self.identity.agent_id,
            os_type="windows",
            soc_api_url=config.soc_api_url,
            api_token=(getattr(config, "soc_agent_api_token", "") or config.soc_api_token),
            logger=logger,
            capabilities=self.get_effective_capabilities(),
            heartbeat_interval=15.0,
            channel_health_provider=self.get_channel_health_summaries
        )
        self.refresh_capabilities()

        # Isolated Native ML Vector Transport (W1-D.2, disabled by default)
        self.ml_transport_enabled = (
            bool(getattr(config, "windows_ml_transport_enabled", False))
            and self.execution_mode != "EVALUATION"
        )
        self.native_feature_extractor: Optional[WindowsNativeFeatureExtractor] = None
        self.ml_outbox: Optional[MLOutbox] = None
        self.ml_client: Optional[MLTransportClient] = None
        self.ml_delivery_manager: Optional[MLDeliveryManager] = None
        self.ml_delivery_worker: Optional[MLDeliveryWorker] = None
        self._ml_init_error: Optional[str] = None
        self._ml_poll_buffer: Optional[List[Dict[str, Any]]] = None
        self._ml_reorder_buffer: List[Dict[str, Any]] = []
        self._ml_max_seen_epoch: float = 0.0
        default_holdback = 2.0 if self.execution_mode in ("PRODUCTION", "DEMONSTRATION") else 0.0
        self._ml_reorder_holdback_seconds: float = float(
            getattr(config, "windows_ml_reorder_holdback_seconds", default_holdback)
        )
        self._ml_reorder_buffer_max_items: int = int(
            getattr(config, "windows_ml_reorder_buffer_max_items", 2000)
        )

        if self.ml_transport_enabled:
            self._init_ml_transport()

        # Endpoint-Local Native ML Inference (independent of central ML vector transport)
        from pathlib import Path
        from detection.local_ml_engine import WindowsLocalMLEngine
        self.local_ml_engine = WindowsLocalMLEngine(
            shadow_log_path=Path(config.data_dir) / "ml_local_shadow.jsonl",
            logger=self.logger,
        )
        self.logger.info("Endpoint local ML status: %s", self.local_ml_engine.status_summary())
        self._local_ml_extractor: Optional[WindowsNativeFeatureExtractor] = (
            self.native_feature_extractor
            if self.native_feature_extractor is not None
            else (WindowsNativeFeatureExtractor() if self.local_ml_engine.has_models else None)
        )

    def _init_ml_transport(self) -> None:
        raw_agent_token = getattr(config, "soc_agent_api_token", "") or ""
        try:
            self.native_feature_extractor = WindowsNativeFeatureExtractor(
                max_events_per_host=int(getattr(config, "windows_ml_extractor_max_events_per_host", 20000)),
                max_dedup_cache=int(getattr(config, "windows_ml_extractor_max_dedup_cache", 50000)),
                retention_seconds=float(getattr(config, "windows_ml_extractor_retention_seconds", 900.0)),
                max_gap_records_per_host=int(getattr(config, "windows_ml_extractor_max_gaps_per_host", 256)),
            )
            self.ml_outbox = MLOutbox(
                config.ml_outbox_db_path,
                self.logger,
                max_pending=int(getattr(config, "windows_ml_outbox_max_pending", 10000)),
                max_db_bytes=int(getattr(config, "windows_ml_outbox_max_db_bytes", 64 * 1024 * 1024)),
                max_gaps=int(getattr(config, "windows_ml_outbox_max_gaps", 2000)),
                retention_hours=int(getattr(config, "windows_ml_outbox_retention_hours", 24)),
                max_delivered_rows=int(getattr(config, "windows_ml_outbox_max_delivered_rows", 20000)),
                max_quarantined_rows=int(getattr(config, "windows_ml_outbox_max_quarantined_rows", 2000)),
                busy_timeout_ms=int(getattr(config, "outbox_busy_timeout_ms", 5000)),
                synchronous_mode=str(getattr(config, "outbox_synchronous_mode", "NORMAL")),
                wal_autocheckpoint=int(getattr(config, "windows_ml_outbox_wal_autocheckpoint", 500)),
                max_wal_bytes=int(getattr(config, "windows_ml_outbox_max_wal_bytes", 8 * 1024 * 1024)),
            )
            self.ml_client = MLTransportClient(
                url=getattr(config, "soc_ml_observations_url", "http://127.0.0.1:8000/api/v1/ml/observations"),
                agent_id=self.identity.agent_id,
                api_token=raw_agent_token,
                logger=self.logger,
                execution_mode=self.execution_mode,
                timeout_seconds=float(getattr(config, "windows_ml_transport_timeout_seconds", 10.0)),
            )
            self.ml_delivery_manager = MLDeliveryManager(
                outbox=self.ml_outbox,
                client=self.ml_client,
                logger=self.logger,
                agent_id=self.identity.agent_id,
                telemetry_origin=getattr(config, "windows_ml_telemetry_origin", "authorized_controlled_test"),
                execution_mode=self.execution_mode,
                batch_size=int(getattr(config, "windows_ml_transport_batch_size", 50)),
                gap_batch_size=int(getattr(config, "windows_ml_transport_gap_batch_size", 25)),
                max_retries=int(getattr(config, "windows_ml_transport_max_retries", 10)),
                min_send_interval_seconds=float(getattr(config, "windows_ml_transport_min_send_interval_seconds", 0.1)),
            )
            self.ml_delivery_worker = MLDeliveryWorker(
                delivery_manager=self.ml_delivery_manager,
                logger=self.logger,
                poll_interval=float(getattr(config, "windows_ml_transport_poll_interval_seconds", 2.0)),
            )
            self.logger.info(
                "Isolated Native ML transport initialized "
                f"(extractor_revision={self.native_feature_extractor.extractor_revision[:12]}...)."
            )
        except Exception as e:
            sanitized = sanitize_ml_error(e, raw_agent_token)
            self._ml_init_error = sanitized
            self.ml_transport_enabled = False
            self.ml_client = None
            self.ml_delivery_manager = None
            self.ml_delivery_worker = None
            self.logger.warning(
                f"Isolated Native ML transport disabled due to configuration/init error "
                f"(operational detection unaffected): {sanitized}"
            )

    def _canonical_ml_channel(self, channel_name: str) -> str:
        low = str(channel_name or "").strip().lower()
        if low in ("sysmon", "microsoft-windows-sysmon/operational"):
            return getattr(config, "windows_sysmon_log_name", "Microsoft-Windows-Sysmon/Operational")
        if low == "system":
            return getattr(config, "windows_system_log_name", "System")
        if low == "security":
            return getattr(config, "windows_security_log_name", "Security")
        return str(channel_name or "Security")

    def _local_hostname(self) -> str:
        if hasattr(self.identity, "get_hostname"):
            h = self.identity.get_hostname()
            if h:
                return str(h)
        return str(getattr(self.identity, "hostname", None) or socket.gethostname() or "localhost")

    def _record_ml_source_gap(
        self,
        channel_name: str,
        *,
        reason: str,
        gap_kind: str = "source_collection_gap",
    ) -> None:
        if not self.ml_transport_enabled:
            return
        try:
            now_ep = time.time()
            now_iso = utc_now_iso()
            canon_ch = self._canonical_ml_channel(channel_name)
            if self.native_feature_extractor is not None and gap_kind in ("source_collection_gap", "restart_recovery"):
                hosts = set(self.native_feature_extractor._watermarks.keys()) | {self._local_hostname()}
                for host in hosts:
                    self.native_feature_extractor.notify_source_gap(
                        host,
                        now_ep,
                        now_ep,
                        reason=reason,
                        channel="*" if channel_name == "*" else canon_ch,
                    )
            if self.ml_outbox is not None:
                self.ml_outbox.record_gap(
                    channel=canon_ch if channel_name != "*" else "Security",
                    gap_kind=gap_kind,
                    gap_start_utc=now_iso,
                    gap_end_utc=now_iso,
                    dropped_count=0,
                    reason=reason,
                )
        except Exception as e:
            self.logger.warning(f"Failed to record ML source gap (operational pipeline unaffected): {e}")

    def request_shutdown(self) -> None:
        """Cooperative shutdown signal so in-flight batch/ML flushes finish before teardown."""
        self._shutdown_requested = True

    @staticmethod
    def _ml_event_epoch(ev: Dict[str, Any]) -> float:
        ts = ev.get("timestamp")
        if isinstance(ts, (int, float)):
            return float(ts)
        if isinstance(ts, str) and ts.strip():
            try:
                from datetime import datetime, timezone
                dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                pass
        return time.time()

    def _flush_ml_items(self, items: List[Dict[str, Any]], *, flush_all: bool = False) -> None:
        if not self.ml_transport_enabled:
            return
        if self.native_feature_extractor is None or self.ml_outbox is None:
            return
        try:
            now_mono = time.monotonic()
            for item in items:
                ev = item["event"]
                ep = self._ml_event_epoch(ev)
                if ep > self._ml_max_seen_epoch:
                    self._ml_max_seen_epoch = ep
                self._ml_reorder_buffer.append(
                    {
                        "event": ev,
                        "rule_triggered": bool(item.get("rule_triggered", False)),
                        "rule_detection_types": list(item.get("rule_detection_types") or []),
                        "epoch": ep,
                        "added_mono": now_mono,
                    }
                )

            if not self._ml_reorder_buffer:
                return

            holdback = max(0.0, self._ml_reorder_holdback_seconds)
            if flush_all or holdback <= 0.0:
                ready_items = self._ml_reorder_buffer
                self._ml_reorder_buffer = []
            else:
                cutoff_epoch = self._ml_max_seen_epoch - holdback
                ready_items = []
                held_items = []
                for entry in self._ml_reorder_buffer:
                    if entry["epoch"] <= cutoff_epoch or (now_mono - entry["added_mono"]) >= holdback:
                        ready_items.append(entry)
                    else:
                        held_items.append(entry)
                if len(held_items) > self._ml_reorder_buffer_max_items:
                    held_items.sort(key=lambda e: e["epoch"])
                    overflow = len(held_items) - self._ml_reorder_buffer_max_items
                    ready_items.extend(held_items[:overflow])
                    held_items = held_items[overflow:]
                self._ml_reorder_buffer = held_items

            if not ready_items:
                return

            meta_by_key: Dict[tuple, Dict[str, Any]] = {}
            raw_events: List[Dict[str, Any]] = []
            for item in ready_items:
                ev = item["event"]
                raw_events.append(ev)
                k = (
                    str(ev.get("agent_id") or ""),
                    str(ev.get("source_event_id") or ev.get("event_id") or ""),
                    str(ev.get("detection_event_id") or ""),
                )
                meta_by_key[k] = {
                    "rule_triggered": bool(item.get("rule_triggered", False)),
                    "rule_detection_types": list(item.get("rule_detection_types") or []),
                }

            for sorted_ev in sort_windows_events_deterministically(raw_events):
                vec = self.native_feature_extractor.process_event(sorted_ev)
                k = (
                    str(sorted_ev.get("agent_id") or ""),
                    str(sorted_ev.get("source_event_id") or sorted_ev.get("event_id") or ""),
                    str(sorted_ev.get("detection_event_id") or ""),
                )
                meta = meta_by_key.get(k, {"rule_triggered": False, "rule_detection_types": []})
                wire_obs = build_wire_observation(
                    vec,
                    rule_triggered=meta["rule_triggered"],
                    rule_detection_types=meta["rule_detection_types"],
                )
                self.ml_outbox.enqueue_vector(wire_obs)
        except Exception as e:
            self.logger.warning(f"Isolated ML feature extraction/enqueue warning (rules/outbox unaffected): {e}")

    def get_effective_capabilities(self) -> List[str]:
        """
        Computes the effective capability list based on configured and initialized collectors.

        Security capabilities ('EventLog_4625', 'EventLog_4688') and mitigation actions
        ('BLOCK_SOURCE', 'KILL_PROCESS', 'ISOLATE_HOST', 'DISABLE_ACCOUNT') are base endpoint capabilities.

        Sysmon capabilities ('Sysmon_Event1', 'Sysmon_Event3', 'Sysmon_Event22') are reported
        ONLY when Sysmon collection is enabled in settings AND the Sysmon collector has
        initialized successfully.

        Note: Reporting Sysmon capabilities indicates that the local collector is configured
        and initialized; it does not assert verified live service status of the Windows Sysmon driver.
        """
        caps = ["EventLog_4625", "EventLog_4688"]

        if (
            config.enable_system_collection
            and self.system_collector is not None
            and getattr(self.system_collector, "is_initialized", False)
        ):
            caps.append("EventLog_104")

        if (
            config.enable_sysmon_collection
            and self.sysmon_collector is not None
            and getattr(self.sysmon_collector, "is_initialized", False)
        ):
            caps.extend(["Sysmon_Event1", "Sysmon_Event3", "Sysmon_Event22"])

        caps.extend(["BLOCK_SOURCE", "KILL_PROCESS", "ISOLATE_HOST", "DISABLE_ACCOUNT"])
        if getattr(getattr(self, "heartbeat_worker", None), "_w4_ready", False):
            from response.contract import W4_ENDPOINT_CAPABILITY
            caps.append(W4_ENDPOINT_CAPABILITY)

        seen = set()
        return [c for c in caps if not (c in seen or seen.add(c))]

    def refresh_capabilities(self) -> List[str]:
        """
        Re-evaluates effective capabilities based on current collector states
        and updates the heartbeat worker.
        """
        effective = self.get_effective_capabilities()
        if hasattr(self, "heartbeat_worker") and self.heartbeat_worker:
            self.heartbeat_worker.update_capabilities(effective)
        return effective

    def initialize(self):
        config.ensure_directories()
        if not self.system_collector and getattr(self, "normalized_exporter", None) is not None:
            self.normalized_exporter.record_collector_gap("System", "collector_disabled", gap_kind="collector_disabled")
        if self.system_collector:
            try:
                self.system_collector.initialize()
                self.logger.info("System collector initialized successfully.")
            except Exception as e:
                self.logger.warning(f"System collector initialization bypassed: {e}")
                self.system_collector.is_initialized = False
                if getattr(self, "normalized_exporter", None) is not None:
                    self.normalized_exporter.record_collector_gap("System", f"init_bypassed:{e}")
                self._record_ml_source_gap("System", reason=f"init_bypassed:{e}")

        self.collector.initialize()
        if not self.sysmon_collector and getattr(self, "normalized_exporter", None) is not None:
            self.normalized_exporter.record_collector_gap("Sysmon", "collector_disabled", gap_kind="collector_disabled")
        if self.sysmon_collector:
            try:
                self.sysmon_collector.initialize()
                self.logger.info("Sysmon collector initialized; reporting configured Sysmon capabilities.")
            except Exception as e:
                self.logger.warning(f"Sysmon collector initialization bypassed: {e}")
                self.sysmon_collector.is_initialized = False
                if getattr(self, "normalized_exporter", None) is not None:
                    self.normalized_exporter.record_collector_gap("Sysmon", f"init_bypassed:{e}")
                self._record_ml_source_gap("Sysmon", reason=f"init_bypassed:{e}")

        self.refresh_capabilities()
        self.delivery_worker.start()
        self.heartbeat_worker.start()
        if self.ml_transport_enabled and self.ml_outbox is not None:
            has_prior_ckpt = os.path.isdir(config.checkpoint_dir) and any(
                fn.endswith(".json") for fn in os.listdir(config.checkpoint_dir)
            )
            ml_metrics = self.ml_outbox.get_metrics()
            if has_prior_ckpt or ml_metrics.get("accounting", {}).get("enqueued_total", 0) > 0:
                self._record_ml_source_gap(
                    "*",
                    reason="agent_restart_cold_extractor_or_crash_recovery",
                    gap_kind="restart_recovery",
                )
        if self.ml_transport_enabled and self.ml_delivery_worker is not None:
            self.ml_delivery_worker.start()

    def get_channel_health_summaries(self) -> List[Dict[str, Any]]:
        """Returns health summaries across all monitored channels with backpressure state."""
        summaries = []
        bp_active = False
        if self.outbox and hasattr(self.outbox, "check_backpressure"):
            try:
                bp = self.outbox.check_backpressure(
                    max_pending=getattr(self, "max_pending_records", 50000),
                    disk_watermark_mb=getattr(self, "disk_watermark_mb", 500)
                )
                bp_active = bp.get("active", False)
            except Exception:
                pass

        for name, sched in self.schedules.items():
            col = getattr(self, "collector" if name == "Security" else f"{name.lower()}_collector", None)
            if col and hasattr(col, "get_health_status"):
                h = col.get_health_status()
                h["backpressure_active"] = bp_active
                h["in_backoff"] = time.monotonic() < sched.backoff_until_monotonic
                summaries.append(h)
        return summaries

    def _record_channel_failure(self, channel_name: str, error: str):
        """Records a channel failure and places the channel in bounded exponential retry backoff."""
        if getattr(self, "normalized_exporter", None) is not None:
            self.normalized_exporter.record_collector_gap(channel_name, f"collection_failure:{error}")
        self._record_ml_source_gap(channel_name, reason=f"collection_failure:{error}")
        if hasattr(self, "engine") and hasattr(self.engine, "notify_channel_gap"):
            self.engine.notify_channel_gap(self.identity.agent_id, self._canonical_ml_channel(channel_name))
        sched = self.schedules.get(channel_name)
        if sched:
            sched.consecutive_failures += 1
            sched.last_error = error
            base = getattr(config, "channel_retry_backoff_base_seconds", 2.0)
            max_bo = getattr(config, "channel_retry_backoff_max_seconds", 60.0)
            backoff_duration = min(max_bo, base * (2 ** min(sched.consecutive_failures - 1, 8)))
            sched.backoff_until_monotonic = time.monotonic() + backoff_duration
            self.logger.warning(
                f"Channel {channel_name} failure recorded ({error}); retry backoff active for {backoff_duration:.1f}s."
            )

    def _record_channel_success(self, channel_name: str, is_simulated: bool = False):
        """Resets consecutive failures and lifts backoff after successful channel collection."""
        if is_simulated:
            return
        sched = self.schedules.get(channel_name)
        if sched:
            sched.consecutive_failures = 0
            sched.backoff_until_monotonic = 0.0
            sched.last_error = None

    def _process_channel_batch(self, collector, channel_name: str):
        if collector is None:
            return

        try:
            if hasattr(collector, "collect_once"):
                import inspect
                sig = inspect.signature(collector.collect_once)
                if "raise_on_error" in sig.parameters:
                    raw_events = collector.collect_once(raise_on_error=True)
                else:
                    raw_events = collector.collect_once()
            else:
                return
        except UnverifiedDiscontinuityError as ude:
            self.logger.error(f"Channel {channel_name} halted due to unverified discontinuity: {ude}")
            self._record_channel_failure(channel_name, str(ude))
            return
        except ChannelQueryError as cqe:
            self.logger.warning(f"Channel {channel_name} query failed: {cqe}")
            self._record_channel_failure(channel_name, str(cqe))
            return
        except Exception as e:
            self.logger.error(f"Unexpected collection error on channel {channel_name}: {e}")
            self._record_channel_failure(channel_name, str(e))
            return

        if not raw_events:
            self._record_channel_success(channel_name, is_simulated=False)
            return

        is_sim_batch = any(ev.get("is_simulated") for ev in raw_events)
        self._record_channel_success(channel_name, is_simulated=is_sim_batch)

        last_successful_record_id = -1
        current_epoch = getattr(collector, "current_epoch", None)
        channel_log_name = getattr(collector, "log_name", channel_name)
        local_ml_items: List[Dict[str, Any]] = []

        for raw_event in raw_events:
            record_id = raw_event.get("record_id", -1)

            # Check backpressure before ingesting into outbox if enabled
            if self.execution_mode != "EVALUATION" and getattr(self, "backpressure_enabled", True):
                if self.outbox and hasattr(self.outbox, "check_backpressure"):
                    bp = self.outbox.check_backpressure(
                        max_pending=getattr(self, "max_pending_records", 50000),
                        disk_watermark_mb=getattr(self, "disk_watermark_mb", 500)
                    )
                    if bp.get("active"):
                        self.logger.warning(
                            f"Outbox backpressure active for {channel_name} on record {record_id} "
                            f"(reasons: {bp.get('reasons')}, pending: {bp.get('pending_count')}, free_disk: {bp.get('free_disk_mb')}MB). "
                            "Pausing batch ingestion; checkpoint preserved."
                        )
                        break

            try:
                # 1. Normalize with authoritative channel epoch and log_name
                event_epoch = raw_event["epoch"] if "epoch" in raw_event else current_epoch
                normalized_event = self.normalizer.normalize(
                    raw_event, log_name=channel_log_name, epoch=event_epoch
                )
                if getattr(self, "normalized_exporter", None) is not None:
                    self.normalized_exporter.export_observation(normalized_event)

                # 2. Detect
                results = self.engine.process_event(normalized_event)
                for shadow_rec in self.engine.drain_shadow_records():
                    # Shadow inference is logged locally only; never enters detections.jsonl or Outbox.
                    try:
                        self.shadow_writer.write_record(shadow_rec)
                    except Exception as e:
                        self.logger.warning(
                            f"Optional shadow output failed on {channel_name} record {record_id}; "
                            f"continuing authoritative processing: {e}"
                        )

                # 2b. Endpoint-local ML inference (authoritative hybrid when qualified & ACTIVE,
                # or isolated experimental demo when explicitly enabled, otherwise shadow-only)
                ml_eval = None
                if getattr(self, "local_ml_engine", None) is not None and self.local_ml_engine.has_models and getattr(self, "_local_ml_extractor", None) is not None:
                    try:
                        from detection.local_ml_engine import build_windows_ml_detection_result

                        det_types_local = [r.detection_type for r in results if getattr(r, "detection_type", None)]
                        vec_local = self._local_ml_extractor.process_event(normalized_event)
                        src_ev_id = str(normalized_event.get("event_id") or "")
                        ml_eval = self.local_ml_engine.evaluate_observation(
                            source_event_id=src_ev_id,
                            feature_dict=vec_local.to_ordered_feature_dict() if hasattr(vec_local, "to_ordered_feature_dict") else dict(getattr(vec_local, "feature_values", {}) or {}),
                            rule_triggered=bool(det_types_local),
                            rule_detection_types=det_types_local,
                            can_predict=bool(getattr(vec_local, "can_predict", True)),
                            data_quality_status=str(getattr(vec_local, "data_quality_status", "CLEAN")),
                            experimental_demo_enabled=bool(getattr(config, "experimental_ml_demo_enabled", False)),
                        )
                        if results and ml_eval.get("ml_corroboration"):
                            for r in results:
                                if isinstance(r.evidence, dict):
                                    r.evidence["ml_corroboration"] = ml_eval["ml_corroboration"]
                        elif not results and (ml_eval.get("emit_ml_detection_event") or ml_eval.get("emit_experimental_ml_demo_event")):
                            ml_det = build_windows_ml_detection_result(ml_eval, src_ev_id)
                            if ml_det is not None:
                                results = [ml_det]
                    except Exception as lml_exc:
                        self.logger.debug(f"Local Windows ML inference skipped on {record_id}: {lml_exc}")

                # 3. Build & Write
                built_detections: List[Dict[str, Any]] = []
                for result in results:
                    detection_event = DetectionEventBuilder.build(normalized_event, result)
                    if detection_event:
                        # 3a. Write to local JSONL (Step 5)
                        self.writer.write(detection_event)
                        event_dict = dataclasses.asdict(detection_event)
                        built_detections.append(event_dict)
                        # 3b. Important Event Filter before local outbox for Central SOC (Step 6)
                        # Benchmark / Replay isolation: EVALUATION mode bypasses Outbox queue
                        if self.execution_mode != "EVALUATION":
                            if ImportantEventFilter.should_forward(event_dict):
                                try:
                                    self.outbox.add_event(event_dict)
                                except OutboxPayloadConflictError as ce:
                                    self.logger.error(
                                        f"Outbox payload conflict on record {record_id} ({channel_name}): "
                                        f"event_id={ce.event_id}, conflict_id={ce.conflict_id}, "
                                        f"existing_hash={ce.existing_hash}, incoming_hash={ce.incoming_hash}"
                                    )

                if self.ml_transport_enabled:
                    det_types = [d["detection_type"] for d in built_detections if d.get("detection_type")]
                    target_buf = self._ml_poll_buffer if self._ml_poll_buffer is not None else local_ml_items
                    target_buf.append(
                        {
                            "event": dict(normalized_event),
                            "rule_triggered": bool(det_types),
                            "rule_detection_types": det_types,
                        }
                    )
                    for det_dict in built_detections:
                        target_buf.append(
                            {
                                "event": dict(det_dict),
                                "rule_triggered": True,
                                "rule_detection_types": (
                                    [det_dict["detection_type"]] if det_dict.get("detection_type") else []
                                ),
                            }
                        )

                # 4. Checkpoint success marking
                last_successful_record_id = record_id

            except Exception as e:
                # Pipeline processing failure (normalization, infrastructure, or logic).
                # Must NOT advance checkpoint past this failed event.
                self.logger.error(f"Pipeline processing failed on {channel_name} record {record_id}, halting batch. Error: {e}")
                break

        # Advance the collector checkpoint only up to the last successful record
        if last_successful_record_id > 0:
            collector.update_checkpoint(last_successful_record_id)

        if self._ml_poll_buffer is None and local_ml_items:
            self._flush_ml_items(local_ml_items)

    def _drain_all_checkpoint_notifications(self):
        """
        Coordinates draining of pending outbox notifications across all active collectors
        into their respective persistent outboxes (detection outbox vs transition outbox).
        """
        collectors = [self.collector]
        if self.system_collector and getattr(self.system_collector, "is_initialized", False):
            collectors.append(self.system_collector)
        if self.sysmon_collector and getattr(self.sysmon_collector, "is_initialized", False):
            collectors.append(self.sysmon_collector)

        for col in collectors:
            if col and hasattr(col, "checkpoint_manager") and col.checkpoint_manager:
                try:
                    col.checkpoint_manager.drain_pending_outbox_notifications(
                        detection_outbox=self.outbox,
                        transition_outbox=self.transition_outbox,
                    )
                except Exception as e:
                    self.logger.error(
                        f"Error draining checkpoint notifications for {getattr(col, 'log_name', 'unknown')}: {e}"
                    )

    def process_batch(self, force_all: bool = False, respect_intervals: bool = False):
        """
        Executes a multichannel polling cycle with fair round-robin scheduling,
        failure isolation, and retry backoff.
        Priority order: System -> Security -> Sysmon.
        """
        if self._shutdown_requested:
            return

        now = time.monotonic()
        ordered_channels = ["System", "Security", "Sysmon"]
        if self.ml_transport_enabled:
            self._ml_poll_buffer = []

        try:
            for ch_name in ordered_channels:
                if self._shutdown_requested:
                    break
                sched = self.schedules.get(ch_name)
                if not sched:
                    continue
                # Keep collector instance in sync if patched or replaced on pipeline
                if ch_name == "Security":
                    sched.collector = self.collector
                elif ch_name == "System":
                    sched.collector = self.system_collector
                elif ch_name == "Sysmon":
                    sched.collector = self.sysmon_collector

                if not sched.collector:
                    continue
                is_init = getattr(sched.collector, "is_initialized", True if ch_name == "Security" else False)
                if not is_init:
                    continue

                # Fairness check: if channel is in retry backoff, skip it so healthy channels continue without delay
                if not force_all and now < sched.backoff_until_monotonic:
                    self.logger.debug(
                        f"Channel {ch_name} is in retry backoff ({sched.backoff_until_monotonic - now:.1f}s remaining); skipping."
                    )
                    continue

                # Optional interval check when respect_intervals is requested and no pending simulated events exist
                has_sim = (
                    sched.collector.has_pending_simulated_events()
                    if hasattr(sched.collector, "has_pending_simulated_events")
                    else False
                )
                if respect_intervals and not has_sim and sched.last_poll_monotonic > 0:
                    if (now - sched.last_poll_monotonic) < sched.poll_interval:
                        continue

                sched.last_poll_monotonic = now
                try:
                    self._process_channel_batch(sched.collector, sched.channel_name)
                except Exception as e:
                    self.logger.error(f"Channel {ch_name} batch error: {e}")

            # Drain pending outbox notifications across all initialized collectors
            self._drain_all_checkpoint_notifications()
        finally:
            if self._ml_poll_buffer is not None:
                pending_ml = self._ml_poll_buffer
                self._ml_poll_buffer = None
                self._flush_ml_items(pending_ml, flush_all=self._shutdown_requested)

    def shutdown(self, worker_join_timeout: float = 10.0):
        """Gracefully terminates delivery worker, heartbeat worker, and flushes pending outbox events."""
        self._shutdown_requested = True

        pending_ml = self._ml_poll_buffer or []
        self._ml_poll_buffer = None
        if pending_ml or self._ml_reorder_buffer:
            self._flush_ml_items(pending_ml, flush_all=True)

        if self.ml_delivery_worker:
            self.ml_delivery_worker.stop(timeout=min(worker_join_timeout, 5.0))
        if self.ml_delivery_manager and not (self.ml_delivery_worker and self.ml_delivery_worker.is_alive()):
            try:
                drain_res = self.ml_delivery_manager.drain_pending(timeout=min(worker_join_timeout, 5.0))
                self.logger.info(
                    "ML shutdown drain complete: "
                    f"delivered_obs={drain_res['delivered_obs']}, "
                    f"delivered_gaps={drain_res['delivered_gaps']}, "
                    f"remaining_pending_vectors={drain_res['remaining_pending_vectors']}, "
                    f"remaining_pending_gaps={drain_res['remaining_pending_gaps']}, "
                    f"last_action={drain_res['last_action']}"
                )
            except Exception as e:
                self.logger.warning(f"Error during ML shutdown queue drain: {e}")
        if self.ml_outbox:
            try:
                self.ml_outbox.checkpoint()
            except Exception:
                pass

        if self.delivery_worker:
            self.delivery_worker.stop(timeout=worker_join_timeout)

        if self.heartbeat_worker:
            self.heartbeat_worker.stop()
            if self.heartbeat_worker.is_alive():
                self.heartbeat_worker.join(timeout=5.0)

        if self.delivery_worker and self.delivery_worker.is_alive():
            self.logger.error(
                "DeliveryWorker failed to terminate within timeout; aborting final outbox flush to prevent concurrent execution race."
            )
        else:
            try:
                self._drain_all_checkpoint_notifications()
            except Exception as e:
                self.logger.error(f"Error during shutdown checkpoint drain: {e}")
            try:
                self.delivery_manager.process_outbox(timeout=5.0)
            except Exception as e:
                self.logger.error(f"Error during shutdown outbox flush: {e}")

        if hasattr(self.collector, "shutdown"):
            self.collector.shutdown()
        if self.system_collector and hasattr(self.system_collector, "shutdown"):
            self.system_collector.shutdown()
        if self.sysmon_collector and hasattr(self.sysmon_collector, "shutdown"):
            self.sysmon_collector.shutdown()
        if getattr(self, "normalized_exporter", None) is not None:
            self.normalized_exporter.finalize_metadata()
