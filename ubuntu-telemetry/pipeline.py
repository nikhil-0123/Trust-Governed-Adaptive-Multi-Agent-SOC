import logging
import dataclasses
import os
from typing import Optional

from config.settings import config
from core.agent_identity import AgentIdentity
from collectors.auth_log_collector import AuthLogCollector
from collectors.process_collector import ProcessMonitorCollector
from collectors.network_collector import NetworkMonitorCollector
from normalizer.ubuntu_event_normalizer import UbuntuEventNormalizer
from detection.detector import DetectionEngine
from output.builder import DetectionEventBuilder
from output.writer import DetectionEventWriter, NormalizedObservationExporter
from transport.outbox import Outbox, OutboxFullError, OutboxPayloadConflictError, TransitionOutbox
from transport.client import TransportClient, TransitionTransportClient
from transport.delivery import DeliveryManager
from transport.filter import ImportantEventFilter
from transport.worker import DeliveryWorker
from transport.heartbeat import HeartbeatWorker

class UbuntuDetectionPipeline:
    """
    Orchestrates the local Ubuntu endpoint security pipeline:
    Collect (auth.log) -> Normalize -> Detect -> Build -> Write -> Outbox -> Checkpoint.
    """
    def __init__(self, logger: Optional[logging.Logger] = None, execution_mode: Optional[str] = None):
        self.logger = logger or logging.getLogger("UbuntuDetectionPipeline")
        self.execution_mode = config.require_mode(execution_mode)
        config.claim_state_directory()
        self.identity = AgentIdentity(config.data_dir)
        self.normalizer = UbuntuEventNormalizer(self.identity, self.logger)
        self.engine = DetectionEngine(self.logger)
        self.writer = DetectionEventWriter(config.detection_output_dir, self.logger)
        norm_export_enabled = (
            os.getenv(
                "UBUNTU_NORMALIZED_EXPORT_ENABLED",
                str(getattr(config, "ubuntu_normalized_export_enabled", False)),
            )
            .strip()
            .lower()
            == "true"
        )
        norm_export_dir = os.getenv(
            "UBUNTU_NORMALIZED_EXPORT_DIR",
            getattr(config, "normalized_export_dir", os.path.join(config.data_dir, "research_normalized")),
        )
        self.normalized_exporter = NormalizedObservationExporter(
            norm_export_dir,
            self.logger,
            enabled=norm_export_enabled,
            max_file_bytes=int(getattr(config, "normalized_export_max_bytes", 5 * 1024 * 1024)),
            max_retained_files=int(getattr(config, "normalized_export_max_files", 5)),
            max_total_bytes=int(getattr(config, "normalized_export_max_total_bytes", 20 * 1024 * 1024)),
        )
        self.collector = AuthLogCollector(
            config.auth_log_path,
            self.logger,
            agent_id=self.identity.agent_id,
            channel=getattr(config, "auth_channel_name", "auth.log"),
        )
        self.process_collector = (
            ProcessMonitorCollector(
                proc_dir=getattr(config, "proc_dir", "/proc"),
                logger=self.logger,
            )
            if getattr(config, "enable_process_collection", True)
            else None
        )
        self.network_collector = (
            NetworkMonitorCollector(
                tcp_paths=getattr(config, "net_tcp_paths", None),
                proc_dir=getattr(config, "proc_dir", "/proc"),
                logger=self.logger,
            )
            if getattr(config, "enable_network_collection", True)
            else None
        )

        if self.process_collector is None:
            self.normalized_exporter.record_collector_gap("proc_process", "collector_disabled", gap_kind="collector_disabled")
        if self.network_collector is None:
            self.normalized_exporter.record_collector_gap("proc_socket", "collector_disabled", gap_kind="collector_disabled")

        self.outbox = Outbox(
            config.outbox_db_path,
            self.logger,
            max_queue_size=getattr(config, "outbox_max_pending_records", 10000),
            fail_on_full=True,
        )
        self.transition_outbox = TransitionOutbox(config.outbox_db_path, self.logger)
        self.client = TransportClient(
            config.soc_api_url,
            config.soc_api_token,
            self.logger,
            environment=config.environment,
        )
        self.transition_client = None
        if getattr(config, "soc_agent_api_token", None):
            try:
                self.transition_client = TransitionTransportClient(
                    config.soc_transition_api_url,
                    config.soc_agent_api_token,
                    self.logger,
                    agent_id=self.identity.agent_id,
                )
            except Exception as ce:
                self.logger.warning(f"Failed to initialize TransitionTransportClient: {ce}")

        self.delivery_manager = DeliveryManager(
            self.outbox,
            self.client,
            self.logger,
            transition_outbox=self.transition_outbox,
            transition_client=self.transition_client,
        )
        self.delivery_worker = DeliveryWorker(self.delivery_manager, self.logger, poll_interval=1.0)
        capabilities = ["AuthLog_SSH"]
        if self.process_collector is not None:
            capabilities.append("Proc_ProcessMonitor")
        if self.network_collector is not None:
            capabilities.append("Proc_SocketMonitor")
        capabilities.extend(["BLOCK_SOURCE", "KILL_PROCESS", "ISOLATE_HOST", "DISABLE_ACCOUNT"])

        self.heartbeat_worker = HeartbeatWorker(
            agent_id=self.identity.agent_id,
            os_type="linux",
            soc_api_url=config.soc_api_url,
            api_token=config.soc_api_token,
            logger=self.logger,
            capabilities=capabilities,
            heartbeat_interval=15.0,
            channel_health_provider=self.get_channel_health_summaries,
            simulation_mode=(self.execution_mode != "PRODUCTION"),
        )

    def get_channel_health_summaries(self):
        summaries = [self.collector.get_health_status()]
        if self.process_collector is not None:
            summaries.append(self.process_collector.get_health_status())
        if self.network_collector is not None:
            summaries.append(self.network_collector.get_health_status())
        return summaries

    def _drain_pending_transitions(self):
        for transition in self.collector.drain_pending_transitions():
            self.transition_outbox.add_transition(transition)

    def initialize(self):
        """Initializes collectors and starts background delivery and heartbeat workers."""
        config.ensure_directories()
        self.collector.initialize()
        if self.process_collector is not None:
            self.process_collector.initialize()
        if self.network_collector is not None:
            self.network_collector.initialize()
        self._drain_pending_transitions()
        self.delivery_worker.start()
        self.heartbeat_worker.start()

    def _process_channel_records(self, raw_events, collector, normalizer_fn):
        """Processes a single channel's batch fail-closed before advancing its checkpoint."""
        if not raw_events:
            return

        last_successful_record_id = -1
        last_successful_offset = -1

        for raw_event in raw_events:
            record_id = raw_event.get("record_id", -1)
            byte_offset = raw_event.get("byte_offset", 0)

            try:
                source_name = str(raw_event.get("channel") or collector.channel)
                event_epoch = raw_event.get("epoch", collector.current_epoch)

                # 1. Normalize with authentic channel & epoch provenance
                normalized_event = normalizer_fn(raw_event, source_name=source_name, epoch=event_epoch)
                if getattr(self, "normalized_exporter", None) is not None:
                    self.normalized_exporter.export_observation(normalized_event)

                # 2. Local Detection
                results = self.engine.process_event(normalized_event)

                # 3. Build, Write & Durably Enqueue
                for result in results:
                    detection_event = DetectionEventBuilder.build(normalized_event, result)
                    if detection_event:
                        self.writer.write(detection_event)
                        event_dict = dataclasses.asdict(detection_event)
                        if ImportantEventFilter.should_forward(event_dict):
                            try:
                                if not self.outbox.add_event(event_dict, fail_on_full=True):
                                    raise OutboxFullError("Outbox queue rejected event at capacity")
                            except OutboxPayloadConflictError as ce:
                                self.logger.error(
                                    f"Outbox payload conflict on record {record_id}: event_id={ce.event_id}, conflict_id={ce.conflict_id}"
                                )

                # 4. Success marker (only after durable write/queue completion)
                last_successful_record_id = record_id
                last_successful_offset = byte_offset

            except OutboxFullError as fe:
                self.logger.warning(f"Pipeline halting before record {record_id} due to outbox capacity: {fe}")
                break
            except Exception as e:
                self.logger.error(f"Pipeline processing failed on record {record_id}, halting batch. Error: {e}")
                break

        # Advance checkpoint only up to the last durably handled record
        if last_successful_record_id > 0 and last_successful_offset >= 0:
            collector.update_checkpoint(last_successful_record_id, last_successful_offset)

    def process_batch(self):
        """Processes one batch across auth.log and active /proc process and socket collectors."""
        try:
            raw_events = self.collector.collect_once()
        except Exception as e:
            if getattr(self, "normalized_exporter", None) is not None:
                self.normalized_exporter.record_collector_gap("auth.log", f"collection_failure:{e}")
            raise
        self._drain_pending_transitions()
        self._process_channel_records(raw_events, self.collector, self.normalizer.normalize)

        if self.process_collector is not None:
            try:
                proc_events = self.process_collector.collect_once()
            except Exception as e:
                if getattr(self, "normalized_exporter", None) is not None:
                    self.normalized_exporter.record_collector_gap("proc_snapshot", f"collection_failure:{e}")
                raise
            self._process_channel_records(proc_events, self.process_collector, self.normalizer.normalize_process_event)

        if self.network_collector is not None:
            try:
                net_events = self.network_collector.collect_once()
            except Exception as e:
                if getattr(self, "normalized_exporter", None) is not None:
                    self.normalized_exporter.record_collector_gap("net_proc", f"collection_failure:{e}")
                raise
            self._process_channel_records(net_events, self.network_collector, self.normalizer.normalize_network_event)

    def shutdown(self):
        """Gracefully terminates background delivery worker and flushes pending outbox events."""
        try:
            self._drain_pending_transitions()
            self.delivery_manager.process_outbox()
        except Exception:
            pass
        if getattr(self, "normalized_exporter", None) is not None:
            self.normalized_exporter.finalize_metadata()
        self.delivery_worker.stop()
        self.heartbeat_worker.stop()
