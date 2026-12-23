import logging
import dataclasses
import os
from pathlib import Path
from typing import Optional

from config.settings import config
from core.agent_identity import AgentIdentity
from collectors.auth_log_collector import AuthLogCollector
from collectors.process_collector import ProcessMonitorCollector
from collectors.network_collector import NetworkMonitorCollector
from normalizer.ubuntu_event_normalizer import UbuntuEventNormalizer
from detection.detector import DetectionEngine
from detection.native_features import UbuntuNativeFeatureExtractor
from output.builder import DetectionEventBuilder
from output.writer import DetectionEventWriter, NormalizedObservationExporter
from transport.outbox import Outbox, OutboxFullError, OutboxPayloadConflictError, TransitionOutbox
from transport.client import TransportClient, TransitionTransportClient
from transport.delivery import DeliveryManager
from transport.filter import ImportantEventFilter
from transport.worker import DeliveryWorker
from transport.heartbeat import HeartbeatWorker
from transport.ml_transport import (
    UbuntuMLDeliveryManager,
    UbuntuMLDeliveryWorker,
    UbuntuMLOutbox,
    UbuntuMLTransportClient,
    build_ubuntu_ml_observation_payload,
)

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

        # Isolated optional Ubuntu native ML observation pipeline (disabled by default; never blocks detection)
        self.ml_extractor: Optional[UbuntuNativeFeatureExtractor] = None
        self.ml_outbox: Optional[UbuntuMLOutbox] = None
        self.ml_delivery_manager: Optional[UbuntuMLDeliveryManager] = None
        self.ml_delivery_worker: Optional[UbuntuMLDeliveryWorker] = None

        # Endpoint-Local Native ML Inference (independent of central ML vector transport)
        from detection.local_ml_engine import UbuntuLocalMLEngine
        self.local_ml_engine = UbuntuLocalMLEngine(
            shadow_log_path=Path(config.data_dir) / "ml_local_shadow.jsonl",
            logger=self.logger,
        )
        self.logger.info("Endpoint local ML status: %s", self.local_ml_engine.status_summary())
        self._local_ml_extractor: Optional[UbuntuNativeFeatureExtractor] = (
            UbuntuNativeFeatureExtractor() if self.local_ml_engine.has_models else None
        )
        if getattr(config, "ubuntu_ml_transport_enabled", False):
            self.ml_extractor = UbuntuNativeFeatureExtractor()
            self.ml_outbox = UbuntuMLOutbox(
                config.ml_outbox_db_path,
                self.logger,
                max_pending=int(getattr(config, "ubuntu_ml_outbox_max_pending", 5000)),
            )
            ml_token = getattr(config, "soc_agent_api_token", "") or ""
            if ml_token:
                try:
                    ml_client = UbuntuMLTransportClient(
                        config.soc_ml_observations_api_url,
                        self.identity.agent_id,
                        ml_token,
                        environment=config.environment,
                        logger=self.logger,
                    )
                    self.ml_delivery_manager = UbuntuMLDeliveryManager(
                        self.ml_outbox, ml_client, logger=self.logger
                    )
                    self.ml_delivery_worker = UbuntuMLDeliveryWorker(
                        self.ml_delivery_manager, poll_interval=5.0, logger=self.logger
                    )
                except Exception as mle:
                    self.logger.warning(f"Failed to initialize UbuntuMLTransportClient: {mle}")

        self.heartbeat_worker = HeartbeatWorker(
            agent_id=self.identity.agent_id,
            os_type="linux",
            soc_api_url=config.soc_api_url,
            api_token=(getattr(config, "soc_agent_api_token", "") or config.soc_api_token),
            logger=self.logger,
            capabilities=[],
            heartbeat_interval=15.0,
            channel_health_provider=self.get_channel_health_summaries,
            channel_epoch_provider=lambda: {self.collector.channel: self.collector.current_epoch},
            strict_w4_envelope=True,
            simulation_mode=(self.execution_mode != "PRODUCTION"),
        )
        self.refresh_capabilities()

    def get_effective_capabilities(self) -> list:
        capabilities = ["AuthLog_SSH"]
        if self.process_collector is not None:
            capabilities.append("Proc_ProcessMonitor")
        if self.network_collector is not None:
            capabilities.append("Proc_SocketMonitor")
        capabilities.extend(["BLOCK_SOURCE", "KILL_PROCESS", "ISOLATE_HOST", "DISABLE_ACCOUNT"])
        if getattr(getattr(self, "heartbeat_worker", None), "_w4_ready", False):
            from response.contract import W4_ENDPOINT_CAPABILITY
            capabilities.append(W4_ENDPOINT_CAPABILITY)
        return capabilities

    def refresh_capabilities(self) -> list:
        effective = self.get_effective_capabilities()
        if hasattr(self, "heartbeat_worker") and self.heartbeat_worker:
            self.heartbeat_worker.update_capabilities(effective)
        return effective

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
        if self.ml_delivery_worker is not None:
            self.ml_delivery_worker.start()
        self.heartbeat_worker.start()

    def _emit_ml_observation(self, event_doc: dict, *, observation_kind: str, rule_triggered: bool = False, rule_detection_types=None) -> None:
        """Best-effort isolated enqueue of an Ubuntu native ML vector; never interrupts detection."""
        if self.ml_extractor is None or self.ml_outbox is None:
            return
        try:
            vec = self.ml_extractor.process_event(event_doc)
            payload = build_ubuntu_ml_observation_payload(
                vec,
                observation_kind=observation_kind,
                rule_triggered=rule_triggered,
                rule_detection_types=rule_detection_types,
            )
            self.ml_outbox.enqueue(payload)
        except Exception as exc:
            self.logger.debug(f"Ubuntu ML observation skipped ({observation_kind}): {exc}")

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

                # 2. Local Detection (+ Endpoint-Local ML shadow/hybrid inference)
                results = self.engine.process_event(normalized_event)
                det_types = [r.detection_type for r in results if getattr(r, "detection_type", None)]
                if getattr(self, "local_ml_engine", None) is not None and self.local_ml_engine.has_models and getattr(self, "_local_ml_extractor", None) is not None:
                    try:
                        from detection.local_ml_engine import build_ubuntu_ml_detection_result

                        vec_local = self._local_ml_extractor.process_event(normalized_event)
                        src_ev_id = str(normalized_event.get("event_id") or "")
                        ml_eval = self.local_ml_engine.evaluate_observation(
                            source_event_id=src_ev_id,
                            feature_dict=vec_local.to_ordered_feature_dict(),
                            rule_triggered=bool(det_types),
                            rule_detection_types=det_types,
                            can_predict=bool(getattr(vec_local, "can_predict", True)),
                            data_quality_status=str(getattr(vec_local, "data_quality_status", "CLEAN")),
                            experimental_demo_enabled=bool(getattr(config, "experimental_ml_demo_enabled", False)),
                        )
                        if results and ml_eval.get("ml_corroboration"):
                            for r in results:
                                if isinstance(r.evidence, dict):
                                    r.evidence["ml_corroboration"] = ml_eval["ml_corroboration"]
                        elif not results and (ml_eval.get("emit_ml_detection_event") or ml_eval.get("emit_experimental_ml_demo_event")):
                            ml_det = build_ubuntu_ml_detection_result(ml_eval, src_ev_id)
                            if ml_det is not None:
                                results = [ml_det]
                    except Exception as lml_exc:
                        self.logger.debug(f"Local Ubuntu ML inference skipped on {record_id}: {lml_exc}")
                self._emit_ml_observation(
                    normalized_event,
                    observation_kind="routine_source",
                    rule_triggered=bool(det_types),
                    rule_detection_types=det_types,
                )

                # 3. Build, Write & Durably Enqueue
                for result in results:
                    detection_event = DetectionEventBuilder.build(normalized_event, result)
                    if detection_event:
                        self.writer.write(detection_event)
                        event_dict = dataclasses.asdict(detection_event)
                        self._emit_ml_observation(
                            event_dict,
                            observation_kind="derived_detection",
                            rule_triggered=True,
                            rule_detection_types=[event_dict.get("detection_type")] if event_dict.get("detection_type") else [],
                        )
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
        if self.ml_delivery_worker is not None:
            self.ml_delivery_worker.stop()
        self.delivery_worker.stop()
        self.heartbeat_worker.stop()
