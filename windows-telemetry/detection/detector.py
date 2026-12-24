from typing import List, Dict, Any, Optional, Tuple
from collections import OrderedDict
import os
import logging
from .models import DetectionResult
from .rules import (
    BruteForceRule,
    SuspiciousPowerShellRule,
    SuspiciousLolbinsDownloadRule,
    ReconnaissanceCommandsRule,
    DefenseEvasionRule,
    SecurityLogClearedRule,
    PrivilegeAccountChangeRule,
    PersistenceExecutionRule,
    DnsAnomalyRule,
    SuspiciousProcessRelationshipRule,
)
from .correlation import (
    PasswordSprayRule,
    AuthenticationFailureSuccessRule,
    ProcessNetworkCorrelationRule,
    DiscoveryBurstRule,
    DnsFailureBurstRule,
    parse_event_timestamp_utc,
)
from .threat_expansion_rules import (
    WindowsPhishingRule,
    WindowsCredentialTheftRule,
    WindowsLateralMovementRule,
    WindowsDataExfiltrationRule,
    WindowsDosFloodRule,
    WindowsSupplyChainRule,
    WindowsInsiderThreatRule,
)
from .manifest import build_detector_revision_manifest, compute_detector_revision_hash
from .xgboost_detector import XGBoostDetector, ModelNotAvailableError

import re


class ProcessAlertDeduplicator:
    """
    Bounded detector-aware deduplicator for process-instance and Security 4688 <-> Sysmon 1
    cross-source duplicate detections. Never merges distinct detection_types or unrelated
    process instances sharing only a PID or basename.
    """

    SUPPORTED_DETECTION_TYPES = frozenset({
        "windows_powershell_execution",
        "windows_lolbin_download",
        "windows_reconnaissance",
        "windows_defense_evasion",
        "windows_persistence_execution",
        "windows_suspicious_process_relationship",
        "windows_phishing_indicator",
        "windows_credential_theft",
        "windows_lateral_movement",
        "windows_data_exfiltration",
        "windows_supply_chain_indicator",
        "windows_insider_threat",
    })

    def __init__(
        self,
        *,
        max_entries: int = 4096,
        guid_dedup_window_seconds: float = 300.0,
        cross_source_window_seconds: float = 2.0,
    ):
        self.max_entries = int(max_entries)
        self.guid_dedup_window_seconds = float(guid_dedup_window_seconds)
        self.cross_source_window_seconds = float(cross_source_window_seconds)
        self._guid_cache: "OrderedDict[tuple, Dict[str, Any]]" = OrderedDict()
        self._cross_cache: "OrderedDict[tuple, Dict[str, Any]]" = OrderedDict()
        self.metrics: Dict[str, int] = {
            "exact_instance_suppressed": 0,
            "cross_source_suppressed": 0,
            "evictions": 0,
        }
        self.suppression_log: List[Dict[str, Any]] = []

    def _evict_if_needed(self, cache: "OrderedDict[tuple, Dict[str, Any]]") -> None:
        while len(cache) > self.max_entries:
            cache.popitem(last=False)
            self.metrics["evictions"] += 1

    def _record_suppression(self, reason: str, detector_name: str, detection_type: str, source_event_id: Optional[str]) -> None:
        if len(self.suppression_log) >= 512:
            self.suppression_log.pop(0)
        self.suppression_log.append(
            {
                "reason": reason,
                "detector_name": detector_name,
                "detection_type": detection_type,
                "source_event_id": source_event_id,
            }
        )

    def should_suppress(self, normalized_event: Dict[str, Any], result: DetectionResult) -> Optional[str]:
        if result.detection_type not in self.SUPPORTED_DETECTION_TYPES:
            return None

        evidence = normalized_event.get("evidence") or {}
        event_time = parse_event_timestamp_utc(normalized_event.get("timestamp"))
        if event_time is None:
            return None

        agent_id = str(normalized_event.get("agent_id") or "").strip()
        hostname = str(normalized_event.get("hostname") or "").strip()
        if not agent_id or not hostname:
            return None

        manifest = build_detector_revision_manifest(
            detector_name=result.detector_name,
            detector_version=result.detector_version,
            rules_digest=result.rules_digest,
            thresholds=result.thresholds,
            detector_config=result.detector_config,
            model_artifact_digest=result.model_artifact_digest,
        )
        det_rev = compute_detector_revision_hash(manifest)

        # 1. Exact process-instance deduplication via process_guid
        pguid = str(evidence.get("process_guid") or "").strip()
        pcreat = str(evidence.get("process_creation_time") or "").strip()
        epoch = evidence.get("channel_epoch")
        if pguid:
            gkey = (result.detector_name, det_rev, result.detection_type, agent_id, hostname, epoch, pguid, pcreat)
            prev = self._guid_cache.get(gkey)
            if prev is not None and abs((event_time - prev["event_time"]).total_seconds()) <= self.guid_dedup_window_seconds:
                self.metrics["exact_instance_suppressed"] += 1
                self._record_suppression("exact_process_guid_duplicate", result.detector_name, result.detection_type, normalized_event.get("event_id"))
                return "exact_process_guid_duplicate"
            self._guid_cache[gkey] = {"event_time": event_time, "agent_id": agent_id}
            self._guid_cache.move_to_end(gkey)
            self._evict_if_needed(self._guid_cache)

        # 2. Cross-source Security 4688 <-> Sysmon 1 deduplication (probabilistic; preserves conflicting/stronger evidence)
        pid = evidence.get("process_id")
        full_path = str(evidence.get("process_name") or "").replace("\\", "/").strip().lower()
        pname = full_path.rsplit("/", 1)[-1]
        cmd = str(evidence.get("command_line") or "").strip()
        logon_id = str(evidence.get("subject_logon_id") or evidence.get("logon_id") or "").strip()
        sev_ranks = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        sev_rank = sev_ranks.get(str(result.severity or "").strip().lower(), 0)
        if pid is not None and pname and cmd:
            ckey = (result.detector_name, det_rev, result.detection_type, agent_id, hostname, str(pid), pname, cmd)
            prev_c = self._cross_cache.get(ckey)
            if prev_c is not None:
                dt_sec = abs((event_time - prev_c["event_time"]).total_seconds())
                prev_path = prev_c.get("full_path", "")
                path_compatible = (
                    not ("/" in full_path and "/" in prev_path)
                    or full_path == prev_path
                )
                prev_logon = prev_c.get("logon_id", "")
                logon_compatible = (logon_id == prev_logon)
                prev_pcreat = prev_c.get("process_creation_time", "")
                pcreat_compatible = (
                    not (pcreat and prev_pcreat)
                    or pcreat == prev_pcreat
                )
                stronger_evidence = (
                    sev_rank > prev_c.get("severity_rank", 0)
                    or float(result.confidence) > float(prev_c.get("confidence", 0.0)) + 1e-6
                )
                if (
                    dt_sec <= self.cross_source_window_seconds
                    and path_compatible
                    and logon_compatible
                    and pcreat_compatible
                    and not stronger_evidence
                ):
                    self.metrics["cross_source_suppressed"] += 1
                    self._record_suppression(
                        "cross_source_4688_sysmon1_probabilistic_duplicate",
                        result.detector_name,
                        result.detection_type,
                        normalized_event.get("event_id"),
                    )
                    return "cross_source_4688_sysmon1_probabilistic_duplicate"
            self._cross_cache[ckey] = {
                "event_time": event_time,
                "logon_id": logon_id,
                "full_path": full_path,
                "process_creation_time": pcreat,
                "severity_rank": sev_rank,
                "confidence": float(result.confidence),
                "agent_id": agent_id,
            }
            self._cross_cache.move_to_end(ckey)
            self._evict_if_needed(self._cross_cache)

        return None

    def invalidate_agent(self, agent_id: Optional[str]) -> None:
        if agent_id is None:
            self._guid_cache.clear()
            self._cross_cache.clear()
            return
        for cache in (self._guid_cache, self._cross_cache):
            for k in [k for k, v in cache.items() if v.get("agent_id") == agent_id]:
                cache.pop(k, None)

    def reset_state(self) -> None:
        self._guid_cache.clear()
        self._cross_cache.clear()
        self.suppression_log.clear()
        for k in self.metrics:
            self.metrics[k] = 0

class DetectionEngine:
    def __init__(
        self,
        logger: logging.Logger,
        detector_version: Optional[str] = None,
        ml_mode: Optional[str] = None,
        ml_model_path: Optional[str] = None,
        ml_manifest_path: Optional[str] = None,
    ):
        self.logger = logger
        if detector_version is not None:
            stripped = str(detector_version).strip()
            if not stripped:
                raise ValueError("detector_version cannot be empty or whitespace-only.")
            if not re.match(r"^\d+\.\d+\.\d+$", stripped):
                raise ValueError(f"detector_version must be valid SemVer 'X.Y.Z', got '{detector_version}'")
            self.detector_version = stripped
        elif "WINDOWS_DETECTOR_VERSION" in os.environ:
            raw_env = os.environ["WINDOWS_DETECTOR_VERSION"].strip()
            if not raw_env:
                raise ValueError("WINDOWS_DETECTOR_VERSION cannot be empty or whitespace-only.")
            if not re.match(r"^\d+\.\d+\.\d+$", raw_env):
                raise ValueError(f"WINDOWS_DETECTOR_VERSION must be valid SemVer 'X.Y.Z', got '{raw_env}'")
            self.detector_version = raw_env
        else:
            self.detector_version = "1.0.0"

        if self.detector_version == "1.0.0":
            logger.warning("Stale detector version 1.0.0 detected; this version is deprecated and incompatible with Phase 2.1 production payloads.")

        # Rules and models initialized here
        self.rules = [
            BruteForceRule(logger=logger, detector_version=self.detector_version),
            SuspiciousPowerShellRule(detector_version=self.detector_version),
            SuspiciousLolbinsDownloadRule(detector_version=self.detector_version),
            ReconnaissanceCommandsRule(detector_version=self.detector_version),
            DefenseEvasionRule(detector_version=self.detector_version),
            SecurityLogClearedRule(detector_version=self.detector_version),
            PrivilegeAccountChangeRule(detector_version=self.detector_version),
            PersistenceExecutionRule(detector_version=self.detector_version),
            DnsAnomalyRule(detector_version=self.detector_version),
            SuspiciousProcessRelationshipRule(detector_version=self.detector_version),
            PasswordSprayRule(detector_version=self.detector_version),
            AuthenticationFailureSuccessRule(detector_version=self.detector_version),
            ProcessNetworkCorrelationRule(detector_version=self.detector_version),
            DiscoveryBurstRule(detector_version=self.detector_version),
            DnsFailureBurstRule(detector_version=self.detector_version),
            WindowsPhishingRule(detector_version=self.detector_version),
            WindowsCredentialTheftRule(detector_version=self.detector_version),
            WindowsLateralMovementRule(detector_version=self.detector_version),
            WindowsDataExfiltrationRule(detector_version=self.detector_version),
            WindowsDosFloodRule(detector_version=self.detector_version),
            WindowsSupplyChainRule(detector_version=self.detector_version),
            WindowsInsiderThreatRule(detector_version=self.detector_version),
        ]
        self.process_deduplicator = ProcessAlertDeduplicator()
        self.ml_detector = XGBoostDetector(
            logger,
            model_path=ml_model_path,
            manifest_path=ml_manifest_path,
            ml_mode=ml_mode,
            detector_version=self.detector_version,
        )
        self.ml_mode = self.ml_detector.ml_mode
        self._pending_shadow_records: List[Dict[str, Any]] = []

    def ml_health_status(self) -> Dict[str, Any]:
        return self.ml_detector.health_status()

    def notify_channel_gap(self, agent_id: Optional[str], channel: str) -> None:
        if hasattr(self, "process_deduplicator"):
            self.process_deduplicator.invalidate_agent(agent_id)
        for rule in self.rules:
            if hasattr(rule, "notify_channel_gap"):
                try:
                    rule.notify_channel_gap(agent_id, channel)
                except Exception as e:
                    self.logger.warning(f"Correlation gap invalidation error on {getattr(rule, 'name', 'rule')}: {e}")

    def get_correlation_metrics(self) -> Dict[str, Dict[str, int]]:
        metrics: Dict[str, Dict[str, int]] = {}
        for rule in self.rules:
            if hasattr(rule, "get_state_metrics"):
                metrics[getattr(rule, "detector_name", "unknown")] = rule.get_state_metrics()
        return metrics

    def drain_shadow_records(self) -> List[Dict[str, Any]]:
        records = list(self._pending_shadow_records)
        self._pending_shadow_records.clear()
        return records


    def process_event(self, normalized_event: Dict[str, Any]) -> List[DetectionResult]:
        """
        Consumes a normalized event and runs deterministic rules and ML detectors.
        Returns a list of DetectionResults. Does NOT mutate the input event.
        """
        results = []
        
        # 1. Deterministic Rules
        for rule in self.rules:
            try:
                result = rule.evaluate(normalized_event)
                if result:
                    if not result.rules_digest and hasattr(rule, "get_rules_digest"):
                        result.rules_digest = rule.get_rules_digest()
                    if result.thresholds is None and hasattr(rule, "get_thresholds"):
                        result.thresholds = rule.get_thresholds()
                    if result.detector_config is None and hasattr(rule, "get_detector_config"):
                        result.detector_config = rule.get_detector_config()
                    if hasattr(rule, "detector_version"):
                        result.detector_version = rule.detector_version
                    if hasattr(rule, "detector_name") and not getattr(result, "detector_name", None):
                        result.detector_name = rule.detector_name
                    if hasattr(self, "process_deduplicator") and self.process_deduplicator.should_suppress(normalized_event, result):
                        continue
                    results.append(result)
            except NotImplementedError as e:
                self.logger.warning(f"Rule {rule.name} blocked: {e}")
            except Exception as e:
                self.logger.error(f"Rule {rule.name} failed during evaluation: {e}")

        # 2. ML Detector (disabled | shadow | hybrid)
        if self.ml_mode == "shadow":
            try:
                shadow_score = self.ml_detector.score_event(normalized_event)
                if shadow_score is not None:
                    shadow_score["agent_id"] = normalized_event.get("agent_id")
                    shadow_score["hostname"] = normalized_event.get("hostname")
                    shadow_score["bruteforce_rule_triggered"] = any(
                        r.detector_name == "windows_bruteforce_rule" for r in results
                    )
                    if len(self._pending_shadow_records) >= 10000:
                        self._pending_shadow_records.pop(0)
                    self._pending_shadow_records.append(shadow_score)
            except ModelNotAvailableError as e:
                self.logger.warning(f"ML Detector skipped: {e}")
            except Exception as e:
                self.logger.error(f"ML Detector failed during shadow evaluation: {e}")
        elif self.ml_mode == "hybrid":
            try:
                ml_result = self.ml_detector.evaluate(normalized_event)
                if ml_result:
                    results.append(ml_result)
            except ModelNotAvailableError as e:
                self.logger.warning(f"ML Detector skipped: {e}")
            except Exception as e:
                self.logger.error(f"ML Detector failed during evaluation: {e}")

        return results
