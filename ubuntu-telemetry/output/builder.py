import hashlib
from typing import Dict, Any, Optional
from canonical import build_detector_revision_manifest, compute_detector_revision_hash, validate_epoch
from detection.models import DetectionResult
from .models import DetectionEvent

class DetectionEventBuilder:
    """
    Builds a fully normalized DetectionEvent conforming to the backend ingestion schema.
    Uses revision-scoped V2 detection IDs when V2 epoch-scoped source events are present,
    preserving legacy V1 pipe identity when schema_version != '2.0'.
    """
    @staticmethod
    def build(normalized_event: Dict[str, Any], result: DetectionResult) -> Optional[DetectionEvent]:
        if not result.detected:
            return None

        required_keys = ["agent_id", "hostname", "os", "timestamp"]
        for key in required_keys:
            if key not in normalized_event or not normalized_event[key]:
                raise ValueError(f"Normalized event missing required key: {key}")

        if not result.detection_type or result.confidence is None or not result.severity or not result.detector_name:
            raise ValueError("DetectionResult missing required fields")

        source_event_id = result.source_event_id or normalized_event.get("event_id")
        if not source_event_id:
            raise ValueError("Source event ID is missing")

        norm_evidence = normalized_event.get("evidence") or {}
        evidence = result.evidence.copy() if result.evidence else {}
        schema_version = (
            norm_evidence.get("schema_version")
            or normalized_event.get("schema_version")
            or evidence.get("schema_version")
            or "1.0"
        )
        det_version = str(getattr(result, "detector_version", None) or evidence.get("detector_version") or "1.0.0")
        rules_digest = str(
            getattr(result, "rules_digest", None)
            or evidence.get("rules_digest")
            or hashlib.sha256((result.detection_type or result.detector_name).encode("utf-8")).hexdigest()
        )
        raw_thresholds = getattr(result, "thresholds", None)
        thresholds = raw_thresholds if isinstance(raw_thresholds, dict) else (
            evidence.get("thresholds") if isinstance(evidence.get("thresholds"), dict) else {}
        )
        raw_config = getattr(result, "detector_config", None)
        detector_config = raw_config if isinstance(raw_config, dict) else (
            evidence.get("detector_config") if isinstance(evidence.get("detector_config"), dict) else {}
        )
        model_digest = str(
            getattr(result, "model_artifact_digest", None)
            or evidence.get("model_artifact_digest")
            or ""
        )
        manifest = build_detector_revision_manifest(
            detector_name=result.detector_name,
            detector_version=det_version,
            rules_digest=rules_digest,
            thresholds=thresholds,
            detector_config=detector_config,
            model_artifact_digest=model_digest,
        )
        detector_revision = compute_detector_revision_hash(manifest)

        if schema_version == "2.0":
            hash_input = f"{normalized_event['agent_id']}|{source_event_id}|{result.detection_type}|{detector_revision}".encode("utf-8")
        else:
            hash_input = f"{normalized_event['agent_id']}|{source_event_id}|{result.detection_type}|{result.detector_name}".encode("utf-8")
        detection_event_id = hashlib.sha256(hash_input).hexdigest()

        raw_channel = (
            evidence.get("channel")
            or norm_evidence.get("channel")
            or norm_evidence.get("source_name")
        )
        channel = str(raw_channel).strip() if isinstance(raw_channel, str) and raw_channel.strip() else None

        raw_epoch = evidence.get("channel_epoch", norm_evidence.get("channel_epoch"))
        channel_epoch: Optional[int] = None
        if raw_epoch is not None:
            channel_epoch = validate_epoch(raw_epoch)

        evidence["detector_version"] = det_version
        evidence["detector_revision"] = detector_revision
        evidence["detector_manifest"] = manifest
        evidence["schema_version"] = schema_version
        if channel:
            evidence["channel"] = channel
        if channel_epoch is not None:
            evidence["channel_epoch"] = channel_epoch

        for fld in (
            "source_name", "source_manifest", "record_id", "identity_type",
            "pid", "ppid", "uid", "process_name", "cmdline", "exe", "exe_accessible",
            "protocol", "local_ip", "local_port", "remote_ip", "remote_port",
            "state", "inode", "process_visibility", "visibility",
        ):
            if fld in norm_evidence and fld not in evidence:
                evidence[fld] = norm_evidence[fld]

        if "username" in normalized_event and "username" not in evidence and normalized_event["username"] is not None:
            evidence["username"] = normalized_event["username"]
        if "source_ip" in normalized_event and "source_ip" not in evidence and normalized_event["source_ip"] is not None:
            evidence["source_ip"] = normalized_event["source_ip"]

        return DetectionEvent(
            detection_event_id=detection_event_id,
            timestamp=normalized_event["timestamp"],
            agent_id=normalized_event["agent_id"],
            hostname=normalized_event["hostname"],
            os=normalized_event["os"],
            source_event_id=source_event_id,
            detection_type=result.detection_type,
            confidence=float(result.confidence),
            severity=result.severity.upper(),
            detector_name=result.detector_name,
            evidence=evidence,
            channel=channel,
            channel_epoch=channel_epoch,
            detector_version=det_version,
            detector_revision=detector_revision,
        )
