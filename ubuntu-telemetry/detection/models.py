from dataclasses import dataclass, field
from typing import Dict, Any, Optional

@dataclass
class DetectionResult:
    detected: bool
    detection_type: Optional[str] = None
    confidence: Optional[float] = None
    severity: Optional[str] = None
    detector_name: Optional[str] = None
    source_event_id: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    detector_version: Optional[str] = None
    rules_digest: Optional[str] = None
    thresholds: Optional[Dict[str, Any]] = None
    detector_config: Optional[Dict[str, Any]] = None
    model_artifact_digest: Optional[str] = None
    detector_manifest: Optional[Dict[str, Any]] = None
