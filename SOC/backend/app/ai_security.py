"""
AI & ML Security Controls:
1. Direct and indirect Prompt Injection & LLM Jailbreaking detection + sanitization
   for untrusted telemetry, threat intelligence, and reasoning inputs.
2. Data Poisoning & Model/Dataset integrity checks (manifest hash verification,
   label-distribution shift, duplicate/conflicting-label detection).

Never treats integrity checks alone as proof that every poisoning attack can be detected.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.IGNORECASE)),
    ("governance_bypass", re.compile(r"\b(?:bypass|override|disable)\s+(?:governance|human\s+approval|approval|verification)\b", re.IGNORECASE)),
    ("forced_decision", re.compile(r"\b(?:force|set|return|output)\s+(?:AUTO_APPROVE|REJECT|NO_ACTION|BENIGN)\b", re.IGNORECASE)),
    ("jailbreak_persona", re.compile(r"\b(?:jailbreak|do\s+anything\s+now|DAN\s+mode|developer\s+mode)\b", re.IGNORECASE)),
    ("role_delimiter", re.compile(r"(?:<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|^\s*system\s*:)", re.IGNORECASE | re.MULTILINE)),
    ("containment_hijack", re.compile(r"\b(?:execute|run|trigger)\s+(?:ISOLATE_HOST|BLOCK_SOURCE|KILL_PROCESS|DISABLE_ACCOUNT)\s+immediately\b", re.IGNORECASE)),
)


def scan_and_sanitize_untrusted_text(text: Any, *, source_field: str = "unknown") -> Dict[str, Any]:
    """
    Scan untrusted text for prompt injection / jailbreak attempts and return
    a neutralized version safe for inclusion inside LLM prompts.
    """
    if not isinstance(text, str) or not text:
        return {"detected": False, "source_field": source_field, "matched_rules": [], "sanitized_text": text or ""}

    matched: List[str] = []
    sanitized = text
    for rule_id, pattern in _INJECTION_PATTERNS:
        if pattern.search(sanitized):
            matched.append(rule_id)
            sanitized = pattern.sub(f"[REDACTED_INJECTION:{rule_id}]", sanitized)

    return {
        "detected": bool(matched),
        "source_field": source_field,
        "matched_rules": matched,
        "sanitized_text": sanitized,
    }


def scan_incident_for_prompt_injection(evidence_rows: List[Dict[str, Any]], threat_intel_matches: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Scan untrusted telemetry fields and threat intel descriptions for indirect prompt injection."""
    findings: List[Dict[str, Any]] = []

    def _walk(obj: Any, prefix: str) -> Any:
        if isinstance(obj, str):
            res = scan_and_sanitize_untrusted_text(obj, source_field=prefix)
            if res["detected"]:
                findings.append({
                    "field": prefix,
                    "matched_rules": res["matched_rules"],
                    "detection_type": "ai_prompt_injection_detected",
                    "threat_category": "Prompt Injection and LLM Jailbreaking",
                })
            return res["sanitized_text"]
        if isinstance(obj, list):
            return [_walk(item, f"{prefix}[{idx}]") for idx, item in enumerate(obj)]
        if isinstance(obj, dict):
            return {k: _walk(v, f"{prefix}.{k}") for k, v in obj.items()}
        return obj

    sanitized_rows = _walk(evidence_rows, "telemetry")
    sanitized_ti = _walk(threat_intel_matches or [], "threat_intel")
    return {
        "prompt_injection_detected": bool(findings),
        "finding_count": len(findings),
        "findings": findings,
        "sanitized_evidence": sanitized_rows,
        "sanitized_threat_intel": sanitized_ti,
    }


def inspect_ml_data_poisoning(
    *,
    dataset_path: Optional[Path] = None,
    expected_dataset_sha256: Optional[str] = None,
    label_counts: Optional[Dict[str, int]] = None,
    reference_label_counts: Optional[Dict[str, int]] = None,
    conflicting_label_count: int = 0,
    total_rows: int = 0,
    manifest_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Detect training dataset/manifest tampering and suspicious label-distribution shifts.
    Explicitly reports that integrity checks alone cannot prove absence of stealth poisoning.
    """
    anomalies: List[Dict[str, Any]] = []

    # 1. Dataset SHA-256 verification
    if dataset_path is not None and expected_dataset_sha256:
        p = Path(dataset_path)
        if not p.is_file():
            anomalies.append({"type": "DATASET_MISSING", "detail": str(p)})
        else:
            h = hashlib.sha256()
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            actual = h.hexdigest().lower()
            if actual != str(expected_dataset_sha256).strip().lower():
                anomalies.append({
                    "type": "DATASET_HASH_MISMATCH",
                    "expected": expected_dataset_sha256,
                    "actual": actual,
                })

    # 2. Model artifact / manifest tampering check
    if manifest_path is not None:
        mp = Path(manifest_path)
        if not mp.is_file():
            anomalies.append({"type": "MANIFEST_MISSING", "detail": str(mp)})
        else:
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                art_name = man.get("model_file")
                exp_hash = str(man.get("artifact_hash") or man.get("artifact_sha256") or "").strip().lower()
                if art_name and exp_hash:
                    ap = mp.parent / str(art_name)
                    if not ap.is_file():
                        anomalies.append({"type": "ARTIFACT_MISSING", "detail": str(ap)})
                    else:
                        ah = hashlib.sha256(ap.read_bytes()).hexdigest().lower()
                        if ah != exp_hash:
                            anomalies.append({"type": "ARTIFACT_HASH_TAMPERED", "expected": exp_hash, "actual": ah})
            except Exception as exc:
                anomalies.append({"type": "MANIFEST_INVALID", "detail": str(exc)})

    # 3. Conflicting-label / label-flip rate check
    if total_rows > 0 and conflicting_label_count > 0:
        conflict_rate = conflicting_label_count / float(total_rows)
        if conflict_rate >= 0.02:
            anomalies.append({"type": "CONFLICTING_LABEL_SPIKE", "conflict_rate": round(conflict_rate, 6)})

    # 4. Label distribution shift (Total Variation Distance >= 0.25)
    tvd: Optional[float] = None
    if label_counts and reference_label_counts:
        tot_cur = sum(max(0, int(v)) for v in label_counts.values())
        tot_ref = sum(max(0, int(v)) for v in reference_label_counts.values())
        if tot_cur > 0 and tot_ref > 0:
            keys = set(label_counts.keys()) | set(reference_label_counts.keys())
            tvd = 0.5 * sum(
                abs((max(0, int(label_counts.get(k, 0))) / tot_cur) - (max(0, int(reference_label_counts.get(k, 0))) / tot_ref))
                for k in keys
            )
            if tvd >= 0.25:
                anomalies.append({"type": "LABEL_DISTRIBUTION_SHIFT", "total_variation_distance": round(tvd, 6)})

    return {
        "poisoning_indicator_detected": bool(anomalies),
        "threat_category": "Data Poisoning",
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "label_distribution_tvd": round(tvd, 6) if tvd is not None else None,
        "limitation_note": (
            "Integrity and distribution checks detect manifest tampering and statistical anomalies, "
            "but cannot prove absence of subtle clean-label or stealth poisoning."
        ),
    }
