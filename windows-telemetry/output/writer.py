import copy
from datetime import datetime, timezone
import hashlib
import json
import os
import dataclasses
import logging
import time
from typing import Any, Dict, List
from detection.native_features import redact_sensitive_cli
from .models import DetectionEvent

_SENSITIVE_KEY_TOKENS = ("password", "passwd", "token", "secret", "api_key", "apikey", "credential", "authorization")


def _scrub_sensitive_mapping(obj: Any) -> Any:
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if k == "raw_xml":
                continue
            if any(tok in kl for tok in _SENSITIVE_KEY_TOKENS):
                cleaned[k] = "[REDACTED]"
            elif k in ("command_line", "parent_command_line", "cmdline") and isinstance(v, str):
                cleaned[k] = redact_sensitive_cli(v)
            else:
                cleaned[k] = _scrub_sensitive_mapping(v)
        return cleaned
    if isinstance(obj, list):
        return [_scrub_sensitive_mapping(x) for x in obj]
    return obj


class DetectionEventWriter:
    def __init__(self, output_dir: str, logger: logging.Logger, filename: str = "detections.jsonl"):
        self.output_dir = output_dir
        self.logger = logger
        self.output_file = os.path.join(self.output_dir, filename)
        
    def write(self, event: DetectionEvent):
        self.write_record(dataclasses.asdict(event))

    def write_record(self, event_dict: Dict[str, Any]):
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            json_str = json.dumps(event_dict, ensure_ascii=False)
            with open(self.output_file, "a", encoding="utf-8") as f:
                f.write(json_str + "\n")
        except Exception as e:
            self.logger.error(f"Failed to write record to {self.output_file}: {e}")
            raise RuntimeError(f"Output writer failure: {e}")


class NormalizedObservationExporter:
    """
    Optional, disabled-by-default, bounded append-only research exporter for pre-detection
    normalized Windows events. Failures are isolated and never block detection/outbox/checkpoints.
    """

    def __init__(
        self,
        output_dir: str,
        logger: logging.Logger,
        *,
        enabled: bool = False,
        filename: str = "normalized_events.jsonl",
        max_file_bytes: int = 5 * 1024 * 1024,
        max_retained_files: int = 5,
        max_total_bytes: int = 20 * 1024 * 1024,
        metadata_flush_interval_seconds: float = 2.0,
        metadata_flush_interval_events: int = 25,
        replace_retry_attempts: int = 8,
        replace_retry_base_delay_seconds: float = 0.01,
    ):
        self.output_dir = output_dir
        self.logger = logger
        self.enabled = bool(enabled)
        self.filename = filename
        self.output_file = os.path.join(self.output_dir, filename)
        meta_name = (
            "normalized_capture_metadata.json"
            if filename == "normalized_events.jsonl"
            else f"{filename}.capture_metadata.json"
        )
        self.metadata_file = os.path.join(self.output_dir, meta_name)
        self.max_file_bytes = max(4096, int(max_file_bytes))
        self.max_retained_files = max(1, int(max_retained_files))
        self.max_total_bytes = max(self.max_file_bytes, int(max_total_bytes))
        self.metadata_flush_interval_seconds = max(0.0, float(metadata_flush_interval_seconds))
        self.metadata_flush_interval_events = max(1, int(metadata_flush_interval_events))
        self.replace_retry_attempts = max(1, int(replace_retry_attempts))
        self.replace_retry_base_delay_seconds = max(0.0, float(replace_retry_base_delay_seconds))
        self._last_meta_flush_mono = 0.0
        self._events_since_meta_flush = 0
        self._metadata_written = False
        self._error_logged = False
        self._stats: Dict[str, Any] = {
            "schema_version": "normalized_capture_metadata_v1",
            "os": "windows",
            "active_file": self.filename,
            "max_file_bytes": self.max_file_bytes,
            "max_retained_files": self.max_retained_files,
            "max_total_bytes": self.max_total_bytes,
            "exported_observations_total": 0,
            "routine_non_alert_exported_total": 0,
            "alert_tagged_exported_total": 0,
            "exported_bytes_total": 0,
            "exporter_write_attempts": 0,
            "exporter_write_failures": 0,
            "last_exporter_error": None,
            "rotation_count": 0,
            "expired_files_removed_count": 0,
            "expired_bytes_removed_total": 0,
            "first_observed_utc": None,
            "last_observed_utc": None,
            "observed_channels": [],
            "collector_visibility_gaps": [],
            "retained_files": [],
        }
        self._loaded_existing = False

    def _ensure_loaded_stats(self) -> None:
        if self._loaded_existing:
            return
        self._loaded_existing = True
        if not os.path.isfile(self.metadata_file):
            return
        try:
            with open(self.metadata_file, "r", encoding="utf-8") as f:
                prior = json.load(f)
            if isinstance(prior, dict) and prior.get("schema_version") == "normalized_capture_metadata_v1":
                for key in (
                    "exported_observations_total",
                    "routine_non_alert_exported_total",
                    "alert_tagged_exported_total",
                    "exported_bytes_total",
                    "exporter_write_attempts",
                    "exporter_write_failures",
                    "rotation_count",
                    "expired_files_removed_count",
                    "expired_bytes_removed_total",
                ):
                    if isinstance(prior.get(key), int):
                        self._stats[key] = prior[key]
                for key in ("first_observed_utc", "last_observed_utc", "last_exporter_error"):
                    if prior.get(key) is not None:
                        self._stats[key] = prior[key]
                if isinstance(prior.get("observed_channels"), list):
                    self._stats["observed_channels"] = sorted({str(c) for c in prior["observed_channels"] if c})
                if isinstance(prior.get("collector_visibility_gaps"), list):
                    self._stats["collector_visibility_gaps"] = list(prior["collector_visibility_gaps"])
        except Exception:
            pass

    @staticmethod
    def _file_digest_and_lines(path: str) -> Dict[str, Any]:
        h = hashlib.sha256()
        lines = 0
        size = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                lines += chunk.count(b"\n")
                size += len(chunk)
        return {
            "filename": os.path.basename(path),
            "byte_size": size,
            "line_count": lines,
            "sha256": h.hexdigest(),
        }

    def _collect_retained_files(self, include_hashes: bool = True) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        ordered_paths: List[str] = []
        for idx in range(self.max_retained_files, 0, -1):
            p = f"{self.output_file}.{idx}"
            if os.path.isfile(p):
                ordered_paths.append(p)
        if os.path.isfile(self.output_file):
            ordered_paths.append(self.output_file)
        for p in ordered_paths:
            if include_hashes:
                entries.append(self._file_digest_and_lines(p))
            else:
                entries.append({"filename": os.path.basename(p), "byte_size": os.path.getsize(p)})
        return entries

    def _replace_with_retry(self, src: str, dst: str) -> None:
        """Retry transient Windows sharing locks (`PermissionError` / WinError 5) during atomic replace."""
        attempts = self.replace_retry_attempts
        for attempt in range(attempts):
            try:
                os.replace(src, dst)
                return
            except PermissionError:
                if attempt + 1 >= attempts:
                    raise
                delay = min(0.05, self.replace_retry_base_delay_seconds * (attempt + 1))
                if delay > 0:
                    time.sleep(delay)

    def _write_metadata(self, include_hashes: bool = True, force_hashes: bool = False) -> None:
        os.makedirs(self.output_dir, exist_ok=True)
        total_retained = 0
        for idx in range(1, self.max_retained_files + 1):
            p = f"{self.output_file}.{idx}"
            if os.path.isfile(p):
                total_retained += os.path.getsize(p)
        if os.path.isfile(self.output_file):
            total_retained += os.path.getsize(self.output_file)
        do_hash = bool(force_hashes or (include_hashes and total_retained <= 2 * 1024 * 1024))
        self._stats["retained_files"] = self._collect_retained_files(include_hashes=do_hash)
        self._stats["updated_at_utc"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        tmp_meta = f"{self.metadata_file}.tmp"
        try:
            with open(tmp_meta, "w", encoding="utf-8", newline="\n") as f:
                json.dump(self._stats, f, indent=2, sort_keys=True)
                f.write("\n")
            self._replace_with_retry(tmp_meta, self.metadata_file)
            self._last_meta_flush_mono = time.monotonic()
            self._events_since_meta_flush = 0
            self._metadata_written = True
        except Exception:
            try:
                if os.path.exists(tmp_meta):
                    os.remove(tmp_meta)
            except OSError:
                pass
            raise

    def _rotate_and_prune(self) -> bool:
        rotated = False
        if os.path.exists(self.output_file) and os.path.getsize(self.output_file) >= self.max_file_bytes:
            oldest = f"{self.output_file}.{self.max_retained_files}"
            if os.path.exists(oldest):
                exp_sz = os.path.getsize(oldest)
                os.remove(oldest)
                self._stats["expired_files_removed_count"] += 1
                self._stats["expired_bytes_removed_total"] += exp_sz
            for idx in range(self.max_retained_files - 1, 0, -1):
                src = f"{self.output_file}.{idx}"
                dst = f"{self.output_file}.{idx + 1}"
                if os.path.exists(src):
                    self._replace_with_retry(src, dst)
            self._replace_with_retry(self.output_file, f"{self.output_file}.1")
            self._stats["rotation_count"] += 1
            rotated = True

        # Enforce total disk quota across active + rotated files
        candidates = []
        for idx in range(1, self.max_retained_files + 1):
            p = f"{self.output_file}.{idx}"
            if os.path.exists(p):
                candidates.append((idx, p, os.path.getsize(p)))
        active_sz = os.path.getsize(self.output_file) if os.path.exists(self.output_file) else 0
        total = active_sz + sum(sz for _, _, sz in candidates)
        for _, p, sz in sorted(candidates, reverse=True):
            if total <= self.max_total_bytes:
                break
            os.remove(p)
            total -= sz
            self._stats["expired_files_removed_count"] += 1
            self._stats["expired_bytes_removed_total"] += sz
        return rotated

    def record_collector_gap(self, channel: str, reason: str, *, gap_kind: str = "collector_error") -> bool:
        """Record a collector visibility or channel collection failure without affecting pipeline execution."""
        if not self.enabled:
            return False
        try:
            self._ensure_loaded_stats()
            ch_name = str(channel or "unknown").strip() or "unknown"
            gkind = str(gap_kind or "collector_error").strip()
            now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            gaps: List[Dict[str, Any]] = list(self._stats.get("collector_visibility_gaps") or [])
            matched = None
            for item in gaps:
                if item.get("channel") == ch_name and item.get("gap_kind") == gkind:
                    matched = item
                    break
            if matched is None:
                gaps.append(
                    {
                        "channel": ch_name,
                        "gap_kind": gkind,
                        "reason": str(reason or "")[:300],
                        "count": 1,
                        "last_recorded_utc": now_utc,
                    }
                )
            else:
                matched["count"] = int(matched.get("count", 0)) + 1
                matched["reason"] = str(reason or "")[:300]
                matched["last_recorded_utc"] = now_utc
            self._stats["collector_visibility_gaps"] = gaps
            self._write_metadata(include_hashes=False)
            return True
        except Exception as e:
            if not self._error_logged:
                self.logger.warning(f"Optional research metadata update failed cleanly: {e}")
                self._error_logged = True
            return False

    def finalize_metadata(self) -> bool:
        """Flush exact retained-file hashes, byte totals, and completeness counters safely."""
        if not self.enabled:
            return False
        try:
            self._ensure_loaded_stats()
            self._write_metadata(include_hashes=True, force_hashes=True)
            return True
        except Exception as e:
            if not self._error_logged:
                self.logger.warning(f"Optional research metadata finalization failed cleanly: {e}")
                self._error_logged = True
            return False

    def export_observation(self, normalized_event: Dict[str, Any]) -> bool:
        """Deep-copy, redact, tag provenance, and safely append a pre-detection observation."""
        if not self.enabled:
            return False
        self._ensure_loaded_stats()
        self._stats["exporter_write_attempts"] += 1
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            safe_copy = _scrub_sensitive_mapping(copy.deepcopy(normalized_event))
            evidence = safe_copy.get("evidence")
            if not isinstance(evidence, dict):
                evidence = {}
            evidence["capture_record_kind"] = "original_normalized_observation"
            safe_copy["evidence"] = evidence
            line = json.dumps(safe_copy, ensure_ascii=False)
            payload_bytes = (line + "\n").encode("utf-8")
            rotated = self._rotate_and_prune()
            with open(self.output_file, "ab") as f:
                f.write(payload_bytes)
            self._stats["exported_observations_total"] += 1
            if safe_copy.get("detection_type") is None:
                self._stats["routine_non_alert_exported_total"] += 1
            else:
                self._stats["alert_tagged_exported_total"] += 1
            self._stats["exported_bytes_total"] += len(payload_bytes)
            ts = str(safe_copy.get("timestamp") or "").strip()
            if ts:
                first_ts = self._stats.get("first_observed_utc")
                last_ts = self._stats.get("last_observed_utc")
                if not first_ts or ts < first_ts:
                    self._stats["first_observed_utc"] = ts
                if not last_ts or ts > last_ts:
                    self._stats["last_observed_utc"] = ts
            ch = str(evidence.get("log_name") or evidence.get("channel") or "").strip()
            if ch:
                ch_set = set(self._stats.get("observed_channels") or [])
                if ch not in ch_set:
                    ch_set.add(ch)
                    self._stats["observed_channels"] = sorted(ch_set)
            self._events_since_meta_flush += 1
            now_mono = time.monotonic()
            should_flush_meta = (
                rotated
                or not self._metadata_written
                or not os.path.exists(self.metadata_file)
                or self._events_since_meta_flush >= self.metadata_flush_interval_events
                or (now_mono - self._last_meta_flush_mono) >= self.metadata_flush_interval_seconds
            )
            if should_flush_meta:
                total_retained_bytes = os.path.getsize(self.output_file)
                self._write_metadata(include_hashes=rotated or total_retained_bytes <= 2 * 1024 * 1024)
            return True
        except Exception as e:
            self._stats["exporter_write_failures"] += 1
            self._stats["last_exporter_error"] = str(e)[:300]
            try:
                self._write_metadata(include_hashes=False)
            except Exception:
                pass
            if not self._error_logged:
                self.logger.warning(f"Optional research normalized export failed cleanly without blocking pipeline: {e}")
                self._error_logged = True
            return False
