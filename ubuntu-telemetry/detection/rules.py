from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import hashlib
import heapq
import logging
import math
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from canonical import canonicalize_tgam_rcc_v1
from .models import DetectionResult


def _compute_canonical_digest(payload: Dict[str, Any]) -> str:
    """Computes deterministic TGAM-RCC-v1 SHA-256 hex digest."""
    return hashlib.sha256(canonicalize_tgam_rcc_v1(payload)).hexdigest()


def _validate_int_bound(value: Any, name: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _validate_float_bound(
    value: Any, name: str, minimum: float, inclusive: bool = True
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a float or int, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value}")
    if (inclusive and fval < minimum) or (not inclusive and fval <= minimum):
        op = ">=" if inclusive else ">"
        raise ValueError(f"{name} must be {op} {minimum}, got {value}")
    return fval


def _normalize_utc_datetime(dt: datetime) -> datetime:
    """Normalizes timezone-naive datetimes to UTC and converts aware ones to UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_utc_timestamp(ts_val: Any) -> datetime:
    """
    Parses ISO-8601 timestamp string into a UTC-aware datetime.
    Rejects non-string, empty, or malformed timestamps; normalizes naive inputs to UTC
    to match Ubuntu AuthLogCollector timestamp semantics.
    """
    if not isinstance(ts_val, str) or not ts_val.strip():
        raise ValueError(f"Invalid timestamp in event: {ts_val!r}")
    text = ts_val.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid timestamp in event: {ts_val!r}") from exc
    return _normalize_utc_datetime(parsed)


class _BoundedSlidingWindowAuthRule:
    """
    Shared bounded sliding-window state, timestamp safety, and LRU event_id
    deduplication engine for Ubuntu auth-log rules.
    """

    def __init__(
        self,
        name: str,
        detector_name: str,
        failure_threshold: int,
        window_seconds: int,
        max_state_keys: Optional[int] = None,
        max_events_per_group: Optional[int] = None,
        max_total_events: Optional[int] = None,
        max_seen_event_ids: Optional[int] = None,
        cleanup_interval_seconds: Optional[float] = None,
        max_future_skew_seconds: Optional[float] = None,
        max_lateness_seconds: Optional[float] = None,
        clock: Optional[Callable[[], datetime]] = None,
        logger: Optional[logging.Logger] = None,
        detector_version: Optional[str] = None,
    ):
        from config.settings import config

        self.name = name
        self.detector_name = detector_name
        self.detector_version = str(detector_version) if detector_version is not None else "2.0.0"
        self.failure_threshold = _validate_int_bound(failure_threshold, "failure_threshold", 1)
        self.window_seconds = _validate_int_bound(window_seconds, "window_seconds", 1)

        resolved_max_keys = (
            getattr(config, "ubuntu_detection_max_state_keys", 10000)
            if max_state_keys is None
            else max_state_keys
        )
        self.max_state_keys = _validate_int_bound(resolved_max_keys, "max_state_keys", 2)
        self.low_watermark = max(1, min(int(self.max_state_keys * 0.85), self.max_state_keys - 1))

        if max_events_per_group is None:
            cfg_per_group = getattr(config, "ubuntu_detection_max_events_per_group", 256)
            resolved_per_group = max(int(cfg_per_group), self.failure_threshold)
        else:
            resolved_per_group = max_events_per_group
        self.max_events_per_group = _validate_int_bound(
            resolved_per_group, "max_events_per_group", self.failure_threshold
        )

        if max_total_events is None:
            cfg_total = getattr(config, "ubuntu_detection_max_total_events", 50000)
            resolved_total = max(int(cfg_total), self.failure_threshold)
        else:
            resolved_total = max_total_events
        self.max_total_events = _validate_int_bound(
            resolved_total, "max_total_events", self.failure_threshold
        )

        resolved_seen_cap = (
            getattr(config, "ubuntu_detection_max_seen_event_ids", 10000)
            if max_seen_event_ids is None
            else max_seen_event_ids
        )
        self.max_seen_event_ids = _validate_int_bound(resolved_seen_cap, "max_seen_event_ids", 1)

        resolved_cleanup = (
            getattr(config, "ubuntu_detection_cleanup_interval_seconds", 5.0)
            if cleanup_interval_seconds is None
            else cleanup_interval_seconds
        )
        self.cleanup_interval_seconds = _validate_float_bound(
            resolved_cleanup, "cleanup_interval_seconds", 0.0, inclusive=False
        )

        resolved_future_skew = (
            getattr(config, "ubuntu_detection_max_future_skew_seconds", 300.0)
            if max_future_skew_seconds is None
            else max_future_skew_seconds
        )
        self.max_future_skew_seconds = _validate_float_bound(
            resolved_future_skew, "max_future_skew_seconds", 0.0, inclusive=True
        )

        resolved_lateness = (
            float(self.window_seconds) if max_lateness_seconds is None else max_lateness_seconds
        )
        self.max_lateness_seconds = _validate_float_bound(
            resolved_lateness, "max_lateness_seconds", 0.0, inclusive=True
        )

        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))
        self.logger = logger or logging.getLogger(self.detector_name)

        self.state: Dict[Any, Dict[str, Any]] = {}
        self._total_retained_events: int = 0
        self._seen_event_ids: "OrderedDict[Any, datetime]" = OrderedDict()
        self._max_observed_event_time: Optional[datetime] = None
        self._last_cleanup_monotonic: float = 0.0
        self._last_cleanup_event_time: Optional[datetime] = None
        self._last_warning_monotonic: float = 0.0
        self.metrics: Dict[str, int] = {
            "evaluations": 0,
            "rejected_future_events": 0,
            "rejected_late_events": 0,
            "duplicate_event_id_suppressions": 0,
            "ttl_cleanups": 0,
            "stale_keys_purged": 0,
            "capacity_group_evictions": 0,
            "capacity_global_event_evictions": 0,
            "per_group_truncations": 0,
        }

    def get_thresholds(self) -> Dict[str, Any]:
        return {
            "failure_threshold": float(self.failure_threshold),
            "window_seconds": float(self.window_seconds),
        }

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "cleanup_interval_seconds": float(self.cleanup_interval_seconds),
            "low_watermark": int(self.low_watermark),
            "max_events_per_group": int(self.max_events_per_group),
            "max_future_skew_seconds": float(self.max_future_skew_seconds),
            "max_lateness_seconds": float(self.max_lateness_seconds),
            "max_seen_event_ids": int(self.max_seen_event_ids),
            "max_state_keys": int(self.max_state_keys),
            "max_total_events": int(self.max_total_events),
        }

    def _throttled_warn(self, message: str) -> None:
        now_mono = time.monotonic()
        if now_mono - self._last_warning_monotonic >= 5.0:
            self._last_warning_monotonic = now_mono
            self.logger.warning(message)

    def _record_seen_event_id(self, event_id: Any, event_time: datetime) -> None:
        if not event_id:
            return
        if event_id in self._seen_event_ids:
            self._seen_event_ids.move_to_end(event_id)
            return
        self._seen_event_ids[event_id] = event_time
        while len(self._seen_event_ids) > self.max_seen_event_ids:
            self._seen_event_ids.popitem(last=False)

    def _cleanup_stale_keys(
        self,
        current_time: Optional[datetime] = None,
        active_key: Optional[Any] = None,
        force: bool = False,
    ) -> None:
        now_mono = time.monotonic()
        mono_due = (now_mono - self._last_cleanup_monotonic) >= self.cleanup_interval_seconds

        watermark = self._max_observed_event_time
        if watermark is None:
            watermark = current_time

        event_time_due = False
        if watermark is not None:
            if self._last_cleanup_event_time is not None:
                event_time_due = (
                    (watermark - self._last_cleanup_event_time).total_seconds()
                    >= self.cleanup_interval_seconds
                )
            else:
                event_time_due = True

        if not force and not mono_due and not event_time_due:
            return

        self._last_cleanup_monotonic = now_mono
        if watermark is not None and (
            self._last_cleanup_event_time is None or watermark > self._last_cleanup_event_time
        ):
            self._last_cleanup_event_time = watermark
        self.metrics["ttl_cleanups"] += 1

        if watermark is None:
            return

        cutoff = watermark - timedelta(seconds=self.window_seconds)
        stale_keys = []
        for key, group_state in self.state.items():
            if key == active_key:
                continue
            old_events = group_state["events"]
            kept_events = [item for item in old_events if item[0] >= cutoff]
            removed = len(old_events) - len(kept_events)
            if removed > 0:
                group_state["events"] = kept_events
                self._total_retained_events = max(0, self._total_retained_events - removed)
            trunc_until = group_state.get("truncated_until")
            if trunc_until is not None and cutoff > trunc_until:
                group_state["truncated"] = False
                group_state["truncated_until"] = None

            last_alert = group_state.get("last_alert_time")
            if not kept_events and (last_alert is None or last_alert < cutoff):
                stale_keys.append(key)

        for key in stale_keys:
            del self.state[key]
        self.metrics["stale_keys_purged"] += len(stale_keys)

    def _ranked_eviction_candidates(
        self, current_time: datetime, active_key: Optional[Any]
    ) -> List[Any]:
        """
        Orders eviction candidates deterministically from lowest to highest detection value:
        Tier 1 (noise cnt <= 1, not alert-active) -> Tier 2 (low multi-attempt) ->
        Tier 3 (already-alerted ongoing) -> Tier 4 (near-threshold unalerted).
        """
        watermark = (
            self._max_observed_event_time
            if self._max_observed_event_time is not None
            else current_time
        )
        cutoff = watermark - timedelta(seconds=self.window_seconds)
        tier1: List[Tuple[datetime, str, Any]] = []
        tier2: List[Tuple[datetime, str, Any]] = []
        tier3: List[Tuple[datetime, str, Any]] = []
        tier4: List[Tuple[datetime, str, Any]] = []

        for key, group_state in self.state.items():
            if key == active_key:
                continue
            evts = group_state["events"]
            cnt = len(evts)
            last_alert = group_state.get("last_alert_time")
            is_alert_active = last_alert is not None and last_alert >= cutoff
            key_repr = repr(key)

            if is_alert_active:
                tier3.append((last_alert, key_repr, key))
            elif cnt <= 1:
                t_val = evts[0][0] if evts else cutoff
                tier1.append((t_val, key_repr, key))
            elif cnt < max(2, self.failure_threshold - 1):
                tier2.append((evts[0][0], key_repr, key))
            else:
                latest_t = evts[-1][0] if evts else current_time
                tier4.append((latest_t, key_repr, key))

        tier1.sort(key=lambda x: (x[0], x[1]))
        tier2.sort(key=lambda x: (x[0], x[1]))
        tier3.sort(key=lambda x: (x[0], x[1]))
        tier4.sort(key=lambda x: (x[0], x[1]))
        return [item[2] for item in (*tier1, *tier2, *tier3, *tier4)]

    def _enforce_capacity_bounds(self, current_time: datetime, active_key: Any) -> None:
        need_group_evict = len(self.state) > self.max_state_keys
        need_event_evict = self._total_retained_events > self.max_total_events
        if not need_group_evict and not need_event_evict:
            return

        self._cleanup_stale_keys(current_time, active_key=active_key, force=True)
        need_group_evict = len(self.state) > self.max_state_keys
        need_event_evict = self._total_retained_events > self.max_total_events
        if not need_group_evict and not need_event_evict:
            return

        candidates = self._ranked_eviction_candidates(current_time, active_key=active_key)
        evicted_groups = 0
        evicted_events = 0

        for key in candidates:
            group_over = len(self.state) > self.low_watermark if need_group_evict else False
            events_over = self._total_retained_events > self.max_total_events
            if not group_over and not events_over:
                break
            removed_state = self.state.pop(key, None)
            if removed_state is not None:
                removed_cnt = len(removed_state["events"])
                self._total_retained_events = max(0, self._total_retained_events - removed_cnt)
                evicted_groups += 1
                evicted_events += removed_cnt

        if need_group_evict:
            self.metrics["capacity_group_evictions"] += evicted_groups
        if need_event_evict:
            self.metrics["capacity_global_event_evictions"] += evicted_events
        if evicted_groups > 0:
            self._throttled_warn(
                f"{self.detector_name}: evicted {evicted_groups} group(s) / {evicted_events} event(s) "
                f"under state capacity pressure (groups={len(self.state)}, total_events={self._total_retained_events})"
            )

    def _evaluate_sliding_window(
        self,
        group_key: Any,
        normalized_event: Dict[str, Any],
    ) -> Optional[Tuple[Dict[str, Any], Any]]:
        """
        Validates timestamp & event_id, enforces bounds, updates sliding window,
        and returns (group_state, trigger_event_id) if an alert should fire.
        """
        current_time = _parse_utc_timestamp(normalized_event.get("timestamp"))
        wall_now = _normalize_utc_datetime(self._clock())

        # Guard 1: Reject excessively future-dated events before mutating watermark/state.
        if current_time > wall_now + timedelta(seconds=self.max_future_skew_seconds):
            self.metrics["rejected_future_events"] += 1
            self._throttled_warn(
                f"{self.detector_name}: rejected future-dated event timestamp {current_time.isoformat()} "
                f"(clock={wall_now.isoformat()}, max_skew={self.max_future_skew_seconds}s)"
            )
            return None

        # Guard 2: Reject events outside supported lateness relative to non-regressing watermark.
        if self._max_observed_event_time is not None:
            lateness_cutoff = self._max_observed_event_time - timedelta(seconds=self.max_lateness_seconds)
            if current_time < lateness_cutoff:
                self.metrics["rejected_late_events"] += 1
                self._throttled_warn(
                    f"{self.detector_name}: rejected late event timestamp {current_time.isoformat()} "
                    f"behind cutoff {lateness_cutoff.isoformat()}"
                )
                return None

        # Guard 3: Bounded event_id deduplication.
        event_id = normalized_event.get("event_id")
        if event_id and event_id in self._seen_event_ids:
            self._seen_event_ids.move_to_end(event_id)
            self.metrics["duplicate_event_id_suppressions"] += 1
            return None

        if self._max_observed_event_time is None or current_time > self._max_observed_event_time:
            self._max_observed_event_time = current_time

        self._cleanup_stale_keys(current_time, active_key=group_key)

        group_state = self.state.setdefault(
            group_key,
            {"events": [], "last_alert_time": None, "truncated": False, "truncated_until": None},
        )
        events = group_state["events"]
        if event_id and any(eid == event_id for _, eid in events):
            self._record_seen_event_id(event_id, current_time)
            self.metrics["duplicate_event_id_suppressions"] += 1
            return None

        self._record_seen_event_id(event_id, current_time)
        events.append((current_time, event_id))
        self._total_retained_events += 1
        events.sort(key=lambda x: x[0])

        group_ref_time = max(current_time, events[-1][0])
        cutoff = group_ref_time - timedelta(seconds=self.window_seconds)

        kept_events = [item for item in events if item[0] >= cutoff]
        expired_cnt = len(events) - len(kept_events)
        if expired_cnt > 0:
            self._total_retained_events = max(0, self._total_retained_events - expired_cnt)
        trunc_until = group_state.get("truncated_until")
        if trunc_until is not None and cutoff > trunc_until:
            group_state["truncated"] = False
            group_state["truncated_until"] = None

        # Guard 4: Per-group event bound (never below failure_threshold).
        effective_group_cap = min(self.max_events_per_group, self.max_total_events)
        if len(kept_events) > effective_group_cap:
            excess = len(kept_events) - effective_group_cap
            dropped_latest_t = kept_events[excess - 1][0]
            kept_events = kept_events[excess:]
            self._total_retained_events = max(0, self._total_retained_events - excess)
            group_state["truncated"] = True
            prev_trunc_until = group_state.get("truncated_until")
            group_state["truncated_until"] = (
                dropped_latest_t
                if prev_trunc_until is None or dropped_latest_t > prev_trunc_until
                else prev_trunc_until
            )
            self.metrics["per_group_truncations"] += excess

        group_state["events"] = kept_events

        # Guard 5: Global tracked groups and total retained events bounds.
        self._enforce_capacity_bounds(current_time, active_key=group_key)

        if len(group_state["events"]) >= self.failure_threshold:
            last_alert = group_state["last_alert_time"]
            if last_alert is None or last_alert < cutoff:
                alert_time = group_ref_time
                if last_alert is not None and alert_time < last_alert:
                    alert_time = last_alert
                group_state["last_alert_time"] = alert_time
                return group_state, event_id

        return None

    def reset_state(self) -> None:
        self.state.clear()
        self._total_retained_events = 0
        self._seen_event_ids.clear()
        self._max_observed_event_time = None
        self._last_cleanup_monotonic = 0.0
        self._last_cleanup_event_time = None
        self._last_warning_monotonic = 0.0
        for key in self.metrics:
            self.metrics[key] = 0


class LinuxSSHBruteForceRule(_BoundedSlidingWindowAuthRule):
    """
    Detects repeated SSH authentication failures on Ubuntu within a sliding window.
    Generates high-severity 'brute_force' detections for integration with MITRE T1110.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        window_seconds: int = 60,
        max_state_keys: Optional[int] = None,
        max_events_per_group: Optional[int] = None,
        max_total_events: Optional[int] = None,
        max_seen_event_ids: Optional[int] = None,
        cleanup_interval_seconds: Optional[float] = None,
        max_future_skew_seconds: Optional[float] = None,
        max_lateness_seconds: Optional[float] = None,
        clock: Optional[Callable[[], datetime]] = None,
        logger: Optional[logging.Logger] = None,
        detector_version: Optional[str] = None,
    ):
        super().__init__(
            name="brute_force",
            detector_name="linux_ssh_bruteforce_rule",
            failure_threshold=failure_threshold,
            window_seconds=window_seconds,
            max_state_keys=max_state_keys,
            max_events_per_group=max_events_per_group,
            max_total_events=max_total_events,
            max_seen_event_ids=max_seen_event_ids,
            cleanup_interval_seconds=cleanup_interval_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
            max_lateness_seconds=max_lateness_seconds,
            clock=clock,
            logger=logger,
            detector_version=detector_version,
        )
        # Preserve legacy .name attribute accessed by DetectionEngine logging.
        self.name = self.detector_name
        # Bounded pairing state to coalesce one OpenSSH Invalid user + its companion
        # Failed password record within the same (user, source_ip, process, pid, port) session.
        self._session_pair_state: "OrderedDict[Tuple[Any, Any, str, int, int], Dict[str, Any]]" = OrderedDict()
        self.metrics["paired_ssh_invalid_user_suppressions"] = 0

    def reset_state(self) -> None:
        super().reset_state()
        self._session_pair_state.clear()

    def get_rules_digest(self) -> str:
        sig = {
            "detector_name": self.detector_name,
            "detection_type": "brute_force",
            "event_subtypes": ["ssh_login_failure", "ssh_invalid_user"],
            "failure_threshold": int(self.failure_threshold),
            "pair_invalid_user_with_first_failure": True,
            "process": "sshd",
            "process_names": ["sshd", "sshd-session"],
            "window_seconds": int(self.window_seconds),
        }
        return _compute_canonical_digest(sig)

    def _evict_stale_session_pairs(self, watermark: datetime) -> None:
        cutoff = watermark - timedelta(seconds=self.window_seconds)
        stale_keys = []
        for skey, info in self._session_pair_state.items():
            ref_t = info.get("last_time")
            if ref_t is None or ref_t < cutoff:
                stale_keys.append(skey)
        for skey in stale_keys:
            self._session_pair_state.pop(skey, None)
        while len(self._session_pair_state) > self.max_state_keys:
            self._session_pair_state.popitem(last=False)

    def _coalesce_session_pair(
        self,
        username: str,
        source_ip: Any,
        proc_name: str,
        pid: Any,
        port: Any,
        subtype: str,
        normalized_event: Dict[str, Any],
    ) -> bool:
        """
        Returns True if this event is the companion record of an already-counted
        OpenSSH invalid-user authentication attempt within the same session.
        """
        if subtype not in ("ssh_invalid_user", "ssh_login_failure"):
            return False
        if isinstance(pid, bool) or not isinstance(pid, int):
            return False
        if isinstance(port, bool) or not isinstance(port, int):
            return False

        try:
            current_time = _parse_utc_timestamp(normalized_event.get("timestamp"))
        except ValueError:
            return False

        wall_now = _normalize_utc_datetime(self._clock())
        if current_time > wall_now + timedelta(seconds=self.max_future_skew_seconds):
            return False
        if self._max_observed_event_time is not None:
            lateness_cutoff = self._max_observed_event_time - timedelta(seconds=self.max_lateness_seconds)
            if current_time < lateness_cutoff:
                return False

        event_id = normalized_event.get("event_id")
        if event_id and event_id in self._seen_event_ids:
            return False

        watermark = current_time if (self._max_observed_event_time is None or current_time > self._max_observed_event_time) else self._max_observed_event_time
        self._evict_stale_session_pairs(watermark)

        skey = (username, source_ip, proc_name, pid, port)
        info = self._session_pair_state.get(skey)
        if info is None:
            info = {
                "invalid_user_time": None,
                "invalid_user_event_id": None,
                "first_failure_time": None,
                "first_failure_event_id": None,
                "paired": False,
                "last_time": current_time,
            }
            self._session_pair_state[skey] = info
        else:
            self._session_pair_state.move_to_end(skey)
            info["last_time"] = max(info["last_time"], current_time)

        if subtype == "ssh_login_failure":
            if (
                not info["paired"]
                and info["invalid_user_time"] is not None
                and 0.0 <= (current_time - info["invalid_user_time"]).total_seconds() <= self.window_seconds
            ):
                info["paired"] = True
                info["first_failure_time"] = current_time
                info["first_failure_event_id"] = event_id
                self._record_seen_event_id(event_id, current_time)
                self.metrics["paired_ssh_invalid_user_suppressions"] += 1
                return True
            if info["first_failure_time"] is None:
                info["first_failure_time"] = current_time
                info["first_failure_event_id"] = event_id
            return False

        # subtype == "ssh_invalid_user"
        if (
            not info["paired"]
            and info["first_failure_time"] is not None
            and abs((current_time - info["first_failure_time"]).total_seconds()) <= self.window_seconds
        ):
            info["paired"] = True
            info["invalid_user_time"] = current_time
            info["invalid_user_event_id"] = event_id
            self._record_seen_event_id(event_id, current_time)
            self.metrics["paired_ssh_invalid_user_suppressions"] += 1
            return True
        if info["invalid_user_time"] is None:
            info["invalid_user_time"] = current_time
            info["invalid_user_event_id"] = event_id
        return False

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        self.metrics["evaluations"] += 1
        evidence = normalized_event.get("evidence", {})
        proc_name = str(evidence.get("process") or "").strip().lower()
        subtype = str(evidence.get("event_subtype") or "")

        is_ssh = proc_name in ("sshd", "sshd-session") or "ssh" in subtype
        is_failure = evidence.get("auth_status") == "failed" or subtype in (
            "ssh_login_failure",
            "ssh_invalid_user",
        )
        if not (is_ssh and is_failure):
            return None

        username = normalized_event.get("username")
        if not username:
            return None

        source_ip = normalized_event.get("source_ip")
        if self._coalesce_session_pair(
            username=username,
            source_ip=source_ip,
            proc_name=proc_name,
            pid=evidence.get("pid"),
            port=evidence.get("port"),
            subtype=subtype,
            normalized_event=normalized_event,
        ):
            return None

        group_key = (username, source_ip)
        triggered = self._evaluate_sliding_window(group_key, normalized_event)
        if not triggered:
            return None

        group_state, event_id = triggered
        retained_events = group_state["events"]
        truncated = bool(group_state.get("truncated"))
        result_evidence: Dict[str, Any] = {
            "source": "auth.log",
            "process": "sshd",
            "failure_count": len(retained_events),
            "count_truncated": truncated,
            "count_precision": "LOWER_BOUND_TRUNCATED" if truncated else "EXACT",
            "threshold": self.failure_threshold,
            "window_seconds": self.window_seconds,
            "username": username,
            "related_event_ids": [eid for _, eid in retained_events],
        }
        if source_ip is not None:
            result_evidence["source_ip"] = source_ip

        return DetectionResult(
            detected=True,
            detection_type="brute_force",
            confidence=1.0,
            severity="high",
            detector_name=self.detector_name,
            source_event_id=event_id,
            evidence=result_evidence,
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )


SUSPICIOUS_CMD_PATTERNS = (
    "/dev/tcp/",
    "nc -e ",
    "ncat -e ",
    "bash -i ",
    "| sh",
    "| bash",
    "/tmp/",
    "/dev/shm/",
)


class _BoundedSnapshotDeduplicationRule:
    """Shared bounded LRU entity-key and event_id deduplication for snapshot rules."""

    def __init__(
        self,
        detector_name: str,
        max_alerted_keys: Optional[int] = None,
        max_seen_event_ids: Optional[int] = None,
        detector_version: Optional[str] = None,
    ):
        from config.settings import config

        self.name = detector_name
        self.detector_name = detector_name
        self.detector_version = str(detector_version) if detector_version is not None else "2.0.0"

        resolved_alerted = (
            getattr(config, "ubuntu_detection_max_alerted_keys", 10000)
            if max_alerted_keys is None
            else max_alerted_keys
        )
        self.max_alerted_keys = _validate_int_bound(resolved_alerted, "max_alerted_keys", 1)

        resolved_seen = (
            getattr(config, "ubuntu_detection_max_seen_event_ids", 10000)
            if max_seen_event_ids is None
            else max_seen_event_ids
        )
        self.max_seen_event_ids = _validate_int_bound(resolved_seen, "max_seen_event_ids", 1)

        self.alerted_keys: "OrderedDict[str, None]" = OrderedDict()
        self._seen_event_ids: "OrderedDict[Any, None]" = OrderedDict()
        self.metrics: Dict[str, int] = {
            "evaluations": 0,
            "duplicate_event_id_suppressions": 0,
            "entity_cache_suppressions": 0,
            "entity_cache_evictions": 0,
        }

    def get_thresholds(self) -> Dict[str, Any]:
        return {}

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "max_alerted_keys": int(self.max_alerted_keys),
            "max_seen_event_ids": int(self.max_seen_event_ids),
        }

    def _is_duplicate_and_track(self, event_id: Any, entity_key: str) -> bool:
        if event_id:
            if event_id in self._seen_event_ids:
                self._seen_event_ids.move_to_end(event_id)
                self.metrics["duplicate_event_id_suppressions"] += 1
                return True
            self._seen_event_ids[event_id] = None
            while len(self._seen_event_ids) > self.max_seen_event_ids:
                self._seen_event_ids.popitem(last=False)

        if entity_key in self.alerted_keys:
            self.alerted_keys.move_to_end(entity_key)
            self.metrics["entity_cache_suppressions"] += 1
            return True

        self.alerted_keys[entity_key] = None
        while len(self.alerted_keys) > self.max_alerted_keys:
            self.alerted_keys.popitem(last=False)
            self.metrics["entity_cache_evictions"] += 1
        return False

    def reset_state(self) -> None:
        self.alerted_keys.clear()
        self._seen_event_ids.clear()
        for key in self.metrics:
            self.metrics[key] = 0


class LinuxSuspiciousProcessRule(_BoundedSnapshotDeduplicationRule):
    """
    Detects suspicious Linux process execution patterns from sanitized /proc metadata,
    with bounded LRU entity deduplication and bounded event_id replay suppression.
    """

    def __init__(
        self,
        max_alerted_keys: Optional[int] = None,
        max_seen_event_ids: Optional[int] = None,
        detector_version: Optional[str] = None,
    ):
        super().__init__(
            detector_name="linux_suspicious_process_rule",
            max_alerted_keys=max_alerted_keys,
            max_seen_event_ids=max_seen_event_ids,
            detector_version=detector_version,
        )

    def get_rules_digest(self) -> str:
        sig = {
            "detector_name": self.detector_name,
            "detection_type": "suspicious_process_execution",
            "patterns": list(SUSPICIOUS_CMD_PATTERNS),
        }
        return _compute_canonical_digest(sig)

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        self.metrics["evaluations"] += 1
        if normalized_event.get("event_type") != "linux_process_event":
            return None
        evidence = normalized_event.get("evidence") or {}
        cmdline = str(evidence.get("cmdline") or "").lower()
        proc_name = str(evidence.get("process_name") or "").lower()
        exe = str(evidence.get("exe") or "").lower()
        haystack = f"{proc_name} {cmdline} {exe}"

        matched = [pat for pat in SUSPICIOUS_CMD_PATTERNS if pat in haystack]
        if not matched:
            return None

        event_id = normalized_event.get("event_id")
        key = f"{proc_name}|{cmdline}|{evidence.get('pid')}"
        if self._is_duplicate_and_track(event_id, key):
            return None

        return DetectionResult(
            detected=True,
            detection_type="suspicious_process_execution",
            confidence=0.85,
            severity="high",
            detector_name=self.detector_name,
            source_event_id=event_id,
            evidence={
                "source": "proc",
                "pid": evidence.get("pid"),
                "process_name": evidence.get("process_name"),
                "cmdline": evidence.get("cmdline"),
                "matched_indicators": matched,
            },
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )


SUSPICIOUS_SOCKET_PORTS = {4444, 5555, 1337, 31337, 6666, 9001}


class LinuxSuspiciousNetworkRule(_BoundedSnapshotDeduplicationRule):
    """
    Detects suspicious outbound/listening sockets on high-risk backdoor ports from /proc/net/tcp[6]
    snapshots, with bounded LRU socket-state and event_id deduplication.
    """

    def __init__(
        self,
        suspicious_ports: Optional[set] = None,
        max_alerted_keys: Optional[int] = None,
        max_seen_event_ids: Optional[int] = None,
        detector_version: Optional[str] = None,
    ):
        super().__init__(
            detector_name="linux_suspicious_network_rule",
            max_alerted_keys=max_alerted_keys,
            max_seen_event_ids=max_seen_event_ids,
            detector_version=detector_version,
        )
        self.suspicious_ports = (
            set(suspicious_ports) if suspicious_ports is not None else set(SUSPICIOUS_SOCKET_PORTS)
        )

    def get_rules_digest(self) -> str:
        sig = {
            "detector_name": self.detector_name,
            "detection_type": "suspicious_network_connection",
            "suspicious_ports": sorted(int(p) for p in self.suspicious_ports),
        }
        return _compute_canonical_digest(sig)

    def get_detector_config(self) -> Dict[str, Any]:
        cfg = super().get_detector_config()
        cfg["suspicious_ports"] = sorted(int(p) for p in self.suspicious_ports)
        return cfg

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        self.metrics["evaluations"] += 1
        if normalized_event.get("event_type") != "linux_network_socket":
            return None
        evidence = normalized_event.get("evidence") or {}
        state = str(evidence.get("state") or "")
        local_port = evidence.get("local_port")
        remote_port = evidence.get("remote_port")
        remote_ip = str(evidence.get("remote_ip") or "")

        is_suspicious_outbound = (
            state in ("ESTABLISHED", "SYN_SENT")
            and remote_port in self.suspicious_ports
            and remote_ip not in ("", "0.0.0.0", "::", "127.0.0.1", "::1")
        )
        is_suspicious_listener = state == "LISTEN" and local_port in self.suspicious_ports
        if not (is_suspicious_outbound or is_suspicious_listener):
            return None

        event_id = normalized_event.get("event_id")
        key = (
            f"{evidence.get('protocol')}|{evidence.get('local_ip')}:{local_port}|"
            f"{remote_ip}:{remote_port}|{state}"
        )
        if self._is_duplicate_and_track(event_id, key):
            return None

        return DetectionResult(
            detected=True,
            detection_type="suspicious_network_connection",
            confidence=0.85,
            severity="high",
            detector_name=self.detector_name,
            source_event_id=event_id,
            evidence={
                "source": "net_proc",
                "protocol": evidence.get("protocol"),
                "local_ip": evidence.get("local_ip"),
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state,
                "pid": evidence.get("pid"),
                "process_name": evidence.get("process_name"),
                "process_visibility": evidence.get("process_visibility"),
                "visibility": "socket_snapshot",
            },
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )


class LinuxSuspiciousSudoRule(_BoundedSlidingWindowAuthRule):
    """
    Detects repeated sudo authentication failures on Ubuntu within a bounded sliding window.
    """

    def __init__(
        self,
        failure_threshold: int = 3,
        window_seconds: int = 60,
        max_state_keys: Optional[int] = None,
        max_events_per_group: Optional[int] = None,
        max_total_events: Optional[int] = None,
        max_seen_event_ids: Optional[int] = None,
        cleanup_interval_seconds: Optional[float] = None,
        max_future_skew_seconds: Optional[float] = None,
        max_lateness_seconds: Optional[float] = None,
        clock: Optional[Callable[[], datetime]] = None,
        logger: Optional[logging.Logger] = None,
        detector_version: Optional[str] = None,
    ):
        super().__init__(
            name="suspicious_sudo_activity",
            detector_name="linux_suspicious_sudo_rule",
            failure_threshold=failure_threshold,
            window_seconds=window_seconds,
            max_state_keys=max_state_keys,
            max_events_per_group=max_events_per_group,
            max_total_events=max_total_events,
            max_seen_event_ids=max_seen_event_ids,
            cleanup_interval_seconds=cleanup_interval_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
            max_lateness_seconds=max_lateness_seconds,
            clock=clock,
            logger=logger,
            detector_version=detector_version,
        )
        self.name = self.detector_name

    def get_rules_digest(self) -> str:
        sig = {
            "detector_name": self.detector_name,
            "detection_type": "suspicious_sudo_activity",
            "event_subtype": "sudo_auth_failure",
            "failure_threshold": int(self.failure_threshold),
            "process": "sudo",
            "window_seconds": int(self.window_seconds),
        }
        return _compute_canonical_digest(sig)

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        self.metrics["evaluations"] += 1
        evidence = normalized_event.get("evidence", {})
        if evidence.get("event_subtype") != "sudo_auth_failure":
            return None

        username = normalized_event.get("username") or "unknown"
        triggered = self._evaluate_sliding_window(username, normalized_event)
        if not triggered:
            return None

        group_state, event_id = triggered
        retained_events = group_state["events"]
        truncated = bool(group_state.get("truncated"))
        return DetectionResult(
            detected=True,
            detection_type="suspicious_sudo_activity",
            confidence=0.85,
            severity="medium",
            detector_name=self.detector_name,
            source_event_id=event_id,
            evidence={
                "source": "auth.log",
                "process": "sudo",
                "username": username,
                "failure_count": len(retained_events),
                "count_truncated": truncated,
                "count_precision": "LOWER_BOUND_TRUNCATED" if truncated else "EXACT",
                "threshold": self.failure_threshold,
                "window_seconds": self.window_seconds,
                "related_event_ids": [eid for _, eid in retained_events],
            },
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )
