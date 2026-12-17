"""
Bounded Stateful Multi-Event & Cross-Channel Threat Correlation (W5-B).

Provides:
- Deterministic UTC timestamp parsing with future-skew & lateness bounds.
- TGAM-RCC-v1 canonical correlation instance identity (`compute_correlation_instance_id`).
- Bounded `CorrelationStateStore` with per-group, total, pending, and dedup caps,
  channel-epoch isolation, and explicit eviction/lateness/reset accounting.
- Five bounded correlation detectors:
  1. PasswordSprayRule
  2. AuthenticationFailureSuccessRule
  3. ProcessNetworkCorrelationRule
  4. DiscoveryBurstRule
  5. DnsFailureBurstRule
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import math
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from canonical import canonicalize_tgam_rcc_v1
from .manifest import compute_rules_digest
from .models import DetectionResult

CORRELATION_SCHEMA_VERSION = "w5_correlation_v1"


def parse_event_timestamp_utc(ts_raw: Any) -> Optional[datetime]:
    """Parse ISO-8601 timestamp into timezone-aware UTC datetime, or None if invalid."""
    if not isinstance(ts_raw, str) or not ts_raw.strip():
        return None
    s = ts_raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_correlation_instance_id(
    *,
    detector_name: str,
    entity_key: str,
    anchor_event_id: str,
    related_source_event_ids: Sequence[str],
    window_start_utc: str,
    window_end_utc: str,
) -> str:
    """
    Derive deterministic SHA-256 correlation_id over TGAM-RCC-v1 canonicalized
    correlation identity attributes (independent of arrival order).
    """
    payload = {
        "anchor_event_id": str(anchor_event_id),
        "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
        "detector_name": str(detector_name),
        "entity_key": str(entity_key),
        "related_source_event_ids": sorted(str(x) for x in related_source_event_ids if x),
        "window_end_utc": str(window_end_utc),
        "window_start_utc": str(window_start_utc),
    }
    return hashlib.sha256(canonicalize_tgam_rcc_v1(payload)).hexdigest()


class CorrelationStateStore:
    """
    Bounded in-memory correlation state manager with deterministic LRU/oldest eviction,
    event-time watermark lateness checks, future-timestamp rejection, duplicate suppression,
    and channel-scoped epoch/gap invalidation.
    """

    def __init__(
        self,
        *,
        max_groups: int = 2048,
        max_observations_per_group: int = 64,
        max_total_observations: int = 16384,
        max_dedup_ids: int = 16384,
        max_pending_observations: int = 2048,
        max_state_age_seconds: float = 900.0,
        cleanup_interval_seconds: float = 5.0,
        max_lateness_seconds: float = 120.0,
        max_future_skew_seconds: float = 60.0,
    ):
        self.max_groups = int(max_groups)
        self.max_observations_per_group = int(max_observations_per_group)
        self.max_total_observations = int(max_total_observations)
        self.max_dedup_ids = int(max_dedup_ids)
        self.max_pending_observations = int(max_pending_observations)
        self.max_state_age_seconds = float(max_state_age_seconds)
        self.cleanup_interval_seconds = float(cleanup_interval_seconds)
        self.max_lateness_seconds = float(max_lateness_seconds)
        self.max_future_skew_seconds = float(max_future_skew_seconds)

        self.groups: "OrderedDict[tuple, Dict[str, Any]]" = OrderedDict()
        self.pending: "OrderedDict[tuple, List[Dict[str, Any]]]" = OrderedDict()
        self.evicted_pending_keys: "OrderedDict[tuple, bool]" = OrderedDict()
        self.seen_ids: "OrderedDict[str, bool]" = OrderedDict()
        self.channel_epochs: Dict[Tuple[str, str], Any] = {}
        self.max_observed_event_time: Optional[datetime] = None
        self._last_cleanup_event_time: Optional[datetime] = None

        self.metrics: Dict[str, int] = {
            "total_observations_retained": 0,
            "evictions": 0,
            "duplicate_rejections": 0,
            "late_rejections": 0,
            "future_rejections": 0,
            "epoch_resets": 0,
            "gap_resets": 0,
        }

    def check_and_record_event_id(self, event_id: Optional[str]) -> bool:
        """Returns False if event_id is a duplicate; otherwise records it boundedly and returns True."""
        if not event_id:
            return True
        eid = str(event_id)
        if eid in self.seen_ids:
            self.metrics["duplicate_rejections"] += 1
            return False
        self.seen_ids[eid] = True
        self.seen_ids.move_to_end(eid)
        while len(self.seen_ids) > self.max_dedup_ids:
            self.seen_ids.popitem(last=False)
            self.metrics["evictions"] += 1
        return True

    def validate_event_time(
        self,
        event_time: datetime,
        *,
        wall_now: Optional[datetime] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Rejects future timestamps beyond max_future_skew_seconds and events older
        than (max_observed_event_time - max_lateness_seconds).
        """
        ref_now = wall_now or datetime.now(timezone.utc)
        if (event_time - ref_now).total_seconds() > self.max_future_skew_seconds:
            self.metrics["future_rejections"] += 1
            return False, "FUTURE_TIMESTAMP_REJECTED"

        if self.max_observed_event_time is not None:
            lateness = (self.max_observed_event_time - event_time).total_seconds()
            if lateness > self.max_lateness_seconds:
                self.metrics["late_rejections"] += 1
                return False, "LATE_OUT_OF_ORDER_REJECTED"

        if self.max_observed_event_time is None or event_time > self.max_observed_event_time:
            self.max_observed_event_time = event_time
        return True, None

    def check_channel_epoch(self, agent_id: str, channel: str, epoch: Any) -> bool:
        """
        Tracks (agent_id, channel) -> epoch. If epoch changes, invalidates only
        groups bound to that (agent_id, channel) and returns True.
        """
        if epoch is None:
            return False
        key = (str(agent_id), str(channel).strip().lower())
        prev = self.channel_epochs.get(key)
        if prev is not None and prev != epoch:
            self.invalidate_channel(agent_id, channel, reason="epoch_change")
            self.channel_epochs[key] = epoch
            self.metrics["epoch_resets"] += 1
            return True
        self.channel_epochs[key] = epoch
        return False

    def invalidate_channel(self, agent_id: Optional[str], channel: str, *, reason: str = "gap") -> int:
        ch_low = str(channel or "").strip().lower()
        removed = 0
        for gkey in list(self.groups.keys()):
            g = self.groups[gkey]
            g_agent = str(g.get("agent_id") or "")
            g_channels = g.get("channels") or set()
            if (agent_id is None or g_agent == str(agent_id)) and (ch_low == "*" or ch_low in g_channels):
                self._remove_group(gkey)
                removed += 1
        for pkey in list(self.pending.keys()):
            items = self.pending[pkey]
            kept = [
                it for it in items
                if not ((agent_id is None or str(it.get("agent_id") or "") == str(agent_id)) and (ch_low == "*" or str(it.get("channel") or "").lower() == ch_low))
            ]
            if not kept:
                del self.pending[pkey]
            else:
                self.pending[pkey] = kept
        if reason == "gap" and removed > 0:
            self.metrics["gap_resets"] += 1
        return removed

    def _recompute_total_observations(self) -> int:
        total = sum(len(g.get("observations") or []) for g in self.groups.values())
        self.metrics["total_observations_retained"] = total
        return total

    def _remove_group(self, gkey: tuple) -> None:
        g = self.groups.pop(gkey, None)
        if g is not None:
            self.metrics["total_observations_retained"] = max(
                0, self.metrics["total_observations_retained"] - len(g.get("observations") or [])
            )

    def cleanup_stale(self, current_time: datetime, *, force: bool = False) -> None:
        if not force and self._last_cleanup_event_time is not None:
            if (current_time - self._last_cleanup_event_time).total_seconds() < self.cleanup_interval_seconds:
                return
        self._last_cleanup_event_time = current_time
        watermark = self.max_observed_event_time or current_time
        cutoff = watermark - timedelta(seconds=self.max_state_age_seconds)

        for gkey in list(self.groups.keys()):
            g = self.groups[gkey]
            obs = [o for o in (g.get("observations") or []) if o["event_time"] >= cutoff]
            g["observations"] = obs
            last_alert = g.get("last_alert_time")
            has_ctx = bool(g.get("context")) and (g.get("context_time") is not None and g["context_time"] >= cutoff)
            if not obs and not has_ctx and (last_alert is None or last_alert < cutoff):
                self.groups.pop(gkey, None)

        for pkey in list(self.pending.keys()):
            kept = [o for o in self.pending[pkey] if o["event_time"] >= cutoff]
            if not kept:
                del self.pending[pkey]
            else:
                self.pending[pkey] = kept

        self._recompute_total_observations()

    def enforce_bounds(self, active_key: Optional[tuple] = None) -> None:
        # 1. Cap per-group observations
        if active_key is not None and active_key in self.groups:
            obs = self.groups[active_key].get("observations") or []
            if len(obs) > self.max_observations_per_group:
                drop = len(obs) - self.max_observations_per_group
                self.groups[active_key]["observations"] = obs[drop:]
                self.groups[active_key]["eviction_occurred"] = True
                self.metrics["evictions"] += drop

        # 2. Cap total groups (LRU eviction)
        while len(self.groups) > self.max_groups:
            evicted = False
            for k in list(self.groups.keys()):
                if k != active_key:
                    self._remove_group(k)
                    self.metrics["evictions"] += 1
                    evicted = True
                    break
            if not evicted:
                break

        # 3. Cap total retained observations across all groups
        self._recompute_total_observations()
        while self.metrics["total_observations_retained"] > self.max_total_observations and len(self.groups) > 0:
            evicted = False
            for k in list(self.groups.keys()):
                if k != active_key:
                    self._remove_group(k)
                    self.metrics["evictions"] += 1
                    evicted = True
                    break
            if not evicted:
                break

        # 4. Cap pending unmatched observations
        total_pending = sum(len(v) for v in self.pending.values())
        while total_pending > self.max_pending_observations and self.pending:
            evicted_pkey, items = self.pending.popitem(last=False)
            total_pending -= len(items)
            self.metrics["evictions"] += len(items)
            self.evicted_pending_keys[evicted_pkey] = True
            self.evicted_pending_keys.move_to_end(evicted_pkey)
            while len(self.evicted_pending_keys) > 512:
                self.evicted_pending_keys.popitem(last=False)

    def group_coverage_status(
        self,
        group: Optional[Dict[str, Any]],
        *,
        pending_key: Optional[tuple] = None,
    ) -> str:
        if group and group.get("eviction_occurred"):
            return "PARTIAL_EVICTION_OCCURRED"
        if pending_key is not None and pending_key in self.evicted_pending_keys:
            return "PARTIAL_EVICTION_OCCURRED"
        return "COMPLETE_WINDOW"

    def add_pending(self, pkey: tuple, obs: Dict[str, Any]) -> None:
        lst = self.pending.setdefault(pkey, [])
        lst.append(obs)
        self.pending.move_to_end(pkey)
        self.enforce_bounds()

    def pop_pending(self, pkey: tuple) -> List[Dict[str, Any]]:
        return self.pending.pop(pkey, [])

    def reset(self) -> None:
        self.groups.clear()
        self.pending.clear()
        self.evicted_pending_keys.clear()
        self.seen_ids.clear()
        self.channel_epochs.clear()
        self.max_observed_event_time = None
        self._last_cleanup_event_time = None
        for k in self.metrics:
            self.metrics[k] = 0

    def snapshot_metrics(self) -> Dict[str, int]:
        snap = dict(self.metrics)
        snap["active_groups"] = len(self.groups)
        snap["pending_observations"] = sum(len(v) for v in self.pending.values())
        return snap


def _is_security_channel(evidence: Dict[str, Any]) -> bool:
    ch = str(evidence.get("channel") or evidence.get("log_name") or "").strip().lower()
    prov = str(evidence.get("provider") or "").strip().lower()
    if ch and ch != "security":
        return False
    if prov and "security" not in prov:
        return False
    return True


def _build_correlation_evidence(
    *,
    detector_name: str,
    entity_key: str,
    observations: List[Dict[str, Any]],
    distinct_entity_count: int,
    channel_epochs: Dict[str, Any],
    coverage_status: str,
    extra: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, Dict[str, Any]]:
    ordered = sorted(observations, key=lambda o: (o["event_time"], str(o["source_event_id"])))
    anchor_id = str(ordered[0]["source_event_id"])
    related_ids = [str(o["source_event_id"]) for o in ordered]
    win_start = ordered[0]["event_time"].isoformat()
    win_end = ordered[-1]["event_time"].isoformat()

    corr_id = compute_correlation_instance_id(
        detector_name=detector_name,
        entity_key=entity_key,
        anchor_event_id=anchor_id,
        related_source_event_ids=related_ids,
        window_start_utc=win_start,
        window_end_utc=win_end,
    )

    ev: Dict[str, Any] = {
        "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
        "correlation_id": corr_id,
        "anchor_event_id": anchor_id,
        "related_source_event_ids": related_ids[:64],
        "supporting_observation_count": len(ordered),
        "distinct_entity_count": int(distinct_entity_count),
        "correlation_entity": entity_key,
        "window_start_utc": win_start,
        "window_end_utc": win_end,
        "channel_epochs": channel_epochs,
        "coverage_status": coverage_status,
    }
    if extra:
        ev.update(extra)
    return corr_id, anchor_id, ev


class PasswordSprayRule:
    """
    Correlates Security Event ID 4625 failures across distinct verified target
    accounts from a single canonical source IP within a sliding event-time window.
    """

    def __init__(
        self,
        window_seconds: int = 300,
        min_distinct_accounts: int = 3,
        min_failures: int = 3,
        cooldown_seconds: int = 300,
        max_lateness_seconds: float = 120.0,
        max_groups: int = 2048,
        detector_version: Optional[str] = None,
    ):
        self.name = "windows_password_spray"
        self.detector_name = "windows_password_spray_rule"
        self.detector_version = str(detector_version) if detector_version is not None else "1.0.0"
        self.window_seconds = int(window_seconds)
        self.min_distinct_accounts = int(min_distinct_accounts)
        self.min_failures = max(int(min_failures), self.min_distinct_accounts)
        self.cooldown_seconds = int(cooldown_seconds)
        self.store = CorrelationStateStore(
            max_groups=max_groups,
            max_state_age_seconds=max(float(window_seconds), float(cooldown_seconds), 600.0),
            max_lateness_seconds=max_lateness_seconds,
        )

    def get_thresholds(self) -> Dict[str, Any]:
        return {
            "cooldown_seconds": int(self.cooldown_seconds),
            "max_lateness_seconds": float(self.store.max_lateness_seconds),
            "min_distinct_accounts": int(self.min_distinct_accounts),
            "min_failures": int(self.min_failures),
            "window_seconds": int(self.window_seconds),
        }

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "calibration_status": "UNVERIFIED_EXPERIMENTAL_HEURISTIC",
            "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
            "max_groups": int(self.store.max_groups),
            "max_observations_per_group": int(self.store.max_observations_per_group),
            "target_event_id": 4625,
        }

    def get_rules_digest(self) -> str:
        return compute_rules_digest(
            {
                "config": self.get_detector_config(),
                "detector_name": self.detector_name,
                "thresholds": self.get_thresholds(),
            }
        )

    def notify_channel_gap(self, agent_id: Optional[str], channel: str) -> int:
        return self.store.invalidate_channel(agent_id, channel, reason="gap")

    def reset_state(self) -> None:
        self.store.reset()

    def get_state_metrics(self) -> Dict[str, int]:
        return self.store.snapshot_metrics()

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        evidence = normalized_event.get("evidence") or {}
        if evidence.get("windows_event_id") != 4625 or not _is_security_channel(evidence):
            return None

        agent_id = str(normalized_event.get("agent_id") or "").strip()
        hostname = str(normalized_event.get("hostname") or "").strip()
        source_ip = str(evidence.get("source_ip_canonical") or normalized_event.get("source_ip") or "").strip()
        target_account = str(evidence.get("target_account_id") or "").strip()
        domain_status = str(evidence.get("domain_status") or "").strip().upper()
        source_event_id = str(normalized_event.get("event_id") or "").strip()
        if not agent_id or not hostname or not source_ip or source_ip in ("-", "0.0.0.0", "::"):
            return None
        if not target_account or domain_status == "UNVERIFIED" or not source_event_id:
            return None

        event_time = parse_event_timestamp_utc(normalized_event.get("timestamp"))
        if event_time is None:
            return None
        valid_time, _ = self.store.validate_event_time(event_time)
        if not valid_time:
            return None

        if not self.store.check_and_record_event_id(source_event_id):
            return None

        epoch = evidence.get("channel_epoch")
        self.store.check_channel_epoch(agent_id, "Security", epoch)
        self.store.cleanup_stale(event_time)

        gkey = (agent_id, hostname, source_ip, epoch)
        group = self.store.groups.setdefault(
            gkey,
            {
                "agent_id": agent_id,
                "channels": {"security"},
                "observations": [],
                "last_alert_time": None,
            },
        )
        self.store.groups.move_to_end(gkey)
        group["observations"].append(
            {
                "source_event_id": source_event_id,
                "event_time": event_time,
                "target_account_id": target_account,
            }
        )
        group["observations"].sort(key=lambda o: (o["event_time"], o["source_event_id"]))
        ref_time = group["observations"][-1]["event_time"]
        cutoff = ref_time - timedelta(seconds=self.window_seconds)
        group["observations"] = [o for o in group["observations"] if o["event_time"] >= cutoff]
        self.store.enforce_bounds(active_key=gkey)

        obs_list = group["observations"]
        distinct_accounts = sorted({o["target_account_id"] for o in obs_list})
        if len(distinct_accounts) < self.min_distinct_accounts or len(obs_list) < self.min_failures:
            return None

        last_alert = group.get("last_alert_time")
        if last_alert is not None and (event_time - last_alert).total_seconds() < self.cooldown_seconds:
            return None

        group["last_alert_time"] = event_time
        entity_key = f"spray|{agent_id}|{hostname}|{source_ip}"
        coverage = self.store.group_coverage_status(group)
        _, anchor_id, corr_ev = _build_correlation_evidence(
            detector_name=self.detector_name,
            entity_key=entity_key,
            observations=obs_list,
            distinct_entity_count=len(distinct_accounts),
            channel_epochs={"Security": epoch},
            coverage_status=coverage,
            extra={
                "windows_event_id": 4625,
                "source_ip": source_ip,
                "distinct_target_accounts": distinct_accounts[:32],
                "failure_count": len(obs_list),
                "observation_note": (
                    "Password-spraying indicator across distinct target accounts; does not prove password values or compromise."
                ),
            },
        )

        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.85,
            severity="high",
            detector_name=self.detector_name,
            source_event_id=anchor_id,
            evidence=corr_ev,
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )


class AuthenticationFailureSuccessRule:
    """
    Correlates repeated Security 4625 failures followed causally by Security 4624
    success on the same endpoint, host, verified account, source IP, and epoch.
    """

    def __init__(
        self,
        failure_window_seconds: int = 300,
        min_failures: int = 3,
        max_success_delay_seconds: int = 120,
        cooldown_seconds: int = 300,
        max_lateness_seconds: float = 120.0,
        max_groups: int = 2048,
        detector_version: Optional[str] = None,
    ):
        self.name = "windows_auth_failure_success"
        self.detector_name = "windows_auth_failure_success_rule"
        self.detector_version = str(detector_version) if detector_version is not None else "1.0.0"
        self.failure_window_seconds = int(failure_window_seconds)
        self.min_failures = int(min_failures)
        self.max_success_delay_seconds = int(max_success_delay_seconds)
        self.cooldown_seconds = int(cooldown_seconds)
        self.store = CorrelationStateStore(
            max_groups=max_groups,
            max_state_age_seconds=max(float(failure_window_seconds) + float(max_success_delay_seconds), 600.0),
            max_lateness_seconds=max_lateness_seconds,
        )

    def get_thresholds(self) -> Dict[str, Any]:
        return {
            "cooldown_seconds": int(self.cooldown_seconds),
            "failure_window_seconds": int(self.failure_window_seconds),
            "max_lateness_seconds": float(self.store.max_lateness_seconds),
            "max_success_delay_seconds": int(self.max_success_delay_seconds),
            "min_failures": int(self.min_failures),
        }

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "calibration_status": "UNVERIFIED_EXPERIMENTAL_HEURISTIC",
            "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
            "max_groups": int(self.store.max_groups),
            "supported_event_ids": [4624, 4625],
        }

    def get_rules_digest(self) -> str:
        return compute_rules_digest(
            {
                "config": self.get_detector_config(),
                "detector_name": self.detector_name,
                "thresholds": self.get_thresholds(),
            }
        )

    def notify_channel_gap(self, agent_id: Optional[str], channel: str) -> int:
        return self.store.invalidate_channel(agent_id, channel, reason="gap")

    def reset_state(self) -> None:
        self.store.reset()

    def get_state_metrics(self) -> Dict[str, int]:
        return self.store.snapshot_metrics()

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        evidence = normalized_event.get("evidence") or {}
        win_eid = evidence.get("windows_event_id")
        if win_eid not in (4624, 4625) or not _is_security_channel(evidence):
            return None

        agent_id = str(normalized_event.get("agent_id") or "").strip()
        hostname = str(normalized_event.get("hostname") or "").strip()
        target_account = str(evidence.get("target_account_id") or "").strip()
        domain_status = str(evidence.get("domain_status") or "").strip().upper()
        source_ip = str(evidence.get("source_ip_canonical") or normalized_event.get("source_ip") or "").strip()
        logon_type = evidence.get("logon_type")
        source_event_id = str(normalized_event.get("event_id") or "").strip()
        if not agent_id or not hostname or not target_account or domain_status == "UNVERIFIED" or not source_event_id:
            return None
        if logon_type is None:
            return None
        if int(logon_type) in (3, 10) and (not source_ip or source_ip in ("-", "0.0.0.0", "::")):
            return None

        event_time = parse_event_timestamp_utc(normalized_event.get("timestamp"))
        if event_time is None:
            return None
        valid_time, _ = self.store.validate_event_time(event_time)
        if not valid_time:
            return None
        if not self.store.check_and_record_event_id(source_event_id):
            return None

        epoch = evidence.get("channel_epoch")
        self.store.check_channel_epoch(agent_id, "Security", epoch)
        self.store.cleanup_stale(event_time)

        gkey = (agent_id, hostname, target_account, source_ip or "local", int(logon_type), epoch)

        if win_eid == 4625:
            group = self.store.groups.setdefault(
                gkey,
                {
                    "agent_id": agent_id,
                    "channels": {"security"},
                    "observations": [],
                    "last_alert_time": None,
                },
            )
            self.store.groups.move_to_end(gkey)
            group["observations"].append({"source_event_id": source_event_id, "event_time": event_time})
            group["observations"].sort(key=lambda o: (o["event_time"], o["source_event_id"]))
            cutoff = group["observations"][-1]["event_time"] - timedelta(seconds=self.failure_window_seconds)
            group["observations"] = [o for o in group["observations"] if o["event_time"] >= cutoff]
            self.store.enforce_bounds(active_key=gkey)
            return None

        # win_eid == 4624: evaluate causal sequence against prior 4625s
        group = self.store.groups.get(gkey)
        if not group or not group.get("observations"):
            return None

        cutoff = event_time - timedelta(seconds=self.failure_window_seconds)
        prior_fails = [
            o for o in group["observations"]
            if cutoff <= o["event_time"] <= event_time
        ]
        if len(prior_fails) < self.min_failures:
            return None

        latest_fail_time = prior_fails[-1]["event_time"]
        if (event_time - latest_fail_time).total_seconds() > self.max_success_delay_seconds:
            return None

        last_alert = group.get("last_alert_time")
        if last_alert is not None and (event_time - last_alert).total_seconds() < self.cooldown_seconds:
            return None

        group["last_alert_time"] = event_time
        all_obs = prior_fails + [{"source_event_id": source_event_id, "event_time": event_time}]
        entity_key = f"fail_succ|{agent_id}|{hostname}|{target_account}|{source_ip or 'local'}|{int(logon_type)}"
        _, anchor_id, corr_ev = _build_correlation_evidence(
            detector_name=self.detector_name,
            entity_key=entity_key,
            observations=all_obs,
            distinct_entity_count=1,
            channel_epochs={"Security": epoch},
            coverage_status=self.store.group_coverage_status(group),
            extra={
                "target_account_id": target_account,
                "source_ip": source_ip or None,
                "logon_type": int(logon_type),
                "failure_event_ids": [o["source_event_id"] for o in prior_fails],
                "success_event_id": source_event_id,
                "failure_count": len(prior_fails),
                "observation_note": (
                    "Observed repeated failed logons followed by successful logon; does not independently prove compromise or authorize containment."
                ),
            },
        )
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.75,
            severity="medium",
            detector_name=self.detector_name,
            source_event_id=anchor_id,
            evidence=corr_ev,
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )


class ProcessNetworkCorrelationRule:
    """
    Correlates Sysmon Event 1 process creation with Sysmon Event 3 (network) or
    Sysmon Event 22 (DNS) using exact (agent_id, hostname, process_guid) binding
    when corroborating suspicious execution context is present.
    """

    SUSPICIOUS_EXECUTABLES = frozenset({
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe",
    })
    SUSPICIOUS_PARENTS = frozenset({
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
    })
    SUSPICIOUS_CLI_RE = re.compile(
        r"(?i)(?:-(?:e|enc|encodedcommand|w\s+hidden|ep\s+bypass)\b|downloadstring|invoke-webrequest|\biwr\b|\biex\b|urlcache|http://|https://)"
    )

    def __init__(
        self,
        correlation_window_seconds: int = 300,
        pending_ttl_seconds: int = 60,
        cooldown_seconds: int = 300,
        max_lateness_seconds: float = 120.0,
        max_groups: int = 4096,
        detector_version: Optional[str] = None,
    ):
        self.name = "windows_process_network_correlation"
        self.detector_name = "windows_process_network_correlation_rule"
        self.detector_version = str(detector_version) if detector_version is not None else "1.0.0"
        self.correlation_window_seconds = int(correlation_window_seconds)
        self.pending_ttl_seconds = int(pending_ttl_seconds)
        self.cooldown_seconds = int(cooldown_seconds)
        self.store = CorrelationStateStore(
            max_groups=max_groups,
            max_state_age_seconds=max(float(correlation_window_seconds), 600.0),
            max_lateness_seconds=max_lateness_seconds,
        )

    def get_thresholds(self) -> Dict[str, Any]:
        return {
            "cooldown_seconds": int(self.cooldown_seconds),
            "correlation_window_seconds": int(self.correlation_window_seconds),
            "max_lateness_seconds": float(self.store.max_lateness_seconds),
            "pending_ttl_seconds": int(self.pending_ttl_seconds),
        }

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "calibration_status": "UNVERIFIED_EXPERIMENTAL_HEURISTIC",
            "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
            "requires_process_guid": True,
            "suspicious_executables": sorted(self.SUSPICIOUS_EXECUTABLES),
            "suspicious_parents": sorted(self.SUSPICIOUS_PARENTS),
        }

    def get_rules_digest(self) -> str:
        return compute_rules_digest(
            {
                "config": self.get_detector_config(),
                "detector_name": self.detector_name,
                "thresholds": self.get_thresholds(),
            }
        )

    def notify_channel_gap(self, agent_id: Optional[str], channel: str) -> int:
        return self.store.invalidate_channel(agent_id, channel, reason="gap")

    def reset_state(self) -> None:
        self.store.reset()

    def get_state_metrics(self) -> Dict[str, int]:
        return self.store.snapshot_metrics()

    def _is_suspicious_proc_context(self, evidence: Dict[str, Any]) -> Tuple[bool, List[str]]:
        reasons: List[str] = []
        img = str(evidence.get("process_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        parent = str(evidence.get("parent_process_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        cmd = str(evidence.get("command_line") or "")
        if img in self.SUSPICIOUS_EXECUTABLES:
            reasons.append(f"interpreter_or_lolbin:{img}")
        if parent in self.SUSPICIOUS_PARENTS:
            reasons.append(f"suspicious_parent:{parent}")
        if cmd and self.SUSPICIOUS_CLI_RE.search(cmd):
            reasons.append("suspicious_command_line")
        return bool(reasons), reasons

    def _emit_from_pair(
        self,
        *,
        gkey: tuple,
        proc_ctx: Dict[str, Any],
        net_obs: Dict[str, Any],
    ) -> Optional[DetectionResult]:
        agent_id, hostname, process_guid = gkey
        proc_time = proc_ctx["event_time"]
        net_time = net_obs["event_time"]
        if net_time < proc_time:
            return None
        if (net_time - proc_time).total_seconds() > self.correlation_window_seconds:
            return None

        group = self.store.groups[gkey]
        last_alert = group.get("last_alert_time")
        if last_alert is not None and (net_time - last_alert).total_seconds() < self.cooldown_seconds:
            return None

        group["last_alert_time"] = net_time
        entity_key = f"proc_net|{agent_id}|{hostname}|{process_guid}"
        all_obs = [proc_ctx, net_obs]
        _, anchor_id, corr_ev = _build_correlation_evidence(
            detector_name=self.detector_name,
            entity_key=entity_key,
            observations=all_obs,
            distinct_entity_count=1,
            channel_epochs={"Microsoft-Windows-Sysmon/Operational": proc_ctx.get("channel_epoch")},
            coverage_status=self.store.group_coverage_status(group, pending_key=gkey),
            extra={
                "process_guid": process_guid,
                "process_name": proc_ctx.get("process_name"),
                "parent_process_name": proc_ctx.get("parent_process_name"),
                "command_line": proc_ctx.get("command_line"),
                "process_creation_time": proc_ctx.get("process_creation_time"),
                "corroboration_reasons": proc_ctx.get("reasons", []),
                "network_event_kind": net_obs.get("kind"),
                "initiated": net_obs.get("initiated"),
                "destination_ip": net_obs.get("destination_ip"),
                "destination_port": net_obs.get("destination_port"),
                "query_name": net_obs.get("query_name"),
                "observation_note": (
                    "Correlated suspicious process execution with outbound network/DNS activity via process_guid."
                ),
            },
        )
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.82,
            severity="high",
            detector_name=self.detector_name,
            source_event_id=anchor_id,
            evidence=corr_ev,
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        event_type = normalized_event.get("event_type")
        if event_type not in ("windows_process_event", "windows_network_event", "windows_dns_event"):
            return None
        evidence = normalized_event.get("evidence") or {}
        sysmon_eid = evidence.get("sysmon_event_id")
        if sysmon_eid not in (1, 3, 22):
            return None

        agent_id = str(normalized_event.get("agent_id") or "").strip()
        hostname = str(normalized_event.get("hostname") or "").strip()
        process_guid = str(evidence.get("process_guid") or "").strip()
        source_event_id = str(normalized_event.get("event_id") or "").strip()
        if not agent_id or not hostname or not process_guid or not source_event_id:
            return None

        event_time = parse_event_timestamp_utc(normalized_event.get("timestamp"))
        if event_time is None:
            return None
        valid_time, _ = self.store.validate_event_time(event_time)
        if not valid_time:
            return None
        if not self.store.check_and_record_event_id(source_event_id):
            return None

        epoch = evidence.get("channel_epoch")
        channel_name = str(evidence.get("channel") or "Microsoft-Windows-Sysmon/Operational")
        self.store.check_channel_epoch(agent_id, channel_name, epoch)
        self.store.cleanup_stale(event_time)

        gkey = (agent_id, hostname, process_guid)

        if sysmon_eid == 1:
            is_susp, reasons = self._is_suspicious_proc_context(evidence)
            if not is_susp:
                self.store.pop_pending(gkey)
                return None
            proc_ctx = {
                "source_event_id": source_event_id,
                "event_time": event_time,
                "channel_epoch": epoch,
                "process_name": evidence.get("process_name"),
                "parent_process_name": evidence.get("parent_process_name"),
                "command_line": evidence.get("command_line"),
                "process_creation_time": evidence.get("process_creation_time"),
                "reasons": reasons,
            }
            group = self.store.groups.setdefault(
                gkey,
                {
                    "agent_id": agent_id,
                    "channels": {channel_name.lower()},
                    "observations": [],
                    "last_alert_time": None,
                    "context": proc_ctx,
                    "context_time": event_time,
                },
            )
            group["context"] = proc_ctx
            group["context_time"] = event_time
            self.store.groups.move_to_end(gkey)
            self.store.enforce_bounds(active_key=gkey)

            # Drain any pending network/DNS observations that arrived slightly before Sysmon 1
            pending = self.store.pop_pending(gkey)
            for p_obs in sorted(pending, key=lambda o: (o["event_time"], o["source_event_id"])):
                if (event_time - p_obs["event_time"]).total_seconds() <= self.pending_ttl_seconds and p_obs["event_time"] >= event_time:
                    res = self._emit_from_pair(gkey=gkey, proc_ctx=proc_ctx, net_obs=p_obs)
                    if res is not None:
                        return res
            return None

        # Sysmon 3 or Sysmon 22
        if sysmon_eid == 3:
            if not evidence.get("initiated"):
                return None
            net_obs = {
                "kind": "sysmon_network_connect",
                "source_event_id": source_event_id,
                "event_time": event_time,
                "agent_id": agent_id,
                "channel": channel_name,
                "initiated": True,
                "destination_ip": evidence.get("destination_ip"),
                "destination_port": evidence.get("destination_port"),
            }
        else:
            qname = str(evidence.get("query_name_normalized") or evidence.get("query_name") or "").strip()
            if not qname:
                return None
            net_obs = {
                "kind": "sysmon_dns_query",
                "source_event_id": source_event_id,
                "event_time": event_time,
                "agent_id": agent_id,
                "channel": channel_name,
                "query_name": qname,
            }

        group = self.store.groups.get(gkey)
        if group and group.get("context"):
            return self._emit_from_pair(gkey=gkey, proc_ctx=group["context"], net_obs=net_obs)

        # Store in bounded pending cache in case Sysmon 1 arrives out-of-order
        self.store.add_pending(gkey, net_obs)
        return None


class DiscoveryBurstRule:
    """
    Correlates multiple distinct discovery/reconnaissance operations sharing a
    verified execution context (parent_process_guid or logon_id/subject_logon_id).
    """

    DISCOVERY_CATEGORIES = [
        ("user_priv_discovery", re.compile(r"(?i)\bwhoami(?:\.exe)?\b")),
        ("local_admin_discovery", re.compile(r"(?i)\bnet(?:\.exe)?\s+localgroup\s+administrators\b")),
        ("domain_user_discovery", re.compile(r"(?i)\bnet(?:\.exe)?\s+user\s+\S+\s+/domain\b")),
        ("system_info_discovery", re.compile(r"(?i)\bsysteminfo(?:\.exe)?\b")),
        ("domain_trust_discovery", re.compile(r"(?i)\bnltest(?:\.exe)?\s+/(?:dclist|domain_trusts)\b")),
        ("network_config_discovery", re.compile(r"(?i)\b(?:ipconfig|arp|route|netstat)(?:\.exe)?\b")),
        ("process_service_discovery", re.compile(r"(?i)\b(?:tasklist(?:\.exe)?|sc(?:\.exe)?\s+query)\b")),
    ]

    def __init__(
        self,
        window_seconds: int = 120,
        min_distinct_categories: int = 3,
        cooldown_seconds: int = 300,
        max_lateness_seconds: float = 120.0,
        max_groups: int = 2048,
        detector_version: Optional[str] = None,
    ):
        self.name = "windows_discovery_burst"
        self.detector_name = "windows_discovery_burst_rule"
        self.detector_version = str(detector_version) if detector_version is not None else "1.0.0"
        self.window_seconds = int(window_seconds)
        self.min_distinct_categories = int(min_distinct_categories)
        self.cooldown_seconds = int(cooldown_seconds)
        self.store = CorrelationStateStore(
            max_groups=max_groups,
            max_state_age_seconds=max(float(window_seconds), float(cooldown_seconds), 600.0),
            max_lateness_seconds=max_lateness_seconds,
        )

    def get_thresholds(self) -> Dict[str, Any]:
        return {
            "cooldown_seconds": int(self.cooldown_seconds),
            "max_lateness_seconds": float(self.store.max_lateness_seconds),
            "min_distinct_categories": int(self.min_distinct_categories),
            "window_seconds": int(self.window_seconds),
        }

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "calibration_status": "UNVERIFIED_EXPERIMENTAL_HEURISTIC",
            "categories": [c for c, _ in self.DISCOVERY_CATEGORIES],
            "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
            "requires_execution_context": True,
        }

    def get_rules_digest(self) -> str:
        return compute_rules_digest(
            {
                "categories": [{"name": c, "pattern": p.pattern} for c, p in self.DISCOVERY_CATEGORIES],
                "config": self.get_detector_config(),
                "detector_name": self.detector_name,
                "thresholds": self.get_thresholds(),
            }
        )

    def notify_channel_gap(self, agent_id: Optional[str], channel: str) -> int:
        return self.store.invalidate_channel(agent_id, channel, reason="gap")

    def reset_state(self) -> None:
        self.store.reset()

    def get_state_metrics(self) -> Dict[str, int]:
        return self.store.snapshot_metrics()

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        evidence = normalized_event.get("evidence") or {}
        win_eid = evidence.get("windows_event_id")
        if not (
            normalized_event.get("event_type") == "windows_process_event"
            or evidence.get("sysmon_event_id") == 1
            or win_eid == 4688
        ):
            return None

        cmd = str(evidence.get("command_line") or "").strip()
        if not cmd:
            return None

        matched_cat = None
        for cat, pat in self.DISCOVERY_CATEGORIES:
            if pat.search(cmd):
                matched_cat = cat
                break
        if matched_cat is None:
            return None

        agent_id = str(normalized_event.get("agent_id") or "").strip()
        hostname = str(normalized_event.get("hostname") or "").strip()
        source_event_id = str(normalized_event.get("event_id") or "").strip()
        parent_guid = str(evidence.get("parent_process_guid") or "").strip()
        logon_ctx = str(evidence.get("subject_logon_id") or evidence.get("logon_id") or "").strip()

        # Require verified execution context (never hostname or username alone)
        if parent_guid:
            ctx_key = f"parent_guid:{parent_guid}"
        elif logon_ctx:
            ctx_key = f"logon_id:{logon_ctx}"
        else:
            return None

        if not agent_id or not hostname or not source_event_id:
            return None

        event_time = parse_event_timestamp_utc(normalized_event.get("timestamp"))
        if event_time is None:
            return None
        valid_time, _ = self.store.validate_event_time(event_time)
        if not valid_time:
            return None
        if not self.store.check_and_record_event_id(source_event_id):
            return None

        channel_name = str(evidence.get("channel") or evidence.get("log_name") or "Security")
        epoch = evidence.get("channel_epoch")
        self.store.check_channel_epoch(agent_id, channel_name, epoch)
        self.store.cleanup_stale(event_time)

        gkey = (agent_id, hostname, ctx_key)
        group = self.store.groups.setdefault(
            gkey,
            {
                "agent_id": agent_id,
                "channels": {channel_name.lower()},
                "observations": [],
                "last_alert_time": None,
            },
        )
        group["channels"].add(channel_name.lower())
        self.store.groups.move_to_end(gkey)
        group["observations"].append(
            {
                "source_event_id": source_event_id,
                "event_time": event_time,
                "category": matched_cat,
                "channel": channel_name,
                "epoch": epoch,
            }
        )
        group["observations"].sort(key=lambda o: (o["event_time"], o["source_event_id"]))
        cutoff = group["observations"][-1]["event_time"] - timedelta(seconds=self.window_seconds)
        group["observations"] = [o for o in group["observations"] if o["event_time"] >= cutoff]
        self.store.enforce_bounds(active_key=gkey)

        obs_list = group["observations"]
        distinct_cats = sorted({o["category"] for o in obs_list})
        if len(distinct_cats) < self.min_distinct_categories:
            return None

        last_alert = group.get("last_alert_time")
        if last_alert is not None and (event_time - last_alert).total_seconds() < self.cooldown_seconds:
            return None

        group["last_alert_time"] = event_time
        entity_key = f"disc_burst|{agent_id}|{hostname}|{ctx_key}"
        epochs_map = {o["channel"]: o["epoch"] for o in obs_list}
        _, anchor_id, corr_ev = _build_correlation_evidence(
            detector_name=self.detector_name,
            entity_key=entity_key,
            observations=obs_list,
            distinct_entity_count=len(distinct_cats),
            channel_epochs=epochs_map,
            coverage_status=self.store.group_coverage_status(group),
            extra={
                "execution_context": ctx_key,
                "distinct_discovery_categories": distinct_cats,
                "observation_note": (
                    "Correlated multi-category discovery execution burst under shared execution context."
                ),
            },
        )
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.78,
            severity="medium",
            detector_name=self.detector_name,
            source_event_id=anchor_id,
            evidence=corr_ev,
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )


class DnsFailureBurstRule:
    """
    Correlates repeated nonzero DNS query_status failures in Sysmon Event 22
    scoped to (agent_id, hostname, process_guid), distinguishing NXDOMAIN (9003)
    from other DNS errors.
    """

    NXDOMAIN_STATUS_CODE = 9003

    def __init__(
        self,
        window_seconds: int = 120,
        min_distinct_queries: int = 5,
        min_failures: int = 5,
        cooldown_seconds: int = 300,
        max_lateness_seconds: float = 120.0,
        max_groups: int = 2048,
        detector_version: Optional[str] = None,
    ):
        self.name = "windows_dns_failure_burst"
        self.detector_name = "windows_dns_failure_burst_rule"
        self.detector_version = str(detector_version) if detector_version is not None else "1.0.0"
        self.window_seconds = int(window_seconds)
        self.min_distinct_queries = int(min_distinct_queries)
        self.min_failures = max(int(min_failures), self.min_distinct_queries)
        self.cooldown_seconds = int(cooldown_seconds)
        self.store = CorrelationStateStore(
            max_groups=max_groups,
            max_state_age_seconds=max(float(window_seconds), float(cooldown_seconds), 600.0),
            max_lateness_seconds=max_lateness_seconds,
        )

    def get_thresholds(self) -> Dict[str, Any]:
        return {
            "cooldown_seconds": int(self.cooldown_seconds),
            "max_lateness_seconds": float(self.store.max_lateness_seconds),
            "min_distinct_queries": int(self.min_distinct_queries),
            "min_failures": int(self.min_failures),
            "window_seconds": int(self.window_seconds),
        }

    def get_detector_config(self) -> Dict[str, Any]:
        return {
            "calibration_status": "UNVERIFIED_EXPERIMENTAL_HEURISTIC",
            "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
            "nxdomain_status_code": self.NXDOMAIN_STATUS_CODE,
            "requires_process_guid": True,
        }

    def get_rules_digest(self) -> str:
        return compute_rules_digest(
            {
                "config": self.get_detector_config(),
                "detector_name": self.detector_name,
                "thresholds": self.get_thresholds(),
            }
        )

    def notify_channel_gap(self, agent_id: Optional[str], channel: str) -> int:
        return self.store.invalidate_channel(agent_id, channel, reason="gap")

    def reset_state(self) -> None:
        self.store.reset()

    def get_state_metrics(self) -> Dict[str, int]:
        return self.store.snapshot_metrics()

    def evaluate(self, normalized_event: Dict[str, Any]) -> Optional[DetectionResult]:
        if normalized_event.get("event_type") != "windows_dns_event":
            return None
        evidence = normalized_event.get("evidence") or {}
        if evidence.get("sysmon_event_id") != 22:
            return None

        raw_status = evidence.get("query_status")
        if raw_status is None or isinstance(raw_status, bool):
            return None
        try:
            qstatus = int(raw_status)
        except (TypeError, ValueError):
            return None
        if qstatus == 0:
            return None

        agent_id = str(normalized_event.get("agent_id") or "").strip()
        hostname = str(normalized_event.get("hostname") or "").strip()
        process_guid = str(evidence.get("process_guid") or "").strip()
        qname = str(evidence.get("query_name_normalized") or evidence.get("query_name") or "").strip().lower()
        source_event_id = str(normalized_event.get("event_id") or "").strip()
        if not agent_id or not hostname or not process_guid or not qname or not source_event_id:
            return None

        event_time = parse_event_timestamp_utc(normalized_event.get("timestamp"))
        if event_time is None:
            return None
        valid_time, _ = self.store.validate_event_time(event_time)
        if not valid_time:
            return None
        if not self.store.check_and_record_event_id(source_event_id):
            return None

        channel_name = str(evidence.get("channel") or "Microsoft-Windows-Sysmon/Operational")
        epoch = evidence.get("channel_epoch")
        self.store.check_channel_epoch(agent_id, channel_name, epoch)
        self.store.cleanup_stale(event_time)

        gkey = (agent_id, hostname, process_guid)
        group = self.store.groups.setdefault(
            gkey,
            {
                "agent_id": agent_id,
                "channels": {channel_name.lower()},
                "observations": [],
                "last_alert_time": None,
            },
        )
        self.store.groups.move_to_end(gkey)
        error_kind = "NXDOMAIN" if qstatus == self.NXDOMAIN_STATUS_CODE else "OTHER_DNS_ERROR"
        group["observations"].append(
            {
                "source_event_id": source_event_id,
                "event_time": event_time,
                "query_name": qname,
                "query_status": qstatus,
                "error_kind": error_kind,
            }
        )
        group["observations"].sort(key=lambda o: (o["event_time"], o["source_event_id"]))
        cutoff = group["observations"][-1]["event_time"] - timedelta(seconds=self.window_seconds)
        group["observations"] = [o for o in group["observations"] if o["event_time"] >= cutoff]
        self.store.enforce_bounds(active_key=gkey)

        obs_list = group["observations"]
        distinct_queries = sorted({o["query_name"] for o in obs_list})
        if len(distinct_queries) < self.min_distinct_queries or len(obs_list) < self.min_failures:
            return None

        last_alert = group.get("last_alert_time")
        if last_alert is not None and (event_time - last_alert).total_seconds() < self.cooldown_seconds:
            return None

        group["last_alert_time"] = event_time
        nxdomain_count = sum(1 for o in obs_list if o["error_kind"] == "NXDOMAIN")
        other_error_count = len(obs_list) - nxdomain_count
        entity_key = f"dns_fail|{agent_id}|{hostname}|{process_guid}"
        _, anchor_id, corr_ev = _build_correlation_evidence(
            detector_name=self.detector_name,
            entity_key=entity_key,
            observations=obs_list,
            distinct_entity_count=len(distinct_queries),
            channel_epochs={channel_name: epoch},
            coverage_status=self.store.group_coverage_status(group),
            extra={
                "process_guid": process_guid,
                "process_name": evidence.get("process_name"),
                "nxdomain_count": nxdomain_count,
                "other_error_count": other_error_count,
                "distinct_queries": distinct_queries[:32],
                "observation_note": (
                    "Repeated DNS resolution failures from one process_guid; does not independently prove DGA, tunneling, or C2."
                ),
            },
        )
        return DetectionResult(
            detected=True,
            detection_type=self.name,
            confidence=0.70,
            severity="medium",
            detector_name=self.detector_name,
            source_event_id=anchor_id,
            evidence=corr_ev,
            detector_version=self.detector_version,
            rules_digest=self.get_rules_digest(),
            thresholds=self.get_thresholds(),
            detector_config=self.get_detector_config(),
        )
