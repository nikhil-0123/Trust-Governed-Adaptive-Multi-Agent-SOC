"""
Authenticated HTTP transport client, verified acknowledgment evaluator, retry/backoff
manager, and independent daemon worker for Native Windows ML vector transport (Slice W1-D.2).
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import json
import logging
import re
import ssl
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

from transport.ml_outbox import MLOutbox, utc_now_iso

MAX_ML_BATCH_WIRE_BYTES = 262_144
SAFE_ML_BATCH_TARGET_BYTES = 240_000
_FORBIDDEN_DEFAULT_TOKENS = frozenset({"dev-token-123", "changeme", "change-me"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects to prevent Bearer token leakage across origins."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def sanitize_ml_error(message: Any, secret_token: Optional[str] = None) -> str:
    """Strip credentials, Bearer tokens, and literal agent secrets from logs/DB errors."""
    text = str(message or "")
    if secret_token and len(secret_token) >= 4:
        text = text.replace(secret_token, "[REDACTED]")
    text = re.sub(r"(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]+", r"\1 [REDACTED]", text, flags=re.IGNORECASE)
    text = re.sub(r"([?&](?:token|api_key|key|secret)=)[^&\s]+", r"\1[REDACTED]", text, flags=re.IGNORECASE)
    return text[:500]


def validate_ml_transport_url(url: str, execution_mode: str = "PRODUCTION") -> str:
    """
    Validate ML vector ingestion URL.
    - Rejects embedded userinfo credentials and non-HTTP(S) schemes.
    - Requires HTTPS for all non-loopback hosts in every mode.
    - Requires HTTPS in PRODUCTION even on loopback.
    """
    clean = str(url or "").strip()
    if not clean:
        raise ValueError("SOC_ML_OBSERVATIONS_URL cannot be empty")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.username or parsed.password:
        raise ValueError("ML transport URL must not contain embedded credentials")
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"ML transport URL scheme must be http or https, got {scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("ML transport URL must specify a hostname")
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    mode = str(execution_mode or "PRODUCTION").strip().upper()
    if scheme != "https":
        if not is_loopback:
            raise ValueError(f"HTTPS is required for non-loopback ML transport host '{host}'")
        if mode == "PRODUCTION":
            raise ValueError("HTTPS is required for ML transport in PRODUCTION mode")
    return clean


def validate_per_agent_token(api_token: Optional[str]) -> str:
    """Require an explicit non-default per-agent bearer credential."""
    token = str(api_token or "").strip()
    if not token or token.lower() in _FORBIDDEN_DEFAULT_TOKENS:
        raise ValueError("Per-agent SOC_AGENT_API_TOKEN is required and must not be empty or a dev default")
    return token


def parse_retry_after_seconds(header_val: Optional[str], default_seconds: float = 30.0) -> float:
    if not header_val:
        return default_seconds
    raw = str(header_val).strip()
    if not raw:
        return default_seconds
    try:
        secs = float(raw)
        if secs >= 0.0:
            return min(600.0, max(1.0, secs))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
        return min(600.0, max(1.0, delta))
    except Exception:
        return default_seconds


@dataclasses.dataclass
class MLSendResult:
    success: bool
    status_code: int
    response_body: str = ""
    error: str = ""
    headers: Dict[str, str] = dataclasses.field(default_factory=dict)


class MLTransportClient:
    """Stdlib HTTPS/loopback-HTTP client carrying strictly bounded per-agent ML batches."""

    def __init__(
        self,
        url: str,
        agent_id: str,
        api_token: str,
        logger: logging.Logger,
        *,
        execution_mode: str = "PRODUCTION",
        timeout_seconds: float = 10.0,
    ):
        self.url = validate_ml_transport_url(url, execution_mode=execution_mode)
        clean_agent = str(agent_id or "").strip()
        if not clean_agent:
            raise ValueError("agent_id is required for MLTransportClient")
        self.agent_id = clean_agent
        self._api_token = validate_per_agent_token(api_token)
        self.logger = logger
        self.execution_mode = str(execution_mode or "PRODUCTION").strip().upper()
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        host = (urllib.parse.urlsplit(self.url).hostname or "").strip().lower()
        self._is_loopback = host in ("127.0.0.1", "localhost", "::1")
        handlers = [_NoRedirectHandler()]
        if self._is_loopback:
            handlers.append(urllib.request.ProxyHandler({}))
        self._ssl_ctx = ssl.create_default_context() if self.url.lower().startswith("https://") else None
        if self._ssl_ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ssl_ctx))
        self._opener = urllib.request.build_opener(*handlers)

    def send_batch(self, batch_payload: Dict[str, Any]) -> MLSendResult:
        try:
            body_bytes = json.dumps(
                batch_payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
        except Exception as e:
            return MLSendResult(
                success=False,
                status_code=422,
                error=sanitize_ml_error(f"Serialization error: {e}", self._api_token),
            )

        if len(body_bytes) > MAX_ML_BATCH_WIRE_BYTES:
            return MLSendResult(
                success=False,
                status_code=413,
                error=f"Batch wire size {len(body_bytes)} exceeds limit {MAX_ML_BATCH_WIRE_BYTES}",
            )

        req = urllib.request.Request(
            self.url,
            data=body_bytes,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._api_token}",
                "Content-Type": "application/json",
                "X-TGAM-Agent-ID": self.agent_id,
            },
        )
        try:
            with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                status = int(getattr(resp, "status", 200))
                resp_text = resp.read().decode("utf-8", errors="replace")
                resp_headers = {k: v for k, v in resp.headers.items()}
                return MLSendResult(
                    success=status in (200, 201),
                    status_code=status,
                    response_body=resp_text,
                    headers=resp_headers,
                )
        except urllib.error.HTTPError as he:
            resp_text = ""
            try:
                resp_text = he.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            resp_headers = {k: v for k, v in he.headers.items()} if he.headers else {}
            return MLSendResult(
                success=False,
                status_code=int(he.code),
                response_body=resp_text,
                error=sanitize_ml_error(f"HTTP {he.code}: {resp_text or he.reason}", self._api_token),
                headers=resp_headers,
            )
        except Exception as e:
            return MLSendResult(
                success=False,
                status_code=0,
                error=sanitize_ml_error(f"Transport error: {e}", self._api_token),
            )

    def health_metadata(self) -> Dict[str, Any]:
        parsed = urllib.parse.urlsplit(self.url)
        safe_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        return {
            "url": safe_url,
            "agent_id": self.agent_id,
            "execution_mode": self.execution_mode,
            "auth_configured": True,
        }

    def __repr__(self) -> str:
        return f"MLTransportClient(agent_id={self.agent_id!r}, url={self.health_metadata()['url']!r})"


def verify_ml_batch_response(
    *,
    status_code: int,
    response_body: str,
    expected_batch_id: str,
    expected_agent_id: str,
    submitted_vectors: Sequence[Tuple[str, str]],
    submitted_gap_count: int,
) -> Tuple[bool, List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """
    Strictly verify server acknowledgment body (`MLVectorBatchResponseV1`).
    Never treats bare HTTP 200/201 or bare gap counts as sufficient delivery evidence.
    Returns `(body_valid, ack_results, ack_gap_results, error_reason)`.
    """
    if status_code not in (200, 201):
        return False, [], [], f"unexpected_http_{status_code}"
    try:
        data = json.loads(response_body) if response_body else None
    except Exception:
        return False, [], [], "invalid_json_ack"
    if not isinstance(data, dict):
        return False, [], [], "ack_not_json_object"
    if str(data.get("batch_id") or "") != expected_batch_id:
        return False, [], [], "ack_batch_id_mismatch"
    if str(data.get("agent_id") or "") != expected_agent_id:
        return False, [], [], "ack_agent_id_mismatch"

    results = data.get("results")
    if not isinstance(results, list):
        return False, [], [], "ack_missing_results_list"

    gap_results = data.get("gap_results")
    if not isinstance(gap_results, list):
        return False, [], [], "ack_missing_gap_results_list"

    gaps_recorded = data.get("gaps_recorded")
    if isinstance(gaps_recorded, bool) or not isinstance(gaps_recorded, int) or gaps_recorded < 0:
        return False, [], [], "ack_invalid_gaps_recorded"

    if submitted_vectors and not results:
        return False, [], [], "ack_empty_results_for_vectors"
    if submitted_gap_count > 0 and not gap_results:
        return False, [], [], "ack_empty_gap_results_for_gaps"
    return True, results, gap_results, ""


class MLDeliveryManager:
    """Coordinates bounded batch construction, rate pacing, retry/backoff, and ACK persistence."""

    def __init__(
        self,
        outbox: MLOutbox,
        client: MLTransportClient,
        logger: logging.Logger,
        *,
        agent_id: str,
        telemetry_origin: str,
        execution_mode: str,
        batch_size: int = 50,
        gap_batch_size: int = 25,
        max_retries: int = 10,
        min_send_interval_seconds: float = 0.1,
    ):
        self.outbox = outbox
        self.client = client
        self.logger = logger
        self.agent_id = agent_id
        self.telemetry_origin = telemetry_origin
        self.execution_mode = execution_mode
        self.batch_size = max(1, min(int(batch_size), 100))
        self.gap_batch_size = max(1, min(int(gap_batch_size), 50))
        self.max_retries = max(1, int(max_retries))
        self.min_send_interval_seconds = max(0.0, float(min_send_interval_seconds))
        self._last_send_monotonic: float = 0.0
        self._auth_failures: int = 0
        self._next_batch_cap: Optional[int] = None

    def _retry_at_iso(self, delay_seconds: float) -> str:
        return (
            datetime.now(timezone.utc) + timedelta(seconds=max(0.5, float(delay_seconds)))
        ).isoformat().replace("+00:00", "Z")

    def _pace(self) -> None:
        if self.min_send_interval_seconds <= 0.0 or self._last_send_monotonic <= 0.0:
            return
        elapsed = time.monotonic() - self._last_send_monotonic
        rem = self.min_send_interval_seconds - elapsed
        if rem > 0.0:
            time.sleep(min(rem, 5.0))

    def process_once(self, now_iso: Optional[str] = None) -> Dict[str, Any]:
        now_s = now_iso or utc_now_iso()
        eff_vec_limit = self.batch_size
        if self._next_batch_cap is not None:
            eff_vec_limit = max(1, min(eff_vec_limit, self._next_batch_cap))

        raw_vectors = self.outbox.get_pending_vectors(limit=eff_vec_limit, now_iso=now_s)
        raw_gaps = self.outbox.get_pending_gaps(limit=self.gap_batch_size, now_iso=now_s)
        if not raw_vectors and not raw_gaps:
            return {"sent": False, "reason": "idle"}

        obs_dicts: List[Dict[str, Any]] = []
        submitted_vectors: List[Tuple[str, str]] = []
        bad_obs_ids: List[str] = []

        running_bytes = 512
        for row in raw_vectors:
            oid = str(row["observation_id"])
            ph = str(row["payload_hash"])
            try:
                parsed = json.loads(row["payload_json"])
                if not isinstance(parsed, dict):
                    raise ValueError("payload_json is not a dict")
            except Exception:
                bad_obs_ids.append(oid)
                continue

            item_bytes = len(row["payload_json"].encode("utf-8"))
            if not obs_dicts and item_bytes > MAX_ML_BATCH_WIRE_BYTES - 512:
                bad_obs_ids.append(oid)
                continue
            if obs_dicts and (running_bytes + item_bytes) > SAFE_ML_BATCH_TARGET_BYTES:
                break
            obs_dicts.append(parsed)
            submitted_vectors.append((oid, ph))
            running_bytes += item_bytes + 4

        if bad_obs_ids:
            self.outbox.quarantine_vectors(bad_obs_ids, "corrupt_or_oversized_payload", "local_wire_guard")

        gap_dicts: List[Dict[str, Any]] = []
        submitted_gap_ids: List[str] = []
        for grow in raw_gaps:
            gdict = {
                "gap_id": grow["gap_id"],
                "channel": grow["channel"],
                "gap_kind": grow["gap_kind"],
                "gap_start_utc": grow["gap_start_utc"],
                "gap_end_utc": grow["gap_end_utc"],
                "dropped_count": int(grow["dropped_count"]),
                "reason": grow["reason"],
            }
            gbytes = len(json.dumps(gdict, separators=(",", ":")).encode("utf-8"))
            if (obs_dicts or gap_dicts) and (running_bytes + gbytes) > SAFE_ML_BATCH_TARGET_BYTES:
                break
            gap_dicts.append(gdict)
            submitted_gap_ids.append(str(grow["gap_id"]))
            running_bytes += gbytes + 4

        if not obs_dicts and not gap_dicts:
            return {"sent": False, "quarantined_local": len(bad_obs_ids)}

        batch_id = f"mlbatch-{uuid.uuid4().hex}"
        payload = {
            "contract_version": "tgam_ml_vector_batch_v1",
            "batch_id": batch_id,
            "agent_id": self.agent_id,
            "telemetry_origin": self.telemetry_origin,
            "execution_mode": self.execution_mode,
            "sent_at_utc": utc_now_iso(),
            "observations": obs_dicts,
            "gap_events": gap_dicts,
        }

        self._pace()
        self._last_send_monotonic = time.monotonic()
        res = self.client.send_batch(payload)
        obs_ids = [oid for oid, _ in submitted_vectors]

        if res.status_code in (200, 201):
            body_ok, ack_results, ack_gap_results, reason = verify_ml_batch_response(
                status_code=res.status_code,
                response_body=res.response_body,
                expected_batch_id=batch_id,
                expected_agent_id=self.agent_id,
                submitted_vectors=submitted_vectors,
                submitted_gap_count=len(submitted_gap_ids),
            )
            if body_ok:
                self._auth_failures = 0
                self._next_batch_cap = None
                applied = self.outbox.apply_verified_batch_ack(
                    submitted_vectors=submitted_vectors,
                    ack_items=ack_results,
                    submitted_gap_ids=submitted_gap_ids,
                    ack_gap_items=ack_gap_results,
                    error_note=res.error,
                )
                if applied["unverified_obs_ids"]:
                    max_att = max((int(r["attempts"]) for r in raw_vectors if r["observation_id"] in applied["unverified_obs_ids"]), default=0)
                    delay = min(300.0, 2.0 * (2 ** min(max_att, 7)))
                    self.outbox.mark_vectors_retry(
                        applied["unverified_obs_ids"],
                        error_msg="unverified_ack_mismatch_or_missing",
                        next_attempt_at=self._retry_at_iso(delay),
                        max_retries=self.max_retries,
                        count_attempt=True,
                    )
                if applied["unverified_gap_ids"]:
                    max_g_att = max((int(r["attempts"]) for r in raw_gaps if r["gap_id"] in applied["unverified_gap_ids"]), default=0)
                    delay = min(300.0, 2.0 * (2 ** min(max_g_att, 7)))
                    self.outbox.mark_gaps_retry(
                        applied["unverified_gap_ids"],
                        error_msg="unverified_gap_ack",
                        next_attempt_at=self._retry_at_iso(delay),
                        max_retries=self.max_retries,
                        count_attempt=True,
                    )
                return {"sent": True, "status_code": res.status_code, **applied}

            # HTTP 200/201 with invalid/unverified body -> DO NOT acknowledge delivery
            sanitized = sanitize_ml_error(f"Unverified ACK contract ({reason})")
            max_att = max((int(r["attempts"]) for r in raw_vectors), default=0)
            delay = min(300.0, 2.0 * (2 ** min(max_att, 7)))
            next_at = self._retry_at_iso(delay)
            self.outbox.mark_vectors_retry(
                obs_ids, error_msg=sanitized, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=True
            )
            self.outbox.mark_gaps_retry(
                submitted_gap_ids, error_msg=sanitized, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=True
            )
            return {"sent": True, "status_code": res.status_code, "verified": False, "reason": reason}

        if res.status_code in (401, 403):
            self._auth_failures += 1
            delay = min(300.0, 5.0 * (2 ** min(self._auth_failures - 1, 6)))
            next_at = self._retry_at_iso(delay)
            err = sanitize_ml_error(res.error or f"HTTP {res.status_code}")
            self.logger.warning(f"ML transport auth rejected ({res.status_code}); retry backoff {delay:.1f}s")
            self.outbox.mark_vectors_retry(
                obs_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=False
            )
            self.outbox.mark_gaps_retry(
                submitted_gap_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=False
            )
            return {"sent": True, "status_code": res.status_code, "action": "RETRY_AUTH", "retry_delay": delay}

        if res.status_code == 429:
            retry_after_hdr = res.headers.get("Retry-After") or res.headers.get("retry-after")
            delay = parse_retry_after_seconds(retry_after_hdr, default_seconds=30.0)
            next_at = self._retry_at_iso(delay)
            err = sanitize_ml_error(res.error or "HTTP 429 rate limited")
            self.outbox.mark_vectors_retry(
                obs_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=False
            )
            self.outbox.mark_gaps_retry(
                submitted_gap_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=False
            )
            return {"sent": True, "status_code": 429, "action": "RETRY_429", "retry_delay": delay}

        if res.status_code in (400, 413, 422):
            err = sanitize_ml_error(res.error or f"HTTP {res.status_code}")
            if len(obs_ids) > 1 or (obs_ids and submitted_gap_ids):
                # Halve batch size so one invalid record does not quarantine healthy peers
                self._next_batch_cap = max(1, len(obs_ids) // 2)
                next_at = self._retry_at_iso(0.5)
                self.outbox.mark_vectors_retry(
                    obs_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=False
                )
                self.outbox.mark_gaps_retry(
                    submitted_gap_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=False
                )
                return {"sent": True, "status_code": res.status_code, "action": "SPLIT_BATCH", "next_cap": self._next_batch_cap}
            if len(obs_ids) == 1:
                self.outbox.quarantine_vectors(obs_ids, f"http_{res.status_code}", err)
            if len(submitted_gap_ids) == 1 and not obs_ids:
                self.outbox.quarantine_gaps(submitted_gap_ids, err)
            self._next_batch_cap = None
            return {"sent": True, "status_code": res.status_code, "action": "QUARANTINE_SINGLETON"}

        # Transient network / 5xx error -> exponential backoff with quarantine bound
        err = sanitize_ml_error(res.error or f"HTTP {res.status_code}")
        max_att = max((int(r["attempts"]) for r in raw_vectors), default=0)
        delay = min(300.0, 2.0 * (2 ** min(max_att, 7)))
        next_at = self._retry_at_iso(delay)
        self.outbox.mark_vectors_retry(
            obs_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=True
        )
        self.outbox.mark_gaps_retry(
            submitted_gap_ids, error_msg=err, next_attempt_at=next_at, max_retries=self.max_retries, count_attempt=True
        )
        return {"sent": True, "status_code": res.status_code, "action": "RETRY_TRANSIENT", "retry_delay": delay}

    def drain_pending(self, timeout: float = 5.0) -> Dict[str, Any]:
        """
        Bounded final queue drain for graceful shutdown.
        Stops immediately on backoff/auth/network failure while preserving pending rows durably.
        """
        deadline = time.monotonic() + max(0.1, float(timeout))
        cycles = 0
        delivered_obs = 0
        delivered_gaps = 0
        last_action = "IDLE"
        while time.monotonic() < deadline:
            res = self.process_once()
            cycles += 1
            if not res.get("sent"):
                last_action = str(res.get("reason") or "IDLE")
                break
            delivered_obs += int(res.get("delivered_obs", 0))
            delivered_gaps += int(res.get("delivered_gaps", 0))
            action = str(res.get("action") or "")
            if action in ("RETRY_AUTH", "RETRY_429", "RETRY_TRANSIENT"):
                last_action = action
                break
            if res.get("verified") is False:
                last_action = str(res.get("reason") or "UNVERIFIED")
                break
            if res.get("delivered_obs", 0) == 0 and res.get("delivered_gaps", 0) == 0 and action != "SPLIT_BATCH":
                last_action = action or "NO_PROGRESS"
                break
        metrics = self.outbox.get_metrics()
        return {
            "cycles": cycles,
            "delivered_obs": delivered_obs,
            "delivered_gaps": delivered_gaps,
            "last_action": last_action,
            "remaining_pending_vectors": int(metrics.get("pending_vectors", 0)),
            "remaining_pending_gaps": int(metrics.get("pending_gaps", 0)),
        }


class MLDeliveryWorker(threading.Thread):
    """Independent daemon thread draining `ml_outbox.db` without sharing operational locks."""

    def __init__(
        self,
        delivery_manager: MLDeliveryManager,
        logger: logging.Logger,
        *,
        poll_interval: float = 2.0,
        maintenance_interval_seconds: float = 60.0,
    ):
        super().__init__(name="TGAM-MLDeliveryWorker", daemon=True)
        self.delivery_manager = delivery_manager
        self.logger = logger
        self.poll_interval = max(0.1, float(poll_interval))
        self.maintenance_interval_seconds = max(5.0, float(maintenance_interval_seconds))
        self._stop_event = threading.Event()
        self._last_maintenance = time.monotonic()

    def run(self) -> None:
        self.logger.info("MLDeliveryWorker started.")
        try:
            while not self._stop_event.is_set():
                try:
                    self.delivery_manager.process_once()
                except Exception as e:
                    self.logger.warning(f"MLDeliveryWorker cycle error: {sanitize_ml_error(e)}")

                now = time.monotonic()
                if (now - self._last_maintenance) >= self.maintenance_interval_seconds:
                    try:
                        self.delivery_manager.outbox.maintain()
                    except Exception as e:
                        self.logger.warning(f"MLOutbox maintenance warning: {sanitize_ml_error(e)}")
                    self._last_maintenance = now

                self._stop_event.wait(self.poll_interval)
        finally:
            try:
                self.delivery_manager.outbox.checkpoint()
            except Exception:
                pass
            self.logger.info("MLDeliveryWorker stopped.")

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self.is_alive():
            self.join(timeout=timeout)
