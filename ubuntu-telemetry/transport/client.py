import os
import urllib.request
import urllib.error
import urllib.parse
import json
import logging
from typing import Dict, Any, Optional


class SendResult(tuple):
    """3-tuple (success, duplicate, error) subclass preserving HTTP status and body metadata."""
    def __new__(cls, success: bool, duplicate: bool, error: str, status_code: int = 0, response_body: str = ""):
        return super().__new__(cls, (success, duplicate, error))

    def __init__(self, success: bool, duplicate: bool, error: str, status_code: int = 0, response_body: str = ""):
        self.status_code = status_code
        self.response_body = response_body

    @property
    def success(self) -> bool:
        return self[0]

    @property
    def duplicate(self) -> bool:
        return self[1]

    @property
    def error(self) -> str:
        return self[2]


class TransportClient:
    """
    HTTP/HTTPS client for delivering DetectionEvents to the Central SOC Ingestion API.
    Verifies HTTP 201 acknowledgment identity matching the submitted detection_event_id.
    """
    def __init__(self, endpoint_url: str, token: str, logger: Optional[logging.Logger] = None, environment: str = "development"):
        self.endpoint_url = endpoint_url
        self.token = token
        self.logger = logger or logging.getLogger("TransportClient")
        self.environment = environment
        self.timeout = 10
        self._validate_transport_security()

    def _validate_transport_security(self):
        parsed = urllib.parse.urlparse(self.endpoint_url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        is_loopback = host in ("127.0.0.1", "localhost", "::1", "testserver")
        if scheme == "http":
            if not is_loopback and self.environment not in ("development", "test"):
                raise ValueError(
                    f"Insecure HTTP transport rejected for non-loopback host '{host}' in {self.environment} environment. "
                    "Central SOC transport requires HTTPS to prevent Bearer token and evidence exposure."
                )
            elif not is_loopback:
                self.logger.warning(f"Insecure HTTP transport permitted for host '{host}' in development mode.")

    def send_event(self, event: Dict[str, Any]) -> SendResult:
        """
        Sends a single DetectionEvent to Central SOC.
        Requires accepted=True and matching detection_event_id on HTTP 201.
        """
        req = urllib.request.Request(self.endpoint_url, method="POST")
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")

        event_id = event.get("detection_event_id") if isinstance(event, dict) else None
        is_valid_event_id = bool(event_id) and isinstance(event_id, str) and bool(event_id.strip())
        data = json.dumps(event).encode("utf-8")

        try:
            with urllib.request.urlopen(req, data=data, timeout=self.timeout) as response:
                resp_body = response.read().decode("utf-8")
                if response.status == 201:
                    try:
                        resp_data = json.loads(resp_body)
                        if (
                            isinstance(resp_data, dict)
                            and resp_data.get("accepted") is True
                            and is_valid_event_id
                            and resp_data.get("detection_event_id") == event_id
                        ):
                            return SendResult(True, resp_data.get("duplicate") is True, "", status_code=201, response_body=resp_body)
                        return SendResult(
                            False, False,
                            f"Contract violation on HTTP 201: unverified acknowledgment ({resp_body[:200]})",
                            status_code=201, response_body=resp_body,
                        )
                    except json.JSONDecodeError as je:
                        return SendResult(False, False, f"JSON parse error on HTTP 201: {je}", status_code=201, response_body=resp_body)
                if response.status == 200:
                    try:
                        resp_data = json.loads(resp_body)
                        if (
                            isinstance(resp_data, dict)
                            and resp_data.get("accepted") is True
                            and is_valid_event_id
                            and resp_data.get("detection_event_id") == event_id
                        ):
                            return SendResult(True, resp_data.get("duplicate") is True, "", status_code=200, response_body=resp_body)
                    except Exception:
                        pass
                    return SendResult(False, False, f"Unverified HTTP 200 acknowledgment ({resp_body[:200]})", status_code=200, response_body=resp_body)
                return SendResult(False, False, f"Unexpected status: {response.status}", status_code=response.status, response_body=resp_body)
        except urllib.error.HTTPError as e:
            try:
                err_msg = e.read().decode("utf-8")
            except Exception:
                err_msg = "Unknown error"
            self.logger.error(f"HTTPError {e.code}: {err_msg}")
            return SendResult(False, False, f"HTTP {e.code}: {err_msg}", status_code=e.code, response_body=err_msg)
        except Exception as e:
            self.logger.error(f"Transport error sending event: {e}")
            return SendResult(False, False, str(e), status_code=0, response_body="")


class TransitionTransportClient:
    """
    Authenticated HTTP transport client delivering ChannelTransition envelopes
    to POST /api/v1/events/transition on the central SOC backend.
    Requires per-agent token distinct from shared SOC_API_TOKEN.
    """
    def __init__(self, endpoint_url: str, token: str, logger: Optional[logging.Logger] = None, agent_id: Optional[str] = None):
        if not token or not str(token).strip():
            raise ValueError("Security violation: per-agent transition token cannot be empty")
        shared_tok = os.getenv("SOC_API_TOKEN", "").strip()
        if shared_tok and str(token).strip() == shared_tok:
            raise ValueError("Security violation: per-agent transition client cannot use shared SOC_API_TOKEN")
        self.endpoint_url = endpoint_url
        self.token = str(token).strip()
        self.logger = logger or logging.getLogger("TransitionTransportClient")
        self.agent_id = agent_id
        self.timeout = 10

    def send_transition(self, transition: Dict[str, Any]) -> SendResult:
        req = urllib.request.Request(self.endpoint_url, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", f"Bearer {self.token}")
        tid = transition.get("transition_id") if isinstance(transition, dict) else None
        data = json.dumps(transition).encode("utf-8")
        try:
            with urllib.request.urlopen(req, data=data, timeout=self.timeout) as response:
                resp_body = response.read().decode("utf-8")
                if response.status in (200, 201):
                    resp_data = json.loads(resp_body)
                    if (
                        isinstance(resp_data, dict)
                        and resp_data.get("status") in ("APPLIED", "ALREADY_APPLIED")
                        and tid
                        and resp_data.get("transition_id") == tid
                    ):
                        return SendResult(True, resp_data.get("status") == "ALREADY_APPLIED" or resp_data.get("duplicate") is True, "", status_code=response.status, response_body=resp_body)
                    return SendResult(False, False, f"Unverified transition ack ({resp_body[:200]})", status_code=response.status, response_body=resp_body)
                return SendResult(False, False, f"Unexpected status: {response.status}", status_code=response.status, response_body=resp_body)
        except urllib.error.HTTPError as e:
            try:
                err_msg = e.read().decode("utf-8")
            except Exception:
                err_msg = "Unknown error"
            return SendResult(False, False, f"HTTP {e.code}: {err_msg}", status_code=e.code, response_body=err_msg)
        except Exception as e:
            return SendResult(False, False, str(e), status_code=0, response_body="")
