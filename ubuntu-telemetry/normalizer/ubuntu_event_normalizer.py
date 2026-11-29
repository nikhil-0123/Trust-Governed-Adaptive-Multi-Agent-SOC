import hashlib
import logging
from typing import Dict, Any, List, Optional
from canonical import (
    build_source_identity_manifest_v2,
    canonicalize_tgam_rcc_v1,
    validate_epoch,
    validate_record_id,
)
from core.agent_identity import AgentIdentity

class UbuntuEventNormalizer:
    """
    Normalizes raw Ubuntu/Linux telemetry events (auth, process, socket) to the common normalized contract.
    Uses TGAM-RCC-v1 epoch-scoped v2 source identity when an authoritative epoch is present,
    preserving legacy v1 pipe identity when epoch is absent.
    """
    def __init__(self, agent_identity: AgentIdentity, logger: Optional[logging.Logger] = None):
        self.agent_identity = agent_identity
        self.logger = logger or logging.getLogger("UbuntuEventNormalizer")

    def _map_severity(self, auth_status: str, event_subtype: str) -> str:
        """Determines normalized severity: 'low', 'medium', 'high', 'critical'."""
        if auth_status == "failed" or event_subtype in ("ssh_login_failure", "ssh_invalid_user", "sudo_auth_failure"):
            return "medium"
        elif auth_status == "accepted":
            return "low"
        return "low"

    def _generate_event_id(self, record_id: str, hostname: str, source: str) -> str:
        """Legacy v1 SHA-256 event ID: H(P(agent_id, hostname, source_name, record_id))."""
        agent_id = self.agent_identity.agent_id
        raw_identity = f"{agent_id}|{hostname}|{source}|{record_id}"
        return hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()

    def _resolve_source_identity(
        self,
        raw_record_id: Any,
        hostname: str,
        channel: str,
        resolved_epoch: Optional[int],
    ):
        """Computes either v2 epoch-scoped source ID or legacy v1 source ID."""
        if resolved_epoch is not None:
            valid_epoch = validate_epoch(resolved_epoch)
            valid_record_id = validate_record_id(raw_record_id)
            manifest = build_source_identity_manifest_v2(
                agent_id=self.agent_identity.agent_id,
                channel=channel,
                epoch=valid_epoch,
                hostname=hostname,
                record_id=valid_record_id,
            )
            event_id = hashlib.sha256(canonicalize_tgam_rcc_v1(manifest)).hexdigest()
            return event_id, "2.0", valid_epoch, manifest
        event_id = self._generate_event_id(str(raw_record_id), hostname, channel)
        return event_id, "1.0", None, None

    def normalize(
        self,
        raw_event: Dict[str, Any],
        source_name: str = "auth.log",
        epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Normalizes a single raw event to the standard schema without fabricating missing epochs."""
        if "record_id" not in raw_event:
            raise ValueError("Raw event missing required 'record_id'")
        if "timestamp" not in raw_event:
            raise ValueError("Raw event missing required 'timestamp'")

        hostname = raw_event.get("hostname")
        if not hostname:
            hostname = self.agent_identity.get_hostname()

        channel = str(raw_event.get("channel") or source_name).strip() or source_name
        resolved_epoch = epoch if epoch is not None else raw_event.get("epoch")
        event_id, schema_version, valid_epoch, source_manifest = self._resolve_source_identity(
            raw_event["record_id"], hostname, channel, resolved_epoch
        )
        severity = self._map_severity(raw_event.get("auth_status", ""), raw_event.get("event_subtype", ""))

        # Evidence dictionary preserves forensic context and authentic channel provenance
        evidence: Dict[str, Any] = {
            "record_id": raw_event.get("record_id"),
            "source_name": channel,
            "channel": channel,
            "schema_version": schema_version,
            "process": raw_event.get("process"),
            "pid": raw_event.get("pid"),
            "auth_status": raw_event.get("auth_status"),
            "event_subtype": raw_event.get("event_subtype"),
            "auth_method": raw_event.get("auth_method"),
            "port": raw_event.get("port"),
            "raw_message": raw_event.get("raw_message")
        }
        if valid_epoch is not None and source_manifest is not None:
            evidence["identity_type"] = "source"
            evidence["channel_epoch"] = valid_epoch
            evidence["source_manifest"] = source_manifest

        # Include source_ip and username inside evidence for downstream engine extraction
        if raw_event.get("source_ip"):
            evidence["source_ip"] = raw_event["source_ip"]
        if raw_event.get("username"):
            evidence["username"] = raw_event["username"]

        return {
            "event_id": event_id,
            "timestamp": raw_event["timestamp"],
            "agent_id": self.agent_identity.agent_id,
            "hostname": hostname,
            "os": "Linux",
            "event_type": "linux_auth_event",
            "source_ip": raw_event.get("source_ip", None),
            "username": raw_event.get("username", None),
            "severity": severity,
            "detection_type": None,
            "confidence": None,
            "evidence": evidence
        }

    def normalize_process_event(
        self,
        raw_proc: Dict[str, Any],
        source_name: str = "proc",
        epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Normalizes a /proc process snapshot event to the common normalized contract."""
        if "record_id" not in raw_proc or "timestamp" not in raw_proc:
            raise ValueError("Process event requires 'record_id' and 'timestamp'")
        hostname = raw_proc.get("hostname") or self.agent_identity.get_hostname()
        channel = str(raw_proc.get("channel") or source_name).strip() or source_name
        resolved_epoch = epoch if epoch is not None else raw_proc.get("epoch")
        event_id, schema_version, valid_epoch, source_manifest = self._resolve_source_identity(
            raw_proc["record_id"], hostname, channel, resolved_epoch
        )
        evidence: Dict[str, Any] = {
            "record_id": raw_proc["record_id"],
            "source_name": channel,
            "channel": channel,
            "schema_version": schema_version,
            "pid": raw_proc.get("pid"),
            "ppid": raw_proc.get("ppid"),
            "uid": raw_proc.get("uid"),
            "process_name": raw_proc.get("name"),
            "cmdline": raw_proc.get("cmdline", ""),
            "exe": raw_proc.get("exe"),
            "exe_accessible": raw_proc.get("exe_accessible", False),
            "visibility": "proc_snapshot",
        }
        if valid_epoch is not None and source_manifest is not None:
            evidence["identity_type"] = "source"
            evidence["channel_epoch"] = valid_epoch
            evidence["source_manifest"] = source_manifest
        return {
            "event_id": event_id,
            "timestamp": raw_proc["timestamp"],
            "agent_id": self.agent_identity.agent_id,
            "hostname": hostname,
            "os": "Linux",
            "event_type": "linux_process_event",
            "source_ip": None,
            "username": raw_proc.get("username"),
            "severity": "low",
            "detection_type": None,
            "confidence": None,
            "evidence": evidence,
        }

    def normalize_network_event(
        self,
        raw_sock: Dict[str, Any],
        source_name: str = "net_proc",
        epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Normalizes a /proc/net/tcp[6] socket snapshot event to the common normalized contract."""
        if "record_id" not in raw_sock or "timestamp" not in raw_sock:
            raise ValueError("Network socket event requires 'record_id' and 'timestamp'")
        hostname = raw_sock.get("hostname") or self.agent_identity.get_hostname()
        channel = str(raw_sock.get("channel") or source_name).strip() or source_name
        resolved_epoch = epoch if epoch is not None else raw_sock.get("epoch")
        event_id, schema_version, valid_epoch, source_manifest = self._resolve_source_identity(
            raw_sock["record_id"], hostname, channel, resolved_epoch
        )
        remote_ip = raw_sock.get("remote_ip")
        local_ip = raw_sock.get("local_ip")
        src_ip = remote_ip if remote_ip and remote_ip not in ("0.0.0.0", "::") else local_ip
        evidence: Dict[str, Any] = {
            "record_id": raw_sock["record_id"],
            "source_name": channel,
            "channel": channel,
            "schema_version": schema_version,
            "protocol": raw_sock.get("protocol"),
            "local_ip": local_ip,
            "local_port": raw_sock.get("local_port"),
            "remote_ip": remote_ip,
            "remote_port": raw_sock.get("remote_port"),
            "state": raw_sock.get("state"),
            "uid": raw_sock.get("uid"),
            "inode": raw_sock.get("inode"),
            "pid": raw_sock.get("pid"),
            "process_name": raw_sock.get("process_name"),
            "process_visibility": raw_sock.get("process_visibility", "unavailable"),
            "visibility": "socket_snapshot",
        }
        if valid_epoch is not None and source_manifest is not None:
            evidence["identity_type"] = "source"
            evidence["channel_epoch"] = valid_epoch
            evidence["source_manifest"] = source_manifest
        return {
            "event_id": event_id,
            "timestamp": raw_sock["timestamp"],
            "agent_id": self.agent_identity.agent_id,
            "hostname": hostname,
            "os": "Linux",
            "event_type": "linux_network_socket",
            "source_ip": src_ip,
            "username": raw_sock.get("username"),
            "severity": "low",
            "detection_type": None,
            "confidence": None,
            "evidence": evidence,
        }

    def normalize_batch(
        self,
        raw_events: List[Dict[str, Any]],
        source_name: str = "auth.log",
        epoch: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Normalizes a list of raw events, skipping malformed records safely."""
        normalized_events = []
        for raw_event in raw_events:
            try:
                normalized = self.normalize(raw_event, source_name, epoch=epoch)
                normalized_events.append(normalized)
            except Exception as e:
                self.logger.error(f"Failed to normalize Linux event: {e}. Keys: {list(raw_event.keys())}")
        return normalized_events
