import hashlib
import os
import re
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set

from config.settings import config
from core.checkpoint import CheckpointManager

SENSITIVE_ARG_RE = re.compile(
    r"(--password|--token|--secret|--api-key|--apikey|--auth|--pass|--private-key|-p)(?:[\s=]+)([^\s]+)",
    re.IGNORECASE
)

class ProcessCollector:
    """
    Safely collects process execution metadata on Ubuntu/Linux from /proc.
    Sanitizes command line parameters to protect sensitive values and degrades cleanly on permission errors.
    """
    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger("ProcessCollector")

    @staticmethod
    def sanitize_cmdline(cmdline: str) -> str:
        """Masks potential secret flags in command line strings across space and '=' separators."""
        if not cmdline:
            return ""
        return SENSITIVE_ARG_RE.sub(r"\1=[REDACTED]", cmdline)

    def collect_processes(self, proc_dir: str = "/proc") -> List[Dict[str, Any]]:
        """Collects a snapshot of running processes from /proc or returns empty if inaccessible."""
        if not os.path.exists(proc_dir):
            return []

        processes = []
        observed_at = datetime.now(timezone.utc).isoformat()
        try:
            for entry in os.listdir(proc_dir):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                proc_path = os.path.join(proc_dir, entry)

                cmdline = ""
                cmdline_path = os.path.join(proc_path, "cmdline")
                try:
                    with open(cmdline_path, "rb") as f:
                        raw = f.read(1024)
                        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                except Exception:
                    pass

                name = ""
                ppid: Optional[int] = None
                uid: Optional[int] = None
                status_path = os.path.join(proc_path, "status")
                try:
                    with open(status_path, "r", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            if line.startswith("Name:"):
                                name = line.split(":", 1)[1].strip()
                            elif line.startswith("PPid:"):
                                val = line.split(":", 1)[1].strip()
                                if val.isdigit():
                                    ppid = int(val)
                            elif line.startswith("Uid:"):
                                parts = line.split(":", 1)[1].strip().split()
                                if parts and parts[0].isdigit():
                                    uid = int(parts[0])
                except Exception:
                    pass

                exe_path: Optional[str] = None
                exe_accessible = False
                try:
                    exe_path = os.readlink(os.path.join(proc_path, "exe"))
                    exe_accessible = True
                except Exception:
                    exe_accessible = False

                if name or cmdline:
                    processes.append({
                        "pid": pid,
                        "ppid": ppid,
                        "uid": uid,
                        "name": name or "unknown",
                        "cmdline": self.sanitize_cmdline(cmdline),
                        "exe": exe_path,
                        "exe_accessible": exe_accessible,
                        "timestamp": observed_at,
                    })
        except Exception as e:
            self.logger.warning(f"Error inspecting {proc_dir}: {e}")

        return processes


class ProcessMonitorCollector:
    """
    Stateful /proc process collector emitting only newly observed process instances
    with durable sequence/epoch checkpointing so repeated snapshots do not duplicate incidents.
    """
    def __init__(
        self,
        proc_dir: str = "/proc",
        logger: Optional[logging.Logger] = None,
        channel: str = "proc",
    ):
        self.logger = logger or logging.getLogger("ProcessMonitorCollector")
        self.proc_dir = proc_dir
        self.channel = channel
        self.reader = ProcessCollector(self.logger)
        self.checkpoint_manager = CheckpointManager(config.checkpoint_dir, channel, self.logger)
        self.current_record_id = 0
        self.current_epoch = 1
        self.seen_keys: List[str] = []
        self._seen_set: Set[str] = set()
        self.is_initialized = False
        self.last_successful_collection: Optional[str] = None
        self.last_error: Optional[str] = None
        self.consecutive_failures = 0

    def initialize(self):
        state = self.checkpoint_manager.load_checkpoint()
        self.current_record_id = int(state.get("last_record_id", 0))
        self.current_epoch = int(state.get("epoch", 1))
        self.seen_keys = list(state.get("seen_keys") or [])
        self._seen_set = set(self.seen_keys)
        self.is_initialized = True

    @staticmethod
    def _fingerprint(proc: Dict[str, Any]) -> str:
        cmd_digest = hashlib.sha256(str(proc.get("cmdline", "")).encode("utf-8")).hexdigest()[:16]
        return f"{proc.get('pid')}|{proc.get('name')}|{cmd_digest}"

    def collect_once(self) -> List[Dict[str, Any]]:
        try:
            snapshot = self.reader.collect_processes(proc_dir=self.proc_dir)
            new_events: List[Dict[str, Any]] = []
            for proc in sorted(snapshot, key=lambda item: int(item.get("pid", 0))):
                fp = self._fingerprint(proc)
                if fp in self._seen_set:
                    continue
                self.current_record_id += 1
                self._seen_set.add(fp)
                self.seen_keys.append(fp)
                ev = dict(proc)
                ev["record_id"] = self.current_record_id
                ev["channel"] = self.channel
                ev["epoch"] = self.current_epoch
                new_events.append(ev)
            self.last_successful_collection = datetime.now(timezone.utc).isoformat()
            self.consecutive_failures = 0
            self.last_error = None
            return new_events
        except Exception as exc:
            self.consecutive_failures += 1
            self.last_error = str(exc)
            return []

    def update_checkpoint(self, record_id: int, offset: int = 0):
        if record_id > 0:
            self.current_record_id = record_id
            self.checkpoint_manager.save_checkpoint(
                offset=offset,
                inode=0,
                record_id=self.current_record_id,
                epoch=self.current_epoch,
                seen_keys=self.seen_keys[-5000:],
            )

    def get_health_status(self) -> Dict[str, Any]:
        status = "HEALTHY" if self.is_initialized and self.consecutive_failures == 0 else ("DEGRADED" if self.is_initialized else "UNAVAILABLE")
        return {
            "channel": self.channel,
            "status": status,
            "current_checkpoint": self.current_record_id,
            "current_epoch": self.current_epoch,
            "consecutive_failures": self.consecutive_failures,
            "last_successful_collection": self.last_successful_collection,
            "last_error": self.last_error,
        }
