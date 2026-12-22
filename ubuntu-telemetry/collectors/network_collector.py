import os
import socket
import struct
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set, Tuple

from config.settings import config
from core.checkpoint import CheckpointManager

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING"
}

class NetworkCollector:
    """
    Collects socket snapshot metadata and listening/outbound state from /proc/net/tcp[6].
    Degrades explicitly when process fd ownership is permission-restricted. Never claims packet capture.
    """
    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger("NetworkCollector")

    @staticmethod
    def _hex_to_ip_port(hex_addr: str) -> tuple[str, int]:
        """Converts hex address:port to standard IPv4 or IPv6 and integer port."""
        try:
            ip_hex, port_hex = hex_addr.split(":")
            port = int(port_hex, 16)
            ip_bytes = bytes.fromhex(ip_hex)
            if len(ip_bytes) == 4:
                ip = socket.inet_ntop(socket.AF_INET, ip_bytes[::-1])
                return ip, port
            elif len(ip_bytes) == 16:
                words = struct.unpack("<4I", ip_bytes)
                ip = socket.inet_ntop(socket.AF_INET6, struct.pack(">4I", *words))
                return ip, port
            return "0.0.0.0", port
        except Exception:
            return "0.0.0.0", 0

    @staticmethod
    def _read_proc_uid(pid_dir: str) -> Optional[int]:
        """Reads the real UID from /proc/<pid>/status when accessible."""
        status_path = os.path.join(pid_dir, "status")
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as sf:
                for line in sf:
                    if line.startswith("Uid:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            return int(parts[1])
                        return None
        except OSError:
            return None
        return None

    @staticmethod
    def _read_proc_comm(pid_dir: str) -> str:
        """Reads process name from /proc/<pid>/comm when accessible."""
        try:
            with open(os.path.join(pid_dir, "comm"), "r", encoding="utf-8", errors="replace") as cf:
                return cf.read().strip() or "unknown"
        except OSError:
            return "unknown"

    @classmethod
    def _scan_proc_socket_inodes(
        cls,
        proc_dir: str = "/proc",
        target_inodes: Optional[Set[int]] = None,
    ) -> Dict[str, Any]:
        """
        Scans /proc/<pid>/fd once to resolve requested socket inodes.
        Separates global scan completeness from per-UID permission restrictions
        and preserves multi-owner ambiguity instead of inventing unique ownership.
        """
        inode_owners: Dict[int, Set[Tuple[int, str]]] = {}
        permission_denied_seen = False
        restricted_uids: Set[int] = set()
        restricted_unknown_uid = False
        exited_process_races = 0

        if not os.path.exists(proc_dir):
            return {
                "inode_owners": inode_owners,
                "permission_denied_seen": False,
                "restricted_uids": restricted_uids,
                "restricted_unknown_uid": False,
                "exited_process_races": 0,
            }

        try:
            entries = os.listdir(proc_dir)
        except OSError:
            return {
                "inode_owners": inode_owners,
                "permission_denied_seen": False,
                "restricted_uids": restricted_uids,
                "restricted_unknown_uid": False,
                "exited_process_races": 0,
            }

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            pid_dir = os.path.join(proc_dir, entry)
            fd_dir = os.path.join(pid_dir, "fd")
            proc_name: Optional[str] = None
            pid_perm_denied = False

            try:
                fd_entries = os.listdir(fd_dir)
            except PermissionError:
                pid_perm_denied = True
                fd_entries = []
            except (FileNotFoundError, ProcessLookupError, NotADirectoryError):
                exited_process_races += 1
                continue
            except OSError:
                continue

            for fd in fd_entries:
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except PermissionError:
                    pid_perm_denied = True
                    continue
                except (FileNotFoundError, ProcessLookupError, NotADirectoryError):
                    exited_process_races += 1
                    continue
                except OSError:
                    continue

                if target.startswith("socket:[") and target.endswith("]"):
                    inode_str = target[8:-1]
                    if inode_str.isdigit():
                        inode_int = int(inode_str)
                        if target_inodes is not None and inode_int not in target_inodes:
                            continue
                        if proc_name is None:
                            proc_name = cls._read_proc_comm(pid_dir)
                        inode_owners.setdefault(inode_int, set()).add((pid, proc_name))

            if pid_perm_denied:
                permission_denied_seen = True
                proc_uid = cls._read_proc_uid(pid_dir)
                if proc_uid is not None:
                    restricted_uids.add(proc_uid)
                else:
                    restricted_unknown_uid = True

        return {
            "inode_owners": inode_owners,
            "permission_denied_seen": permission_denied_seen,
            "restricted_uids": restricted_uids,
            "restricted_unknown_uid": restricted_unknown_uid,
            "exited_process_races": exited_process_races,
        }

    @classmethod
    def _map_socket_inodes_to_processes(cls, proc_dir: str = "/proc") -> Tuple[Dict[int, Tuple[int, str]], bool]:
        """
        Backward-compatible helper mapping uniquely owned socket:<inode> links to (pid, name).
        Ambiguous shared inodes are omitted so unique ownership is never fabricated.
        """
        scan = cls._scan_proc_socket_inodes(proc_dir=proc_dir, target_inodes=None)
        mapping: Dict[int, Tuple[int, str]] = {}
        for inode, owners in scan["inode_owners"].items():
            if len(owners) == 1:
                mapping[inode] = next(iter(owners))
        return mapping, bool(scan["permission_denied_seen"])

    def collect_sockets(
        self,
        tcp_paths: Optional[List[str]] = None,
        proc_dir: str = "/proc",
    ) -> List[Dict[str, Any]]:
        """Parses active and listening sockets from /proc/net/tcp and /proc/net/tcp6."""
        if tcp_paths is None:
            tcp_paths = ["/proc/net/tcp", "/proc/net/tcp6"]

        observed_at = datetime.now(timezone.utc).isoformat()
        raw_sockets: List[Dict[str, Any]] = []
        target_inodes: Set[int] = set()

        for path in tcp_paths:
            if not os.path.exists(path):
                continue
            proto = "tcp6" if "tcp6" in path else "tcp"
            try:
                with open(path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                for line in lines[1:]:
                    parts = line.strip().split()
                    if len(parts) >= 4:
                        local_ip, local_port = self._hex_to_ip_port(parts[1])
                        remote_ip, remote_port = self._hex_to_ip_port(parts[2])
                        state_code = parts[3].upper()
                        state_name = TCP_STATES.get(state_code, "UNKNOWN")
                        uid = int(parts[7]) if len(parts) > 7 and parts[7].isdigit() else None
                        inode = int(parts[9]) if len(parts) > 9 and parts[9].isdigit() else None
                        if inode is not None and inode > 0:
                            target_inodes.add(inode)
                        raw_sockets.append({
                            "protocol": proto,
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "state": state_name,
                            "uid": uid,
                            "inode": inode,
                        })
            except Exception as e:
                self.logger.warning(f"Error inspecting {path}: {e}")

        if not raw_sockets:
            return []

        if target_inodes:
            scan = self._scan_proc_socket_inodes(proc_dir=proc_dir, target_inodes=target_inodes)
            inode_owners: Dict[int, Set[Tuple[int, str]]] = scan["inode_owners"]
            restricted_uids: Set[int] = scan["restricted_uids"]
        else:
            inode_owners = {}
            restricted_uids = set()

        sockets: List[Dict[str, Any]] = []
        for entry in raw_sockets:
            inode = entry["inode"]
            uid = entry["uid"]
            owners = sorted(inode_owners.get(inode, set())) if (inode is not None and inode > 0) else []

            pid: Optional[int] = None
            proc_name: Optional[str] = None
            if len(owners) == 1:
                pid, proc_name = owners[0]
                proc_vis = "resolved"
            elif len(owners) > 1:
                proc_vis = "ambiguous_shared_inode"
            elif uid is not None and uid in restricted_uids:
                proc_vis = "unavailable_permission_denied"
            else:
                proc_vis = "unmatched"

            sockets.append({
                "protocol": entry["protocol"],
                "local_ip": entry["local_ip"],
                "local_port": entry["local_port"],
                "remote_ip": entry["remote_ip"],
                "remote_port": entry["remote_port"],
                "state": entry["state"],
                "uid": uid,
                "inode": inode,
                "pid": pid,
                "process_name": proc_name,
                "process_visibility": proc_vis,
                "visibility": "socket_snapshot",
                "timestamp": observed_at,
            })

        return sockets


class NetworkMonitorCollector:
    """
    Stateful socket snapshot collector deduplicating unchanged persistent sockets across polls.
    """
    def __init__(
        self,
        tcp_paths: Optional[List[str]] = None,
        proc_dir: str = "/proc",
        logger: Optional[logging.Logger] = None,
        channel: str = "net_proc",
    ):
        self.logger = logger or logging.getLogger("NetworkMonitorCollector")
        self.tcp_paths = tcp_paths
        self.proc_dir = proc_dir
        self.channel = channel
        self.reader = NetworkCollector(self.logger)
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
    def _fingerprint(sock: Dict[str, Any]) -> str:
        return (
            f"{sock.get('protocol')}|{sock.get('local_ip')}:{sock.get('local_port')}|"
            f"{sock.get('remote_ip')}:{sock.get('remote_port')}|{sock.get('state')}|{sock.get('inode')}"
        )

    def collect_once(self) -> List[Dict[str, Any]]:
        try:
            snapshot = self.reader.collect_sockets(tcp_paths=self.tcp_paths, proc_dir=self.proc_dir)
            new_events: List[Dict[str, Any]] = []
            for sock in snapshot:
                fp = self._fingerprint(sock)
                if fp in self._seen_set:
                    continue
                self.current_record_id += 1
                self._seen_set.add(fp)
                self.seen_keys.append(fp)
                ev = dict(sock)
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
