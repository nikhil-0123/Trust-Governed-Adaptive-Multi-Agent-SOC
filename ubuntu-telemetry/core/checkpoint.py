import hashlib
import os
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from canonical import validate_epoch


class CheckpointManager:
    """
    Manages durable, atomic checkpoints and channel-scoped epoch state for Ubuntu log collection.
    Tracks byte offset, inode (rotation detection), processed record count, epoch (>= 1),
    and pending epoch transition witness envelopes.
    """
    def __init__(self, checkpoint_dir: str, log_identifier: str, logger: logging.Logger):
        self.checkpoint_dir = checkpoint_dir
        self.log_identifier = log_identifier
        self.logger = logger
        safe_name = "".join([c if c.isalnum() else "_" for c in log_identifier])
        self.checkpoint_file = os.path.join(checkpoint_dir, f"{safe_name}_checkpoint.json")

    def load_checkpoint(self) -> Dict[str, Any]:
        """Loads persisted checkpoint state or initial epoch-1 defaults."""
        default_state: Dict[str, Any] = {
            "log_identifier": self.log_identifier,
            "last_offset": 0,
            "last_inode": 0,
            "last_record_id": 0,
            "epoch": 1,
            "pending_transitions": [],
            "journal_cursor": None,
            "continuity_status": "CONTINUOUS",
            "seen_keys": [],
        }
        if not os.path.exists(self.checkpoint_file):
            return default_state

        try:
            with open(self.checkpoint_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            epoch_val = validate_epoch(data.get("epoch", 1))
            pending = data.get("pending_transitions") or []
            if not isinstance(pending, list):
                raise ValueError("pending_transitions must be a list")
            raw_cursor = data.get("journal_cursor")
            if raw_cursor is not None and not isinstance(raw_cursor, str):
                raise ValueError("journal_cursor must be a string or null")
            continuity = str(data.get("continuity_status") or "CONTINUOUS")
            seen_keys = data.get("seen_keys") or []
            if not isinstance(seen_keys, list):
                seen_keys = []
            return {
                "log_identifier": data.get("log_identifier", self.log_identifier),
                "last_offset": int(data.get("last_offset", 0)),
                "last_inode": int(data.get("last_inode", 0)),
                "last_record_id": int(data.get("last_record_id", 0)),
                "epoch": epoch_val,
                "pending_transitions": list(pending),
                "journal_cursor": raw_cursor,
                "continuity_status": continuity,
                "seen_keys": [str(x) for x in seen_keys[-5000:]],
            }
        except Exception as e:
            self.logger.error(f"Failed to read checkpoint file {self.checkpoint_file}: {e}")
            raise RuntimeError(f"Corrupted checkpoint file: {e}")

    def save_checkpoint(
        self,
        offset: int,
        inode: int = 0,
        record_id: int = 0,
        epoch: int = 1,
        pending_transitions: Optional[List[Dict[str, Any]]] = None,
        journal_cursor: Optional[str] = None,
        continuity_status: Optional[str] = None,
        seen_keys: Optional[List[str]] = None,
        preserve_cursor: bool = True,
    ):
        """Atomically persists checkpoint state with fsync before os.replace."""
        valid_epoch = validate_epoch(epoch)
        os.makedirs(self.checkpoint_dir, exist_ok=True)
        temp_file = f"{self.checkpoint_file}.tmp"
        existing_data: Dict[str, Any] = {}
        if os.path.exists(self.checkpoint_file):
            try:
                existing_data = self.load_checkpoint()
            except Exception:
                existing_data = {}
        if pending_transitions is None:
            pending_transitions = existing_data.get("pending_transitions", [])
        if preserve_cursor and journal_cursor is None:
            journal_cursor = existing_data.get("journal_cursor")
        if continuity_status is None:
            continuity_status = existing_data.get("continuity_status", "CONTINUOUS")
        if seen_keys is None:
            seen_keys = existing_data.get("seen_keys", [])
        payload = {
            "log_identifier": self.log_identifier,
            "last_offset": int(offset),
            "last_inode": int(inode),
            "last_record_id": int(record_id),
            "epoch": valid_epoch,
            "pending_transitions": list(pending_transitions or []),
            "journal_cursor": journal_cursor,
            "continuity_status": continuity_status,
            "seen_keys": [str(x) for x in (seen_keys or [])[-5000:]],
        }
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=4, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_file, self.checkpoint_file)
            self.logger.debug(
                f"Checkpoint updated for {self.log_identifier}: offset={offset}, record_id={record_id}, epoch={valid_epoch}"
            )
        except Exception as e:
            self.logger.error(f"Failed to save checkpoint to {self.checkpoint_file}: {e}")
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except OSError:
                    pass
            raise

    @staticmethod
    def build_rotation_transition(
        agent_id: str,
        channel: str,
        previous_epoch: int,
        target_epoch: int,
        previous_inode: int,
        new_inode: int,
        previous_offset: int,
        new_size: int,
    ) -> Dict[str, Any]:
        """Constructs a deterministic sequential EPOCH_ADVANCE envelope from an observed log rotation witness."""
        prev_ep = validate_epoch(previous_epoch)
        tgt_ep = validate_epoch(target_epoch)
        if tgt_ep != prev_ep + 1:
            raise ValueError(f"Sequential rotation advance expected target_epoch={prev_ep + 1}, got {tgt_ep}")
        raw_tid = f"{agent_id}|{channel}|{prev_ep}->{tgt_ep}|LOG_ROTATED|{previous_inode}->{new_inode}|{previous_offset}->{new_size}"
        transition_id = hashlib.sha256(raw_tid.encode("utf-8")).hexdigest()
        return {
            "transition_id": transition_id,
            "agent_id": agent_id,
            "source_channel": channel,
            "target_channel": channel,
            "target_epoch": tgt_ep,
            "transition_type": "EPOCH_ADVANCE",
            "witness_payload": {
                "witness_type": "LINUX_LOG_ROTATION",
                "observed_at_utc": datetime.now(timezone.utc).isoformat(),
                "previous_epoch": prev_ep,
                "previous_inode": str(int(previous_inode)),
                "new_inode": str(int(new_inode)),
                "previous_offset": int(previous_offset),
                "new_size": int(new_size),
            },
        }

    @staticmethod
    def is_rotated(current_inode: int, current_size: int, saved_inode: int, saved_offset: int) -> bool:
        """
        Determines whether the log file has been rotated:
        1. If inodes are known (> 0) and differ, the file was rotated.
        2. If the current file size is strictly less than the saved offset, the file was truncated/recreated.
        """
        if current_inode > 0 and saved_inode > 0 and current_inode != saved_inode:
            return True
        if current_size < saved_offset:
            return True
        return False
