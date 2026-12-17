import contextlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from response.contract import compute_payload_hash


class CommandLedgerError(RuntimeError):
    """Raised when the endpoint command ledger is corrupted or unavailable."""


NON_TERMINAL_LOCAL_STATES = frozenset({"RECEIVED", "ACKED", "EXECUTION_AUTHORIZED", "EXECUTING", "RESULT_PENDING"})
TERMINAL_LOCAL_STATES = frozenset({"REPORTED", "REJECTED", "OUTCOME_UNKNOWN"})


class CommandLedger:
    """
    Isolated durable SQLite ledger (response_commands.db) enforcing command_id uniqueness,
    conflict rejection, CAS lifecycle transitions, and bounded retention with replay tombstones.
    """

    def __init__(
        self,
        db_path: str,
        max_reported_rows: int = 5000,
        max_tombstone_rows: int = 10000,
        max_audit_rows: int = 20000,
        max_report_attempts: int = 20,
    ):
        self.db_path = os.path.abspath(db_path)
        self.marker_path = f"{self.db_path}.initialized"
        self.max_reported_rows = max(100, int(max_reported_rows))
        self.max_tombstone_rows = max(100, int(max_tombstone_rows))
        self.max_audit_rows = max(200, int(max_audit_rows))
        self.max_report_attempts = max(1, int(max_report_attempts))
        self.is_healthy = False
        self._init_and_verify()

    def _connect(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(self.db_path, timeout=5.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA foreign_keys = ON")
            return conn
        except sqlite3.Error as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            raise CommandLedgerError(f"Failed to open command ledger '{self.db_path}': {exc}") from exc

    def _init_and_verify(self) -> None:
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        # Distinguish initial creation vs unexpected ledger loss
        if os.path.exists(self.marker_path) and not os.path.exists(self.db_path):
            self.is_healthy = False
            raise CommandLedgerError(f"Unexpected ledger loss: '{self.db_path}' is missing despite prior initialization")
        try:
            with contextlib.closing(self._connect()) as conn:
                qc = conn.execute("PRAGMA quick_check").fetchone()
                if not qc or str(qc[0]).lower() != "ok":
                    raise CommandLedgerError(f"Command ledger integrity check failed: {qc[0] if qc else 'unknown'}")

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS response_commands (
                        command_id TEXT PRIMARY KEY,
                        agent_id TEXT NOT NULL,
                        incident_id TEXT NOT NULL,
                        decision_id TEXT NOT NULL,
                        action_type TEXT NOT NULL,
                        target_key TEXT NOT NULL,
                        action_fingerprint TEXT NOT NULL,
                        envelope_digest TEXT NOT NULL,
                        envelope_json TEXT NOT NULL,
                        parameters_json TEXT NOT NULL,
                        local_status TEXT NOT NULL,
                        delivery_lease_id TEXT,
                        delivery_lease_expires_at TEXT,
                        execution_lease_id TEXT,
                        execution_lease_expires_at TEXT,
                        received_at TEXT NOT NULL,
                        acked_at TEXT,
                        execution_intent_at TEXT,
                        expires_at TEXT NOT NULL,
                        execution_mode TEXT NOT NULL,
                        simulation_only INTEGER NOT NULL,
                        pre_action_state TEXT,
                        pre_action_state_digest TEXT,
                        parent_command_id TEXT,
                        rollback_status TEXT,
                        result_json TEXT,
                        result_hash TEXT,
                        verification_json TEXT,
                        verification_status TEXT,
                        verification_digest TEXT,
                        terminal_status TEXT,
                        report_attempts INTEGER NOT NULL DEFAULT 0,
                        next_report_at TEXT,
                        last_report_error TEXT,
                        reconciliation_status TEXT NOT NULL DEFAULT 'NONE',
                        reconciliation_json TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_resp_cmds_status ON response_commands(local_status, next_report_at)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS response_command_tombstones (
                        command_id TEXT PRIMARY KEY,
                        action_fingerprint TEXT NOT NULL,
                        envelope_digest TEXT NOT NULL,
                        terminal_status TEXT NOT NULL,
                        recorded_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS response_command_audit (
                        audit_id TEXT PRIMARY KEY,
                        command_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        from_status TEXT,
                        to_status TEXT,
                        reason TEXT,
                        details_json TEXT,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS isolation_watchdog_state (
                        command_id TEXT PRIMARY KEY,
                        agent_id TEXT NOT NULL,
                        rules_json TEXT NOT NULL,
                        recovery_policy_json TEXT NOT NULL,
                        max_duration_seconds INTEGER NOT NULL,
                        consecutive_failures_threshold INTEGER NOT NULL,
                        consecutive_failures INTEGER NOT NULL DEFAULT 0,
                        isolated_at TEXT NOT NULL,
                        deadline_at TEXT NOT NULL,
                        status TEXT NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        last_error TEXT,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                for add_col in (
                    "pre_action_state_digest TEXT",
                    "parent_command_id TEXT",
                    "rollback_status TEXT",
                    "verification_json TEXT",
                    "verification_status TEXT",
                    "verification_digest TEXT",
                    "reconciliation_json TEXT",
                ):
                    try:
                        conn.execute(f"ALTER TABLE response_commands ADD COLUMN {add_col}")
                    except sqlite3.OperationalError:
                        pass
                conn.commit()
            if not os.path.exists(self.marker_path):
                with open(self.marker_path, "w", encoding="utf-8") as mf:
                    mf.write("initialized\n")
            self.is_healthy = True
        except CommandLedgerError:
            self.is_healthy = False
            raise
        except sqlite3.Error as exc:
            self.is_healthy = False
            raise CommandLedgerError(f"Command ledger initialization failed: {exc}") from exc

    def _require_healthy(self) -> None:
        if not self.is_healthy:
            raise CommandLedgerError("Command ledger is unavailable or corrupted; failing closed")

    def _audit(
        self,
        conn: sqlite3.Connection,
        command_id: str,
        event_type: str,
        from_status: Optional[str],
        to_status: Optional[str],
        reason: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        now_iso: Optional[str] = None,
    ) -> None:
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO response_command_audit (
                audit_id, command_id, event_type, from_status, to_status, reason, details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                command_id,
                event_type,
                from_status,
                to_status,
                reason,
                json.dumps(details, sort_keys=True) if details is not None else None,
                ts,
            ),
        )

    def record_received(
        self,
        envelope: Dict[str, Any],
        parameters: Dict[str, Any],
        delivery_lease_id: str,
        delivery_lease_expires_at: str,
        now_iso: Optional[str] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Persist RECEIVED state durably before /ack.
        Returns ('NEW'|'DUPLICATE'|'CONFLICT', row_dict).
        """
        self._require_healthy()
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        cmd_id = envelope["command_id"]
        fp = envelope["action_fingerprint"]
        dig = envelope["envelope_digest"]

        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                tomb = conn.execute(
                    "SELECT * FROM response_command_tombstones WHERE command_id = ?",
                    (cmd_id,),
                ).fetchone()
                if tomb:
                    if tomb["action_fingerprint"] == fp and tomb["envelope_digest"] == dig:
                        self._audit(conn, cmd_id, "DUPLICATE_PRUNED_REPLAY_BLOCKED", None, tomb["terminal_status"], "Command already pruned in tombstone", now_iso=ts)
                        conn.commit()
                        return "DUPLICATE", dict(tomb)
                    self._audit(conn, cmd_id, "CONFLICTING_TOMBSTONE_IDENTITY", None, tomb["terminal_status"], "Conflicting fingerprint/digest for pruned command_id", now_iso=ts)
                    conn.commit()
                    return "CONFLICT", dict(tomb)

                existing = conn.execute(
                    "SELECT * FROM response_commands WHERE command_id = ?",
                    (cmd_id,),
                ).fetchone()
                if existing:
                    if existing["action_fingerprint"] == fp and existing["envelope_digest"] == dig:
                        self._audit(conn, cmd_id, "DUPLICATE_DELIVERY_IGNORED", existing["local_status"], existing["local_status"], "Duplicate identical command delivery", now_iso=ts)
                        conn.commit()
                        return "DUPLICATE", dict(existing)
                    self._audit(
                        conn,
                        cmd_id,
                        "CONFLICTING_COMMAND_IDENTITY",
                        existing["local_status"],
                        existing["local_status"],
                        "Repeated command_id with differing action_fingerprint or envelope_digest rejected",
                        details={"incoming_fp": fp, "incoming_digest": dig},
                        now_iso=ts,
                    )
                    conn.commit()
                    return "CONFLICT", dict(existing)

                conn.execute(
                    """
                    INSERT INTO response_commands (
                        command_id, agent_id, incident_id, decision_id, action_type, target_key,
                        action_fingerprint, envelope_digest, envelope_json, parameters_json,
                        local_status, delivery_lease_id, delivery_lease_expires_at,
                        received_at, expires_at, execution_mode, simulation_only,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RECEIVED', ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cmd_id,
                        envelope["agent_id"],
                        envelope["incident_id"],
                        envelope["decision_id"],
                        envelope["action_type"],
                        envelope["target_key"],
                        fp,
                        dig,
                        json.dumps(envelope, sort_keys=True),
                        json.dumps(parameters, sort_keys=True),
                        delivery_lease_id,
                        delivery_lease_expires_at,
                        ts,
                        envelope["expires_at"],
                        envelope["execution_mode"],
                        1 if envelope["simulation_only"] else 0,
                        ts,
                        ts,
                    ),
                )
                self._audit(conn, cmd_id, "COMMAND_RECEIVED", None, "RECEIVED", "Validated envelope persisted before /ack", now_iso=ts)
                row = dict(conn.execute("SELECT * FROM response_commands WHERE command_id = ?", (cmd_id,)).fetchone())
                conn.commit()
                return "NEW", row
        except sqlite3.Error as exc:
            raise CommandLedgerError(f"Ledger write failed in record_received: {exc}") from exc

    def transition_cas(
        self,
        command_id: str,
        expected_from: Tuple[str, ...],
        to_status: str,
        event_type: str,
        reason: Optional[str] = None,
        extra_sets: Optional[Dict[str, Any]] = None,
        now_iso: Optional[str] = None,
    ) -> bool:
        self._require_healthy()
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT local_status FROM response_commands WHERE command_id = ?", (command_id,)).fetchone()
                if not row or row["local_status"] not in expected_from:
                    conn.rollback()
                    return False
                from_st = row["local_status"]
                sets = ["local_status = ?", "updated_at = ?"]
                params: List[Any] = [to_status, ts]
                if extra_sets:
                    for col, val in extra_sets.items():
                        sets.append(f"{col} = ?")
                        params.append(val)
                placeholders = ",".join("?" for _ in expected_from)
                params.extend([command_id, *expected_from])
                cur = conn.execute(
                    f"UPDATE response_commands SET {', '.join(sets)} WHERE command_id = ? AND local_status IN ({placeholders})",
                    params,
                )
                if cur.rowcount == 0:
                    conn.rollback()
                    return False
                self._audit(conn, command_id, event_type, from_st, to_status, reason=reason, now_iso=ts)
                conn.commit()
                return True
        except sqlite3.Error as exc:
            raise CommandLedgerError(f"Ledger transition failed: {exc}") from exc

    def record_result_pending(
        self,
        command_id: str,
        expected_from: Tuple[str, ...],
        terminal_status: str,
        result_payload: Dict[str, Any],
        pre_action_state: Optional[Dict[str, Any]] = None,
        verification_record: Optional[Dict[str, Any]] = None,
        now_iso: Optional[str] = None,
    ) -> Optional[str]:
        """Persist complete result, verification_record, and result_hash BEFORE network submission."""
        self._require_healthy()
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        res_json = json.dumps(result_payload, sort_keys=True)
        res_hash = compute_payload_hash({"status": terminal_status, "result": result_payload})
        extra: Dict[str, Any] = {
            "terminal_status": terminal_status,
            "result_json": res_json,
            "result_hash": res_hash,
            "pre_action_state": json.dumps(pre_action_state, sort_keys=True) if pre_action_state is not None else None,
            "reconciliation_status": "PENDING_REPORT",
            "next_report_at": ts,
        }
        if verification_record is not None:
            extra["verification_json"] = json.dumps(verification_record, sort_keys=True)
            extra["verification_status"] = verification_record.get("verification_status")
            extra["verification_digest"] = verification_record.get("verification_digest")
        ok = self.transition_cas(
            command_id,
            expected_from,
            "RESULT_PENDING",
            "RESULT_PERSISTED",
            reason=f"Result '{terminal_status}' persisted before server report",
            extra_sets=extra,
            now_iso=ts,
        )
        return res_hash if ok else None

    def mark_report_outcome(
        self,
        command_id: str,
        *,
        reported: bool,
        reconciliation_status: str,
        error_msg: Optional[str] = None,
        backoff_seconds: float = 0.0,
        now_dt: Optional[datetime] = None,
    ) -> None:
        self._require_healthy()
        ref = now_dt or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        ts = ref.isoformat()
        next_at = (ref + timedelta(seconds=max(0.0, backoff_seconds))).isoformat()
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT local_status, report_attempts FROM response_commands WHERE command_id = ?",
                    (command_id,),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return
                attempts = int(row["report_attempts"] or 0) + 1
                exhausted = (not reported) and (reconciliation_status == "PENDING_REPORT") and (attempts >= self.max_report_attempts)
                new_status = "REPORTED" if reported else ("OUTCOME_UNKNOWN" if exhausted else row["local_status"])
                eff_rec_status = "UNRESOLVED_REPORT_EXHAUSTED" if exhausted else reconciliation_status
                conn.execute(
                    """
                    UPDATE response_commands
                    SET local_status = ?,
                        report_attempts = ?,
                        next_report_at = ?,
                        last_report_error = ?,
                        reconciliation_status = ?,
                        updated_at = ?
                    WHERE command_id = ?
                    """,
                    (new_status, attempts, next_at, error_msg, eff_rec_status, ts, command_id),
                )
                self._audit(
                    conn,
                    command_id,
                    "RESULT_REPORTED" if reported else ("RESULT_REPORT_EXHAUSTED" if exhausted else "RESULT_REPORT_DEFERRED"),
                    row["local_status"],
                    new_status,
                    reason=error_msg or eff_rec_status,
                    details={"attempts": attempts, "reconciliation_status": eff_rec_status},
                    now_iso=ts,
                )
                if reported:
                    self._prune_reported_locked(conn, ts)
                conn.commit()
        except sqlite3.Error as exc:
            raise CommandLedgerError(f"Ledger mark_report_outcome failed: {exc}") from exc

    def _prune_reported_locked(self, conn: sqlite3.Connection, ts: str) -> int:
        total = conn.execute("SELECT COUNT(*) FROM response_commands WHERE local_status = 'REPORTED'").fetchone()[0]
        excess = int(total) - self.max_reported_rows
        if excess <= 0:
            return 0
        victims = conn.execute(
            """
            SELECT command_id, action_fingerprint, envelope_digest, COALESCE(terminal_status, 'REPORTED') AS tstat
            FROM response_commands
            WHERE local_status = 'REPORTED'
            ORDER BY updated_at ASC
            LIMIT ?
            """,
            (excess,),
        ).fetchall()
        for v in victims:
            conn.execute(
                """
                INSERT OR IGNORE INTO response_command_tombstones (
                    command_id, action_fingerprint, envelope_digest, terminal_status, recorded_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (v["command_id"], v["action_fingerprint"], v["envelope_digest"], v["tstat"], ts),
            )
            conn.execute("DELETE FROM response_commands WHERE command_id = ?", (v["command_id"],))

        # Bound tombstone and audit tables without removing non-terminal/expired protection
        tomb_count = conn.execute("SELECT COUNT(*) FROM response_command_tombstones").fetchone()[0]
        if int(tomb_count) > self.max_tombstone_rows:
            tomb_excess = int(tomb_count) - self.max_tombstone_rows
            conn.execute(
                "DELETE FROM response_command_tombstones WHERE command_id IN (SELECT command_id FROM response_command_tombstones ORDER BY recorded_at ASC LIMIT ?)",
                (tomb_excess,),
            )
        audit_count = conn.execute("SELECT COUNT(*) FROM response_command_audit").fetchone()[0]
        if int(audit_count) > self.max_audit_rows:
            audit_excess = int(audit_count) - self.max_audit_rows
            conn.execute(
                "DELETE FROM response_command_audit WHERE audit_id IN (SELECT audit_id FROM response_command_audit ORDER BY created_at ASC LIMIT ?)",
                (audit_excess,),
            )
        return len(victims)

    def recover_interrupted_on_startup(self, now_iso: Optional[str] = None) -> Dict[str, int]:
        """
        Recover interrupted local states on startup:
        - EXECUTING -> OUTCOME_UNKNOWN (never auto-re-execute an interrupted OS action).
        - EXECUTION_AUTHORIZED / ACKED / RECEIVED -> REJECTED (safe pre-OS interruption).
        - RESULT_PENDING -> preserved for durable reporting.
        """
        self._require_healthy()
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        counts = {"outcome_unknown": 0, "rejected_pre_os": 0, "result_pending": 0}
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                rows = conn.execute(
                    "SELECT command_id, local_status FROM response_commands WHERE local_status IN ('EXECUTING', 'EXECUTION_AUTHORIZED', 'ACKED', 'RECEIVED', 'RESULT_PENDING')"
                ).fetchall()
                for r in rows:
                    st = r["local_status"]
                    cid = r["command_id"]
                    if st == "EXECUTING":
                        conn.execute(
                            """
                            UPDATE response_commands
                            SET local_status = 'OUTCOME_UNKNOWN',
                                terminal_status = 'OUTCOME_UNKNOWN',
                                reconciliation_status = 'UNRESOLVED_INTERRUPTED',
                                updated_at = ?
                            WHERE command_id = ? AND local_status = 'EXECUTING'
                            """,
                            (ts, cid),
                        )
                        self._audit(conn, cid, "STARTUP_RECOVERY_INTERRUPTED_EXEC", "EXECUTING", "OUTCOME_UNKNOWN", "Agent restarted during OS execution; marked OUTCOME_UNKNOWN", now_iso=ts)
                        counts["outcome_unknown"] += 1
                    elif st in ("EXECUTION_AUTHORIZED", "ACKED", "RECEIVED"):
                        conn.execute(
                            """
                            UPDATE response_commands
                            SET local_status = 'REJECTED',
                                terminal_status = 'REJECTED',
                                reconciliation_status = 'PENDING_REPORT',
                                result_json = ?,
                                updated_at = ?
                            WHERE command_id = ? AND local_status = ?
                            """,
                            (json.dumps({"error": f"Agent restarted in {st} before OS execution"}), ts, cid, st),
                        )
                        self._audit(conn, cid, "STARTUP_RECOVERY_PRE_OS", st, "REJECTED", f"Agent restarted in {st} before OS execution", now_iso=ts)
                        counts["rejected_pre_os"] += 1
                    elif st == "RESULT_PENDING":
                        counts["result_pending"] += 1
                conn.commit()
                return counts
        except sqlite3.Error as exc:
            raise CommandLedgerError(f"Startup recovery failed: {exc}") from exc

    def get_pending_reports(self, now_dt: Optional[datetime] = None, limit: int = 25) -> List[Dict[str, Any]]:
        self._require_healthy()
        ref = now_dt or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        ts = ref.isoformat()
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM response_commands
                WHERE local_status = 'RESULT_PENDING'
                  AND (next_report_at IS NULL OR next_report_at <= ?)
                ORDER BY updated_at ASC
                LIMIT ?
                """,
                (ts, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_command(self, command_id: str) -> Optional[Dict[str, Any]]:
        self._require_healthy()
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM response_commands WHERE command_id = ?", (command_id,)).fetchone()
            return dict(row) if row else None

    def record_pre_action_state(
        self,
        command_id: str,
        pre_action_state: Dict[str, Any],
        pre_action_state_digest: str,
        now_iso: Optional[str] = None,
    ) -> bool:
        """Persist read-only pre-action state and its digest before execution begins."""
        self._require_healthy()
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    """
                    UPDATE response_commands
                    SET pre_action_state = ?, pre_action_state_digest = ?, updated_at = ?
                    WHERE command_id = ? AND local_status IN ('EXECUTION_AUTHORIZED', 'ACKED', 'RECEIVED')
                    """,
                    (json.dumps(pre_action_state, sort_keys=True), pre_action_state_digest, ts, command_id),
                )
                if cur.rowcount == 0:
                    conn.rollback()
                    return False
                self._audit(conn, command_id, "PRE_ACTION_STATE_CAPTURED", None, None, reason=f"digest={pre_action_state_digest[:12]}", now_iso=ts)
                conn.commit()
                return True
        except sqlite3.Error as exc:
            raise CommandLedgerError(f"Failed to record pre-action state: {exc}") from exc

    def get_unresolved_reconciliation(self) -> List[Dict[str, Any]]:
        """Reconciliation interface for W4-C and W4-D."""
        self._require_healthy()
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM response_commands
                WHERE local_status = 'OUTCOME_UNKNOWN'
                   OR terminal_status IN ('PARTIAL_SUCCESS', 'VERIFICATION_FAILED', 'OUTCOME_UNKNOWN')
                   OR reconciliation_status IN ('UNRESOLVED_INTERRUPTED', 'UNRESOLVED_REPORT_EXHAUSTED', 'CONFLICT', 'LATE_EVIDENCE', 'SERVER_OUTCOME_UNKNOWN', 'PENDING_REPORT')
                ORDER BY updated_at ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def record_reconciliation_observation(
        self,
        command_id: str,
        observation: Dict[str, Any],
        now_iso: Optional[str] = None,
    ) -> bool:
        """
        Append a separately auditable reconciliation observation without overwriting
        immutable historical execution outcomes (terminal_status, result_json, result_hash).
        """
        self._require_healthy()
        ts = now_iso or datetime.now(timezone.utc).isoformat()
        rec_status = str(observation.get("reconciliation_status") or "RECONCILED_UNCERTAIN_PRESERVED")
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT local_status, terminal_status FROM response_commands WHERE command_id = ?",
                    (command_id,),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return False
                conn.execute(
                    """
                    UPDATE response_commands
                    SET reconciliation_status = ?,
                        reconciliation_json = ?,
                        updated_at = ?
                    WHERE command_id = ?
                    """,
                    (rec_status, json.dumps(observation, sort_keys=True), ts, command_id),
                )
                self._audit(
                    conn,
                    command_id,
                    "RECONCILIATION_OBSERVATION",
                    row["local_status"],
                    row["local_status"],
                    reason=rec_status,
                    details=observation,
                    now_iso=ts,
                )
                conn.commit()
                return True
        except sqlite3.Error as exc:
            raise CommandLedgerError(f"Failed to record reconciliation observation: {exc}") from exc
