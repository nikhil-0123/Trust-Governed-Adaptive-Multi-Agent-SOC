import contextlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from response.ledger import CommandLedger


class IsolationWatchdog:
    """
    Bounded local emergency recovery watchdog for TGAM-SOC-owned host isolation changes.
    Triggers ONLY on sustained SOC connectivity loss (>= threshold consecutive failures)
    or max_duration_seconds expiry, restoring ONLY the exact owned isolation rules.
    """

    def __init__(
        self,
        ledger: CommandLedger,
        rule_remover: Callable[[List[str]], Dict[str, Any]],
        post_recovery_verifier: Optional[Callable[[List[str]], Dict[str, Any]]] = None,
        logger: Optional[logging.Logger] = None,
    ):
        self.ledger = ledger
        self.rule_remover = rule_remover
        self.post_recovery_verifier = post_recovery_verifier
        self.logger = logger or logging.getLogger("IsolationWatchdog")

    def arm(
        self,
        *,
        command_id: str,
        agent_id: str,
        owned_rule_names: List[str],
        recovery_policy: Dict[str, Any],
        max_duration_seconds: int = 300,
        consecutive_failures_threshold: int = 3,
        now_dt: Optional[datetime] = None,
    ) -> None:
        if not owned_rule_names or any(not str(r).startswith("TGAM-SOC-Isolate-") for r in owned_rule_names):
            raise ValueError("Watchdog can only arm TGAM-SOC-Isolate-* owned rules")
        if not isinstance(recovery_policy, dict) or (
            not recovery_policy.get("pre_action_state_digest") and not recovery_policy.get("mode")
        ):
            raise ValueError("Watchdog recovery_policy must bind pre_action_state_digest or mode")
        if max_duration_seconds < 30 or consecutive_failures_threshold < 2:
            raise ValueError("Watchdog requires max_duration_seconds >= 30 and consecutive_failures_threshold >= 2")

        now = now_dt or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        deadline = now + timedelta(seconds=int(max_duration_seconds))

        with contextlib.closing(self.ledger._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO isolation_watchdog_state (
                    command_id, agent_id, rules_json, recovery_policy_json,
                    max_duration_seconds, consecutive_failures_threshold,
                    consecutive_failures, isolated_at, deadline_at, status, attempts, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, 'ARMED', 0, ?)
                ON CONFLICT(command_id) DO NOTHING
                """,
                (
                    command_id,
                    agent_id,
                    json.dumps(list(owned_rule_names)),
                    json.dumps(recovery_policy, sort_keys=True),
                    int(max_duration_seconds),
                    int(consecutive_failures_threshold),
                    now.isoformat(),
                    deadline.isoformat(),
                    now.isoformat(),
                ),
            )
            conn.commit()

    def evaluate_and_recover(
        self,
        command_id: str,
        *,
        soc_reachable: bool,
        now_dt: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        now = now_dt or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        with contextlib.closing(self.ledger._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM isolation_watchdog_state WHERE command_id = ?",
                (command_id,),
            ).fetchone()
            if not row:
                conn.rollback()
                return {"status": "NOT_ARMED"}
            if row["status"] in ("RECOVERED", "DISARMED"):
                conn.rollback()
                return {"status": row["status"], "recovered": row["status"] == "RECOVERED"}
            if row["status"] == "RECOVERING":
                # Interrupted recovery must not blindly repeat without reconciliation
                conn.execute(
                    "UPDATE isolation_watchdog_state SET status = 'RECOVERY_OUTCOME_UNKNOWN', updated_at = ? WHERE command_id = ?",
                    (now.isoformat(), command_id),
                )
                conn.commit()
                return {"status": "RECOVERY_OUTCOME_UNKNOWN"}

            deadline = datetime.fromisoformat(row["deadline_at"])
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)

            failures = 0 if soc_reachable else int(row["consecutive_failures"] or 0) + 1
            timed_out = now >= deadline
            sustained_loss = failures >= int(row["consecutive_failures_threshold"])

            if not timed_out and not sustained_loss:
                conn.execute(
                    "UPDATE isolation_watchdog_state SET consecutive_failures = ?, updated_at = ? WHERE command_id = ?",
                    (failures, now.isoformat(), command_id),
                )
                conn.commit()
                return {"status": "ARMED", "consecutive_failures": failures, "triggered": False}

            conn.execute(
                "UPDATE isolation_watchdog_state SET status = 'RECOVERING', consecutive_failures = ?, attempts = attempts + 1, updated_at = ? WHERE command_id = ?",
                (failures, now.isoformat(), command_id),
            )
            conn.commit()
            rules = json.loads(row["rules_json"])

        # Perform bounded owned-rule restoration outside DB write transaction
        try:
            policy = json.loads(row["recovery_policy_json"]) if row["recovery_policy_json"] else {}
            if policy.get("synthetic_state") is True and policy.get("allow_real_os_recovery") is True:
                raise PermissionError("Synthetic recovery state cannot authorize real OS modifications")
            res = self.rule_remover(rules)
            ok = bool(res.get("restored"))
            if ok and self.post_recovery_verifier is not None:
                v_res = self.post_recovery_verifier(rules)
                if not bool(v_res.get("verified")):
                    final_st = "RECOVERY_VERIFICATION_FAILED"
                    err_msg = str(v_res.get("error") or "Post-recovery verification failed")
                else:
                    final_st = "RECOVERED"
                    err_msg = None
            else:
                final_st = "RECOVERED" if ok else "RECOVERY_FAILED"
                err_msg = None if ok else str(res.get("error") or "rule_remover returned False")
        except Exception as exc:
            final_st = "RECOVERY_FAILED"
            err_msg = str(exc)

        with contextlib.closing(self.ledger._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE isolation_watchdog_state SET status = ?, last_error = ?, updated_at = ? WHERE command_id = ?",
                (final_st, err_msg, now.isoformat(), command_id),
            )
            conn.commit()
        return {
            "status": final_st,
            "triggered": True,
            "reason": "TIMEOUT" if timed_out else "SUSTAINED_SOC_LOSS",
            "rules": rules,
            "error": err_msg,
        }

    def evaluate_active_watchdogs(
        self,
        *,
        soc_reachable: bool,
        now_dt: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """Evaluate all ARMED/RECOVERING watchdogs on each heartbeat cycle."""
        with contextlib.closing(self.ledger._connect()) as conn:
            rows = conn.execute(
                "SELECT command_id FROM isolation_watchdog_state WHERE status IN ('ARMED', 'RECOVERING') ORDER BY isolated_at ASC"
            ).fetchall()
        return [
            self.evaluate_and_recover(r["command_id"], soc_reachable=soc_reachable, now_dt=now_dt)
            for r in rows
        ]

    def disarm(self, command_id: str, now_dt: Optional[datetime] = None) -> bool:
        now = (now_dt or datetime.now(timezone.utc)).isoformat()
        with contextlib.closing(self.ledger._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "UPDATE isolation_watchdog_state SET status = 'DISARMED', updated_at = ? WHERE command_id = ? AND status = 'ARMED'",
                (now, command_id),
            )
            conn.commit()
            return cur.rowcount > 0
