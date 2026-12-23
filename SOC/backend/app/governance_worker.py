import math
import threading
import json
import logging
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
import os
from typing import Callable, Optional

from app.adaptive_trust import evaluate_incident_detector_reliability, load_adaptive_trust_config
from app.canonical import compute_payload_hash
from app.database import get_db_connection
from app.governance import GovernancePolicyEngine, GovernanceDecision
from app.governance_binding import (
    build_authorized_action_set,
    compute_incident_evidence_revision,
    compute_policy_fingerprint,
    is_approval_expired,
)

logger = logging.getLogger(__name__)

class GovernanceWorker(threading.Thread):
    def __init__(self, config_path: str = None, clock_fn: Optional[Callable[[], datetime]] = None):
        super().__init__(daemon=True, name="GovernanceWorker")
        self._stop_event = threading.Event()
        self._clock_fn = clock_fn or (lambda: datetime.now(timezone.utc))
        
        self.config_path = config_path or "app/governance_config.json"
        self.is_valid = False
        try:
            base_dir = os.path.dirname(os.path.abspath(__file__))
            if config_path is None:
                full_path = os.path.join(base_dir, "governance_config.json")
            elif os.path.isabs(config_path) or os.path.exists(config_path):
                full_path = os.path.abspath(config_path)
            else:
                full_path = os.path.join(base_dir, config_path)
            with open(full_path, "r", encoding="utf-8") as f:
                self.config = json.load(f)
            self._validate_config()
            self.is_valid = True
        except Exception as e:
            logger.error(f"GovernanceWorker initialization failed due to invalid configuration: {e}")
            self.config = {}
            
        if self.is_valid:
            self.engine = GovernancePolicyEngine(self.config)
            try:
                self.adaptive_trust_config = load_adaptive_trust_config()
            except Exception as at_exc:
                logger.warning(f"Failed to load adaptive_trust_config; defaulting disabled: {at_exc}")
                self.adaptive_trust_config = None
            self.approval_timeout_seconds = int(self.config.get("approval_timeout_seconds", 86400))
            ws = self.config.get("worker_settings", {})
            self.poll_interval = ws.get("poll_interval_seconds", 5)
            self.stale_timeout = ws.get("stale_processing_seconds", 3600)
            self.batch_size = max(1, int(ws.get("batch_size", 100)))
            self.max_retries = max(1, int(ws.get("max_retries", 3)))
        else:
            self.engine = None
            self.approval_timeout_seconds = 86400
            self.poll_interval = 5
            self.stale_timeout = 3600
            self.batch_size = 100
            self.max_retries = 3

    def _validate_config(self):
        req_keys = [
            "policy_version", "config_version", "environment", "trust_policy", 
            "risk_policy", "confidence_threshold", "severity_policy", "verification_policy", 
            "autonomous_action_allowlist", "mitre_restrictions", "approval_timeout_seconds", 
            "worker_settings"
        ]
        for k in req_keys:
            if k not in self.config:
                raise ValueError(f"Missing required config section: {k}")

        for k, v in self.config["trust_policy"].items():
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or not (0.0 <= float(v) <= 1.0):
                raise ValueError(f"Trust policy value {k} out of range [0.0, 1.0]: {v}")
                
        for k, v in self.config["risk_policy"].items():
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or not (0.0 <= float(v) <= 1.0):
                raise ValueError(f"Risk policy value {k} out of range [0.0, 1.0]: {v}")
                
        for k, v in self.config["confidence_threshold"].items():
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or not (0.0 <= float(v) <= 1.0):
                raise ValueError(f"Confidence threshold value {k} out of range [0.0, 1.0]: {v}")
                
        if not isinstance(self.config["severity_policy"], dict) or not self.config["severity_policy"]:
            raise ValueError("severity_policy must be a non-empty dictionary")

        if not isinstance(self.config["verification_policy"], dict) or not self.config["verification_policy"]:
            raise ValueError("verification_policy must be a non-empty dictionary")
            
        if not isinstance(self.config["autonomous_action_allowlist"], list):
            raise ValueError("autonomous_action_allowlist must be a list")

        # Enforce mandatory security invariants at config load time
        GovernancePolicyEngine(self.config)

    def start_worker(self):
        self.start()
        
    def stop(self):
        self._stop_event.set()
        
    def run(self):
        logger.info("GovernanceWorker started.")
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as e:
                logger.error(f"Unexpected error in GovernanceWorker loop: {e}")
            self._stop_event.wait(self.poll_interval)
        logger.info("GovernanceWorker stopped.")

    def expire_pending_approvals(self, conn) -> int:
        """Transition any PENDING approval whose deadline has passed to EXPIRED."""
        now_dt = self._clock_fn()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_iso = now_dt.astimezone(timezone.utc).isoformat()
        rows = conn.execute(
            """
            SELECT incident_id, decision_id, expires_at
            FROM governance_state
            WHERE status = 'DECIDED' AND approval_status = 'PENDING' AND expires_at IS NOT NULL
            """
        ).fetchall()
        expired_count = 0
        for row in rows:
            if is_approval_expired(row["expires_at"], now_dt=now_dt):
                cur = conn.execute(
                    """
                    UPDATE governance_state
                    SET approval_status = 'EXPIRED', updated_at = ?
                    WHERE incident_id = ? AND decision_id = ? AND approval_status = 'PENDING'
                    """,
                    (now_iso, row["incident_id"], row["decision_id"]),
                )
                expired_count += cur.rowcount
        if expired_count > 0:
            conn.commit()
        return expired_count

    def run_once(self):
        if not getattr(self, 'is_valid', False):
            return
            
        with get_db_connection() as conn:
            self.expire_pending_approvals(conn)
            from app.command_lifecycle import sweep_expired_and_stale_commands
            sweep_counts = sweep_expired_and_stale_commands(conn, now_dt=self._clock_fn(), actor="GOVERNANCE_WORKER_SWEEP")
            if sweep_counts["expired"] > 0 or sweep_counts["outcome_unknown"] > 0:
                conn.commit()

            # 1. Discover work - We need incidents that have a completed analysis but no governance_state yet
            # OR governance_state is PENDING/FAILED (below max_retries) or stale PROCESSING (or pointer moved).
            now_dt = self._clock_fn()
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            now_iso = now_dt.astimezone(timezone.utc).isoformat()
            stale_window = f"-{int(self.stale_timeout)} seconds"
            
            # Assessment and analysis advance in separate transactions. A new
            # assessment must wait for its own analysis, even on the same incident.
            cursor = conn.execute("""
                SELECT i.incident_id, i.latest_assessment_id, i.latest_analysis_id, 
                       gs.status, gs.updated_at
                FROM incidents i
                JOIN assessments s ON s.incident_id = i.incident_id
                                  AND s.assessment_id = i.latest_assessment_id
                JOIN analyses a ON a.incident_id = i.incident_id
                               AND a.assessment_id = s.assessment_id
                               AND a.analysis_id = i.latest_analysis_id
                LEFT JOIN governance_state gs ON i.incident_id = gs.incident_id
                WHERE i.latest_analysis_id IS NOT NULL
                  AND (
                      gs.status IS NULL 
                      OR gs.analysis_id != i.latest_analysis_id
                      OR gs.assessment_id != i.latest_assessment_id
                      OR (
                          (
                              gs.status IN ('PENDING', 'FAILED')
                              OR (gs.status = 'PROCESSING' AND datetime(gs.updated_at) < datetime('now', ?))
                          )
                          AND gs.attempts < ?
                      )
                  )
                ORDER BY i.updated_at ASC
                LIMIT ?
            """, (stale_window, self.max_retries, self.batch_size))
            
            rows = cursor.fetchall()
            for row in rows:
                if self._stop_event.is_set():
                    break
                    
                incident_id = row["incident_id"]
                assessment_id = row["latest_assessment_id"]
                analysis_id = row["latest_analysis_id"]
                
                # 2. Recheck the exact pair in the write statement. Another
                # worker may have advanced either pointer since discovery.
                try:
                    conn.execute("BEGIN TRANSACTION")
                    claim_cursor = conn.execute("""
                        INSERT INTO governance_state (incident_id, assessment_id, analysis_id, status, approval_status, attempts, updated_at)
                        SELECT i.incident_id, s.assessment_id, a.analysis_id, 'PROCESSING', 'NOT_REQUIRED', 1, ?
                        FROM incidents i
                        JOIN assessments s ON s.incident_id = i.incident_id
                                          AND s.assessment_id = i.latest_assessment_id
                        JOIN analyses a ON a.incident_id = i.incident_id
                                       AND a.assessment_id = s.assessment_id
                                       AND a.analysis_id = i.latest_analysis_id
                        WHERE i.incident_id = ? AND s.assessment_id = ? AND a.analysis_id = ?
                        ON CONFLICT(incident_id) DO UPDATE SET
                            assessment_id = excluded.assessment_id,
                            analysis_id = excluded.analysis_id,
                            status = 'PROCESSING',
                            decision_id = CASE
                                WHEN governance_state.analysis_id != excluded.analysis_id
                                  OR governance_state.assessment_id != excluded.assessment_id THEN NULL
                                ELSE governance_state.decision_id
                            END,
                            approval_status = CASE
                                WHEN governance_state.analysis_id != excluded.analysis_id
                                  OR governance_state.assessment_id != excluded.assessment_id THEN 'SUPERSEDED'
                                ELSE governance_state.approval_status
                            END,
                            expires_at = CASE
                                WHEN governance_state.analysis_id != excluded.analysis_id
                                  OR governance_state.assessment_id != excluded.assessment_id THEN NULL
                                ELSE governance_state.expires_at
                            END,
                            attempts = CASE
                                WHEN governance_state.analysis_id != excluded.analysis_id
                                  OR governance_state.assessment_id != excluded.assessment_id THEN 1
                                ELSE governance_state.attempts + 1
                            END,
                            updated_at = ?
                        WHERE analysis_id != excluded.analysis_id
                           OR assessment_id != excluded.assessment_id
                           OR (
                               (
                                   status IN ('PENDING', 'FAILED')
                                   OR (status = 'PROCESSING' AND datetime(updated_at) < datetime('now', ?))
                               )
                               AND attempts < ?
                           )
                    """, (now_iso, incident_id, assessment_id, analysis_id, now_iso, stale_window, self.max_retries))
                    
                    if claim_cursor.rowcount == 0:
                        conn.rollback()
                        continue
                        
                    conn.commit()
                except Exception as e:
                    conn.rollback()
                    logger.error(f"Error during claim for {incident_id}: {e}")
                    continue
                    
                # 3. Process
                try:
                    self._process_incident(conn, incident_id, assessment_id, analysis_id)
                except Exception as e:
                    logger.error(f"Failed processing governance for {incident_id}: {e}")
                    self._mark_failed(conn, incident_id, assessment_id, analysis_id, str(e))
                    
    def _mark_failed(self, conn, incident_id: str, assessment_id: str, analysis_id: str, error_msg: str):
        try:
            conn.execute("BEGIN TRANSACTION")
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute("""
                UPDATE governance_state
                SET status = 'FAILED', last_error = ?, updated_at = ?
                WHERE incident_id = ? AND assessment_id = ? AND analysis_id = ? AND status = 'PROCESSING'
            """, (error_msg, now_iso, incident_id, assessment_id, analysis_id))
            conn.commit()
        except Exception as err:
            conn.rollback()
            logger.error(f"Failed to record failure state for governance {incident_id}: {err}")

    def _process_incident(self, conn, incident_id: str, assessment_id: str, analysis_id: str):
        # Retrieve dependencies
        # Assessment
        a_cursor = conn.execute("SELECT status, trust_score, risk_score, formula_version, config_version, input_snapshot "
                                "FROM assessments WHERE assessment_id = ? AND incident_id = ?", (assessment_id, incident_id))
        a_row = a_cursor.fetchone()
        if not a_row:
            raise ValueError("Assessment not found.")
        
        # Analysis
        an_cursor = conn.execute(
            "SELECT status, analysis_output FROM analyses WHERE analysis_id = ? AND assessment_id = ? AND incident_id = ?",
            (analysis_id, assessment_id, incident_id),
        )
        an_row = an_cursor.fetchone()
        if not an_row:
            raise ValueError("Analysis not found for this incident and assessment.")
            
        if an_row["status"] != "COMPLETED" or a_row["status"] == "FAILED":
            raise ValueError("Upstream analysis is incomplete or assessment failed.")
            
        # Incident context
        inc_cursor = conn.execute("SELECT max_severity, status, latest_assessment_id, latest_analysis_id FROM incidents WHERE incident_id = ?", (incident_id,))
        inc_row = inc_cursor.fetchone()
        if not inc_row:
            raise ValueError("Incident not found.")
            
        assessment_dict = dict(a_row)
        analysis_dict = json.loads(an_row["analysis_output"])
        severity = inc_row["max_severity"]
        evidence_revision = compute_incident_evidence_revision(conn, incident_id)
        policy_fingerprint = compute_policy_fingerprint(self.config, getattr(self, "adaptive_trust_config", None))
        authorized_actions = build_authorized_action_set(
            conn, incident_id, analysis_dict.get("recommendations", []) if isinstance(analysis_dict, dict) else []
        )
        authorized_actions_digest = compute_payload_hash({"authorized_actions": authorized_actions})

        now_dt = self._clock_fn()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)
        now_iso = now_dt.isoformat()

        adaptive_reliability = None
        at_cfg = getattr(self, "adaptive_trust_config", None)
        if isinstance(at_cfg, dict) and at_cfg.get("governance_mode") != "disabled":
            adaptive_reliability = evaluate_incident_detector_reliability(
                conn, incident_id, eval_dt=now_dt, config=at_cfg
            )
        
        # Calculate decision purely in memory
        decision_obj = self.engine.evaluate(
            analysis_dict, assessment_dict, severity, adaptive_reliability=adaptive_reliability
        )
        
        # Defense-in-depth: Reject incidents containing quarantined, retired, future-epoch, or LEGACY_UNVERIFIED evidence
        from app.response_bridge import check_incident_evidence_eligibility
        is_eligible, ineligible_reason = check_incident_evidence_eligibility(conn, incident_id)
        if not is_eligible:
            decision_obj = GovernanceDecision(
                decision="REJECT",
                reason=f"Incident rejected: contains ineligible evidence ({ineligible_reason})",
                policy_version=getattr(decision_obj, "policy_version", "v1.0"),
                config_version=getattr(decision_obj, "config_version", "v1.0")
            )

        # W36: Non-authoritative / experimental ML observations must never authorize containment
        try:
            ev_data_rows = conn.execute(
                """
                SELECT e.data
                FROM incident_evidence ie
                JOIN events e ON ie.detection_event_id = e.detection_event_id
                WHERE ie.incident_id = ? AND COALESCE(ie.classification, 'PRIMARY_DETECTION') = 'PRIMARY_DETECTION'
                """,
                (incident_id,),
            ).fetchall()
            if ev_data_rows:
                all_experimental = True
                for er in ev_data_rows:
                    ev_obj = (json.loads(er["data"]).get("evidence") or {}) if er["data"] else {}
                    if not (isinstance(ev_obj, dict) and (ev_obj.get("experimental_ml_only") is True or ev_obj.get("authoritative") is False)):
                        all_experimental = False
                        break
                if all_experimental:
                    authorized_actions = []
                    authorized_actions_digest = compute_payload_hash({"authorized_actions": authorized_actions})
                    if decision_obj.decision in ("AUTO_APPROVE", "HUMAN_APPROVAL"):
                        decision_obj = GovernanceDecision(
                            decision="HOLD",
                            reason="Experimental non-authoritative ML observation cannot authorize containment.",
                            policy_version=getattr(decision_obj, "policy_version", "v1.0"),
                            config_version=getattr(decision_obj, "config_version", "v1.0"),
                        )
        except Exception:
            pass

        # Defense-in-depth: Never allow mock or fallback reasoning to authorize endpoint dispatch in PRODUCTION
        exec_mode = (os.getenv("EXECUTION_MODE") or os.getenv("SOC_EXECUTION_MODE") or "").strip().upper()
        prov = analysis_dict.get("reasoning_provenance") if isinstance(analysis_dict, dict) else None
        if exec_mode == "PRODUCTION" and isinstance(prov, dict):
            is_non_real = (
                bool(prov.get("fallback_used"))
                or prov.get("provider_type") in ("mock", "mock_fallback", "mixed_fallback")
                or prov.get("requested_provider") == "mock"
                or prov.get("real_local_inference") is False
            )
            if is_non_real and decision_obj.decision in ("AUTO_APPROVE", "HUMAN_APPROVAL"):
                decision_obj = GovernanceDecision(
                    decision="HOLD",
                    reason="Mock or fallback reasoning output cannot authorize operational actions in PRODUCTION mode.",
                    policy_version=getattr(decision_obj, "policy_version", "v1.0"),
                    config_version=getattr(decision_obj, "config_version", "v1.0"),
                )

        decision_id = str(uuid.uuid4())

        approval_status = "NOT_REQUIRED"
        expires_at = None
        if decision_obj.decision == "HUMAN_APPROVAL":
            approval_status = "PENDING"
            expires_at = (now_dt + timedelta(seconds=self.approval_timeout_seconds)).isoformat()

        # W29-C: Bind governance decision to matching post-verification assessment snapshot
        # (prevents stale analysis/assessment reuse; preserves conservative fallback).
        pv_binding = None
        try:
            pv_row = conn.execute(
                """
                SELECT pv_id, factor_v_verified_ratio, full_model_trust_score,
                       calibrated, governance_authoritative, authoritative_source, created_at
                FROM post_verification_assessments
                WHERE incident_id = ? AND preliminary_assessment_id = ? AND analysis_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (incident_id, assessment_id, analysis_id),
            ).fetchone()
            if pv_row:
                pv_binding = {
                    "pv_id": pv_row["pv_id"],
                    "factor_v_verified_ratio": pv_row["factor_v_verified_ratio"],
                    "full_model_trust_score": pv_row["full_model_trust_score"],
                    "calibrated": bool(pv_row["calibrated"]),
                    "governance_authoritative": bool(pv_row["governance_authoritative"]),
                    "authoritative_source": pv_row["authoritative_source"],
                    "created_at": pv_row["created_at"],
                }
        except Exception:
            pv_binding = None

        input_snapshot = {
            "incident_id": incident_id,
            "assessment_id": assessment_id,
            "analysis_id": analysis_id,
            "evidence_revision": evidence_revision,
            "policy_fingerprint": policy_fingerprint,
            "adaptive_reliability_snapshot": adaptive_reliability,
            "post_verification_binding": pv_binding,
            "authorized_actions": authorized_actions,
            "authorized_actions_digest": authorized_actions_digest,
            "trust_score": assessment_dict["trust_score"],
            "risk_score": assessment_dict["risk_score"],
            "assessment_status": assessment_dict["status"],
            "analysis_status": an_row["status"],
            "severity": severity,
            "recommendations": analysis_dict.get("recommendations"),
            "verification_results": analysis_dict.get("verification_results"),
            "authoritative_mitre_context": analysis_dict.get("authoritative_mitre_context"),
            "uncertainty": analysis_dict.get("uncertainty"),
            "policy_version": decision_obj.policy_version,
            "config_version": decision_obj.config_version,
            "expires_at": expires_at,
        }
        
        try:
            conn.execute("BEGIN TRANSACTION")
            
            # Persist historical decision immutably
            conn.execute("""
                INSERT INTO governance_decisions (
                    decision_id, incident_id, assessment_id, analysis_id, 
                    decision, reason, input_snapshot, policy_version, config_version,
                    evidence_revision, expires_at, policy_fingerprint, authorized_actions_digest, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                decision_id, incident_id, assessment_id, analysis_id,
                decision_obj.decision, decision_obj.reason,
                json.dumps(input_snapshot), decision_obj.policy_version, decision_obj.config_version,
                evidence_revision, expires_at, policy_fingerprint, authorized_actions_digest, now_iso
            ))
            
            # Check A/B race before updating state pointer
            check_cursor = conn.execute("SELECT latest_assessment_id, latest_analysis_id FROM incidents WHERE incident_id = ?", (incident_id,))
            current_pointers = check_cursor.fetchone()
            
            if current_pointers["latest_assessment_id"] == assessment_id and current_pointers["latest_analysis_id"] == analysis_id:
                # Still current, update state
                dispatch_error = None
                if decision_obj.decision == "AUTO_APPROVE":
                    try:
                        from app.response_bridge import dispatch_governed_response
                        recs = analysis_dict.get("recommendations", [])
                        dispatch_governed_response(
                            conn,
                            incident_id,
                            recs,
                            approved_by="AUTONOMOUS_GOVERNANCE",
                            commit=False,
                            decision_id=decision_id,
                        )
                    except Exception as bridge_err:
                        dispatch_error = f"DISPATCH_ERROR: {bridge_err}"
                        logger.error(f"Failed to auto-dispatch governed response for {incident_id}: {bridge_err}")

                conn.execute("""
                    UPDATE governance_state
                    SET status = 'DECIDED',
                        decision_id = ?,
                        approval_status = ?,
                        expires_at = ?,
                        evidence_revision = ?,
                        policy_version = ?,
                        config_version = ?,
                        policy_fingerprint = ?,
                        authorized_actions_digest = ?,
                        last_error = ?,
                        updated_at = ?
                    WHERE incident_id = ? AND assessment_id = ? AND analysis_id = ?
                """, (
                    decision_id, approval_status, expires_at, evidence_revision,
                    decision_obj.policy_version, decision_obj.config_version,
                    policy_fingerprint, authorized_actions_digest,
                    dispatch_error, now_iso, incident_id, assessment_id, analysis_id
                ))
            
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            if getattr(exc, "sqlite_errorname", None) != "SQLITE_CONSTRAINT_UNIQUE":
                raise
            existing = conn.execute(
                """
                SELECT decision_id, decision, policy_version, config_version, evidence_revision, expires_at
                FROM governance_decisions
                WHERE incident_id = ? AND assessment_id = ? AND analysis_id = ?
                """,
                (incident_id, assessment_id, analysis_id),
            ).fetchone()
            # Only an existing decision for this exact identity is idempotent.
            if existing:
                conn.execute("BEGIN TRANSACTION")
                conn.execute(
                    """
                    UPDATE governance_state
                    SET status = 'DECIDED',
                        decision_id = ?,
                        approval_status = CASE
                            WHEN governance_state.approval_status IN ('APPROVED', 'REJECTED', 'EXPIRED', 'SUPERSEDED', 'AUTO_APPROVED')
                                THEN governance_state.approval_status
                            WHEN ? = 'HUMAN_APPROVAL' THEN 'PENDING'
                            ELSE 'NOT_REQUIRED'
                        END,
                        expires_at = COALESCE(governance_state.expires_at, ?),
                        evidence_revision = COALESCE(governance_state.evidence_revision, ?),
                        policy_version = COALESCE(governance_state.policy_version, ?),
                        config_version = COALESCE(governance_state.config_version, ?),
                        last_error = NULL,
                        updated_at = ?
                    WHERE incident_id = ? AND assessment_id = ? AND analysis_id = ?
                      AND status = 'PROCESSING'
                      AND EXISTS (
                          SELECT 1 FROM incidents i
                          WHERE i.incident_id = governance_state.incident_id
                            AND i.latest_assessment_id = governance_state.assessment_id
                            AND i.latest_analysis_id = governance_state.analysis_id
                      )
                    """,
                    (
                        existing["decision_id"],
                        existing["decision"],
                        existing["expires_at"],
                        existing["evidence_revision"],
                        existing["policy_version"],
                        existing["config_version"],
                        now_iso,
                        incident_id,
                        assessment_id,
                        analysis_id,
                    ),
                )
                conn.commit()
            else:
                raise
        except Exception as e:
            conn.rollback()
            raise Exception(f"Persistence error: {e}")
