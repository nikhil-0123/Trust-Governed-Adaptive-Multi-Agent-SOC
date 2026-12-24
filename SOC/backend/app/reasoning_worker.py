import threading
import json
import logging
import os
import sqlite3
import uuid
from datetime import datetime, timezone

from app.database import get_db_connection
from app.reasoning_provider import LLMProviderError, get_llm_provider
from app.evidence_validator import EvidenceValidator
from app.reasoning_agents import AnalysisAgent, AnalysisInput, AnalysisAgentParsingError
from app.reasoning.verification import VerificationAgent, VerificationInput, VerificationAgentParsingError
from app.reasoning.synthesis import SynthesisAgent, SynthesisInput, SynthesisAgentParsingError
from app.reasoning.langgraph_workflow import ReasoningWorkflowRunner

logger = logging.getLogger(__name__)


class ReasoningConfigError(Exception):
    pass


class ReasoningWorker(threading.Thread):
    def __init__(self, config_path: str = None):
        super().__init__(daemon=True, name="ReasoningWorker")
        self._stop_event = threading.Event()
        
        self.config_path = config_path or "app/reasoning_config.json"
        base_dir = os.path.dirname(os.path.abspath(__file__))
        if config_path is None:
            full_path = os.path.join(base_dir, "reasoning_config.json")
        elif os.path.isabs(config_path) or os.path.exists(config_path):
            full_path = os.path.abspath(config_path)
        else:
            full_path = os.path.join(base_dir, config_path)
        try:
            with open(full_path, "r", encoding="utf-8") as f:
                self.config = json.load(f)
        except Exception as e:
            if config_path is not None:
                raise ReasoningConfigError(f"Failed to load reasoning config '{full_path}': {e}") from e
            logger.error(f"Failed to load reasoning config: {e}")
            self.config = {
                "worker": {"poll_interval_seconds": 5, "stale_processing_seconds": 3600, "max_evidence_events": 100},
                "provider": "mock",
                "model": "mock-model",
                "timeout_seconds": 30,
                "prompt_versions": {
                    "analysis": "analysis_v1",
                    "verification": "verification_v1",
                    "synthesis": "synthesis_v1"
                }
            }

        env_provider = os.getenv("TGAM_REASONING_PROVIDER", "").strip().lower()
        if env_provider:
            self.config["provider"] = env_provider
        env_model = os.getenv("OLLAMA_MODEL", "").strip()
        if env_model:
            self.config["model"] = env_model
        elif self.config.get("provider") == "ollama":
            ollama_cfg = self.config.get("ollama") if isinstance(self.config.get("ollama"), dict) else {}
            self.config["model"] = str(ollama_cfg.get("preferred_model") or "qwen3:4b")
        env_base_url = os.getenv("OLLAMA_BASE_URL", "").strip()
        if env_base_url:
            ollama_cfg = dict(self.config.get("ollama") or {})
            ollama_cfg["base_url"] = env_base_url
            self.config["ollama"] = ollama_cfg
        env_keep_alive = os.getenv("OLLAMA_KEEP_ALIVE", "").strip()
        if env_keep_alive:
            ollama_cfg = dict(self.config.get("ollama") or {})
            ollama_cfg["keep_alive"] = env_keep_alive
            self.config["ollama"] = ollama_cfg

        worker_cfg = self.config.get("worker") if isinstance(self.config.get("worker"), dict) else {}
        self.poll_interval = worker_cfg.get("poll_interval_seconds", self.config.get("poll_interval_seconds", 5))
        self.stale_timeout = self.config.get(
            "stale_processing_timeout_seconds",
            worker_cfg.get("stale_processing_seconds", 3600),
        )
        # Optional runtime evidence limit for constrained deployments.
        evidence_override = os.environ.get("TGAM_MAX_EVIDENCE_EVENTS")

        if evidence_override is not None:
            try:
                evidence_limit = int(evidence_override)
            except ValueError as exc:
                raise ValueError(
                    "TGAM_MAX_EVIDENCE_EVENTS must be an integer"
                ) from exc

            if not 1 <= evidence_limit <= 100:
                raise ValueError(
                    "TGAM_MAX_EVIDENCE_EVENTS must be between 1 and 100"
                )

            self.config["max_evidence_events"] = evidence_limit

        self.max_evidence_events = self.config.get(
            "max_evidence_events",
            worker_cfg.get("max_evidence_events", 100),
        )
        self.batch_size = max(1, int(worker_cfg.get("batch_size", self.config.get("batch_size", 100))))
        self.max_retries = max(1, int(worker_cfg.get("max_retries", self.config.get("max_retries", 3))))

        self.config.setdefault("strict_recommendation_types", True)
        self.config.setdefault("strict_verification_invariants", True)
        self.provider = get_llm_provider(self.config)
        self.evidence_validator = EvidenceValidator()
        self.analysis_agent = AnalysisAgent(self.provider, self.evidence_validator, self.config)
        self.verification_agent = VerificationAgent(self.provider, self.evidence_validator, self.config)
        self.synthesis_agent = SynthesisAgent(self.provider, self.config)
        lg_cfg = self.config.get("langgraph") if isinstance(self.config.get("langgraph"), dict) else {}
        self.use_langgraph = bool(lg_cfg.get("enabled", True))
        self.workflow_runner = ReasoningWorkflowRunner(
            analysis_agent=self.analysis_agent,
            verification_agent=self.verification_agent,
            synthesis_agent=self.synthesis_agent,
            evidence_validator=self.evidence_validator,
            config=self.config,
        )

    def start_worker(self):
        self.start()
        
    def stop(self):
        self._stop_event.set()
        close_fn = getattr(self.provider, "close", None)
        if callable(close_fn):
            close_fn()
        
    def run(self):
        logger.info("ReasoningWorker started.")
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as e:
                logger.error(f"Unexpected error in ReasoningWorker loop: {e}")
            self._stop_event.wait(self.poll_interval)
        logger.info("ReasoningWorker stopped.")
        
    def run_once(self):
        with get_db_connection() as conn:
            # 1. Discover work
            now_iso = datetime.now(timezone.utc).isoformat()
            stale_window = f"-{int(self.stale_timeout)} seconds"
            
            cursor = conn.execute("""
                SELECT i.incident_id, i.latest_assessment_id, a.status as assessment_status
                FROM incidents i
                JOIN assessments a ON i.latest_assessment_id = a.assessment_id
                LEFT JOIN analysis_state s ON i.incident_id = s.incident_id AND a.assessment_id = s.assessment_id
                WHERE a.status IN ('COMPLETED', 'INSUFFICIENT_DATA')
                  AND (s.attempts IS NULL OR s.attempts < ?)
                  AND (
                      s.status IS NULL 
                      OR s.status IN ('PENDING', 'FAILED') 
                      OR (s.status = 'PROCESSING' AND datetime(s.updated_at) < datetime('now', ?))
                  )
                ORDER BY i.updated_at ASC
                LIMIT ?
            """, (self.max_retries, stale_window, self.batch_size))
            
            rows = cursor.fetchall()
            for row in rows:
                if self._stop_event.is_set():
                    break
                
                incident_id = row["incident_id"]
                assessment_id = row["latest_assessment_id"]
                assessment_status = row["assessment_status"]
                
                # Fast check for INSUFFICIENT_DATA and no evidence
                if assessment_status == "INSUFFICIENT_DATA":
                    ev_cursor = conn.execute("SELECT 1 FROM incident_evidence WHERE incident_id = ?", (incident_id,))
                    if not ev_cursor.fetchone():
                        # Nothing to reason about
                        continue

                # 2. Atomic claim (Transaction A)
                try:
                    conn.execute("BEGIN TRANSACTION")
                    claim_cursor = conn.execute("""
                        INSERT INTO analysis_state (incident_id, assessment_id, status, attempts, updated_at)
                        VALUES (?, ?, 'PROCESSING', 1, ?)
                        ON CONFLICT(incident_id, assessment_id) DO UPDATE SET
                            status = 'PROCESSING',
                            attempts = attempts + 1,
                            updated_at = ?
                        WHERE (
                            status IN ('PENDING', 'FAILED')
                            OR (status = 'PROCESSING' AND datetime(updated_at) < datetime('now', ?))
                        )
                          AND attempts < ?
                    """, (incident_id, assessment_id, now_iso, now_iso, stale_window, self.max_retries))
                    
                    if claim_cursor.rowcount == 0:
                        conn.rollback()
                        continue # Another worker claimed it or it completed
                        
                    conn.commit()
                except Exception as e:
                    conn.rollback()
                    logger.error(f"Error during claim for {incident_id}/{assessment_id}: {e}")
                    continue
                    
                # 3. Process
                try:
                    self._process_incident(conn, incident_id, assessment_id)
                except Exception as e:
                    logger.error(f"Failed processing incident {incident_id}, assessment {assessment_id}: {e}")
                    self._mark_failed(conn, incident_id, assessment_id, str(e))
                    
    def _mark_failed(self, conn, incident_id: str, assessment_id: str, error_msg: str):
        try:
            conn.execute("BEGIN TRANSACTION")
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute("""
                UPDATE analysis_state
                SET status = 'FAILED', last_error = ?, updated_at = ?
                WHERE incident_id = ? AND assessment_id = ?
            """, (error_msg, now_iso, incident_id, assessment_id))
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error(f"Failed to record failure state for {incident_id}/{assessment_id}: {e}")

    def _process_incident(self, conn, incident_id: str, assessment_id: str):
        # 1. Retrieve Assessment Snapshot
        cursor = conn.execute("""
            SELECT trust_score, risk_score, status, formula_version, config_version, 
                   input_snapshot, trust_explanation, risk_explanation, created_at
            FROM assessments WHERE assessment_id = ?
        """, (assessment_id,))
        a_row = cursor.fetchone()
        if not a_row:
            raise ValueError("DATA_ERROR: Assessment not found.")
            
        assessment_snapshot = {
            "assessment_id": assessment_id,
            "incident_id": incident_id,
            "trust_score": a_row["trust_score"],
            "risk_score": a_row["risk_score"],
            "status": a_row["status"],
            "formula_version": a_row["formula_version"],
            "config_version": a_row["config_version"],
            "input_snapshot": json.loads(a_row["input_snapshot"]),
            "trust_explanation": json.loads(a_row["trust_explanation"]) if a_row["trust_explanation"] else None,
            "risk_explanation": json.loads(a_row["risk_explanation"]) if a_row["risk_explanation"] else None,
            "calculation_parameters": json.loads(a_row["input_snapshot"]).get("calculation_parameters", {}),
            "created_at": a_row["created_at"]
        }
        
        # 2. Retrieve Incident Snapshot
        cursor = conn.execute("SELECT first_seen, last_seen, max_severity, status FROM incidents WHERE incident_id = ?", (incident_id,))
        inc_row = cursor.fetchone()
        
        # 3. Retrieve Entities
        cursor = conn.execute("SELECT entity_type, entity_value FROM incident_entities WHERE incident_id = ?", (incident_id,))
        entities = {}
        for row in cursor.fetchall():
            etype = row["entity_type"]
            evalue = row["entity_value"]
            if etype not in entities:
                entities[etype] = []
            entities[etype].append(evalue)
            
        hostname = entities.get("hostname", ["unavailable"])[0]
        source_ip = entities.get("source_ip", ["unavailable"])[0]
        agent_id = entities.get("agent_id", ["unavailable"])[0]
        domain_account = entities.get("domain_account", [None])[0]
        endpoint_account = entities.get("endpoint_account", [None])[0]

        username = entities.get("username", [None])[0]
        if not username:
            if domain_account:
                username = domain_account
            elif endpoint_account:
                username = endpoint_account.split("|", 1)[-1]
            else:
                username = "unavailable"
            
        incident_context = {
            "incident_id": incident_id,
            "first_seen": inc_row["first_seen"],
            "last_seen": inc_row["last_seen"],
            "max_severity": inc_row["max_severity"],
            "status": inc_row["status"],
            "hostname": hostname,
            "source_ip": source_ip,
            "username": username,
            "agent_id": agent_id,
            "domain_account": domain_account,
            "endpoint_account": endpoint_account
        }

        # W26-B/C: Retrieve advisory Threat Intelligence, Threat Memory, and Threat Graph
        # context BEFORE reasoning (fail-safe; never authorizes containment).
        try:
            from app.threat_intel import get_persisted_incident_ioc_matches
            ti_ctx = get_persisted_incident_ioc_matches(conn, incident_id)
            if ti_ctx:
                incident_context["threat_intel_matches"] = ti_ctx[:10]
        except Exception as exc:
            logger.debug(f"Pre-reasoning threat intel context skipped for {incident_id}: {exc}")
        try:
            from app.threat_memory import retrieve_similar_memories
            mem_hits = retrieve_similar_memories(
                conn,
                query_text=f"{hostname} {source_ip} {username} {inc_row['max_severity']}",
                exclude_incident_id=incident_id,
                top_k=3,
            )
            if mem_hits:
                incident_context["threat_memory_context"] = mem_hits
        except Exception as exc:
            logger.debug(f"Pre-reasoning threat memory context skipped for {incident_id}: {exc}")
        try:
            from app.threat_graph import build_incident_threat_graph
            g_ctx = build_incident_threat_graph(conn, incident_id)
            incident_context["threat_graph_context"] = {
                "engine": g_ctx.get("engine"),
                "stats": g_ctx.get("stats"),
                "advisory_only": True,
            }
        except Exception as exc:
            logger.debug(f"Pre-reasoning threat graph context skipped for {incident_id}: {exc}")
        # W29-B: Automatic hybrid rule+ML detection context before reasoning
        try:
            from app.ml_shadow import fuse_rule_and_ml_detection
            hyb_rows = conn.execute(
                """
                SELECT e.detection_event_id, e.data
                FROM incident_evidence ie
                JOIN events e ON ie.detection_event_id = e.detection_event_id
                WHERE ie.incident_id = ? LIMIT 25
                """,
                (incident_id,),
            ).fetchall()
            fused_list = []
            for hr in hyb_rows:
                eid = str(hr["detection_event_id"])
                ml_r = conn.execute(
                    "SELECT model_id, model_version, model_score, predicted_anomaly, "
                    "feature_schema_version, qualification_state, lifecycle_state "
                    "FROM ml_shadow_scores WHERE detection_event_id = ? ORDER BY created_at DESC LIMIT 1",
                    (eid,),
                ).fetchone()
                ev_data: Dict[str, Any] = {}
                try:
                    ev_data = json.loads(hr["data"]) if hr["data"] else {}
                except Exception:
                    ev_data = {}
                ev_payload = ev_data.get("evidence") if isinstance(ev_data.get("evidence"), dict) else {}
                fused_list.append(
                    fuse_rule_and_ml_detection(
                        {
                            "detection_event_id": eid,
                            "detection_type": ev_data.get("detection_type"),
                            "os": ev_data.get("os"),
                            "evidence": ev_payload,
                        },
                        dict(ml_r) if ml_r else None,
                    )
                )
            if fused_list:
                incident_context["hybrid_detections"] = fused_list
        except Exception as exc:
            logger.debug(f"Pre-reasoning hybrid ML context skipped for {incident_id}: {exc}")

        # 4. Bounded Evidence Retrieval
        cursor = conn.execute(f"""
            SELECT e.detection_event_id, e.data 
            FROM events e
            JOIN incident_evidence ie ON e.detection_event_id = ie.detection_event_id
            WHERE ie.incident_id = ?
            ORDER BY 
                CASE json_extract(e.data, '$.severity')
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END DESC,
                json_extract(e.data, '$.timestamp') DESC,
                e.detection_event_id ASC
            LIMIT ?
        """, (incident_id, self.max_evidence_events))
        
        evidence_list = []
        for row in cursor.fetchall():
            try:
                raw_data = json.loads(row["data"])
                bounded = {
                    "detection_event_id": row["detection_event_id"],
                    "timestamp": raw_data.get("timestamp"),
                    "agent_id": raw_data.get("agent_id"),
                    "hostname": raw_data.get("hostname"),
                    "os": raw_data.get("os"),
                    "event_type": raw_data.get("event_type"),
                    "source_ip": raw_data.get("source_ip"),
                    "username": raw_data.get("username"),
                    "severity": raw_data.get("severity"),
                    "detection_type": raw_data.get("detection_type"),
                    "confidence": raw_data.get("confidence"),
                    "evidence": raw_data.get("evidence", {}) # Just the parsed inner struct
                }
                evidence_list.append(bounded)
            except Exception:
                pass
                
        # 5. MITRE Retrieval
        cursor = conn.execute("""
            SELECT context_id, technique_id, technique_name, tactic, mitre_version
            FROM threat_context WHERE incident_id = ?
        """, (incident_id,))
        auth_mitre = [dict(r) for r in cursor.fetchall()]

        # W36+: Multi-stage APT correlation & indirect prompt-injection sanitization before LLM reasoning
        try:
            from app.apt_correlation import evaluate_apt_multi_stage_correlation
            incident_context["apt_correlation"] = evaluate_apt_multi_stage_correlation(conn, incident_id)
        except Exception as exc:
            logger.debug(f"APT multi-stage correlation skipped for {incident_id}: {exc}")

        try:
            from app.ai_security import scan_incident_for_prompt_injection
            pi_res = scan_incident_for_prompt_injection(evidence_list, incident_context.get("threat_intel_matches"))
            evidence_list = pi_res["sanitized_evidence"]
            if "threat_intel_matches" in incident_context:
                incident_context["threat_intel_matches"] = pi_res["sanitized_threat_intel"]
            incident_context["prompt_injection_guard"] = {
                "prompt_injection_detected": pi_res["prompt_injection_detected"],
                "finding_count": pi_res["finding_count"],
                "findings": pi_res["findings"],
            }
        except Exception as exc:
            logger.debug(f"Prompt injection scan skipped for {incident_id}: {exc}")

        # ==== STAGES 1–3: LangGraph StateGraph (or sequential compatibility fallback) ====
        analysis_id = str(uuid.uuid4())
        if self.use_langgraph:
            final_analysis = self.workflow_runner.run(
                conn=conn,
                incident_id=incident_id,
                assessment_id=assessment_id,
                incident_context=incident_context,
                evidence_list=evidence_list,
                auth_mitre=auth_mitre,
                assessment_snapshot=assessment_snapshot,
                analysis_id=analysis_id,
            )
        else:
            # Sequential legacy path preserved when langgraph.enabled is false
            try:
                analysis_input = AnalysisInput(
                    incident_id=incident_id,
                    assessment_id=assessment_id,
                    incident_summary=incident_context,
                    evidence=evidence_list,
                    entities=[],
                    authoritative_mitre_context=auth_mitre,
                    assessment_snapshot=assessment_snapshot
                )
                analysis_result = self.analysis_agent.generate_candidate_claims(analysis_input, conn)
                accepted_claims = analysis_result.accepted_claims
                rejected_claims = analysis_result.rejected_claims
            except LLMProviderError as e:
                raise Exception(f"PROVIDER_ERROR: {e}")
            except AnalysisAgentParsingError as e:
                raise Exception(f"PARSING_ERROR: {e}")
            except Exception as e:
                raise Exception(f"UNEXPECTED_ERROR: {e}")

            verification_results = []
            for claim in accepted_claims:
                try:
                    v_input = VerificationInput(
                        incident_id=incident_id,
                        assessment_id=assessment_id,
                        claim=claim,
                        evidence=evidence_list,
                        authoritative_mitre_context=auth_mitre,
                        assessment_snapshot=assessment_snapshot
                    )
                    res = self.verification_agent.verify_claim(v_input, conn)
                    verification_results.append(res)
                except VerificationAgentParsingError:
                    from app.reasoning_models import VerificationResult
                    res = VerificationResult(
                        claim_id=claim.claim_id,
                        verification_status="UNVERIFIED",
                        verification_reason="VALIDATION_ERROR: Claim verification output was malformed.",
                        supporting_evidence=[],
                        contradictory_evidence=[],
                        confidence=0.0,
                        verifier_agent_id="VerificationAgent"
                    )
                    verification_results.append(res)
                except LLMProviderError as e:
                    raise Exception(f"PROVIDER_ERROR: {e}")
                except Exception as e:
                    raise Exception(f"UNEXPECTED_ERROR: {e}")

            try:
                s_input = SynthesisInput(
                    analysis_id=analysis_id,
                    incident_id=incident_id,
                    assessment_id=assessment_id,
                    incident_context=incident_context,
                    evidence=evidence_list,
                    candidate_claims=accepted_claims,
                    rejected_claims=[],
                    verification_results=verification_results,
                    authoritative_mitre_context=auth_mitre,
                    proposed_mitre_context=[],
                    assessment_snapshot=assessment_snapshot
                )
                final_analysis = self.synthesis_agent.synthesize(s_input)
            except SynthesisAgentParsingError as e:
                raise Exception(f"PARSING_ERROR: {e}")
            except LLMProviderError as e:
                raise Exception(f"PROVIDER_ERROR: {e}")
            except Exception as e:
                raise Exception(f"UNEXPECTED_ERROR: {e}")
            
        # ==== STAGE 4: Final DB Persistence (Transaction B) ====
        try:
            conn.execute("BEGIN TRANSACTION")
            
            now_iso = datetime.now(timezone.utc).isoformat()
            
            conn.execute("""
                INSERT INTO analyses (
                    analysis_id, incident_id, assessment_id, assessment_snapshot, 
                    status, model_provenance, prompt_versions, analysis_output, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                final_analysis.analysis_id,
                final_analysis.incident_id,
                final_analysis.assessment_id,
                json.dumps(final_analysis.assessment_snapshot),
                "COMPLETED",
                final_analysis.model_provenance,
                json.dumps(final_analysis.prompt_versions),
                final_analysis.model_dump_json(),
                now_iso
            ))
            
            # Concurrency check: Assessment A vs Assessment B Race
            cursor = conn.execute("SELECT latest_assessment_id FROM incidents WHERE incident_id = ?", (incident_id,))
            latest_row = cursor.fetchone()
            if not latest_row:
                raise ValueError("DATA_ERROR: Incident deleted during processing.")
                
            if latest_row["latest_assessment_id"] == assessment_id:
                # Update latest analysis pointer
                conn.execute("UPDATE incidents SET latest_analysis_id = ? WHERE incident_id = ?", (final_analysis.analysis_id, incident_id))
            
            conn.execute("""
                UPDATE analysis_state SET status = 'COMPLETED', updated_at = ? 
                WHERE incident_id = ? AND assessment_id = ?
            """, (now_iso, incident_id, assessment_id))

            # W18/W21: Trust-gated admission of verified reasoning into Threat Memory (f12).
            # Never admits mock fallback, contradicted, or low-trust outputs; never authorizes response.
            try:
                from app.threat_memory import admit_threat_memory
                prov_str = str(final_analysis.model_provenance or "")
                is_fallback = "fallback" in prov_str.lower()
                if not is_fallback:
                    t_score = float(assessment_snapshot.get("trust_score") or 0.0) if isinstance(assessment_snapshot, dict) else 0.0
                    v_results = list(getattr(final_analysis, "verification_results", []) or [])
                    v_statuses = [str(getattr(v, "verification_status", "") or "").upper() for v in v_results]
                    top_status = "VERIFIED" if (v_statuses and all(s == "VERIFIED" for s in v_statuses)) else (
                        "PARTIALLY_VERIFIED" if ("VERIFIED" in v_statuses or "PARTIALLY_VERIFIED" in v_statuses) else "UNVERIFIED"
                    )
                    det_types = sorted({
                        str(e.get("detection_type") or "")
                        for e in (evidence_list or [])
                        if isinstance(e, dict) and e.get("detection_type")
                    })
                    mitre_ids = sorted({
                        str(m.get("technique_id") or "")
                        for m in (auth_mitre or [])
                        if isinstance(m, dict) and m.get("technique_id")
                    })
                    verified_claims_payload = [
                        c.model_dump() if hasattr(c, "model_dump") else c
                        for c in (getattr(final_analysis, "verified_claims", []) or [])
                    ]
                    admit_threat_memory(
                        conn,
                        source_incident_id=incident_id,
                        summary=str(getattr(final_analysis, "executive_summary", "") or getattr(final_analysis, "summary", "") or ""),
                        detection_types=det_types,
                        mitre_techniques=mitre_ids,
                        verified_claims=verified_claims_payload,
                        trust_score=t_score,
                        verification_status=top_status,
                        provenance={"analysis_id": final_analysis.analysis_id, "model_provenance": prov_str},
                    )
            except Exception as tm_exc:
                logger.warning(f"Threat memory admission skipped for {incident_id}: {tm_exc}")

            # W27-B: Persist versioned post-verification reassessment snapshot
            # (conservative gate keeps evidence_quality_v1 authoritative until calibrated).
            try:
                from app.assessment import AssessmentEngine
                AssessmentEngine().reassess_post_verification(conn, incident_id, final_analysis.analysis_id)
            except Exception as pv_exc:
                logger.debug(f"Post-verification reassessment skipped for {incident_id}: {pv_exc}")

            conn.commit()
        except sqlite3.IntegrityError as e:
            conn.rollback()
            # If idx_analyses_completed_unique fails, it means another stale worker finished it first.
            logger.info(f"Duplicate execution blocked by uniqueness constraint for {incident_id}/{assessment_id}")
            # Mark this worker's processing as complete implicitly since it was beaten, or do nothing.
        except Exception as e:
            conn.rollback()
            raise Exception(f"PERSISTENCE_ERROR: {e}")
