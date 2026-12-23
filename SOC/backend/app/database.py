import sqlite3
import os
import contextlib
import uuid
from datetime import datetime, timezone
from typing import Optional

DB_PATH = os.getenv("SOC_DB_PATH", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "soc_central.db"))

def open_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Open a configured DB connection (SQLite3 WAL default; PostgreSQL opt-in via env)."""
    use_pg = os.getenv("TGAM_USE_POSTGRES_PRIMARY", "false").strip().lower() in ("1", "true", "yes")
    if use_pg and (db_path is None or db_path == DB_PATH):
        from app.db_compat import PostgresStorageAdapter, is_postgres_runtime_ready
        if is_postgres_runtime_ready():
            return PostgresStorageAdapter().connect()
    target = db_path or DB_PATH
    conn = sqlite3.connect(target, timeout=10.0, check_same_thread=False)
    try:
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.row_factory = sqlite3.Row
        return conn
    except Exception:
        conn.close()
        raise


def init_db():
    use_pg = os.getenv("TGAM_USE_POSTGRES_PRIMARY", "false").strip().lower() in ("1", "true", "yes")
    if use_pg:
        from app.db_compat import PostgresStorageAdapter, is_postgres_runtime_ready
        if is_postgres_runtime_ready():
            PostgresStorageAdapter().ensure_schema()
            return
    conn = open_connection(DB_PATH)
    try:
        # Enable WAL journal mode for concurrent reader/worker throughput
        conn.execute("PRAGMA journal_mode = WAL")
        
        # Existing table from Step 6
        conn.execute('''
            CREATE TABLE IF NOT EXISTS events (
                detection_event_id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # WP-1E.4 Ingestion & Epoch Governance Columns on events
        for col_def in [
            "payload_hash TEXT",
            "quarantine_status TEXT",
            "agent_id TEXT",
            "channel TEXT",
            "channel_epoch INTEGER",
            "transition_id TEXT",
            "recovery_request_id TEXT"
        ]:
            try:
                conn.execute(f"ALTER TABLE events ADD COLUMN {col_def}")
            except sqlite3.OperationalError:
                pass  # Column already exists

        # WP-1E.4 Ingestion & Epoch Governance Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS event_conflicts (
                conflict_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                payload_a TEXT NOT NULL,
                payload_a_hash TEXT NOT NULL,
                payload_b TEXT NOT NULL,
                payload_b_hash TEXT NOT NULL,
                detected_at TEXT NOT NULL
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_event_conflicts_event_id ON event_conflicts(event_id)')

        # WP-1E.4S Transition Conflicts Table
        conn.execute('''
            CREATE TABLE IF NOT EXISTS transition_conflicts (
                conflict_id TEXT PRIMARY KEY,
                transition_id TEXT NOT NULL,
                payload_a TEXT NOT NULL,
                payload_a_hash TEXT NOT NULL,
                payload_b TEXT NOT NULL,
                payload_b_hash TEXT NOT NULL,
                detected_at TEXT NOT NULL
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_transition_conflicts_tid ON transition_conflicts(transition_id)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS agent_channel_epochs (
                agent_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                current_epoch INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                last_transition_id TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (agent_id, channel)
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_agent_channel_epochs_lookup ON agent_channel_epochs(agent_id, channel)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS channel_transitions (
                transition_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                source_channel TEXT NOT NULL,
                target_channel TEXT NOT NULL,
                target_epoch INTEGER NOT NULL,
                transition_type TEXT NOT NULL,
                received_at TEXT NOT NULL,
                payload TEXT
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_channel_transitions_lookup ON channel_transitions(agent_id, source_channel, target_epoch)')

        for col_def in [
            "payload_hash TEXT",
            "recovery_request_id TEXT"
        ]:
            try:
                conn.execute(f"ALTER TABLE channel_transitions ADD COLUMN {col_def}")
            except sqlite3.OperationalError:
                pass  # Column already exists

        conn.execute('''
            CREATE TABLE IF NOT EXISTS epoch_allocation_ledger (
                recovery_request_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                recovery_reason TEXT NOT NULL,
                allocated_epoch INTEGER NOT NULL,
                allocated_at TEXT NOT NULL
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_epoch_alloc_agent_ch ON epoch_allocation_ledger(agent_id, channel)')

        # New Step 7 Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS fusion_event_state (
                detection_event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                last_error TEXT,
                updated_at TIMESTAMP,
                FOREIGN KEY(detection_event_id) REFERENCES events(detection_event_id)
            )
        ''')
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                created_at TIMESTAMP NOT NULL,
                updated_at TIMESTAMP NOT NULL,
                first_seen TIMESTAMP NOT NULL,
                last_seen TIMESTAMP NOT NULL,
                max_severity TEXT NOT NULL,
                status TEXT NOT NULL,
                latest_assessment_id TEXT, -- Application-maintained pointer to the newest successful assessment row, NOT a strictly enforced DB foreign key.
                latest_analysis_id TEXT    -- Application-maintained pointer to the newest successful analysis row.
            )
        ''')
        
        try:
            conn.execute("ALTER TABLE incidents ADD COLUMN latest_assessment_id TEXT")
        except sqlite3.OperationalError:
            pass  # Column already exists

        try:
            conn.execute("ALTER TABLE incidents ADD COLUMN latest_analysis_id TEXT")
        except sqlite3.OperationalError:
            pass  # Column already exists
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS incident_evidence (
                incident_id TEXT NOT NULL,
                detection_event_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, detection_event_id),
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id),
                FOREIGN KEY(detection_event_id) REFERENCES events(detection_event_id)
            )
        ''')
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS incident_entities (
                incident_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_value TEXT NOT NULL,
                PRIMARY KEY (incident_id, entity_type, entity_value),
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        
        # Step 8 Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS threat_context_state (
                detection_event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                last_error TEXT,
                updated_at TIMESTAMP,
                FOREIGN KEY(detection_event_id) REFERENCES events(detection_event_id)
            )
        ''')
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS threat_context (
                context_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                technique_id TEXT NOT NULL,
                technique_name TEXT NOT NULL,
                tactic TEXT NOT NULL,
                mitre_version TEXT NOT NULL,
                mapping_method TEXT NOT NULL,
                UNIQUE(incident_id, technique_id),
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS threat_context_evidence (
                context_id TEXT NOT NULL,
                detection_event_id TEXT NOT NULL,
                mapping_rule_id TEXT NOT NULL,
                PRIMARY KEY (context_id, detection_event_id),
                FOREIGN KEY(context_id) REFERENCES threat_context(context_id),
                FOREIGN KEY(detection_event_id) REFERENCES events(detection_event_id)
            )
        ''')
        
        # Step 7 & 8 Indexes
        conn.execute('CREATE INDEX IF NOT EXISTS idx_fusion_state_status ON fusion_event_state(status, updated_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_incidents_status_last_seen ON incidents(status, last_seen)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_incident_entities_lookup ON incident_entities(entity_type, entity_value, incident_id)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_state_status ON threat_context_state(status, updated_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_context_incident ON threat_context(incident_id)')
        
        # Step 9 Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS assessment_state (
                incident_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                last_error TEXT,
                updated_at TIMESTAMP,
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS assessments (
                assessment_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                trust_score REAL,
                risk_score REAL,
                status TEXT NOT NULL,
                formula_version TEXT NOT NULL,
                config_version TEXT NOT NULL,
                input_snapshot TEXT NOT NULL,
                trust_explanation TEXT,
                risk_explanation TEXT,
                created_at TIMESTAMP NOT NULL,
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        
        # Step 9 Indexes
        conn.execute('CREATE INDEX IF NOT EXISTS idx_assessment_state_status ON assessment_state(status, updated_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_assessments_incident ON assessments(incident_id, created_at)')
        
        # Step 10 Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS analysis_state (
                incident_id TEXT NOT NULL,
                assessment_id TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                last_error TEXT,
                updated_at TIMESTAMP,
                PRIMARY KEY (incident_id, assessment_id),
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        
        conn.execute('''
            CREATE TABLE IF NOT EXISTS analyses (
                analysis_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                assessment_id TEXT NOT NULL,
                assessment_snapshot TEXT NOT NULL,
                status TEXT NOT NULL,
                model_provenance TEXT NOT NULL,
                prompt_versions TEXT NOT NULL,
                analysis_output TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL,
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        
        conn.execute('CREATE INDEX IF NOT EXISTS idx_analysis_state_status ON analysis_state(status, updated_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_analyses_incident ON analyses(incident_id, created_at)')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_analyses_completed_unique ON analyses(incident_id, assessment_id) WHERE status = \'COMPLETED\'')
        
        # Step 11 Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS governance_state (
                incident_id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL,
                analysis_id TEXT NOT NULL,
                status TEXT NOT NULL,
                decision_id TEXT,
                approval_status TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                last_error TEXT,
                updated_at TIMESTAMP,
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS governance_decisions (
                decision_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                assessment_id TEXT NOT NULL,
                analysis_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                input_snapshot TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                config_version TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL,
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_governance_state_status ON governance_state(status, updated_at)')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_governance_decisions_identity ON governance_decisions(incident_id, assessment_id, analysis_id)')

        for gov_state_col in (
            "expires_at TIMESTAMP",
            "evidence_revision TEXT",
            "policy_version TEXT",
            "config_version TEXT",
            "policy_fingerprint TEXT",
            "authorized_actions_digest TEXT",
            "approved_by TEXT",
            "decided_at TIMESTAMP",
        ):
            try:
                conn.execute(f"ALTER TABLE governance_state ADD COLUMN {gov_state_col}")
            except sqlite3.OperationalError:
                pass

        for gov_dec_col in (
            "evidence_revision TEXT",
            "expires_at TIMESTAMP",
            "policy_fingerprint TEXT",
            "authorized_actions_digest TEXT",
        ):
            try:
                conn.execute(f"ALTER TABLE governance_decisions ADD COLUMN {gov_dec_col}")
            except sqlite3.OperationalError:
                pass
        
        conn.execute('''
            CREATE TRIGGER IF NOT EXISTS trg_gov_decisions_update_blocker
            BEFORE UPDATE ON governance_decisions
            BEGIN
                SELECT RAISE(ABORT, 'governance_decisions is append-only');
            END;
        ''')
        
        conn.execute('''
            CREATE TRIGGER IF NOT EXISTS trg_gov_decisions_delete_blocker
            BEFORE DELETE ON governance_decisions
            BEGIN
                SELECT RAISE(ABORT, 'governance_decisions is append-only');
            END;
        ''')

        # Endpoint Device Management & Heartbeat Tables
        conn.execute('''
            CREATE TABLE IF NOT EXISTS endpoints (
                agent_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os TEXT NOT NULL,
                ip_address TEXT,
                status TEXT NOT NULL DEFAULT 'ONLINE',
                last_heartbeat TIMESTAMP NOT NULL,
                agent_version TEXT,
                capabilities TEXT,
                eligibility_status TEXT NOT NULL DEFAULT 'ACTIVE',
                retired_at TIMESTAMP
            )
        ''')
        for ep_col in (
            "eligibility_status TEXT NOT NULL DEFAULT 'ACTIVE'",
            "retired_at TIMESTAMP",
        ):
            try:
                conn.execute(f"ALTER TABLE endpoints ADD COLUMN {ep_col}")
            except sqlite3.OperationalError:
                pass

        conn.execute('''
            CREATE TABLE IF NOT EXISTS endpoint_commands (
                command_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                command_type TEXT NOT NULL,
                parameters TEXT,
                status TEXT NOT NULL,
                result TEXT,
                incident_id TEXT,
                decision_id TEXT,
                action_fingerprint TEXT,
                contract_version TEXT,
                assessment_id TEXT,
                analysis_id TEXT,
                recommendation_id TEXT,
                channel_epochs TEXT,
                target_key TEXT,
                evidence_revision TEXT,
                policy_fingerprint TEXT,
                envelope_digest TEXT,
                execution_mode TEXT,
                simulation_only INTEGER,
                expires_at TIMESTAMP,
                sent_at TIMESTAMP,
                acked_at TIMESTAMP,
                execution_started_at TIMESTAMP,
                delivery_lease_id TEXT,
                delivery_lease_expires_at TIMESTAMP,
                execution_lease_id TEXT,
                execution_lease_expires_at TIMESTAMP,
                attempt_count INTEGER DEFAULT 0,
                revocation_reason TEXT,
                result_hash TEXT,
                created_at TIMESTAMP NOT NULL,
                updated_at TIMESTAMP NOT NULL,
                FOREIGN KEY(agent_id) REFERENCES endpoints(agent_id)
            )
        ''')
        for cmd_col in (
            "incident_id TEXT",
            "decision_id TEXT",
            "action_fingerprint TEXT",
            "contract_version TEXT",
            "assessment_id TEXT",
            "analysis_id TEXT",
            "recommendation_id TEXT",
            "channel_epochs TEXT",
            "target_key TEXT",
            "evidence_revision TEXT",
            "policy_fingerprint TEXT",
            "envelope_digest TEXT",
            "execution_mode TEXT",
            "simulation_only INTEGER",
            "expires_at TIMESTAMP",
            "sent_at TIMESTAMP",
            "acked_at TIMESTAMP",
            "execution_started_at TIMESTAMP",
            "delivery_lease_id TEXT",
            "delivery_lease_expires_at TIMESTAMP",
            "execution_lease_id TEXT",
            "execution_lease_expires_at TIMESTAMP",
            "attempt_count INTEGER DEFAULT 0",
            "revocation_reason TEXT",
            "result_hash TEXT",
            "parent_command_id TEXT",
            "rollback_status TEXT",
            "rollback_command_id TEXT",
            "rollback_authorization_id TEXT",
            "pre_action_state_digest TEXT",
            "rollback_metadata TEXT",
            "verification_status TEXT",
            "verification_json TEXT",
        ):
            try:
                conn.execute(f"ALTER TABLE endpoint_commands ADD COLUMN {cmd_col}")
            except sqlite3.OperationalError:
                pass
        conn.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_commands_agent ON endpoint_commands(agent_id, status)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_commands_incident ON endpoint_commands(incident_id, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_commands_expiry ON endpoint_commands(status, expires_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_commands_parent ON endpoint_commands(parent_command_id)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS rollback_authorizations (
                rollback_auth_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                parent_command_id TEXT NOT NULL,
                rollback_command_id TEXT,
                agent_id TEXT NOT NULL,
                original_action_type TEXT NOT NULL,
                recovery_action_type TEXT NOT NULL,
                affected_resource TEXT NOT NULL,
                pre_action_state_digest TEXT NOT NULL,
                recovery_params_json TEXT NOT NULL,
                recovery_action_fingerprint TEXT NOT NULL,
                recovery_policy_fingerprint TEXT NOT NULL,
                authorized_by TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP NOT NULL,
                updated_at TIMESTAMP NOT NULL
            )
        ''')
        conn.execute('''
            CREATE UNIQUE INDEX IF NOT EXISTS idx_rollback_active_parent
            ON rollback_authorizations(parent_command_id)
            WHERE status IN ('AUTHORIZED', 'DISPATCHED', 'ROLLED_BACK')
        ''')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS endpoint_command_audit (
                audit_id TEXT PRIMARY KEY,
                command_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                from_status TEXT,
                to_status TEXT,
                actor TEXT,
                reason TEXT,
                details TEXT,
                created_at TIMESTAMP NOT NULL
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_cmd_audit_cmd ON endpoint_command_audit(command_id, created_at)')

        # Fail-closed legacy command migration (W4-A):
        # Never fabricate missing authorization metadata and never requeue uncertain SENT containment commands.
        mig_now = datetime.now(timezone.utc).isoformat()
        legacy_pending = conn.execute(
            """
            SELECT command_id, agent_id FROM endpoint_commands
            WHERE status = 'PENDING'
              AND (incident_id IS NOT NULL OR UPPER(command_type) NOT IN ('PING', 'GET_HEALTH', 'GET_STATUS'))
              AND (envelope_digest IS NULL OR expires_at IS NULL OR action_fingerprint IS NULL OR decision_id IS NULL)
            """
        ).fetchall()
        for row in legacy_pending:
            conn.execute(
                """
                UPDATE endpoint_commands
                SET status = 'REVOKED',
                    revocation_reason = 'LEGACY_UNBOUND_COMMAND_FAIL_CLOSED',
                    updated_at = ?
                WHERE command_id = ? AND status = 'PENDING'
                """,
                (mig_now, row["command_id"]),
            )
            conn.execute(
                """
                INSERT INTO endpoint_command_audit (
                    audit_id, command_id, agent_id, event_type, from_status, to_status, actor, reason, details, created_at
                ) VALUES (?, ?, ?, 'LEGACY_MIGRATION_REVOKED', 'PENDING', 'REVOKED', 'DB_MIGRATION', ?, NULL, ?)
                """,
                (str(uuid.uuid4()), row["command_id"], row["agent_id"], "Legacy pending containment command lacked W4 authorization binding", mig_now),
            )

        legacy_sent = conn.execute(
            """
            SELECT command_id, agent_id FROM endpoint_commands
            WHERE status = 'SENT'
              AND (incident_id IS NOT NULL OR UPPER(command_type) NOT IN ('PING', 'GET_HEALTH', 'GET_STATUS'))
              AND (delivery_lease_id IS NULL OR expires_at IS NULL OR envelope_digest IS NULL)
            """
        ).fetchall()
        for row in legacy_sent:
            conn.execute(
                """
                UPDATE endpoint_commands
                SET status = 'OUTCOME_UNKNOWN',
                    revocation_reason = 'LEGACY_SENT_UNCERTAIN_OUTCOME',
                    updated_at = ?
                WHERE command_id = ? AND status = 'SENT'
                """,
                (mig_now, row["command_id"]),
            )
            conn.execute(
                """
                INSERT INTO endpoint_command_audit (
                    audit_id, command_id, agent_id, event_type, from_status, to_status, actor, reason, details, created_at
                ) VALUES (?, ?, ?, 'LEGACY_MIGRATION_UNCERTAIN', 'SENT', 'OUTCOME_UNKNOWN', 'DB_MIGRATION', ?, NULL, ?)
                """,
                (str(uuid.uuid4()), row["command_id"], row["agent_id"], "Legacy SENT containment command preserved as OUTCOME_UNKNOWN", mig_now),
            )

        # WP-1E Phase 5 Tables: Incident Anchors & Action Leases
        conn.execute('''
            CREATE TABLE IF NOT EXISTS incident_anchors (
                agent_id TEXT NOT NULL,
                source_event_id TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL,
                PRIMARY KEY (agent_id, source_event_id),
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_incident_anchors_lookup ON incident_anchors(agent_id, source_event_id)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS action_leases (
                lease_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target_key TEXT NOT NULL DEFAULT '',
                decision_id TEXT,
                action_fingerprint TEXT,
                command_id TEXT,
                granted_at TIMESTAMP NOT NULL,
                UNIQUE(agent_id, incident_id, action_type, target_key)
            )
        ''')
        # Migrate legacy action_leases table (which had UNIQUE(agent_id, incident_id, action_type) without target_key)
        lease_cols = {r[1] for r in conn.execute("PRAGMA table_info(action_leases)").fetchall()}
        if "target_key" not in lease_cols:
            conn.execute('''
                CREATE TABLE action_leases_v2 (
                    lease_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target_key TEXT NOT NULL DEFAULT '',
                    decision_id TEXT,
                    action_fingerprint TEXT,
                    command_id TEXT,
                    granted_at TIMESTAMP NOT NULL,
                    UNIQUE(agent_id, incident_id, action_type, target_key)
                )
            ''')
            conn.execute('''
                INSERT INTO action_leases_v2 (
                    lease_id, agent_id, incident_id, action_type, target_key, decision_id, action_fingerprint, command_id, granted_at
                )
                SELECT lease_id, agent_id, incident_id, action_type, '', NULL, NULL, command_id, granted_at
                FROM action_leases
            ''')
            conn.execute('DROP TABLE action_leases')
            conn.execute('ALTER TABLE action_leases_v2 RENAME TO action_leases')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_action_leases_lookup ON action_leases(agent_id, incident_id, action_type, target_key)')

        # WP-1E Phase 5: Explicit Historical Re-Evaluation Classification Column
        try:
            conn.execute("ALTER TABLE incident_evidence ADD COLUMN classification TEXT DEFAULT 'PRIMARY_DETECTION'")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE events ADD COLUMN classification TEXT DEFAULT 'PRIMARY_DETECTION'")
        except sqlite3.OperationalError:
            pass

        # Phase 3D-6 & 3D-7: Isolated Central SOC ML Shadow Scoring, Drift & Feedback Tables
        # Strictly separated from authoritative incidents, assessments, governance, and commands.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_shadow_event_state (
                detection_event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                updated_at TEXT NOT NULL
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_shadow_scores (
                shadow_id TEXT PRIMARY KEY,
                detection_event_id TEXT NOT NULL,
                source_event_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                hostname TEXT NOT NULL,
                os TEXT NOT NULL,
                feature_schema_version TEXT NOT NULL,
                model_id TEXT NOT NULL,
                model_version TEXT NOT NULL,
                model_type TEXT NOT NULL,
                model_score REAL,
                predicted_anomaly INTEGER NOT NULL DEFAULT 0,
                threshold_id TEXT NOT NULL,
                threshold_value REAL,
                qualification_state TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                scoring_latency_ms REAL,
                missing_feature_count INTEGER NOT NULL DEFAULT 0,
                missing_features_json TEXT NOT NULL,
                feature_contributions_json TEXT NOT NULL,
                rule_triggered INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                error_detail TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(detection_event_id, model_id, model_version)
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_ml_shadow_os_time ON ml_shadow_scores(os, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_ml_shadow_agent ON ml_shadow_scores(agent_id, os)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_analyst_feedback (
                feedback_id TEXT PRIMARY KEY,
                detection_event_id TEXT NOT NULL,
                incident_id TEXT,
                os TEXT NOT NULL,
                confirmed_label INTEGER NOT NULL,
                analyst_id TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                notes TEXT,
                authorized_principal TEXT,
                created_at TEXT NOT NULL
            )
        ''')
        try:
            conn.execute("ALTER TABLE ml_analyst_feedback ADD COLUMN authorized_principal TEXT")
        except sqlite3.OperationalError:
            pass
        for ml_fb_col in (
            "provenance_class TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'",
            "operational_eligible INTEGER NOT NULL DEFAULT 0",
            "principal_assurance TEXT NOT NULL DEFAULT 'LEGACY_UNKNOWN'",
            "evidence_eligible INTEGER NOT NULL DEFAULT 0",
            "evidence_fingerprint TEXT",
            "model_revision TEXT",
            "supersedes_feedback_id TEXT",
            "idempotency_key TEXT",
            "status TEXT NOT NULL DEFAULT 'ACTIVE'",
            "related_feedback_id TEXT",
        ):
            try:
                conn.execute(f"ALTER TABLE ml_analyst_feedback ADD COLUMN {ml_fb_col}")
            except sqlite3.OperationalError:
                pass
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_ml_feedback_idem ON ml_analyst_feedback(idempotency_key)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_ml_feedback_det ON ml_analyst_feedback(detection_event_id, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_ml_feedback_sup ON ml_analyst_feedback(supersedes_feedback_id)')
        conn.execute('''
            CREATE TRIGGER IF NOT EXISTS trg_ml_feedback_update_blocker
            BEFORE UPDATE ON ml_analyst_feedback
            BEGIN
                SELECT RAISE(ABORT, 'ml_analyst_feedback is append-only');
            END;
        ''')
        conn.execute('''
            CREATE TRIGGER IF NOT EXISTS trg_ml_feedback_delete_blocker
            BEFORE DELETE ON ml_analyst_feedback
            BEGIN
                SELECT RAISE(ABORT, 'ml_analyst_feedback is append-only');
            END;
        ''')

        # W3-C: Append-only Verified Detector Ground-Truth Feedback Ledger
        conn.execute('''
            CREATE TABLE IF NOT EXISTS detector_feedback (
                feedback_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                detection_event_id TEXT NOT NULL,
                detector_key TEXT NOT NULL,
                os TEXT NOT NULL,
                detector_id TEXT NOT NULL,
                detector_revision TEXT NOT NULL,
                model_identity TEXT NOT NULL,
                detection_source TEXT NOT NULL,
                evidence_fingerprint TEXT NOT NULL,
                outcome TEXT NOT NULL,
                supersedes_feedback_id TEXT,
                idempotency_key TEXT UNIQUE,
                analyst_id TEXT NOT NULL,
                authorized_principal TEXT NOT NULL,
                justification TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                provenance TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
            )
        ''')
        for det_fb_col in (
            "provenance_class TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'",
            "operational_eligible INTEGER NOT NULL DEFAULT 0",
            "principal_assurance TEXT NOT NULL DEFAULT 'LEGACY_UNKNOWN'",
            "related_feedback_id TEXT",
        ):
            try:
                conn.execute(f"ALTER TABLE detector_feedback ADD COLUMN {det_fb_col}")
            except sqlite3.OperationalError:
                pass
        conn.execute('CREATE INDEX IF NOT EXISTS idx_detector_feedback_key ON detector_feedback(detector_key, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_detector_feedback_inc ON detector_feedback(incident_id, detector_key)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_detector_feedback_sup ON detector_feedback(supersedes_feedback_id)')
        conn.execute('''
            CREATE TRIGGER IF NOT EXISTS trg_detector_feedback_update_blocker
            BEFORE UPDATE ON detector_feedback
            BEGIN
                SELECT RAISE(ABORT, 'detector_feedback is append-only');
            END;
        ''')
        conn.execute('''
            CREATE TRIGGER IF NOT EXISTS trg_detector_feedback_delete_blocker
            BEFORE DELETE ON detector_feedback
            BEGIN
                SELECT RAISE(ABORT, 'detector_feedback is append-only');
            END;
        ''')

        # W1-D: Isolated Central ML Vector Transport Storage & Replay Ledger
        # Strictly separated from operational `events`, `incidents`, `assessments`, and `endpoint_commands`.
        for shadow_col_def in (
            "observation_id TEXT",
            "model_revision TEXT",
            "extractor_revision TEXT",
            "scoring_source TEXT NOT NULL DEFAULT 'detection_event_fallback'",
            "coverage_status TEXT NOT NULL DEFAULT 'FULL_COVERAGE'",
        ):
            try:
                conn.execute(f"ALTER TABLE ml_shadow_scores ADD COLUMN {shadow_col_def}")
            except sqlite3.OperationalError:
                pass
        conn.execute('''
            CREATE UNIQUE INDEX IF NOT EXISTS idx_ml_shadow_obs_model_rev
            ON ml_shadow_scores(observation_id, model_id, model_version, COALESCE(model_revision, ''))
            WHERE observation_id IS NOT NULL
        ''')
        conn.execute('''
            CREATE INDEX IF NOT EXISTS idx_ml_shadow_src_agent
            ON ml_shadow_scores(agent_id, source_event_id, model_id, model_version)
        ''')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_feature_vectors (
                observation_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                source_event_id TEXT NOT NULL,
                detection_event_id TEXT,
                observation_kind TEXT NOT NULL,
                feature_schema_version TEXT NOT NULL,
                extractor_revision TEXT NOT NULL,
                channel TEXT NOT NULL,
                channel_epoch INTEGER,
                observed_at_utc TEXT NOT NULL,
                observed_epoch REAL NOT NULL,
                event_family TEXT NOT NULL,
                can_predict INTEGER NOT NULL,
                rule_triggered INTEGER NOT NULL DEFAULT 0,
                rule_detection_types_json TEXT NOT NULL,
                feature_vector_json TEXT NOT NULL,
                availability_flags_json TEXT NOT NULL,
                unavailable_reasons_json TEXT NOT NULL,
                telemetry_origin_assertion TEXT NOT NULL,
                execution_mode_assertion TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                shadow_status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        ''')
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ml_vectors_status_time '
            'ON ml_feature_vectors(shadow_status, observed_epoch, observation_id)'
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ml_vectors_agent_src '
            'ON ml_feature_vectors(agent_id, source_event_id)'
        )

        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_vector_dedup_ledger (
                observation_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                observed_epoch REAL NOT NULL,
                first_seen_at TEXT NOT NULL
            )
        ''')
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ml_dedup_epoch ON ml_vector_dedup_ledger(observed_epoch)'
        )

        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_vector_conflicts (
                conflict_id TEXT PRIMARY KEY,
                observation_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                payload_a TEXT NOT NULL,
                payload_a_hash TEXT NOT NULL,
                payload_b TEXT NOT NULL,
                payload_b_hash TEXT NOT NULL,
                detected_at TEXT NOT NULL
            )
        ''')
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ml_vector_conflicts_obs ON ml_vector_conflicts(observation_id)'
        )

        conn.execute('''
            CREATE TABLE IF NOT EXISTS ml_transport_gaps (
                gap_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                gap_kind TEXT NOT NULL,
                gap_start_utc TEXT,
                gap_end_utc TEXT,
                dropped_count INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                reported_at_utc TEXT NOT NULL,
                PRIMARY KEY (agent_id, gap_id)
            )
        ''')
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ml_gaps_reported ON ml_transport_gaps(reported_at_utc)'
        )
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS ml_storage_watermarks (
                scope TEXT PRIMARY KEY,
                min_accepted_observed_epoch REAL NOT NULL,
                updated_at TEXT NOT NULL
            )
            '''
        )

        # W6-C: Manifest-bound drift reference baselines & review notification deduplication
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS ml_drift_baselines (
                baseline_id TEXT PRIMARY KEY,
                os TEXT NOT NULL,
                baseline_kind TEXT NOT NULL,
                feature_schema TEXT NOT NULL,
                extractor_revision TEXT NOT NULL,
                telemetry_provenance TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                baseline_json TEXT NOT NULL
            )
            '''
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ml_drift_baselines_lookup '
            'ON ml_drift_baselines(os, feature_schema, extractor_revision, created_at_utc)'
        )

        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS ml_drift_review_ledger (
                review_key TEXT PRIMARY KEY,
                window_hash TEXT NOT NULL,
                os TEXT NOT NULL,
                agent_id TEXT,
                drift_status TEXT NOT NULL,
                trigger_reasons_json TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                evaluation_count INTEGER NOT NULL DEFAULT 1
            )
            '''
        )

        conn.commit()

    finally:
        conn.close()

@contextlib.contextmanager
def get_db_connection():
    conn = open_connection(DB_PATH)
    try:
        yield conn
    finally:
        conn.close()
