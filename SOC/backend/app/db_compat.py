"""
Database Compatibility, SQLite→PostgreSQL Dialect Translator, Compat Connection,
and Versioned PostgreSQL + pgvector Migrations (W22 / W26-D / W27-A / W29-A / W30).

Preserves SQLite3 WAL as the safe default runtime store for local lab
demonstrations while enabling full PostgreSQL + pgvector runtime operation via:
  TGAM_USE_POSTGRES_PRIMARY=true
  TGAM_DATABASE_URL=postgresql://user:pass@host:5432/tgam_soc
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

_INSERT_OR_IGNORE_RE = re.compile(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE)
_DATETIME_NOW_LITERAL_RE = re.compile(
    r"datetime\(\s*'now'\s*,\s*'([+-]?\d+)\s+seconds?'\s*\)",
    re.IGNORECASE,
)
_DATETIME_NOW_PARAM_RE = re.compile(
    r"datetime\(\s*'now'\s*,\s*\?\s*\)",
    re.IGNORECASE,
)
_DATETIME_NOW_BARE_RE = re.compile(r"datetime\(\s*'now'\s*\)", re.IGNORECASE)
_DATETIME_COL_RE = re.compile(r"\bdatetime\(\s*([a-zA-Z_][a-zA-Z0-9_\.]*)\s*\)", re.IGNORECASE)
_JSON_EXTRACT_RE = re.compile(
    r"json_extract\(\s*([a-zA-Z_][a-zA-Z0-9_\.]*)\s*,\s*'\$\.([^']+)'\s*\)",
    re.IGNORECASE,
)
_PRAGMA_RE = re.compile(r"^\s*PRAGMA\b", re.IGNORECASE)
_BEGIN_SQLITE_RE = re.compile(r"^\s*BEGIN\s+(IMMEDIATE|EXCLUSIVE|DEFERRED|TRANSACTION)\b", re.IGNORECASE)


def translate_sqlite_placeholders(sql: str) -> str:
    """Converts SQLite `?` positional placeholders to psycopg `%s` outside string literals."""
    out: List[str] = []
    in_single = False
    for ch in sql:
        if ch == "'":
            in_single = not in_single
            out.append(ch)
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
    return "".join(out)


def translate_sqlite_to_postgres(sql: str) -> Tuple[str, bool]:
    """
    Translates common SQLite SQL idioms to PostgreSQL equivalents.
    Returns `(translated_sql, should_skip_noop)`.
    """
    s = sql.strip()
    if not s:
        return "", True
    if _PRAGMA_RE.match(s):
        return "", True

    if _BEGIN_SQLITE_RE.match(s):
        return "BEGIN", False

    if "sqlite_master" in s.lower():
        s = re.sub(
            r"SELECT\s+name\s+FROM\s+sqlite_master\s+WHERE\s+type\s*=\s*'table'\s+AND\s+name\s*=\s*(\?|%s)",
            r"SELECT table_name AS name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = \1",
            s,
            flags=re.IGNORECASE,
        )

    # JSON extraction: json_extract(e.data, '$.a.b') -> (e.data::jsonb #>> '{a,b}')
    def _json_repl(m: re.Match) -> str:
        col = m.group(1)
        path_parts = m.group(2).replace(".", ",")
        return f"({col}::jsonb #>> '{{{path_parts}}}')"

    s = _JSON_EXTRACT_RE.sub(_json_repl, s)

    # datetime('now', '-3600 seconds') -> (NOW() + INTERVAL '-3600 seconds')
    s = _DATETIME_NOW_LITERAL_RE.sub(lambda m: f"(NOW() + INTERVAL '{m.group(1)} seconds')", s)
    s = _DATETIME_NOW_PARAM_RE.sub("(NOW() + (?)::interval)", s)
    s = _DATETIME_NOW_BARE_RE.sub("NOW()", s)
    s = _DATETIME_COL_RE.sub(lambda m: f"({m.group(1)})::timestamptz", s)

    # INSERT OR IGNORE INTO ... -> INSERT INTO ... ON CONFLICT DO NOTHING
    is_insert_or_ignore = bool(_INSERT_OR_IGNORE_RE.match(s))
    if is_insert_or_ignore:
        s = _INSERT_OR_IGNORE_RE.sub("INSERT INTO", s, count=1)
        if "on conflict" not in s.lower():
            s = s.rstrip(";") + " ON CONFLICT DO NOTHING"

    s = translate_sqlite_placeholders(s)
    return s, False


class CompatRow(dict):
    """Row object supporting both sqlite3.Row-style dict keys and integer indexing."""

    def __init__(self, columns: Sequence[str], values: Sequence[Any]):
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def _coerce_compat_value(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return json.dumps(val)
    if isinstance(val, datetime):
        return val.isoformat()
    return val


class PostgresCompatCursor:
    """Thin DB-API cursor wrapper exposing sqlite3-compatible row access."""

    def __init__(self, raw_cursor: Any, rowcount_override: Optional[int] = None):
        self._cur = raw_cursor
        self._cols = [d[0] for d in (raw_cursor.description or [])] if raw_cursor is not None else []
        self.rowcount = rowcount_override if rowcount_override is not None else (getattr(raw_cursor, "rowcount", -1) if raw_cursor else 0)

    def fetchone(self) -> Optional[CompatRow]:
        if self._cur is None:
            return None
        row = self._cur.fetchone()
        if row is None:
            return None
        return CompatRow(self._cols, [_coerce_compat_value(v) for v in row])

    def fetchall(self) -> List[CompatRow]:
        if self._cur is None:
            return []
        return [CompatRow(self._cols, [_coerce_compat_value(v) for v in r]) for r in self._cur.fetchall()]

    def close(self) -> None:
        if self._cur is not None:
            self._cur.close()


class PostgresCompatConnection:
    """
    Wraps a psycopg/psycopg2 connection with the sqlite3.Connection interface
    (`execute`, `executemany`, `commit`, `rollback`, `close`, context manager)
    and automatic SQLite→PostgreSQL SQL translation.
    """

    def __init__(self, raw_conn: Any):
        self._conn = raw_conn
        self.row_factory: Any = None

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> PostgresCompatCursor:
        translated, skip = translate_sqlite_to_postgres(sql)
        if skip:
            return PostgresCompatCursor(None, rowcount_override=0)
        upper_cmd = translated.lstrip().split(None, 1)[0].upper() if translated.strip() else ""
        in_tx = getattr(getattr(self._conn, "info", None), "transaction_status", 0) == 2
        use_sp = in_tx and upper_cmd not in ("BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE")
        sp_cur = None
        if use_sp:
            sp_cur = self._conn.cursor()
            sp_cur.execute("SAVEPOINT _tgam_compat_sp")
        cur = self._conn.cursor()
        try:
            if params is not None:
                cur.execute(translated, tuple(params))
            else:
                cur.execute(translated)
        except Exception:
            if use_sp and sp_cur is not None:
                try:
                    sp_cur.execute("ROLLBACK TO SAVEPOINT _tgam_compat_sp")
                    sp_cur.execute("RELEASE SAVEPOINT _tgam_compat_sp")
                except Exception:
                    pass
                finally:
                    sp_cur.close()
            raise
        if use_sp and sp_cur is not None:
            try:
                sp_cur.execute("RELEASE SAVEPOINT _tgam_compat_sp")
            finally:
                sp_cur.close()
        return PostgresCompatCursor(cur)

    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> PostgresCompatCursor:
        translated, skip = translate_sqlite_to_postgres(sql)
        if skip:
            return PostgresCompatCursor(None, rowcount_override=0)
        cur = self._conn.cursor()
        cur.executemany(translated, list(seq_of_params))
        return PostgresCompatCursor(cur)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "PostgresCompatConnection":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()
        return False


_PGVECTOR_DIM = max(1, int(os.getenv("TGAM_EMBEDDING_DIM", "64") or "64"))

POSTGRES_PGVECTOR_DDL = f"""
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS threat_memory_entries (
    memory_id UUID PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    source_incident_id TEXT NOT NULL,
    detection_types_json JSONB NOT NULL,
    mitre_techniques_json JSONB NOT NULL,
    summary TEXT NOT NULL,
    verified_claims_json JSONB NOT NULL,
    trust_score DOUBLE PRECISION NOT NULL CHECK (trust_score >= 0.0 AND trust_score <= 1.0),
    verification_status TEXT NOT NULL,
    embedding vector({_PGVECTOR_DIM}) NOT NULL,
    provenance_json JSONB NOT NULL,
    invalidation_reason TEXT,
    advisory_only BOOLEAN NOT NULL DEFAULT TRUE,
    authorizes_response BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tmem_fp_status_pg
    ON threat_memory_entries (fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_tmem_embedding_pg
    ON threat_memory_entries USING ivfflat (embedding vector_cosine_ops) WITH (lists = 16);

CREATE TABLE IF NOT EXISTS threat_intel_iocs (
    ioc_id TEXT PRIMARY KEY,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    description TEXT,
    stix_id TEXT,
    expires_at TIMESTAMPTZ,
    ingested_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ti_type_val_pg
    ON threat_intel_iocs (ioc_type, ioc_value);

CREATE TABLE IF NOT EXISTS incident_threat_intel (
    incident_id TEXT NOT NULL,
    detection_event_id TEXT NOT NULL,
    ioc_id TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    description TEXT,
    stix_id TEXT,
    expires_at TIMESTAMPTZ,
    advisory_only INTEGER NOT NULL DEFAULT 1,
    overrides_governance INTEGER NOT NULL DEFAULT 0,
    matched_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (incident_id, detection_event_id, ioc_id)
);
"""


POSTGRES_MIGRATIONS: List[Tuple[str, str]] = [
    ("001_threat_memory_and_intel", POSTGRES_PGVECTOR_DDL),
    (
        "002_post_verification_assessments",
        """
        CREATE TABLE IF NOT EXISTS post_verification_assessments (
            pv_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            preliminary_assessment_id TEXT NOT NULL,
            analysis_id TEXT NOT NULL,
            preliminary_trust_score DOUBLE PRECISION,
            preliminary_risk_score DOUBLE PRECISION,
            factor_v_verified_ratio DOUBLE PRECISION,
            full_model_trust_score DOUBLE PRECISION,
            observed_factors_json JSONB NOT NULL,
            calibrated BOOLEAN NOT NULL DEFAULT FALSE,
            governance_authoritative BOOLEAN NOT NULL DEFAULT FALSE,
            authoritative_source TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pva_incident_pg
            ON post_verification_assessments (incident_id, created_at DESC);
        """,
    ),
    (
        "003_core_operational_tables",
        """
        CREATE TABLE IF NOT EXISTS events (
            detection_event_id TEXT PRIMARY KEY,
            data JSONB NOT NULL,
            payload_hash TEXT,
            quarantine_status TEXT,
            agent_id TEXT,
            channel TEXT,
            channel_epoch INTEGER,
            transition_id TEXT,
            recovery_request_id TEXT,
            ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            first_seen TIMESTAMPTZ,
            last_seen TIMESTAMPTZ,
            max_severity TEXT,
            status TEXT NOT NULL DEFAULT 'OPEN',
            latest_assessment_id TEXT,
            latest_analysis_id TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS incident_evidence (
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
            detection_event_id TEXT NOT NULL REFERENCES events(detection_event_id) ON DELETE CASCADE,
            PRIMARY KEY (incident_id, detection_event_id)
        );
        CREATE TABLE IF NOT EXISTS incident_entities (
            incident_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_value TEXT NOT NULL,
            PRIMARY KEY (incident_id, entity_type, entity_value)
        );
        CREATE TABLE IF NOT EXISTS assessments (
            assessment_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
            trust_score DOUBLE PRECISION,
            risk_score DOUBLE PRECISION,
            status TEXT NOT NULL,
            formula_version TEXT,
            config_version TEXT,
            input_snapshot JSONB,
            trust_explanation JSONB,
            risk_explanation JSONB,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS analyses (
            analysis_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
            assessment_id TEXT NOT NULL REFERENCES assessments(assessment_id),
            assessment_snapshot JSONB,
            status TEXT NOT NULL,
            model_provenance TEXT,
            prompt_versions JSONB,
            analysis_output JSONB,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS governance_decisions (
            decision_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
            assessment_id TEXT NOT NULL,
            analysis_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT,
            input_snapshot JSONB NOT NULL,
            policy_version TEXT,
            config_version TEXT,
            evidence_revision TEXT,
            expires_at TIMESTAMPTZ,
            policy_fingerprint TEXT,
            authorized_actions_digest TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS endpoints (
            agent_id TEXT PRIMARY KEY,
            hostname TEXT,
            os TEXT,
            status TEXT,
            last_heartbeat TIMESTAMPTZ,
            agent_version TEXT,
            capabilities JSONB
        );
        CREATE TABLE IF NOT EXISTS endpoint_commands (
            command_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL REFERENCES endpoints(agent_id),
            command_type TEXT NOT NULL,
            parameters JSONB,
            status TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        """,
    ),
    (
        "004_worker_state_epoch_audit_ml_tables",
        """
        CREATE TABLE IF NOT EXISTS event_conflicts (
            conflict_id TEXT PRIMARY KEY,
            event_id TEXT NOT NULL,
            payload_a TEXT NOT NULL,
            payload_a_hash TEXT NOT NULL,
            payload_b TEXT NOT NULL,
            payload_b_hash TEXT NOT NULL,
            detected_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transition_conflicts (
            conflict_id TEXT PRIMARY KEY,
            transition_id TEXT NOT NULL,
            payload_a TEXT NOT NULL,
            payload_a_hash TEXT NOT NULL,
            payload_b TEXT NOT NULL,
            payload_b_hash TEXT NOT NULL,
            detected_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_channel_epochs (
            agent_id TEXT NOT NULL,
            channel TEXT NOT NULL,
            current_epoch INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            last_transition_id TEXT,
            updated_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (agent_id, channel)
        );
        CREATE TABLE IF NOT EXISTS fusion_event_state (
            detection_event_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            updated_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS threat_context_state (
            detection_event_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            updated_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS threat_context (
            context_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            technique_id TEXT NOT NULL,
            technique_name TEXT,
            tactic TEXT,
            mapping_method TEXT,
            mitre_version TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS assessment_state (
            incident_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            updated_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS analysis_state (
            incident_id TEXT PRIMARY KEY,
            assessment_id TEXT,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            updated_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS governance_state (
            incident_id TEXT PRIMARY KEY,
            assessment_id TEXT,
            analysis_id TEXT,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            updated_at TIMESTAMPTZ NOT NULL
        );
        CREATE TABLE IF NOT EXISTS action_leases (
            agent_id TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            action_type TEXT NOT NULL,
            target_key TEXT NOT NULL DEFAULT '',
            command_id TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (agent_id, incident_id, action_type)
        );
        CREATE TABLE IF NOT EXISTS rollback_authorizations (
            rollback_id TEXT PRIMARY KEY,
            parent_command_id TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS endpoint_command_audit (
            audit_id TEXT PRIMARY KEY,
            command_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            details JSONB,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS ml_shadow_scores (
            shadow_id TEXT PRIMARY KEY,
            detection_event_id TEXT,
            source_event_id TEXT,
            agent_id TEXT,
            hostname TEXT,
            os TEXT,
            feature_schema_version TEXT,
            model_id TEXT,
            model_version TEXT,
            model_score DOUBLE PRECISION,
            predicted_anomaly INTEGER,
            qualification_state TEXT,
            lifecycle_state TEXT,
            status TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS detector_feedback (
            feedback_id TEXT PRIMARY KEY,
            incident_id TEXT,
            detection_event_id TEXT,
            detector_id TEXT,
            outcome TEXT NOT NULL,
            principal TEXT,
            justification TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        """,
    ),
    (
        "005_governance_audit_triggers",
        """
        CREATE OR REPLACE FUNCTION prevent_governance_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'governance_decisions is append-only';
        END;
        $$ LANGUAGE plpgsql;

        DROP TRIGGER IF EXISTS trg_governance_no_update ON governance_decisions;
        CREATE TRIGGER trg_governance_no_update
            BEFORE UPDATE ON governance_decisions
            FOR EACH ROW EXECUTE FUNCTION prevent_governance_mutation();

        DROP TRIGGER IF EXISTS trg_governance_no_delete ON governance_decisions;
        CREATE TRIGGER trg_governance_no_delete
            BEFORE DELETE ON governance_decisions
            FOR EACH ROW EXECUTE FUNCTION prevent_governance_mutation();
        """,
    ),
    (
        "006_remaining_operational_tables",
        """
        CREATE TABLE IF NOT EXISTS incident_anchors (
            agent_id TEXT NOT NULL,
            source_event_id TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (agent_id, source_event_id)
        );
        CREATE INDEX IF NOT EXISTS idx_incident_anchors_lookup_pg
            ON incident_anchors (agent_id, source_event_id);

        CREATE TABLE IF NOT EXISTS threat_context_evidence (
            context_id TEXT NOT NULL,
            detection_event_id TEXT NOT NULL,
            mapping_rule_id TEXT NOT NULL,
            PRIMARY KEY (context_id, detection_event_id)
        );

        CREATE TABLE IF NOT EXISTS channel_transitions (
            transition_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            source_channel TEXT NOT NULL,
            target_channel TEXT NOT NULL,
            target_epoch INTEGER NOT NULL,
            transition_type TEXT NOT NULL,
            received_at TIMESTAMPTZ NOT NULL,
            payload TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_channel_transitions_lookup_pg
            ON channel_transitions (agent_id, source_channel, target_epoch);

        CREATE TABLE IF NOT EXISTS epoch_allocation_ledger (
            recovery_request_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            channel TEXT NOT NULL,
            recovery_reason TEXT NOT NULL,
            allocated_epoch INTEGER NOT NULL,
            allocated_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_epoch_alloc_agent_ch_pg
            ON epoch_allocation_ledger (agent_id, channel);
        """,
    ),
    (
        "007_incident_evidence_classification",
        """
        ALTER TABLE incident_evidence
            ADD COLUMN IF NOT EXISTS classification TEXT DEFAULT 'PRIMARY_DETECTION';
        """,
    ),
    (
        "008_incidents_updated_at",
        """
        ALTER TABLE incidents
            ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();
        """,
    ),
    (
        "009_ml_shadow_scores",
        """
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
            model_score DOUBLE PRECISION,
            predicted_anomaly INTEGER NOT NULL DEFAULT 0,
            threshold_id TEXT NOT NULL,
            threshold_value DOUBLE PRECISION,
            qualification_state TEXT NOT NULL,
            lifecycle_state TEXT NOT NULL,
            scoring_latency_ms DOUBLE PRECISION,
            missing_feature_count INTEGER NOT NULL DEFAULT 0,
            missing_features_json TEXT NOT NULL DEFAULT '[]',
            feature_contributions_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'SCORED',
            error_detail TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_ml_shadow_det_pg
            ON ml_shadow_scores (detection_event_id, created_at);
        """,
    ),
    (
        "010_governance_state_columns",
        """
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS decision_id TEXT;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS approved_by TEXT;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
        """,
    ),
    (
        "011_governance_state_approval_status",
        """
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS approval_status TEXT DEFAULT 'NOT_REQUIRED';
        """,
    ),
    (
        "012_governance_state_full_columns",
        """
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS evidence_revision TEXT;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS policy_version TEXT;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS config_version TEXT;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS policy_fingerprint TEXT;
        ALTER TABLE governance_state ADD COLUMN IF NOT EXISTS authorized_actions_digest TEXT;
        """,
    ),
    (
        "013_threat_memory_pg_compat",
        """
        ALTER TABLE threat_memory_entries ADD COLUMN IF NOT EXISTS embedding_json TEXT;
        ALTER TABLE threat_memory_entries ALTER COLUMN embedding DROP NOT NULL;
        ALTER TABLE threat_memory_entries ALTER COLUMN advisory_only DROP DEFAULT;
        ALTER TABLE threat_memory_entries ALTER COLUMN advisory_only TYPE INTEGER USING CASE WHEN advisory_only THEN 1 ELSE 0 END;
        ALTER TABLE threat_memory_entries ALTER COLUMN advisory_only SET DEFAULT 1;
        ALTER TABLE threat_memory_entries ALTER COLUMN authorizes_response DROP DEFAULT;
        ALTER TABLE threat_memory_entries ALTER COLUMN authorizes_response TYPE INTEGER USING CASE WHEN authorizes_response THEN 1 ELSE 0 END;
        ALTER TABLE threat_memory_entries ALTER COLUMN authorizes_response SET DEFAULT 0;
        """,
    ),
]


def get_storage_backend_info() -> Dict[str, Any]:
    """Reports active storage backend configuration without exposing credentials."""
    dsn = (os.getenv("TGAM_DATABASE_URL") or "").strip()
    is_postgres = dsn.lower().startswith(("postgresql://", "postgres://"))
    use_pg_primary = os.getenv("TGAM_USE_POSTGRES_PRIMARY", "false").strip().lower() in ("1", "true", "yes")
    has_psycopg = False
    driver_name: Optional[str] = None
    if is_postgres:
        for mod in ("psycopg", "psycopg2"):
            try:
                __import__(mod)
                has_psycopg = True
                driver_name = mod
                break
            except ImportError:
                continue
    active = "postgresql" if (use_pg_primary and is_postgres and has_psycopg) else "sqlite"
    return {
        "configured_backend": "postgresql" if is_postgres else "sqlite",
        "active_runtime_backend": active,
        "driver": driver_name,
        "migration_count": len(POSTGRES_MIGRATIONS),
        "pgvector_ddl_available": True,
        "psycopg_installed": has_psycopg,
        "postgres_dsn_configured": is_postgres,
        "use_postgres_primary": use_pg_primary,
        "note": (
            "PostgreSQL/pgvector migrations (001-005), dialect translator, and CompatConnection "
            "are implemented; SQLite WAL stays default unless TGAM_USE_POSTGRES_PRIMARY=true."
        ),
    }


def is_postgres_runtime_ready() -> bool:
    info = get_storage_backend_info()
    return bool(info["postgres_dsn_configured"] and info["psycopg_installed"])


class PostgresStorageAdapter:
    """
    W26-D / W30 PostgreSQL + pgvector adapter returning `PostgresCompatConnection`
    for transparent SQLite-compatible execution across backend workers.
    """

    def __init__(self, dsn: str | None = None):
        self.dsn = (dsn or os.getenv("TGAM_DATABASE_URL") or "").strip()

    def connect(self) -> PostgresCompatConnection:
        if not self.dsn:
            raise RuntimeError("TGAM_DATABASE_URL is not configured for PostgreSQL")
        try:
            import psycopg  # type: ignore
            return PostgresCompatConnection(psycopg.connect(self.dsn))
        except ImportError:
            import psycopg2  # type: ignore
            return PostgresCompatConnection(psycopg2.connect(self.dsn))

    def ensure_schema(self) -> List[str]:
        return PostgresMigrationRunner(self).run_pending()

    def vector_search_threat_memory(self, query_embedding: List[float], top_k: int = 5) -> List[Dict[str, Any]]:
        vec_literal = "[" + ",".join(f"{float(x):.6f}" for x in query_embedding) + "]"
        safe_k = max(1, min(int(top_k), 50))
        sql = (
            "SELECT memory_id, source_incident_id, summary, trust_score, verification_status, "
            "1.0 - (embedding <=> %s::vector) AS cosine_similarity "
            "FROM threat_memory_entries WHERE status = 'ACTIVE' "
            "ORDER BY embedding <=> %s::vector ASC LIMIT %s"
        )
        conn = self.connect()
        try:
            cur = conn._conn.cursor()
            cur.execute(sql, (vec_literal, vec_literal, safe_k))
            rows = cur.fetchall()
            return [
                {
                    "memory_id": str(r[0]),
                    "source_incident_id": str(r[1]),
                    "summary": str(r[2]),
                    "trust_score": float(r[3]),
                    "verification_status": str(r[4]),
                    "similarity": round(float(r[5]), 4),
                    "advisory_only": True,
                    "authorizes_response": False,
                }
                for r in rows
            ]
        finally:
            conn.close()


class PostgresMigrationRunner:
    """Versioned, idempotent PostgreSQL + pgvector migration runner (W27-A / W30)."""

    def __init__(self, adapter: PostgresStorageAdapter):
        self.adapter = adapter

    def run_pending(self) -> List[str]:
        applied: List[str] = []
        conn = self.adapter.connect()
        try:
            cur = conn._conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    migration_id TEXT PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            cur.execute("SELECT migration_id FROM schema_migrations")
            existing = {row[0] for row in cur.fetchall()}
            for mid, ddl in POSTGRES_MIGRATIONS:
                if mid in existing:
                    continue
                cur.execute(ddl)
                cur.execute("INSERT INTO schema_migrations (migration_id) VALUES (%s)", (mid,))
                applied.append(mid)
            conn.commit()
            return applied
        finally:
            conn.close()
