from app.db_compat import (
    CompatRow,
    POSTGRES_MIGRATIONS,
    PostgresCompatConnection,
    get_storage_backend_info,
    translate_sqlite_to_postgres,
)


def test_w30_translate_sqlite_idioms_to_postgres():
    sql, skip = translate_sqlite_to_postgres("PRAGMA journal_mode = WAL")
    assert skip is True and sql == ""

    sql, skip = translate_sqlite_to_postgres("BEGIN IMMEDIATE")
    assert skip is False and sql == "BEGIN"

    sql, skip = translate_sqlite_to_postgres(
        "INSERT OR IGNORE INTO events (id, data) VALUES (?, ?)"
    )
    assert skip is False
    assert sql.startswith("INSERT INTO events")
    assert "ON CONFLICT DO NOTHING" in sql
    assert "%s, %s" in sql

    sql, skip = translate_sqlite_to_postgres(
        "SELECT detection_event_id FROM events WHERE datetime(updated_at) < datetime('now', '-3600 seconds') "
        "AND json_extract(data, '$.severity') = ?"
    )
    assert skip is False
    assert "::timestamptz" in sql
    assert "INTERVAL '-3600 seconds'" in sql
    assert "::jsonb #>> '{severity}'" in sql
    assert sql.endswith("= %s")

    sql, skip = translate_sqlite_to_postgres(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?"
    )
    assert "information_schema.tables" in sql
    assert "%s" in sql


def test_w30_compat_row_and_migrations_complete():
    row = CompatRow(["a", "b"], [10, "ok"])
    assert row["a"] == 10
    assert row[1] == "ok"

    mids = [m[0] for m in POSTGRES_MIGRATIONS]
    assert mids == [
        "001_threat_memory_and_intel",
        "002_post_verification_assessments",
        "003_core_operational_tables",
        "004_worker_state_epoch_audit_ml_tables",
        "005_governance_audit_triggers",
        "006_remaining_operational_tables",
        "007_incident_evidence_classification",
        "008_incidents_updated_at",
        "009_ml_shadow_scores",
        "010_governance_state_columns",
        "011_governance_state_approval_status",
        "012_governance_state_full_columns",
        "013_threat_memory_pg_compat",
    ]
    info = get_storage_backend_info()
    assert info["migration_count"] == len(POSTGRES_MIGRATIONS)
    assert info["pgvector_ddl_available"] is True


def test_w30_compat_connection_skips_pragma_and_translates():
    executed = []

    class _FakeCursor:
        description = [("id",)]
        rowcount = 1
        def fetchone(self):
            return ("ev-1",)
        def fetchall(self):
            return [("ev-1",)]
        def close(self):
            pass

    class _FakeConn:
        def cursor(self):
            class _C:
                def execute(self, sql, params=None):
                    executed.append((sql, params))
                    self.description = [("id",)]
                    self.rowcount = 1
                def fetchone(self):
                    return ("ev-1",)
                def fetchall(self):
                    return [("ev-1",)]
                def close(self):
                    pass
            return _C()
        def commit(self):
            pass
        def rollback(self):
            pass
        def close(self):
            pass

    cc = PostgresCompatConnection(_FakeConn())
    assert cc.execute("PRAGMA foreign_keys = ON").rowcount == 0
    assert cc.execute("INSERT OR IGNORE INTO events (id) VALUES (?)", ("ev-1",)).fetchone()["id"] == "ev-1"
    assert len(executed) == 1
    assert "ON CONFLICT DO NOTHING" in executed[0][0]
    assert executed[0][1] == ("ev-1",)
