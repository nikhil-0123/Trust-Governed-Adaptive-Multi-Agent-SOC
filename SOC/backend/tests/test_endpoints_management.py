import pytest
import sqlite3
import os
import tempfile
import json
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient
from app.main import app, get_db, API_TOKEN
import app.database as database

@pytest.fixture(autouse=True)
def setup_test_db(monkeypatch):
    fd, temp_db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    monkeypatch.setattr(database, "DB_PATH", temp_db)
    database.init_db()

    def override_get_db():
        conn = sqlite3.connect(temp_db)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    app.dependency_overrides[get_db] = override_get_db
    yield temp_db
    app.dependency_overrides.clear()
    if os.path.exists(temp_db):
        try:
            os.remove(temp_db)
        except Exception:
            pass

client = TestClient(app)

class DynamicAuthHeaders(dict):
    def __getitem__(self, key):
        if key == "Authorization":
            return f"Bearer {os.getenv('SOC_API_TOKEN', API_TOKEN)}"
        return super().__getitem__(key)
    def get(self, key, default=None):
        if key == "Authorization":
            return f"Bearer {os.getenv('SOC_API_TOKEN', API_TOKEN)}"
        return super().get(key, default)
    def copy(self):
        return {"Authorization": f"Bearer {os.getenv('SOC_API_TOKEN', API_TOKEN)}"}
    def __iter__(self):
        return iter(["Authorization"])
    def items(self):
        return [("Authorization", f"Bearer {os.getenv('SOC_API_TOKEN', API_TOKEN)}")]

headers = DynamicAuthHeaders()

def test_endpoint_heartbeat_and_listing():
    # Send initial heartbeat
    payload = {
        "agent_id": "win-agent-01",
        "hostname": "win-emp-pc",
        "os": "windows",
        "ip_address": "192.168.1.101",
        "agent_version": "1.0.0",
        "capabilities": ["EventLog_4625", "EventLog_4688"]
    }
    res = client.post("/api/v1/endpoints/heartbeat", json=payload, headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["acknowledged"] is True
    assert data["commands"] == []

    # Query list
    res_list = client.get("/api/v1/endpoints", headers=headers)
    assert res_list.status_code == 200
    eps = res_list.json()
    assert len(eps) == 1
    assert eps[0]["agent_id"] == "win-agent-01"
    assert eps[0]["status"] == "ONLINE"
    assert "EventLog_4625" in eps[0]["capabilities"]

def test_endpoint_command_lifecycle():
    # 1. Register agent
    client.post("/api/v1/endpoints/heartbeat", json={
        "agent_id": "ubuntu-agent-01",
        "hostname": "ubuntu-emp-pc",
        "os": "linux",
        "capabilities": ["AuthLog_SSH"]
    }, headers=headers)

    # 2. Dispatch command (PING)
    cmd_res = client.post("/api/v1/endpoints/ubuntu-agent-01/commands", json={
        "command_type": "PING",
        "parameters": {"test_id": 42}
    }, headers=headers)
    assert cmd_res.status_code == 201
    cmd = cmd_res.json()
    cmd_id = cmd["command_id"]
    assert cmd["status"] == "PENDING"
    assert cmd["command_type"] == "PING"

    # 3. Agent heartbeats again -> should pick up the command
    hb_res = client.post("/api/v1/endpoints/heartbeat", json={
        "agent_id": "ubuntu-agent-01",
        "hostname": "ubuntu-emp-pc",
        "os": "linux"
    }, headers=headers)
    hb_data = hb_res.json()
    assert len(hb_data["commands"]) == 1
    assert hb_data["commands"][0]["command_id"] == cmd_id

    # 4. Agent reports command execution result
    result_res = client.post(f"/api/v1/endpoints/ubuntu-agent-01/commands/{cmd_id}/result", json={
        "status": "EXECUTED",
        "result": {"pong": True, "latency_ms": 5}
    }, headers=headers)
    assert result_res.status_code == 200

    # 5. Verify command history
    hist_res = client.get("/api/v1/endpoints/ubuntu-agent-01/commands", headers=headers)
    assert hist_res.status_code == 200
    history = hist_res.json()
    assert len(history) == 1
    assert history[0]["command_id"] == cmd_id
    assert history[0]["status"] == "EXECUTED"
    assert history[0]["result"]["pong"] is True

def test_endpoint_timeout_status():
    conn = sqlite3.connect(database.DB_PATH)
    # Insert endpoint with old timestamp (> 60s ago)
    old_time = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    conn.execute("""
        INSERT INTO endpoints (agent_id, hostname, os, status, last_heartbeat)
        VALUES ('stale-agent', 'stale-pc', 'windows', 'ONLINE', ?)
    """, (old_time,))
    conn.commit()
    conn.close()

    res = client.get("/api/v1/endpoints", headers=headers)
    assert res.status_code == 200
    eps = [e for e in res.json() if e["agent_id"] == "stale-agent"]
    assert len(eps) == 1
    assert eps[0]["status"] == "OFFLINE"

def test_legacy_simulation_receipt_is_persisted_truthfully(setup_test_db):
    from app.main import submit_command_result
    from app.models import EndpointCommandResult
    with sqlite3.connect(setup_test_db) as conn:
        conn.execute("INSERT INTO endpoint_commands (command_id,agent_id,command_type,status,created_at,updated_at) VALUES ('cmd','pc2','PING','SENT','now','now')")
        response = submit_command_result("pc2", "cmd",
            EndpointCommandResult(status="EXECUTED", result={"simulated": True}), db=conn)
        assert response["status"] == "SIMULATED"
        assert conn.execute("SELECT status FROM endpoint_commands WHERE command_id='cmd'").fetchone()[0] == "SIMULATED"


def test_disruptive_manual_command_dispatch_is_rejected():
    client.post("/api/v1/endpoints/heartbeat", json={
        "agent_id": "ubuntu-manual-gate",
        "hostname": "ubuntu-emp-pc",
        "os": "linux",
        "capabilities": ["AuthLog_SSH"]
    }, headers=headers)

    for cmd_type in ("BLOCK_SOURCE", "KILL_PROCESS", "ISOLATE_HOST", "DISABLE_ACCOUNT"):
        res = client.post(
            "/api/v1/endpoints/ubuntu-manual-gate/commands",
            json={"command_type": cmd_type, "parameters": {"ip": "198.51.100.10"}},
            headers=headers,
        )
        assert res.status_code == 403


def test_endpoint_delete_and_concurrency_safety():
    # Register endpoint & queue a diagnostic command
    hb = client.post("/api/v1/endpoints/heartbeat", json={
        "agent_id": "win-del-01",
        "hostname": "win-del-pc",
        "os": "windows",
    }, headers=headers)
    assert hb.status_code == 200

    cmd_res = client.post("/api/v1/endpoints/win-del-01/commands", json={
        "command_type": "PING",
        "parameters": {},
    }, headers=headers)
    assert cmd_res.status_code == 201

    # Deleting missing endpoint returns 404 without mutating other records
    r_missing = client.delete("/api/v1/endpoints/nonexistent-agent", headers=headers)
    assert r_missing.status_code == 404

    # Deleting registered endpoint succeeds and second delete returns 404
    r_del = client.delete("/api/v1/endpoints/win-del-01", headers=headers)
    assert r_del.status_code == 200
    assert r_del.json() == {"acknowledged": True, "agent_id": "win-del-01", "deleted": True}

    r_del_again = client.delete("/api/v1/endpoints/win-del-01", headers=headers)
    assert r_del_again.status_code == 404

    # Dispatching command to deleted endpoint fails cleanly with 404 (no FK IntegrityError 500)
    r_cmd_after = client.post("/api/v1/endpoints/win-del-01/commands", json={"command_type": "PING"}, headers=headers)
    assert r_cmd_after.status_code == 404

    # Concurrent heartbeat + delete + dispatch under BEGIN IMMEDIATE produces zero unhandled 500s
    import threading
    from app.main import delete_endpoint, dispatch_command, receive_heartbeat
    from app.models import EndpointCommandCreate, EndpointHeartbeat

    unexpected_errors = []
    hb_payload = EndpointHeartbeat(agent_id="win-race-01", hostname="race-pc", os="windows")
    cmd_payload = EndpointCommandCreate(command_type="PING", parameters={})

    def run_hb():
        for _ in range(10):
            try:
                conn = sqlite3.connect(database.DB_PATH, check_same_thread=False)
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA busy_timeout = 5000")
                conn.row_factory = sqlite3.Row
                try:
                    receive_heartbeat(hb_payload, auth_ctx=(None, API_TOKEN), db=conn)
                finally:
                    conn.close()
            except Exception as exc:
                unexpected_errors.append(f"hb: {type(exc).__name__}: {exc}")

    def run_del_and_cmd():
        from fastapi import HTTPException
        for _ in range(10):
            for fn_name in ("cmd", "del"):
                conn = sqlite3.connect(database.DB_PATH, check_same_thread=False)
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA busy_timeout = 5000")
                conn.row_factory = sqlite3.Row
                try:
                    if fn_name == "cmd":
                        dispatch_command("win-race-01", cmd_payload, token=API_TOKEN, db=conn)
                    else:
                        delete_endpoint("win-race-01", token=API_TOKEN, db=conn)
                except HTTPException as he:
                    if he.status_code != 404:
                        unexpected_errors.append(f"{fn_name}: HTTP {he.status_code}")
                except Exception as exc:
                    unexpected_errors.append(f"{fn_name}: {type(exc).__name__}: {exc}")
                finally:
                    conn.close()

    t1 = threading.Thread(target=run_hb)
    t2 = threading.Thread(target=run_del_and_cmd)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert unexpected_errors == []
