import os
os.environ["DISABLE_STARTUP_WORKERS"] = "1"

import json
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import database as app_database
from app import main as app_main


class TestGovernancePolicyAPI(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = app_database.DB_PATH
        self._db_fd, self._temp_db = tempfile.mkstemp(suffix=".db")
        os.close(self._db_fd)
        app_database.DB_PATH = self._temp_db
        app_database.init_db()

        def override_get_db():
            conn = sqlite3.connect(self._temp_db, check_same_thread=False)
            conn.execute("PRAGMA foreign_keys = ON")
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()

        app_main.app.dependency_overrides[app_main.get_db] = override_get_db
        self.client = TestClient(app_main.app)
        self.headers = {"Authorization": f"Bearer {app_main.API_TOKEN}"}

    def tearDown(self):
        app_main.app.dependency_overrides.clear()
        app_database.DB_PATH = self._orig_db_path
        if os.path.exists(self._temp_db):
            try:
                os.remove(self._temp_db)
            except OSError:
                pass

    def test_requires_authentication(self):
        res_missing = self.client.get("/api/v1/governance/policy")
        self.assertEqual(res_missing.status_code, 401)

        res_malformed = self.client.get(
            "/api/v1/governance/policy",
            headers={"Authorization": "Basic abc123"},
        )
        self.assertEqual(res_malformed.status_code, 401)

        res_bad = self.client.get(
            "/api/v1/governance/policy",
            headers={"Authorization": "Bearer wrong-token"},
        )
        self.assertEqual(res_bad.status_code, 401)

    def test_token_role_authorization_matrix(self):
        env_overrides = {
            "SOC_API_TOKEN": "operator-token-test",
            "SOC_ADMIN_API_TOKEN": "admin-token-test",
            "SOC_AGENT_API_TOKENS": json.dumps({"win-agent-1": "agent-token-test"}),
        }
        with patch.dict(os.environ, env_overrides, clear=False), patch.object(
            app_main, "governance_worker", None
        ):
            # 1. Endpoint-agent token must be rejected with 403
            res_agent = self.client.get(
                "/api/v1/governance/policy",
                headers={"Authorization": "Bearer agent-token-test"},
            )
            self.assertEqual(res_agent.status_code, 403)

            # 2. Operator token must succeed with 200
            res_op = self.client.get(
                "/api/v1/governance/policy",
                headers={"Authorization": "Bearer operator-token-test"},
            )
            self.assertEqual(res_op.status_code, 200)

            # 3. Admin token must succeed with 200
            res_admin = self.client.get(
                "/api/v1/governance/policy",
                headers={"Authorization": "Bearer admin-token-test"},
            )
            self.assertEqual(res_admin.status_code, 200)

            # 4. Unknown token must fail with 401
            res_unknown = self.client.get(
                "/api/v1/governance/policy",
                headers={"Authorization": "Bearer unknown-token-test"},
            )
            self.assertEqual(res_unknown.status_code, 401)

            # 5. Agent token still works for endpoint heartbeat & ingestion checks (no regression)
            res_hb = self.client.post(
                "/api/v1/endpoints/heartbeat",
                json={"agent_id": "win-agent-1", "hostname": "WIN-1", "os": "windows"},
                headers={"Authorization": "Bearer agent-token-test"},
            )
            self.assertEqual(res_hb.status_code, 200)

    def test_reads_allowlisted_policy_from_config_file(self):
        with patch.object(app_main, "governance_worker", None):
            res = self.client.get("/api/v1/governance/policy", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        body = res.json()

        cfg_path = os.path.join(os.path.dirname(app_main.__file__), "governance_config.json")
        with open(cfg_path, "r", encoding="utf-8") as f:
            expected_cfg = json.load(f)

        self.assertEqual(body["source"], "config_file")
        self.assertEqual(body["policy_version"], expected_cfg["policy_version"])
        self.assertEqual(body["config_version"], expected_cfg["config_version"])
        self.assertEqual(body["environment"], expected_cfg["environment"])
        self.assertEqual(body["trust_policy"], expected_cfg["trust_policy"])
        self.assertEqual(body["risk_policy"], expected_cfg["risk_policy"])
        self.assertEqual(body["confidence_threshold"], expected_cfg["confidence_threshold"])
        self.assertEqual(body["severity_policy"], expected_cfg["severity_policy"])
        self.assertEqual(body["verification_policy"], expected_cfg["verification_policy"])
        self.assertEqual(
            body["autonomous_action_allowlist"],
            expected_cfg["autonomous_action_allowlist"],
        )
        self.assertEqual(body["mitre_restrictions"], expected_cfg["mitre_restrictions"])
        self.assertEqual(
            body["approval_timeout_seconds"],
            expected_cfg["approval_timeout_seconds"],
        )
        self.assertEqual(
            body["precedence_order"],
            ["REJECT", "HOLD", "HUMAN_APPROVAL", "AUTO_APPROVE"],
        )
        self.assertNotIn("worker_settings", body)
        self.assertNotIn("config_path", body)

    def test_prefers_effective_worker_config_and_strips_non_allowlisted_fields(self):
        fake_cfg = {
            "policy_version": "v2.1-effective",
            "config_version": "v2.1",
            "environment": "DEMONSTRATION",
            "trust_policy": {
                "global_reject_max_trust_threshold": 0.25,
                "auto_approve_min_trust": 0.65,
            },
            "risk_policy": {
                "global_reject_min_risk_threshold": 0.85,
                "auto_approve_max_risk": 0.35,
            },
            "confidence_threshold": {"auto_approve_min_confidence": 0.9},
            "severity_policy": {"LOW": "AUTO_APPROVE", "CRITICAL": "HUMAN_APPROVAL"},
            "verification_policy": {"VERIFIED": "AUTO_APPROVE", "CONTRADICTED": "REJECT"},
            "autonomous_action_allowlist": ["BLOCK_SOURCE"],
            "mitre_restrictions": {"Execution": ["ISOLATE_HOST"]},
            "approval_timeout_seconds": 3600,
            "worker_settings": {"poll_interval_seconds": 5},
            "secret_token": "should-never-leak",
            "config_path": "C:/secret/path/governance_config.json",
        }
        fake_worker = SimpleNamespace(
            is_valid=True,
            engine=SimpleNamespace(config=fake_cfg),
        )
        with patch.object(app_main, "governance_worker", fake_worker):
            res = self.client.get("/api/v1/governance/policy", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["source"], "effective_worker")
        self.assertEqual(body["policy_version"], "v2.1-effective")
        self.assertEqual(body["trust_policy"]["auto_approve_min_trust"], 0.65)
        self.assertNotIn("secret_token", body)
        self.assertNotIn("config_path", body)
        self.assertNotIn("worker_settings", body)

    def test_fails_closed_with_503_when_config_missing_or_invalid(self):
        with patch.object(app_main, "governance_worker", None), patch(
            "app.main.os.path.exists", return_value=False
        ):
            res_missing = self.client.get("/api/v1/governance/policy", headers=self.headers)
        self.assertEqual(res_missing.status_code, 503)
        self.assertNotIn("governance_config.json", res_missing.json().get("detail", ""))

        bad_worker = SimpleNamespace(
            is_valid=True,
            engine=SimpleNamespace(config={"policy_version": "v1.0"}),
        )
        with patch.object(app_main, "governance_worker", bad_worker):
            res_invalid = self.client.get("/api/v1/governance/policy", headers=self.headers)
        self.assertEqual(res_invalid.status_code, 503)

    def test_post_put_delete_not_allowed(self):
        res_post = self.client.post("/api/v1/governance/policy", json={}, headers=self.headers)
        self.assertEqual(res_post.status_code, 405)


if __name__ == "__main__":
    unittest.main()
