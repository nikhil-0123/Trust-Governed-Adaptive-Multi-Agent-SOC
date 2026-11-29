import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

import app.database as database
from app.main import (
    app,
    get_allowed_cors_origins,
    get_db,
    is_demonstration_mode,
    validate_demonstration_security_config,
)


class TestDemoCorsAndCredentialHardening(unittest.TestCase):
    def setUp(self):
        fd, self.temp_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.orig_db = database.DB_PATH
        database.DB_PATH = self.temp_db
        database.init_db()

        def override_get_db():
            conn = sqlite3.connect(self.temp_db, check_same_thread=False)
            conn.execute("PRAGMA foreign_keys = ON")
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        database.DB_PATH = self.orig_db
        if os.path.exists(self.temp_db):
            try:
                os.remove(self.temp_db)
            except OSError:
                pass

    def test_default_cors_allows_only_local_demo_origins_and_rejects_arbitrary(self):
        origins = get_allowed_cors_origins()
        self.assertEqual(origins, ["http://127.0.0.1:5173", "http://localhost:5173"])

        for allowed in ("http://127.0.0.1:5173", "http://localhost:5173"):
            resp = self.client.options(
                "/api/v1/incidents",
                headers={
                    "Origin": allowed,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "authorization",
                },
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers.get("access-control-allow-origin"), allowed)

        for disallowed in ("https://evil.example", "http://192.168.100.2:5173"):
            resp = self.client.options(
                "/api/v1/incidents",
                headers={
                    "Origin": disallowed,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "authorization",
                },
            )
            self.assertIsNone(resp.headers.get("access-control-allow-origin"))

    def test_cors_extra_origin_only_when_configured_and_strips_wildcard(self):
        with patch.dict(
            os.environ,
            {
                "SOC_CORS_ORIGINS": "*,http://127.0.0.1:5173,http://localhost:5173/",
                "SOC_EXTRA_CORS_ORIGINS": "http://192.168.100.1:5173/",
            },
            clear=False,
        ):
            origins = get_allowed_cors_origins()
        self.assertEqual(
            origins,
            ["http://127.0.0.1:5173", "http://localhost:5173", "http://192.168.100.1:5173"],
        )
        self.assertNotIn("*", origins)

        mini = FastAPI()
        mini.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        @mini.get("/ping")
        def _ping():
            return {"ok": True}

        tc = TestClient(mini)
        ok_resp = tc.options(
            "/ping",
            headers={"Origin": "http://192.168.100.1:5173", "Access-Control-Request-Method": "GET"},
        )
        self.assertEqual(ok_resp.headers.get("access-control-allow-origin"), "http://192.168.100.1:5173")
        bad_resp = tc.options(
            "/ping",
            headers={"Origin": "http://192.168.100.99:5173", "Access-Control-Request-Method": "GET"},
        )
        self.assertIsNone(bad_resp.headers.get("access-control-allow-origin"))

    def test_demonstration_mode_rejects_default_or_unscoped_credentials(self):
        base_env = {
            "EXECUTION_MODE": "DEMONSTRATION",
            "SOC_API_TOKEN": "demo-api-secret-xyz",
            "SOC_ADMIN_API_TOKEN": "demo-admin-secret-xyz",
            "SOC_AGENT_API_TOKENS": json.dumps({"pc2-agent": "pc2-secret-xyz"}),
            "SOC_DB_PATH": self.temp_db,
        }

        with patch.dict(os.environ, {**base_env, "SOC_API_TOKEN": "dev-token-123"}, clear=False):
            self.assertTrue(is_demonstration_mode())
            with self.assertRaises(ValueError):
                validate_demonstration_security_config()
            resp = self.client.get("/api/v1/incidents", headers={"Authorization": "Bearer dev-token-123"})
            self.assertEqual(resp.status_code, 500)

        with patch.dict(os.environ, {**base_env, "SOC_ADMIN_API_TOKEN": "demo-api-secret-xyz"}, clear=False):
            with self.assertRaises(ValueError):
                validate_demonstration_security_config()

        with patch.dict(os.environ, {**base_env, "SOC_AGENT_API_TOKENS": ""}, clear=False):
            with self.assertRaises(ValueError):
                validate_demonstration_security_config()

        with patch.dict(os.environ, {**base_env, "SOC_AGENT_API_TOKENS": json.dumps({"pc2": "demo-api-secret-xyz"})}, clear=False):
            with self.assertRaises(ValueError):
                validate_demonstration_security_config()

        with patch.dict(os.environ, {**base_env, "SOC_DB_PATH": ""}, clear=False):
            with self.assertRaises(ValueError):
                validate_demonstration_security_config()

    def test_demonstration_mode_accepts_scoped_tokens_and_blocks_manual_mitigation(self):
        demo_env = {
            "EXECUTION_MODE": "DEMONSTRATION",
            "SOC_API_TOKEN": "demo-api-secret-xyz",
            "SOC_ADMIN_API_TOKEN": "demo-admin-secret-xyz",
            "SOC_AGENT_API_TOKENS": json.dumps({"pc2-agent": "pc2-secret-xyz"}),
            "SOC_DB_PATH": self.temp_db,
        }
        with patch.dict(os.environ, demo_env, clear=False):
            cfg = validate_demonstration_security_config()
            self.assertEqual(cfg["api_token"], "demo-api-secret-xyz")

            dev_try = self.client.get("/api/v1/incidents", headers={"Authorization": "Bearer dev-token-123"})
            self.assertEqual(dev_try.status_code, 401)

            ok_try = self.client.get("/api/v1/incidents", headers={"Authorization": "Bearer demo-api-secret-xyz"})
            self.assertEqual(ok_try.status_code, 200)

            cmd_resp = self.client.post(
                "/api/v1/endpoints/pc2-agent/commands",
                json={"command_type": "BLOCK_SOURCE", "parameters": {"ip": "198.51.100.1"}},
                headers={"Authorization": "Bearer demo-api-secret-xyz"},
            )
            self.assertEqual(cmd_resp.status_code, 403)
