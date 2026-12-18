import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
import numpy as np
import xgboost as xgb

import app.database as database
import app.main as app_main
from app.ml_shadow import _ensure_repo_ml_on_path

_ensure_repo_ml_on_path()
from ml.native_ml.features import DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION, WINDOWS_NATIVE_MODEL_INPUT_COLUMNS, WINDOWS_NATIVE_SCHEMA_VERSION
from ml.native_ml.registry import NativeModelRegistry


class TestW6DLifecycleAPI(unittest.TestCase):
    def setUp(self):
        self.fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()
        self.reg_dir = Path(tempfile.mkdtemp(prefix="w6d_api_reg_"))

        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SOC_API_TOKEN", "SOC_ADMIN_API_TOKEN", "SOC_ML_REGISTRY_DIR", "EXECUTION_MODE", "ENVIRONMENT")
        }
        os.environ["SOC_API_TOKEN"] = "w6d-operator-token"
        os.environ["SOC_ADMIN_API_TOKEN"] = "w6d-admin-token"
        os.environ["SOC_ML_REGISTRY_DIR"] = str(self.reg_dir)
        os.environ["EXECUTION_MODE"] = "TEST"
        os.environ["ENVIRONMENT"] = "development"
        self.op_headers = {"Authorization": "Bearer w6d-operator-token"}
        self.admin_headers = {"Authorization": "Bearer w6d-admin-token"}
        self.client = TestClient(app_main.app)

        # Seed isolated synthetic model bundle inside reg_dir
        bdir = self.reg_dir / "cand_1"
        bdir.mkdir(parents=True, exist_ok=True)
        rng = np.random.default_rng(7)
        X = rng.normal(size=(10, len(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS)))
        y = np.array([0] * 5 + [1] * 5)
        booster = xgb.train({"max_depth": 2, "objective": "binary:logistic", "seed": 7}, xgb.DMatrix(X, label=y), num_boost_round=1)
        mpath = bdir / "model.ubj"
        booster.save_model(str(mpath))
        ahash = hashlib.sha256(mpath.read_bytes()).hexdigest()
        man = {
            "os": "windows",
            "detection_domain": "windows_native",
            "model_id": "win_api_cand",
            "model_type": "xgboost",
            "model_version": "1.0.0",
            "feature_schema": WINDOWS_NATIVE_SCHEMA_VERSION,
            "feature_columns": list(WINDOWS_NATIVE_MODEL_INPUT_COLUMNS),
            "feature_extractor_revision": DEFAULT_WINDOWS_NATIVE_EXTRACTOR_REVISION,
            "dependency_versions": {"xgboost": xgb.__version__},
            "random_seed": 7,
            "evaluation_report": {"val_fpr": 0.01, "test_fpr": 0.01},
            "threshold_policy": {"threshold_id": "t1", "threshold_value": 0.5, "comparison": ">="},
            "calibration": {"method": "none", "calibration_status": "CALIBRATED"},
            "validation_status": "QUALIFIED",
            "artifact_hash": ahash,
            "model_file": "model.ubj",
            "lifecycle_state": "EXPERIMENTAL",
            "permitted_execution_mode": "disabled",
        }
        man_path = bdir / "manifest.json"
        man_path.write_text(json.dumps(man), encoding="utf-8")
        NativeModelRegistry(self.reg_dir).register_model(man_path)

    def tearDown(self):
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        os.close(self.fd)
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def test_lifecycle_endpoints_authorization_and_fail_closed(self):
        # 1. Read-only inspection allowed for operator
        r_list = self.client.get("/api/v1/ml/registry/models", headers=self.op_headers)
        self.assertEqual(r_list.status_code, 200)
        self.assertIn("win_api_cand@1.0.0", r_list.json()["models"])

        r_comp = self.client.post(
            "/api/v1/ml/registry/compare",
            headers=self.op_headers,
            json={"candidate_key": "win_api_cand@1.0.0"},
        )
        self.assertEqual(r_comp.status_code, 200)
        self.assertEqual(r_comp.json()["comparison_status"], "NO_ELIGIBLE_INCUMBENT")

        # 2. Operator token CANNOT promote or rollback (403)
        r_op_prom = self.client.post(
            "/api/v1/ml/registry/promote",
            headers=self.op_headers,
            json={
                "model_id": "win_api_cand",
                "model_version": "1.0.0",
                "target_state": "SHADOW",
                "reason": "unauthorized",
                "evidence_ref": "ev-1",
            },
        )
        self.assertEqual(r_op_prom.status_code, 403)

        # 3. Admin token promotes EXPERIMENTAL -> SHADOW
        r_adm_prom = self.client.post(
            "/api/v1/ml/registry/promote",
            headers=self.admin_headers,
            json={
                "model_id": "win_api_cand",
                "model_version": "1.0.0",
                "target_state": "SHADOW",
                "reason": "shadow eval",
                "evidence_ref": "ev-1",
                "operation_id": "op-api-1",
            },
        )
        self.assertEqual(r_adm_prom.status_code, 200, msg=r_adm_prom.text)
        self.assertEqual(r_adm_prom.json()["lifecycle_state"], "SHADOW")

        # 4. Unconfigured registry dir returns 503
        os.environ.pop("SOC_ML_REGISTRY_DIR", None)
        r_503 = self.client.get("/api/v1/ml/registry/models", headers=self.op_headers)
        self.assertEqual(r_503.status_code, 503)


if __name__ == "__main__":
    unittest.main()
