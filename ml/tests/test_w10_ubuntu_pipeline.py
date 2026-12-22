import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from ml.native_ml.features import UBUNTU_NATIVE_MODEL_INPUT_COLUMNS, UBUNTU_NATIVE_SCHEMA_VERSION
from ml.native_ml.ubuntu_pipeline import (
    UbuntuDatasetUnavailableError,
    export_ubuntu_feature_dataset,
    train_ubuntu_isolation_forest,
)


class TestW10UbuntuTrainingPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_events(self, count: int):
        evs = []
        for i in range(count):
            sec = i % 60
            minute = (i // 60) % 60
            evs.append({
                "agent_id": "ubu-1",
                "hostname": "ubuntu-test-host",
                "event_id": f"e-{i}",
                "timestamp": f"2026-12-21T10:{minute:02d}:{sec:02d}Z",
                "event_type": "linux_auth_event",
                "username": "alice",
                "source_ip": "198.51.100.10",
                "evidence": {
                    "source": "auth.log",
                    "process": "sshd",
                    "auth_status": "failed" if i % 3 == 0 else "accepted",
                    "event_subtype": "ssh_login_failure" if i % 3 == 0 else "ssh_login_success",
                    "port": 40000 + i,
                },
            })
        return evs

    def test_insufficient_dataset_fails_closed(self):
        rows = export_ubuntu_feature_dataset(self._make_events(5))
        with self.assertRaises(UbuntuDatasetUnavailableError):
            train_ubuntu_isolation_forest(rows, self.tmp / "model_fail")

    def test_export_and_train_emits_experimental_shadow_manifest(self):
        jsonl_path = self.tmp / "ubu_dataset.jsonl"
        rows = export_ubuntu_feature_dataset(self._make_events(40), output_jsonl_path=jsonl_path)
        self.assertEqual(len(rows), 40)
        self.assertTrue(jsonl_path.is_file())

        result = train_ubuntu_isolation_forest(
            rows,
            self.tmp / "model_out",
            model_id="ubuntu_iforest_fixture",
            n_estimators=20,
            max_samples=16,
            min_train_rows=20,
            min_val_rows=10,
        )
        manifest = result["manifest"]
        self.assertEqual(manifest["os"], "ubuntu")
        self.assertEqual(manifest["feature_schema"], UBUNTU_NATIVE_SCHEMA_VERSION)
        self.assertEqual(manifest["feature_columns"], list(UBUNTU_NATIVE_MODEL_INPUT_COLUMNS))
        self.assertEqual(manifest["lifecycle_state"], "EXPERIMENTAL")
        self.assertEqual(manifest["permitted_execution_mode"], "shadow")
        self.assertEqual(manifest["qualification_status"], "EXPERIMENTAL_UNQUALIFIED")

        art_path = Path(result["artifact_path"])
        actual_sha = hashlib.sha256(art_path.read_bytes()).hexdigest()
        self.assertEqual(manifest["artifact_sha256"], actual_sha)


if __name__ == "__main__":
    unittest.main()
