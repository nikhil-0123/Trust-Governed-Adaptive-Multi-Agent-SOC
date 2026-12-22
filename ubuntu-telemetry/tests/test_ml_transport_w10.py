import json
import os
import random
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock

from detection.native_features import UbuntuNativeFeatureExtractor
from transport.ml_transport import (
    UbuntuMLDeliveryManager,
    UbuntuMLOutbox,
    UbuntuMLTransportClient,
    build_ubuntu_ml_observation_payload,
)


class TestUbuntuMLTransportW10(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "ml_outbox.db")
        self.extractor = UbuntuNativeFeatureExtractor()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_payload(self, idx: int, kind: str = "routine_source", det_id=None):
        ev = {
            "agent_id": "ubu-1",
            "hostname": "ubuntu-vm",
            "event_id": f"src-{idx}",
            "detection_event_id": det_id,
            "detection_type": "brute_force" if det_id else None,
            "timestamp": f"2026-12-21T10:00:{idx:02d}Z",
            "event_type": "linux_auth_event",
            "username": "alice",
            "source_ip": "198.51.100.5",
            "evidence": {
                "source": "auth.log",
                "process": "sshd",
                "auth_status": "failed",
                "event_subtype": "ssh_login_failure",
                "port": 40000 + idx,
            },
        }
        vec = self.extractor.process_event(ev)
        return build_ubuntu_ml_observation_payload(
            vec,
            observation_kind=kind,
            rule_triggered=bool(det_id),
            rule_detection_types=["brute_force"] if det_id else [],
        )

    def test_enqueue_dedup_conflict_and_backpressure(self):
        ob = UbuntuMLOutbox(self.db, max_pending=2)
        p1 = self._make_payload(1)
        p2 = self._make_payload(2)
        p3 = self._make_payload(3)

        self.assertEqual(ob.enqueue(p1), "enqueued")
        self.assertEqual(ob.enqueue(p1), "duplicate")

        bad_p1 = dict(p1)
        bad_p1["payload_hash"] = "0" * 64
        self.assertEqual(ob.enqueue(bad_p1), "conflict")

        self.assertEqual(ob.enqueue(p2), "enqueued")
        self.assertEqual(ob.enqueue(p3), "backpressure_dropped")
        counts = ob.get_counts()
        self.assertEqual(counts.get("pending"), 2)
        self.assertEqual(counts.get("conflicts"), 1)
        self.assertEqual(counts.get("dropped_backpressure"), 1)

    def test_derived_detection_distinct_from_routine(self):
        p_routine = self._make_payload(10, kind="routine_source")
        p_det = self._make_payload(10, kind="derived_detection", det_id="det-10")
        self.assertNotEqual(p_routine["observation_id"], p_det["observation_id"])

    def test_delivery_manager_strict_ack_and_backoff(self):
        ob = UbuntuMLOutbox(self.db, base_backoff_seconds=2.0, max_backoff_seconds=20.0, rng=random.Random(1))
        p1 = self._make_payload(20)
        ob.enqueue(p1)

        fake_client = MagicMock(spec=UbuntuMLTransportClient)
        # 1. Transient outage -> stays pending with backoff
        fake_client.send_batch.return_value = (0, {}, "Connection refused")
        dm = UbuntuMLDeliveryManager(ob, fake_client)
        self.assertEqual(dm.process_once(now=1000.0), 0)
        self.assertEqual(ob.get_due_batch(now=1000.5), [])

        # 2. Mismatched hash ACK -> NOT marked delivered; quarantined as permanent_failed (integrity_error)
        fake_client.send_batch.return_value = (
            200,
            {"results": [{"observation_id": p1["observation_id"], "status": "accepted", "payload_hash": "f" * 64}]},
            "",
        )
        self.assertEqual(dm.process_once(now=1030.0), 0)
        self.assertEqual(ob.get_counts().get("delivered"), None)
        self.assertEqual(ob.get_counts().get("permanent_failed"), 1)

        # 3. Valid exact ACK on a fresh observation -> delivered
        p2 = self._make_payload(21)
        ob.enqueue(p2)
        fake_client.send_batch.return_value = (
            200,
            {"results": [{"observation_id": p2["observation_id"], "status": "accepted", "payload_hash": p2["payload_hash"]}]},
            "",
        )
        self.assertEqual(dm.process_once(now=1090.0), 1)
        self.assertEqual(ob.get_counts().get("delivered"), 1)


if __name__ == "__main__":
    unittest.main()
