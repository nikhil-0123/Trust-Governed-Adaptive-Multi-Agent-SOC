import unittest
import os
import random
import shutil
import tempfile
import json
import logging
from unittest.mock import patch, MagicMock
import urllib.error
import sqlite3

from transport.outbox import Outbox, TransitionOutbox, compute_retry_backoff
from transport.client import SendResult, TransportClient
from transport.delivery import DeliveryManager
from transport.worker import DeliveryWorker

class TestTransport(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.test_dir, "outbox.db")
        self.logger = logging.getLogger("TestTransport")
        self.outbox = Outbox(self.db_path, self.logger)
        self.client = TransportClient("http://127.0.0.1:8000/api/v1/detection-events", "test-token", self.logger)
        self.delivery_manager = DeliveryManager(self.outbox, self.client, self.logger)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_outbox_add_and_retrieve(self):
        event = {"detection_event_id": "evt-001", "data": "test"}
        self.outbox.add_event(event)

        pending = self.outbox.get_pending_events()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["detection_event_id"], "evt-001")

        # Duplicate addition is safely ignored
        self.outbox.add_event(event)
        self.assertEqual(len(self.outbox.get_pending_events()), 1)

    def test_outbox_mark_delivered(self):
        event = {"detection_event_id": "evt-002", "data": "test"}
        self.outbox.add_event(event)
        self.outbox.mark_delivered("evt-002")
        self.assertEqual(len(self.outbox.get_pending_events()), 0)

    def test_outbox_mark_failed_increments_attempts(self):
        event = {"detection_event_id": "evt-003", "data": "test"}
        self.outbox.add_event(event)
        self.outbox.mark_failed("evt-003", "Connection refused")

        # Still in outbox for retry
        pending = self.outbox.get_pending_events()
        self.assertEqual(len(pending), 1)

    @patch("urllib.request.urlopen")
    def test_client_http_201_success(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 201
        mock_resp.read.return_value = json.dumps({"accepted": True, "detection_event_id": "evt-100", "duplicate": False}).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        success, dup, err = self.client.send_event({"detection_event_id": "evt-100"})
        self.assertTrue(success)
        self.assertFalse(dup)
        self.assertEqual(err, "")

    @patch("urllib.request.urlopen")
    def test_client_http_duplicate_ack(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 201
        mock_resp.read.return_value = json.dumps({"accepted": True, "detection_event_id": "evt-101", "duplicate": True}).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        success, dup, err = self.client.send_event({"detection_event_id": "evt-101"})
        self.assertTrue(success)
        self.assertTrue(dup)

    @patch("urllib.request.urlopen")
    def test_client_http_error(self, mock_urlopen):
        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="http://test", code=401, msg="Unauthorized", hdrs={}, fp=MagicMock(read=lambda: b"Unauthorized token")
        )
        success, dup, err = self.client.send_event({"detection_event_id": "evt-102"})
        self.assertFalse(success)
        self.assertIn("401", err)

    @patch("urllib.request.urlopen")
    def test_delivery_manager_success(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 201
        mock_resp.read.return_value = json.dumps({"accepted": True, "detection_event_id": "evt-200", "duplicate": False}).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        self.outbox.add_event({"detection_event_id": "evt-200"})
        self.delivery_manager.process_outbox()

        # Outbox should now be clear of pending events
        self.assertEqual(len(self.outbox.get_pending_events()), 0)

    def test_delivery_worker_thread_lifecycle(self):
        worker = DeliveryWorker(self.delivery_manager, self.logger, poll_interval=0.1)
        worker.start()
        self.assertTrue(worker.is_alive())
        worker.stop()
        worker.join(timeout=1.0)
        self.assertFalse(worker.is_alive())

    def test_outbox_bounded_capacity(self):
        bounded_outbox = Outbox(os.path.join(self.test_dir, "bounded.db"), self.logger, max_queue_size=3)
        for i in range(3):
            bounded_outbox.add_event({"detection_event_id": f"evt-{i}", "val": i})
        self.assertEqual(len(bounded_outbox.get_pending_events()), 3)

        # 4th event exceeds capacity and is dropped to prevent unbounded growth
        bounded_outbox.add_event({"detection_event_id": "evt-overflow", "val": 99})
        pending = bounded_outbox.get_pending_events()
        self.assertEqual(len(pending), 3)
        self.assertNotIn("evt-overflow", [p["detection_event_id"] for p in pending])

    def test_outbox_retry_exhaustion_filters_pending(self):
        retry_outbox = Outbox(os.path.join(self.test_dir, "retry.db"), self.logger, max_retries=2)
        retry_outbox.add_event({"detection_event_id": "evt-flaky"})

        # Attempt 1 failed
        retry_outbox.mark_failed("evt-flaky", "Network down 1")
        self.assertEqual(len(retry_outbox.get_pending_events()), 1)

        # Attempt 2 failed -> reaches max_retries, transitions to exhausted
        retry_outbox.mark_failed("evt-flaky", "Network down 2")
        self.assertEqual(len(retry_outbox.get_pending_events()), 0)

    def test_outbox_purge_delivered_records(self):
        purge_outbox = Outbox(os.path.join(self.test_dir, "purge.db"), self.logger)
        for i in range(5):
            purge_outbox.add_event({"detection_event_id": f"evt-del-{i}"})
            purge_outbox.mark_delivered(f"evt-del-{i}")

        with purge_outbox._init_db() or sqlite3.connect(purge_outbox.db_path) as conn:
            # Purge keeping only latest 2
            purge_outbox.purge_delivered(conn, max_keep=2)
            cur = conn.execute("SELECT count(*) FROM outbox WHERE status = 'delivered'")
            self.assertEqual(cur.fetchone()[0], 2)

    def test_transport_security_rejects_insecure_remote_http_in_production(self):
        with self.assertRaises(ValueError):
            TransportClient("http://remote-soc.corp.internal:8000/api", "token", self.logger, environment="production")

    def test_transport_security_allows_loopback_http(self):
        client = TransportClient("http://127.0.0.1:8000/api", "token", self.logger, environment="production")
        self.assertEqual(client.endpoint_url, "http://127.0.0.1:8000/api")

    def test_w9h4_prolonged_outage_over_75s_and_more_than_10_attempts_recovers(self):
        db = os.path.join(self.test_dir, "outage.db")
        outbox = Outbox(
            db,
            self.logger,
            max_retries=10,
            base_backoff_seconds=2.0,
            max_backoff_seconds=20.0,
            jitter_ratio=0.1,
            rng=random.Random(42),
        )
        event = {"detection_event_id": "evt-outage-1", "payload": "important"}
        outbox.add_event(event)

        with sqlite3.connect(db) as conn:
            orig_hash = conn.execute(
                "SELECT payload_hash FROM outbox WHERE detection_event_id = ?",
                ("evt-outage-1",),
            ).fetchone()[0]

        fake_client = MagicMock()
        fake_client.send_event.return_value = SendResult(
            False, False, "<urlopen error [Errno 111] Connection refused>", status_code=0
        )
        dm = DeliveryManager(outbox, fake_client, self.logger)

        t = 1000.0
        # Simulate 12 failed attempts over >120s (>75s requirement, >10 max_retries)
        for _ in range(12):
            dm.process_outbox(now=t)
            with sqlite3.connect(db) as conn:
                status, attempts, next_at, fclass = conn.execute(
                    "SELECT status, attempts, next_attempt_at, failure_class FROM outbox WHERE detection_event_id = ?",
                    ("evt-outage-1",),
                ).fetchone()
            self.assertEqual(status, "pending")
            self.assertEqual(fclass, "transient_network")
            self.assertGreater(next_at, t)
            # Verify bounded backoff (max 20s * 1.1 = 22s)
            self.assertLessEqual(next_at - t, 22.0 + 1e-6)
            # Calling before next_attempt_at does NOT hammer the backend
            calls_before = fake_client.send_event.call_count
            dm.process_outbox(now=next_at - 0.5)
            self.assertEqual(fake_client.send_event.call_count, calls_before)
            t = next_at + 0.01

        self.assertGreater(t - 1000.0, 75.0)
        self.assertEqual(attempts, 12)

        # Simulate agent restart with fresh Outbox/DeliveryManager on same DB
        restarted_outbox = Outbox(db, self.logger, max_retries=10)
        # Still deferred before scheduled time
        self.assertEqual(len(restarted_outbox.get_due_events(now=next_at - 0.5)), 0)
        # Reconnect backend & advance past persisted next_attempt_at
        fake_client.send_event.return_value = SendResult(True, True, "", status_code=201)
        restarted_dm = DeliveryManager(restarted_outbox, fake_client, self.logger)
        restarted_dm.process_outbox(now=next_at + 1.0)

        with sqlite3.connect(db) as conn:
            status, attempts_final, final_hash = conn.execute(
                "SELECT status, attempts, payload_hash FROM outbox WHERE detection_event_id = ?",
                ("evt-outage-1",),
            ).fetchone()
        self.assertEqual(status, "delivered")
        self.assertEqual(attempts_final, 12)
        self.assertEqual(final_hash, orig_hash)

    def test_w9h4_permanent_auth_validation_and_integrity_failures_separated(self):
        db = os.path.join(self.test_dir, "perm.db")
        outbox = Outbox(db, self.logger)
        cases = [
            ("evt-401", SendResult(False, False, "HTTP 401: Unauthorized", status_code=401), "auth_blocked", "auth_failure"),
            ("evt-403", SendResult(False, False, "HTTP 403: Forbidden", status_code=403), "auth_blocked", "auth_failure"),
            ("evt-400", SendResult(False, False, "HTTP 400: Bad Request", status_code=400), "permanent_failed", "permanent_validation"),
            ("evt-422", SendResult(False, False, "HTTP 422: Unprocessable", status_code=422), "permanent_failed", "permanent_validation"),
            ("evt-409", SendResult(False, False, "HTTP 409: Payload mismatch", status_code=409), "permanent_failed", "integrity_error"),
            ("evt-503", SendResult(False, False, "HTTP 503: Unavailable", status_code=503), "pending", "server_error"),
            ("evt-429", SendResult(False, False, "HTTP 429: Too Many Requests", status_code=429), "pending", "rate_limited"),
        ]
        for eid, _res, _st, _fc in cases:
            outbox.add_event({"detection_event_id": eid})

        fake_client = MagicMock()
        res_map = {eid: res for eid, res, _, _ in cases}
        fake_client.send_event.side_effect = lambda ev: res_map[ev["detection_event_id"]]
        dm = DeliveryManager(outbox, fake_client, self.logger)
        dm.process_outbox(now=1000.0)

        with sqlite3.connect(db) as conn:
            for eid, _res, exp_status, exp_class in cases:
                st, fc = conn.execute(
                    "SELECT status, failure_class FROM outbox WHERE detection_event_id = ?",
                    (eid,),
                ).fetchone()
                self.assertEqual((eid, st, fc), (eid, exp_status, exp_class))

    def test_w9h4_transition_backoff_or_failure_blocks_dependent_detections(self):
        db = os.path.join(self.test_dir, "tx_gate.db")
        outbox = Outbox(db, self.logger)
        tx_outbox = TransitionOutbox(db, self.logger)
        outbox.add_event({"detection_event_id": "evt-after-tx"})
        tx_outbox.add_transition({"transition_id": "tx-1", "channel": "auth.log", "target_epoch": 2})

        ev_client = MagicMock()
        tx_client = MagicMock()
        tx_client.send_transition.return_value = SendResult(
            False, False, "<urlopen error [Errno 111] Connection refused>", status_code=0
        )
        dm = DeliveryManager(outbox, ev_client, self.logger, transition_outbox=tx_outbox, transition_client=tx_client)

        # First call fails transition -> blocks event
        dm.process_outbox(now=1000.0)
        self.assertEqual(ev_client.send_event.call_count, 0)
        # Second call while transition is deferred in backoff -> MUST STILL block event!
        dm.process_outbox(now=1000.5)
        self.assertEqual(ev_client.send_event.call_count, 0)
        self.assertEqual(tx_client.send_transition.call_count, 1)

        # Transition succeeds once due -> dependent detection ships
        tx_client.send_transition.return_value = SendResult(True, False, "", status_code=200)
        ev_client.send_event.return_value = SendResult(True, False, "", status_code=201)
        dm.process_outbox(now=1060.0)
        self.assertEqual(tx_client.send_transition.call_count, 2)
        self.assertEqual(ev_client.send_event.call_count, 1)

    def test_w9h4_audited_recovery_of_exhausted_transient_events_only(self):
        db = os.path.join(self.test_dir, "recover.db")
        outbox = Outbox(db, self.logger)
        outbox.add_event({"detection_event_id": "evt-trans-exh", "msg": "keep-me"})
        outbox.add_event({"detection_event_id": "evt-perm-exh", "msg": "do-not-recover"})

        with sqlite3.connect(db) as conn:
            orig_hash = conn.execute(
                "SELECT payload_hash FROM outbox WHERE detection_event_id = ?",
                ("evt-trans-exh",),
            ).fetchone()[0]
            conn.execute(
                "UPDATE outbox SET status = 'exhausted', attempts = 10, last_error = ? WHERE detection_event_id = ?",
                ("<urlopen error [Errno 111] Connection refused>", "evt-trans-exh"),
            )
            conn.execute(
                "UPDATE outbox SET status = 'exhausted', attempts = 10, last_error = ?, failure_class = 'permanent_validation' WHERE detection_event_id = ?",
                ("HTTP 400: Invalid schema", "evt-perm-exh"),
            )
            conn.commit()

        recovered = outbox.recover_exhausted_transient_events(reason="w9h4_test_recovery", now=2000.0)
        self.assertEqual(recovered, ["evt-trans-exh"])

        with sqlite3.connect(db) as conn:
            row = conn.execute(
                "SELECT status, attempts, payload_hash, recovery_count, recovery_reason, failure_class "
                "FROM outbox WHERE detection_event_id = ?",
                ("evt-trans-exh",),
            ).fetchone()
            self.assertEqual(row, ("pending", 10, orig_hash, 1, "w9h4_test_recovery", "transient_network"))

            perm_status = conn.execute(
                "SELECT status FROM outbox WHERE detection_event_id = ?",
                ("evt-perm-exh",),
            ).fetchone()[0]
            self.assertEqual(perm_status, "exhausted")

            audit_rows = conn.execute(
                "SELECT detection_event_id, previous_status, previous_attempts, recovery_reason "
                "FROM outbox_recovery_audit"
            ).fetchall()
            self.assertEqual(audit_rows, [("evt-trans-exh", "exhausted", 10, "w9h4_test_recovery")])

    def test_w9h4_compute_retry_backoff_is_bounded(self):
        rng = random.Random(7)
        for att in (1, 5, 10, 50, 500):
            delay = compute_retry_backoff(att, base_seconds=2.0, max_seconds=60.0, jitter_ratio=0.2, rng=rng)
            self.assertGreaterEqual(delay, 0.1)
            self.assertLessEqual(delay, 72.0)

    def test_w9h4_audited_recovery_of_exhausted_transient_transitions(self):
        db = os.path.join(self.test_dir, "tx_recover.db")
        tx_outbox = TransitionOutbox(db, self.logger)
        tx_outbox.add_transition({"transition_id": "tx-trans", "channel": "auth.log", "target_epoch": 2})
        tx_outbox.add_transition({"transition_id": "tx-perm", "channel": "auth.log", "target_epoch": 3})

        with sqlite3.connect(db) as conn:
            conn.execute(
                "UPDATE transition_outbox SET status = 'exhausted', attempts = 10, last_error = ? WHERE transition_id = ?",
                ("<urlopen error [Errno 111] Connection refused>", "tx-trans"),
            )
            conn.execute(
                "UPDATE transition_outbox SET status = 'exhausted', attempts = 10, last_error = ?, failure_class = 'permanent_validation' WHERE transition_id = ?",
                ("HTTP 400: Invalid transition schema", "tx-perm"),
            )
            conn.commit()

        recovered = tx_outbox.recover_exhausted_transient_transitions(reason="tx_restore", now=3000.0)
        self.assertEqual(recovered, ["tx-trans"])

        with sqlite3.connect(db) as conn:
            row = conn.execute(
                "SELECT status, attempts, recovery_count, failure_class FROM transition_outbox WHERE transition_id = ?",
                ("tx-trans",),
            ).fetchone()
            self.assertEqual(row, ("pending", 10, 1, "transient_network"))
            perm_status = conn.execute(
                "SELECT status FROM transition_outbox WHERE transition_id = ?",
                ("tx-perm",),
            ).fetchone()[0]
            self.assertEqual(perm_status, "exhausted")
            audit_rows = conn.execute(
                "SELECT transition_id, previous_status, previous_attempts, recovery_reason FROM transition_recovery_audit"
            ).fetchall()
            self.assertEqual(audit_rows, [("tx-trans", "exhausted", 10, "tx_restore")])

if __name__ == "__main__":
    unittest.main()
