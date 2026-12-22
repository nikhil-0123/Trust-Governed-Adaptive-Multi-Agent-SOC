from datetime import datetime, timedelta, timezone
import sqlite3
import unittest

from app.threat_intel import (
    ingest_stix_bundle,
    match_event_against_iocs,
    normalize_ioc,
    refresh_taxii_feed,
    upsert_ioc,
)


class TestThreatIntelW13(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row

    def tearDown(self):
        self.conn.close()

    def test_normalize_and_reject_invalid_iocs(self):
        self.assertEqual(normalize_ioc("ip", "198.51.100.10"), ("ip", "198.51.100.10"))
        self.assertEqual(normalize_ioc("domain", "EVIL.Example.COM."), ("domain", "evil.example.com"))
        self.assertEqual(normalize_ioc("md5", "A" * 32), ("md5", "a" * 32))
        with self.assertRaises(ValueError):
            normalize_ioc("ip", "not-an-ip")
        with self.assertRaises(ValueError):
            normalize_ioc("sha256", "short")

    def test_stix_bundle_ingest_dedup_and_advisory_matching(self):
        future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        bundle = {
            "type": "bundle",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--1",
                    "name": "Known C2 IP",
                    "pattern": "[ipv4-addr:value = '203.0.113.55']",
                    "confidence": 85,
                    "valid_until": future,
                },
                {
                    "type": "indicator",
                    "id": "indicator--2",
                    "name": "Expired IP",
                    "pattern": "[ipv4-addr:value = '203.0.113.99']",
                    "confidence": 90,
                    "valid_until": past,
                },
                {"type": "malware", "name": "Ignored non-indicator"},
            ],
        }
        res = ingest_stix_bundle(self.conn, bundle, source="unit_test_stix")
        self.assertEqual(res["ingested"], 2)
        self.assertEqual(res["skipped"], 1)

        # Re-ingest is idempotent
        res2 = ingest_stix_bundle(self.conn, bundle, source="unit_test_stix")
        self.assertEqual(res2["ingested"], 2)
        count = self.conn.execute("SELECT COUNT(*) FROM threat_intel_iocs").fetchone()[0]
        self.assertEqual(count, 2)

        # Active IOC matches as advisory-only
        matches = match_event_against_iocs(self.conn, {"source_ip": "203.0.113.55", "evidence": {}})
        self.assertEqual(len(matches), 1)
        self.assertTrue(matches[0]["advisory_only"])
        self.assertFalse(matches[0]["overrides_governance"])
        self.assertAlmostEqual(matches[0]["confidence"], 0.85)

        # Expired IOC does not match
        expired_matches = match_event_against_iocs(self.conn, {"source_ip": "203.0.113.99", "evidence": {}})
        self.assertEqual(expired_matches, [])

    def test_taxii_refresh_unconfigured_fails_safe(self):
        res = refresh_taxii_feed(self.conn, collection_url="")
        self.assertEqual(res["status"], "UNCONFIGURED")
        self.assertEqual(res["ingested"], 0)


if __name__ == "__main__":
    unittest.main()
