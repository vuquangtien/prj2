from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from scanner.core import Scanner
from scanner.threat_intel import HashFeedDB
from analysis.update_malwarebazaar_feed import decode_payload, validate


class ThreatIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_exact_feed_hash_is_high_confidence_malicious(self):
        sample = self.root / "fresh-sample.exe"
        sample.write_bytes(b"safe unit-test bytes, not executable malware")
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        feed = self.root / "feed.sha256"
        feed.write_text(
            "# MalwareBazaar recent malware samples (SHA256 hashes)\n"
            "# Last updated: 2026-07-12 00:00:00 UTC\n"
            f"{digest}\n",
            encoding="utf-8",
        )

        result = Scanner(threat_feed_path=feed).scan(sample)

        self.assertEqual(result.score, 95)
        self.assertEqual(result.verdict_key, "malicious")
        self.assertEqual(result.confidence, "high")
        self.assertTrue(result.threat_intel["known_malicious"])
        self.assertEqual(result.score_breakdown["threat_intel"], 95)

    def test_missing_feed_degrades_without_breaking_scan(self):
        db = HashFeedDB(self.root / "missing.sha256")
        self.assertEqual(len(db), 0)
        self.assertIsNotNone(db.metadata["error"])
        self.assertIsNone(db.lookup({"sha256": "a" * 64}))

    def test_invalid_feed_is_rejected(self):
        feed = self.root / "feed.sha256"
        feed.write_text(
            "# Last updated: 2026-07-11 16:53:33 UTC\n"
            f"{'A' * 64}\nnot-a-hash\n",
            encoding="utf-8",
        )
        db = HashFeedDB(feed)
        self.assertEqual(len(db), 0)
        self.assertIsNotNone(db.metadata["error"])

    def test_feed_metadata_and_binary_search(self):
        feed = self.root / "sorted.sha256"
        feed.write_text(
            "# Last updated: 2026-07-11 16:53:33 UTC\n"
            f"{'a' * 64}\n{'b' * 64}\n{'f' * 64}\n",
            encoding="utf-8",
        )
        db = HashFeedDB(feed)
        self.assertEqual(len(db), 3)
        self.assertEqual(db.metadata["last_updated"], "2026-07-11 16:53:33 UTC")
        self.assertIsNotNone(db.lookup({"sha256": "b" * 64}))
        self.assertIsNone(db.lookup({"sha256": "c" * 64}))

    def test_full_feed_zip_transport_is_safely_decoded(self):
        digest = "b" * 64
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("full_sha256.txt", f"# feed\n{digest}\n")
        body, count = validate(decode_payload(buffer.getvalue()))
        self.assertEqual(count, 1)
        self.assertIn(digest, body)


if __name__ == "__main__":
    unittest.main()
