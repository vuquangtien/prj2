from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from scanner.containers import ArchivePolicy
from scanner.core import Scanner


EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class ArchiveScanningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, content: bytes) -> Path:
        path = self.root / name
        path.write_bytes(content)
        return path

    def test_single_zip_propagates_eicar_detection(self):
        path = self.write("eicar.zip", zip_bytes({"eicar.com": EICAR}))
        result = Scanner().scan(path)

        self.assertEqual(result.score, 100)
        self.assertEqual(result.verdict_key, "malicious")
        self.assertTrue(result.container["is_archive"])
        self.assertEqual(result.container["scanned_members"], 1)
        self.assertEqual(result.container["children"][0]["hash_match"]["family"],
                         "EICAR-Test-File")
        self.assertIn("Archive-borne payload", result.attack_behaviors)

    def test_double_zip_is_scanned_recursively(self):
        inner = zip_bytes({"eicar.com": EICAR})
        path = self.write("eicar-double.zip", zip_bytes({"inner.zip": inner}))
        result = Scanner().scan(path)

        self.assertEqual(result.score, 100)
        inner_result = result.container["children"][0]
        self.assertEqual(inner_result["score"], 100)
        self.assertEqual(inner_result["container"]["children"][0]["verdict_key"],
                         "malicious")

    def test_zip_is_detected_by_content_not_extension(self):
        path = self.write("invoice.dat", zip_bytes({"payload.bin": EICAR}))
        result = Scanner().scan(path)
        self.assertEqual(result.score, 100)
        self.assertEqual(result.container["format"], "zip")

    def test_depth_limit_is_visible_in_result(self):
        inner = zip_bytes({"eicar.com": EICAR})
        path = self.write("depth.zip", zip_bytes({"inner.zip": inner}))
        scanner = Scanner(archive_policy=ArchivePolicy(max_depth=1))
        result = scanner.scan(path)

        # Sentinel's own container walker must stop at the configured depth.
        # An optional independent AV may still inspect the archive internally
        # and legitimately raise the overall score.
        independent_av = result.multi_engine.get("stats", {}).get(
            "independent_antivirus_available", 0
        )
        if independent_av:
            self.assertGreaterEqual(result.score, 90)
        else:
            self.assertLess(result.score, 90)
        nested = result.container["children"][0]["container"]
        self.assertTrue(any("configured depth" in warning for warning in nested["warnings"]))

    def test_high_compression_ratio_is_blocked(self):
        path = self.write("bomb-like.zip", zip_bytes({"zeros.bin": b"\0" * 1_000_000}))
        scanner = Scanner(archive_policy=ArchivePolicy(max_compression_ratio=10.0))
        result = scanner.scan(path)

        self.assertEqual(result.container["scanned_members"], 0)
        self.assertEqual(result.container["skipped_members"], 1)
        self.assertEqual(result.verdict_key, "suspicious")
        self.assertEqual(result.score, 45)
        self.assertTrue(any("compression ratio" in warning
                            for warning in result.container["warnings"]))

    def test_unsafe_member_path_is_neutralised_without_losing_detection(self):
        path = self.write("traversal.zip", zip_bytes({"../../eicar.com": EICAR}))
        result = Scanner().scan(path)

        self.assertEqual(result.score, 100)
        child_path = result.container["children"][0]["file"]["path"]
        self.assertNotIn("../", child_path)
        self.assertTrue(any("unsafe member path" in warning
                            for warning in result.container["warnings"]))


if __name__ == "__main__":
    unittest.main()
