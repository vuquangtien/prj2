from __future__ import annotations

import io
import unittest
import zipfile

from fastapi.testclient import TestClient

from server import app


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_health(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["status"], "ok")
        self.assertIn("reputation_db_size", body)
        self.assertTrue(body["capabilities"]["recursive_container_scanning"])
        self.assertIn("zip", body["capabilities"]["archive_formats"])
        self.assertIn("external_reputation", body)
        self.assertEqual(body["external_reputation"]["lookup_mode"], "sha256_only")

    def test_scan_eicar(self):
        payload = io.BytesIO(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        res = self.client.post("/api/scan", files={"file": ("eicar.com", payload, "application/octet-stream")})
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["verdict_key"], "malicious")
        self.assertEqual(body["score"], 100)
        self.assertIn("summary", body)
        self.assertEqual(body["external_reputation"]["status"], "not_requested")
        self.assertFalse(body["external_reputation"]["file_uploaded"])

    def test_demo_samples_list(self):
        res = self.client.get("/api/demo-samples")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertIn("samples", body)

    def test_scan_nested_eicar_zip(self):
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("eicar.com", eicar)
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("inner.zip", inner.getvalue())
        outer.seek(0)

        res = self.client.post(
            "/api/scan", files={"file": ("eicar-double.zip", outer, "application/zip")}
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["verdict_key"], "malicious")
        self.assertEqual(body["score"], 100)
        self.assertEqual(body["container"]["children"][0]["container"]
                         ["children"][0]["hash_match"]["family"], "EICAR-Test-File")
