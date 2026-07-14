from __future__ import annotations

import io
import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from scanner.engines import ClamAVEngine, build_multi_engine_report
from scanner.scoring import compute
from server import app


def _empty_pe() -> dict:
    return {
        "is_pe": False,
        "error": "not PE",
        "suspicious_apis": {},
        "anomalies": [],
        "packer": None,
    }


class MultiEngineTests(unittest.TestCase):
    def test_unavailable_clamav_is_explicit_and_not_flagged(self):
        with patch.dict(os.environ, {"SENTINEL_CLAMD_HOST": ""}):
            result = ClamAVEngine(binary="definitely-not-a-real-clamscan").scan(__file__)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["result"], "unavailable")
        self.assertFalse(result["flagged"])

    def test_exact_threat_hit_is_a_flagged_reputation_module(self):
        report = build_multi_engine_report(
            hash_match=None,
            threat_hit={"known_malicious": True},
            feed_metadata={"entries": 12, "error": None},
            yara_matches=[],
            yara_compile_error=None,
            pe_findings=_empty_pe(),
            iocs={"behavior_flags": []},
            breakdown={},
            reputation=None,
            container={},
            antivirus_results=[],
            model_results=[],
        )
        row = next(module for module in report["modules"] if module["id"] == "malwarebazaar")
        self.assertEqual(row["kind"], "threat_intelligence")
        self.assertEqual(row["result"], "malicious")
        self.assertEqual(report["stats"]["flagged"], 1)
        self.assertEqual(report["stats"]["independent_antivirus_available"], 0)

    def test_independent_antivirus_detection_controls_score(self):
        result = compute(
            hash_match=None,
            yara_matches=[],
            pe_findings=_empty_pe(),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
            antivirus_results=[{
                "name": "Example AV",
                "status": "completed",
                "result": "malicious",
                "detection": "Test.Signature",
                "evidence": "detected",
            }],
        )
        self.assertEqual(result["score"], 95)
        self.assertEqual(result["verdict_key"], "malicious")
        self.assertEqual(result["breakdown"]["antivirus"], 95)

    def test_api_exposes_engine_status_and_standardized_results(self):
        client = TestClient(app)
        engines = client.get("/api/engines")
        self.assertEqual(engines.status_code, 200)
        self.assertIn("independent_antivirus_adapters", engines.json())

        eicar = io.BytesIO(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        )
        response = client.post(
            "/api/scan", files={"file": ("eicar.com", eicar, "application/octet-stream")}
        )
        self.assertEqual(response.status_code, 200)
        report = response.json()["multi_engine"]
        self.assertGreaterEqual(report["stats"]["flagged"], 1)
        self.assertTrue(any(module["id"] == "yara" for module in report["modules"]))


if __name__ == "__main__":
    unittest.main()
