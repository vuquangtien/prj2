from __future__ import annotations

import json
import unittest

from scanner.virustotal import VirusTotalHashLookup, apply_remote_reputation


SHA256 = "a" * 64


class FakeResponse:
    def __init__(self, payload: dict):
        self.body = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self, _limit: int) -> bytes:
        return self.body


def vt_payload(malicious: int = 4) -> dict:
    return {
        "data": {
            "id": SHA256,
            "type": "file",
            "attributes": {
                "last_analysis_date": 1_700_000_000,
                "first_submission_date": 1_600_000_000,
                "last_submission_date": 1_699_000_000,
                "times_submitted": 7,
                "type_description": "Win32 EXE",
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": 1,
                    "harmless": 2,
                    "undetected": 63,
                    "timeout": 0,
                },
                "last_analysis_results": {
                    "Example AV": {
                        "engine_name": "Example AV",
                        "engine_version": "1.2",
                        "engine_update": "20260713",
                        "category": "malicious",
                        "method": "blacklist",
                        "result": "Trojan.Example",
                    },
                    "Quiet AV": {
                        "engine_name": "Quiet AV",
                        "engine_version": None,
                        "engine_update": "20260713",
                        "category": "undetected",
                        "method": "blacklist",
                        "result": None,
                    },
                },
            },
        }
    }


class VirusTotalTests(unittest.TestCase):
    def test_disabled_provider_makes_no_network_call(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("network should not be called")

        provider = VirusTotalHashLookup(api_key="", opener=forbidden)
        result = provider.lookup(SHA256)
        self.assertEqual(result["status"], "disabled")
        self.assertFalse(result["file_uploaded"])
        self.assertEqual(result["data_shared"], [])

    def test_hash_only_request_and_vendor_schema(self):
        captured = {}

        def opener(request, timeout):
            captured["url"] = request.full_url
            captured["key"] = request.get_header("X-apikey")
            captured["timeout"] = timeout
            return FakeResponse(vt_payload())

        provider = VirusTotalHashLookup(
            api_key="top-secret", opener=opener, min_request_interval_seconds=0
        )
        result = provider.lookup(SHA256)
        self.assertEqual(captured["url"], f"https://www.virustotal.com/api/v3/files/{SHA256}")
        self.assertEqual(captured["key"], "top-secret")
        self.assertEqual(result["status"], "available")
        self.assertEqual(result["stats"]["malicious"], 4)
        self.assertEqual(result["flagged_vendor_results"], 5)
        self.assertEqual(result["completed_vendor_results"], 70)
        self.assertEqual(result["vendor_results"][0]["result"], "Trojan.Example")
        self.assertFalse(result["file_uploaded"])
        self.assertNotIn("top-secret", json.dumps(result))

    def test_cache_avoids_second_lookup(self):
        calls = 0

        def opener(_request, timeout):
            nonlocal calls
            calls += 1
            self.assertGreater(timeout, 0)
            return FakeResponse(vt_payload())

        provider = VirusTotalHashLookup(
            api_key="secret", opener=opener, min_request_interval_seconds=0
        )
        first = provider.lookup(SHA256)
        second = provider.lookup(SHA256)
        self.assertFalse(first["cache_hit"])
        self.assertTrue(second["cache_hit"])
        self.assertEqual(calls, 1)

    def test_remote_threshold_preserves_local_assessment(self):
        provider = VirusTotalHashLookup(
            api_key="secret", opener=lambda *_args, **_kwargs: FakeResponse(vt_payload()),
            min_request_interval_seconds=0,
        )
        remote = provider.lookup(SHA256)
        report = {
            "score": 7,
            "verdict": "No detection",
            "verdict_key": "clean",
            "confidence": "low",
            "score_breakdown": {},
            "factors": [],
            "summary": {"signals": []},
            "multi_engine": {"stats": {"independent_antivirus_available": 1}},
        }
        apply_remote_reputation(report, remote)
        self.assertEqual(report["score"], 95)
        self.assertEqual(report["local_assessment"]["score"], 7)
        self.assertEqual(
            report["multi_engine"]["stats"]["independent_antivirus_available"], 1
        )

    def test_fewer_than_three_malicious_observations_do_not_raise_score(self):
        provider = VirusTotalHashLookup(
            api_key="secret",
            opener=lambda *_args, **_kwargs: FakeResponse(vt_payload(malicious=2)),
            min_request_interval_seconds=0,
        )
        report = {"score": 12, "factors": [], "score_breakdown": {}}
        apply_remote_reputation(report, provider.lookup(SHA256))
        self.assertEqual(report["score"], 12)
        self.assertFalse(report["external_reputation"]["policy_application"]["applied"])


if __name__ == "__main__":
    unittest.main()
