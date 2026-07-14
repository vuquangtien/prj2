from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from scanner.reporting import render_markdown
from scanner.reporting import render_html
from scanner.signature import analyze as analyze_signature
from scanner.scoring import compute
from scanner.core import Scanner


def pe_with(groups=None, anomalies=None, packer=None):
    return {
        "is_pe": True,
        "error": None,
        "suspicious_apis": groups or {},
        "anomalies": anomalies or [],
        "packer": packer,
    }


class ScoringTests(unittest.TestCase):
    def test_common_runtime_apis_do_not_create_a_detection(self):
        result = compute(
            hash_match=None,
            yara_matches=[],
            pe_findings=pe_with({
                "anti_analysis": ["Sleep", "GetTickCount", "QueryPerformanceCounter"],
                "dynamic_loading": ["LoadLibraryW", "GetProcAddress"],
                "filesystem": ["CreateFileW", "WriteFile"],
            }),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
        )
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["verdict_key"], "clean")

    def test_injection_chain_is_correlated(self):
        result = compute(
            hash_match=None,
            yara_matches=[],
            pe_findings=pe_with({
                "code_injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                "process_manipulation": ["OpenProcess"],
                "dynamic_loading": ["GetProcAddress"],
            }),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
        )
        self.assertGreaterEqual(result["score"], 35)
        self.assertGreater(result["breakdown"]["correlation"], 0)

    def test_hash_match_is_authoritative(self):
        result = compute(
            hash_match={"family": "Example", "severity": "critical",
                        "matched_algorithm": "sha256", "matched_hash": "a" * 64},
            yara_matches=[], pe_findings=pe_with(),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
        )
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["confidence"], "high")

    def test_yara_engine_error_never_scores(self):
        result = compute(
            hash_match=None,
            yara_matches=[{"rule": "_engine_error", "meta": {"error": "timeout"}}],
            pe_findings=pe_with(),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
        )
        self.assertEqual(result["score"], 0)

    def test_repeated_entropy_is_capped_to_one_signal(self):
        anomalies = [
            {"severity": "medium", "label": "High-entropy section '.text'", "detail": ""},
            {"severity": "medium", "label": "High-entropy section '.rsrc'", "detail": ""},
        ]
        result = compute(
            hash_match=None, yara_matches=[], pe_findings=pe_with(anomalies=anomalies),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
        )
        self.assertEqual(result["breakdown"]["pe"], 7)

    def test_exact_benign_hash_caps_weak_heuristics(self):
        result = compute(
            hash_match=None,
            yara_matches=[],
            pe_findings=pe_with({
                "anti_analysis": ["Sleep"],
                "dynamic_loading": ["LoadLibraryW"],
            }),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
            reputation={"exact_benign": True, "family": "Test"},
        )
        self.assertLessEqual(result["score"], 19)

    def test_signature_absent_on_non_pe(self):
        sig = analyze_signature(Path(__file__))
        self.assertEqual(sig["status"], "absent")
        self.assertFalse(sig["present"])

    def test_markdown_report_renders(self):
        report = {
            "file": {"name": "sample.exe"},
            "verdict": "Clean",
            "score": 3,
            "confidence": "low",
            "duration_ms": 5,
            "summary": {"text": "No notable static indicators were found."},
            "score_breakdown": {"hash": 0, "yara": 0},
            "factors": [],
            "signature": {},
            "reputation": {},
            "iocs": {},
        }
        md = render_markdown(report)
        self.assertIn("Sentinel report", md)
        self.assertIn("sample.exe", md)

    def test_html_report_does_not_double_escape_quotes(self):
        report = {
            "file": {"name": "sample.exe"},
            "verdict": "Clean",
            "score": 3,
            "confidence": "low",
            "duration_ms": 5,
            "summary": {"text": "No notable static indicators were found."},
            "score_breakdown": {"hash": 0, "yara": 0},
            "factors": [],
            "signature": {},
            "reputation": {},
            "iocs": {},
        }
        html = render_html(report)
        self.assertNotIn("&amp;quot;", html)
        self.assertIn("&#34;", html)

    def test_notepad_iocs_do_not_include_namespace_domains_or_path_noise(self):
        result = Scanner().scan("samples/notepad.exe")
        domains = result.iocs.get("domains", [])
        paths = result.iocs.get("windows_paths", [])
        self.assertNotIn("myapplication.app", domains)
        self.assertNotIn("qsystem.drawing", domains)
        self.assertNotIn("3system.resources.tools", domains)
        self.assertTrue(all("\x00" not in p for p in paths))
        self.assertTrue(all(p not in {"\\\\\\", "\\\\\\\\"} for p in paths))
        self.assertNotIn("Windows path reference", result.iocs.get("behavior_flags", []))

    def test_eicar_with_permitted_whitespace_is_authoritative(self):
        with tempfile.NamedTemporaryFile(suffix=".txt") as sample:
            sample.write(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n")
            sample.flush()
            result = Scanner().scan(sample.name)
        self.assertIsNone(result.hash_match)
        self.assertEqual(result.score, 100)
        self.assertEqual(result.score_breakdown["test_signature"], 100)

    def test_embedded_eicar_text_is_not_the_standard_test_file(self):
        with tempfile.NamedTemporaryFile(suffix=".txt") as sample:
            sample.write(b"documentation: X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            sample.flush()
            result = Scanner().scan(sample.name)
        self.assertEqual(result.score, 0)
        self.assertFalse(result.yara)


if __name__ == "__main__":
    unittest.main()
