from __future__ import annotations

import unittest

from scanner.ml import Ember2024Engine
from scanner.scoring import compute
from scanner.core import Scanner
from scanner.containers import ArchivePolicy


def _empty_pe() -> dict:
    return {"is_pe": True, "suspicious_apis": {}, "anomalies": [], "packer": None}


class Ember2024Tests(unittest.TestCase):
    def test_missing_model_is_explicitly_unavailable(self):
        engine = Ember2024Engine(
            python_path="/missing/python", worker_path="/missing/worker",
            model_path="/missing/model",
        )
        result = engine.scan(__file__, is_pe=True)
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["flagged"])

    def test_non_pe_is_not_applicable(self):
        result = Ember2024Engine().scan(__file__, is_pe=False)
        self.assertEqual(result["status"], "not_applicable")

    def test_model_result_is_a_floor_not_added_to_correlated_heuristics(self):
        result = compute(
            hash_match=None, yara_matches=[], pe_findings=_empty_pe(),
            iocs={"behavior_flags": [], "urls": [], "ipv4": []},
            model_results=[{
                "name": "EMBER2024", "status": "completed", "result": "malicious",
                "detection": "High model score", "evidence": "uncalibrated 0.95",
            }],
        )
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["breakdown"]["machine_learning"], 70)
        self.assertEqual(result["confidence"], "medium")

    def test_shared_ml_budget_can_disable_inference(self):
        result = Scanner(archive_policy=ArchivePolicy(max_ml_scans=0)).scan(
            "samples/notepad.exe"
        )
        model = next(row for row in result.multi_engine["modules"]
                     if row["id"] == "ember2024")
        self.assertEqual(model["status"], "not_analyzed")


if __name__ == "__main__":
    unittest.main()
