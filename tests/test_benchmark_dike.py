from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from analysis.benchmark_dike import (
    Sample, _has_pe_signature, _preflight, _wilson, binary_metrics,
    select_balanced,
)


class DikeBenchmarkTests(unittest.TestCase):
    def _samples(self) -> list[Sample]:
        root = Path("/unused")
        rows = []
        for label, prefix in ((0, "a"), (1, "b")):
            for index in range(5):
                digest = f"{prefix}{index:063d}"
                rows.append(Sample(
                    sample_id=digest,
                    label=label,
                    path=root / f"{digest}.exe",
                    relative_path=f"files/{digest}.exe",
                    expected_sha256=digest,
                    malice=float(label),
                ))
        return rows

    def test_selection_is_balanced_and_deterministic(self):
        first = select_balanced(self._samples(), per_class=3, seed=20235625)
        second = select_balanced(self._samples(), per_class=3, seed=20235625)
        self.assertEqual([s.sample_id for s in first], [s.sample_id for s in second])
        self.assertEqual(sum(s.label == 0 for s in first), 3)
        self.assertEqual(sum(s.label == 1 for s in first), 3)

    def test_binary_metrics_at_threshold_boundary(self):
        rows = [
            {"label": 1, "score": 70},
            {"label": 1, "score": 69},
            {"label": 0, "score": 70},
            {"label": 0, "score": 0},
        ]
        result = binary_metrics(rows, lambda row: row["score"] >= 70)
        self.assertEqual((result["tp"], result["tn"], result["fp"], result["fn"]),
                         (1, 1, 1, 1))
        self.assertEqual(result["accuracy"], 0.5)
        self.assertEqual(result["f1"], 0.5)

    def test_zero_denominators_are_explicit(self):
        result = binary_metrics([], lambda _row: False)
        self.assertIsNone(result["accuracy"])
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["mcc"])

    def test_wilson_interval_contains_observed_rate(self):
        low, high = _wilson(90, 100)
        self.assertLess(low, 0.9)
        self.assertGreater(high, 0.9)

    def test_pe_signature_rejects_plain_mz_and_accepts_nt_pe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dos_only = root / "dos.exe"
            dos_only.write_bytes(b"MZ" + b"\0" * 100)
            pe = bytearray(132)
            pe[:2] = b"MZ"
            pe[0x3C:0x40] = (128).to_bytes(4, "little")
            pe[128:132] = b"PE\0\0"
            nt_pe = root / "nt.exe"
            nt_pe.write_bytes(pe)
            self.assertFalse(_has_pe_signature(dos_only))
            self.assertTrue(_has_pe_signature(nt_pe))

    def test_preflight_requires_expected_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            pe = bytearray(132)
            pe[:2] = b"MZ"
            pe[0x3C:0x40] = (128).to_bytes(4, "little")
            pe[128:132] = b"PE\0\0"
            path.write_bytes(pe)
            digest = hashlib.sha256(pe).hexdigest()
            sample = Sample(
                sample_id=digest,
                label=0,
                path=path,
                relative_path="files/benign/sample.exe",
                expected_sha256=digest,
                malice=0.0,
            )
            self.assertIsNone(_preflight(sample))
            mismatched = Sample(
                sample_id="0" * 64,
                label=0,
                path=path,
                relative_path="files/benign/sample.exe",
                expected_sha256="0" * 64,
                malice=0.0,
            )
            self.assertIn("SHA-256 mismatch", _preflight(mismatched))


if __name__ == "__main__":
    unittest.main()
