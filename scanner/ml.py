"""Optional local machine-learning detector adapters."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path


_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PYTHON = _ROOT / ".venv-ember2024" / "bin" / "python"
DEFAULT_WORKER = _ROOT / "analysis" / "ember_worker.py"
DEFAULT_MODEL = _ROOT / "data" / "models" / "EMBER2024_PE.model"
EXPECTED_MODEL_SHA256 = "4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"


def _result(*, status: str, result: str, detection: str, evidence: str,
            duration_ms: int = 0, **extra) -> dict:
    return {
        "id": "ember2024",
        "name": "EMBER2024 PE LightGBM",
        "kind": "machine_learning",
        "status": status,
        "result": result,
        "flagged": result in {"malicious", "suspicious"},
        "detection": detection,
        "evidence": evidence,
        "version": "EMBER2024 feature v3",
        "duration_ms": duration_ms,
        **extra,
    }


class Ember2024Engine:
    """Runs the official EMBER2024 PE model in a dedicated Python venv."""

    def __init__(
        self,
        python_path: str | Path = DEFAULT_PYTHON,
        worker_path: str | Path = DEFAULT_WORKER,
        model_path: str | Path = DEFAULT_MODEL,
        *,
        timeout_seconds: int = 60,
        malicious_threshold: float = 0.90,
        suspicious_threshold: float = 0.70,
    ):
        self.python_path = Path(python_path)
        self.worker_path = Path(worker_path)
        self.model_path = Path(model_path)
        self.timeout_seconds = timeout_seconds
        self.malicious_threshold = malicious_threshold
        self.suspicious_threshold = suspicious_threshold

    @property
    def available(self) -> bool:
        return (self.python_path.is_file() and self.worker_path.is_file()
                and self.model_path.is_file())

    @property
    def metadata(self) -> dict:
        return {
            "name": "EMBER2024 PE LightGBM",
            "kind": "machine_learning",
            "available": self.available,
            "model_id": "EMBER2024_PE",
            "feature_schema": "EMBER2024_v3_thrember",
            "model_artifact_sha256": EXPECTED_MODEL_SHA256,
            "malicious_threshold": self.malicious_threshold,
            "suspicious_threshold": self.suspicious_threshold,
            "calibrated_probability": False,
            "timeout_seconds": self.timeout_seconds,
            "source": "FutureComputing4AI/EMBER2024",
            "license": "Apache-2.0",
        }

    def scan(self, path: str | Path, *, is_pe: bool) -> dict:
        if not is_pe:
            return _result(
                status="not_applicable", result="not_applicable",
                detection="Not applicable", evidence="EMBER2024 PE model only evaluates PE files.",
            )
        if not self.available:
            return _result(
                status="unavailable", result="unavailable",
                detection="Model unavailable",
                evidence="Run analysis/setup_ember2024.sh to install the isolated runtime and model.",
            )

        started = time.perf_counter()
        command = [
            str(self.python_path), str(self.worker_path),
            "--model", str(self.model_path), "--file", str(path),
            "--malicious-threshold", str(self.malicious_threshold),
            "--suspicious-threshold", str(self.suspicious_threshold),
        ]
        try:
            completed = subprocess.run(
                command, capture_output=True, text=True, timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _result(
                status="error", result="error", detection="Model timed out",
                evidence=f"EMBER2024 exceeded the {self.timeout_seconds}-second limit.",
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        except OSError as exc:
            return _result(
                status="error", result="error", detection="Model runtime error",
                evidence=str(exc), duration_ms=int((time.perf_counter() - started) * 1000),
            )

        duration_ms = int((time.perf_counter() - started) * 1000)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "Model worker failed.").strip()[-500:]
            return _result(
                status="error", result="error", detection="Model worker failed",
                evidence=detail, duration_ms=duration_ms,
            )
        try:
            payload = json.loads(completed.stdout)
            score = float(payload["model_score"])
            result = str(payload["result"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            return _result(
                status="error", result="error", detection="Invalid model output",
                evidence="EMBER2024 worker did not return its versioned JSON result.",
                duration_ms=duration_ms,
            )

        label = {
            "malicious": "High model score",
            "suspicious": "Elevated model score",
            "undetected": "Below model thresholds",
        }.get(result, result)
        return _result(
            status="completed", result=result, detection=label,
            evidence=(
                f"Uncalibrated model score {score:.4f}; malicious threshold "
                f"{self.malicious_threshold:.2f}, suspicious threshold "
                f"{self.suspicious_threshold:.2f}."
            ),
            duration_ms=duration_ms,
            model_score=score,
            calibrated_probability=False,
            model_id=payload.get("model_id"),
            feature_schema=payload.get("feature_schema"),
            model_artifact_sha256=payload.get("model_artifact_sha256"),
            malicious_threshold=self.malicious_threshold,
            suspicious_threshold=self.suspicious_threshold,
        )

    @staticmethod
    def skipped_budget() -> dict:
        return _result(
            status="not_analyzed", result="not_analyzed",
            detection="ML budget reached",
            evidence="The shared archive ML-inference budget was exhausted.",
        )
