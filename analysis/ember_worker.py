#!/usr/bin/env python3
"""Isolated one-shot EMBER2024 inference worker.

This script is executed with the dedicated .venv-ember2024 interpreter.  It
prints one JSON object and never executes the sample.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import time
from pathlib import Path

import lightgbm as lgb
import thrember


MAX_FILE_BYTES = 100 * 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--file", required=True)
    parser.add_argument("--malicious-threshold", type=float, default=0.90)
    parser.add_argument("--suspicious-threshold", type=float, default=0.70)
    args = parser.parse_args()

    sample_path = Path(args.file)
    model_path = Path(args.model)
    if sample_path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("Sample exceeds the EMBER2024 100 MiB limit.")
    sample = sample_path.read_bytes()
    started = time.perf_counter()
    model = lgb.Booster(model_file=str(model_path))
    # The upstream feature extractor may print unknown pefile warnings. Capture
    # those so stdout stays a strict machine-readable JSON channel.
    diagnostics = io.StringIO()
    with contextlib.redirect_stdout(diagnostics):
        score = float(thrember.predict_sample(model, sample))

    if score >= args.malicious_threshold:
        result = "malicious"
    elif score >= args.suspicious_threshold:
        result = "suspicious"
    else:
        result = "undetected"
    payload = {
        "status": "completed",
        "result": result,
        "model_score": score,
        "calibrated_probability": False,
        "model_id": "EMBER2024_PE",
        "feature_schema": "EMBER2024_v3_thrember",
        "model_artifact_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "malicious_threshold": args.malicious_threshold,
        "suspicious_threshold": args.suspicious_threshold,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "diagnostics_count": len(diagnostics.getvalue().splitlines()),
    }
    print(json.dumps(payload, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
