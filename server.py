"""FastAPI server: serves the web UI and exposes /api/scan."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from scanner import core
from scanner.core import Scanner
from scanner.virustotal import VirusTotalHashLookup, apply_remote_reputation

ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
ANALYSIS_DIR = ROOT / "analysis"
CORPUS_SUMMARY_PATH = ANALYSIS_DIR / "results" / "summary.json"
DEMO_SAMPLES = {
    "eicar": ANALYSIS_DIR / "_eicar.com",
    "notepad": ROOT / "samples" / "notepad.exe",
    "test": ROOT / "samples" / "test.exe",
}

# Cap upload size to avoid running PE analysis on absurdly large files.
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MiB

app = FastAPI(title="Sentinel Malware Scanner", version=core.ENGINE_VERSION)
scanner = Scanner()
virustotal = VirusTotalHashLookup()


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "engine_version": core.ENGINE_VERSION,
        "report_schema_version": core.REPORT_SCHEMA_VERSION,
        "hash_db_size": scanner.hash_db_size,
        "reputation_db_size": scanner.reputation_db_size,
        "threat_feed_size": len(scanner.threat_db),
        "yara_compiled": scanner.yara_error is None,
        "yara_error": scanner.yara_error,
        "capabilities": scanner.capabilities,
        "external_reputation": virustotal.metadata,
    }


@app.get("/api/engines")
def engine_status() -> dict:
    adapters = scanner.capabilities.get("engine_adapters", [])
    return {
        "engine_version": core.ENGINE_VERSION,
        "analysis_modules": [
            "EMBER2024 PE LightGBM",
            "MalwareBazaar intelligence",
            "Sentinel signature database",
            "YARA rules",
            "PE structural analysis",
            "Capability analysis",
            "Embedded IOC analysis",
            "Archive inspector",
            "Benign reputation",
        ],
        "independent_antivirus_adapters": adapters,
        "machine_learning_adapters": scanner.capabilities.get("model_adapters", []),
        "external_reputation_providers": [virustotal.metadata],
        "disclaimer": (
            "Analysis modules are correlated signals and are not presented as "
            "independent antivirus vendors."
        ),
    }


@app.get("/api/corpus-summary")
def corpus_summary() -> dict:
    if CORPUS_SUMMARY_PATH.is_file():
        return json.loads(CORPUS_SUMMARY_PATH.read_text(encoding="utf-8"))
    return {"error": "Corpus summary unavailable"}


@app.get("/api/demo-samples")
def demo_samples() -> dict:
    return {
        "samples": [
            {"id": sample_id, "name": path.name, "path": str(path), "exists": path.is_file()}
            for sample_id, path in DEMO_SAMPLES.items()
        ]
    }


@app.post("/api/demo-samples/{sample_id}/scan")
async def demo_sample_scan(sample_id: str) -> JSONResponse:
    path = DEMO_SAMPLES.get(sample_id)
    if path is None:
        raise HTTPException(status_code=404, detail="Unknown demo sample")
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Demo sample missing on disk")
    payload = (await run_in_threadpool(scanner.scan, path)).to_dict()
    payload["file"]["path"] = str(path)
    apply_remote_reputation(
        payload, virustotal.not_requested(payload.get("hashes", {}).get("sha256", ""))
    )
    return JSONResponse(payload)


@app.post("/api/scan")
async def api_scan(file: UploadFile = File(...), remote_hash: bool = False) -> JSONResponse:
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename")

    suffix = Path(file.filename).suffix or ".bin"
    written = 0
    tmp_path: str
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp_path = tmp.name
        while True:
            chunk = await file.read(1 << 16)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_UPLOAD_BYTES:
                tmp.close()
                os.unlink(tmp_path)
                raise HTTPException(status_code=413,
                                    detail=f"File exceeds {MAX_UPLOAD_BYTES // (1024*1024)} MiB limit")
            tmp.write(chunk)

    try:
        # Static analysis is CPU / disk bound. Keep it off the ASGI event loop
        # so health checks and other requests remain responsive during scans.
        result = await run_in_threadpool(scanner.scan, tmp_path)
        payload = result.to_dict()
        # Replace the tempfile path with the original filename — users care
        # about what they uploaded, not where we staged it.
        payload["file"]["path"] = file.filename
        payload["file"]["name"] = file.filename
        if remote_hash:
            remote = await run_in_threadpool(
                virustotal.lookup, payload.get("hashes", {}).get("sha256", "")
            )
        else:
            remote = virustotal.not_requested(payload.get("hashes", {}).get("sha256", ""))
        apply_remote_reputation(payload, remote)
        return JSONResponse(payload)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


# --- Static UI -------------------------------------------------------------

app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


def main() -> None:
    parser = argparse.ArgumentParser(description="Malware scanner web server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()
    import uvicorn
    uvicorn.run("server:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
