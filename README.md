# Sentinel — Project 2

Repository: <https://github.com/vuquangtien/prj2>

Sentinel is a local-first, explainable static malware-analysis platform for
Windows PE files and nested ZIP archives. It combines exact hashes, an offline
MalwareBazaar feed, YARA, PE/IOC analysis, ClamAV, a pretrained EMBER2024 model,
and optional VirusTotal hash reputation into one evidence-based report.
Sentinel is the project/application name, not a downloaded antivirus or the
name of the ML model; the external pretrained model is EMBER2024.

The project provides a web UI, HTTP API, CLI, and JSON/Markdown/HTML reports.
It never executes uploaded files.

> **Scope:** Sentinel is an educational static-analysis system. It has a
> VirusTotal-style workflow and report structure, but does not claim
> VirusTotal-equivalent detection coverage.

## Main capabilities

- Exact known-bad and exact benign-hash lookup.
- Offline binary search over 1,105,690 validated MalwareBazaar SHA-256 hashes.
- YARA matching and static PE, import, entropy, packer, signature, and IOC analysis.
- One independent local antivirus adapter: ClamAV over clamd INSTREAM.
- Pretrained EMBER2024 LightGBM inference, clearly marked as uncalibrated.
- Safe recursive ZIP inspection with depth, member, size, ratio, and ML budgets.
- Optional per-scan VirusTotal cached-report lookup using SHA-256 only.
- Explainable 0–100 score with source provenance and correlated-signal controls.

## Architecture and modules

```text
Web / API / CLI
      |
      v
Scanner orchestration
      |
      +-- Hash and reputation
      +-- YARA
      +-- PE / IOC / Authenticode
      +-- ClamAV
      +-- EMBER2024
      +-- Safe ZIP recursion
      |
      v
Scoring and report generation
      |
      +-- Optional VirusTotal SHA-256 enrichment
```

| Module | Responsibility |
|---|---|
| `scanner/core.py` | Coordinates scans and produces the versioned result schema. |
| `scanner/scoring.py` | Aggregates evidence, applies caps, correlation controls, confidence, and verdict bands. |
| `scanner/engines.py` | Normalised module format and ClamAV adapter. |
| `scanner/ml.py` | Isolated EMBER2024 worker adapter and thresholds. |
| `scanner/threat_intel.py` | Memory-mapped MalwareBazaar SHA-256 lookup. |
| `scanner/hashdb.py` / `reputation.py` | Known-bad and exact benign-hash databases. |
| `scanner/yara_engine.py` | Compile-once YARA wrapper and match evidence. |
| `scanner/pe.py` / `signature.py` | PE structure, imports, entropy, IOC, packer, anomaly, and Authenticode context. |
| `scanner/containers.py` | Content-based ZIP detection and bounded recursive scanning. |
| `scanner/virustotal.py` | Opt-in SHA-256-only cached-report enrichment. |
| `scanner/reporting.py` | Markdown and standalone HTML reports. |
| `server.py` / `web/` | FastAPI endpoints and browser interface. |
| `cli.py` | File/directory scanning and CI-friendly exit status. |
| `analysis/` | Feed updater, EMBER setup/worker, corpus tools, and EICAR verification. |

Detailed design documentation is available in [docs/](docs/).

## Requirements

- Python 3.10 or newer; Python 3.12 is recommended.
- Podman and `nc` for the recommended ClamAV stack.
- Internet access only when installing dependencies, downloading the EMBER model,
  refreshing MalwareBazaar, or using optional VirusTotal enrichment.

### Verified development environment

| Component | Version |
|---|---:|
| Fedora / Linux | 40 / 6.14.5 x86-64 |
| Python | 3.12.10 |
| FastAPI / Uvicorn | 0.115.11 / 0.34.0 |
| pefile / yara-python | 2024.8.26 / 4.5.4 |
| python-multipart | 0.0.20 |
| cryptography / Jinja2 | 41.0.7 / 3.1.5 |
| pytest | 8.3.5 |
| Podman / ClamAV | 5.4.2 / 1.5.3 |
| thrember / LightGBM / signify | 0.1.0 / 4.6.0 / 0.7.1 |
| Node.js (frontend syntax check) | 22.22.1 |

## Installation

```bash
cd /path/to/prj2
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For tests:

```bash
python -m pip install -r requirements-dev.txt
```

Optional local data/model preparation:

```bash
# Install the isolated EMBER2024 runtime and verified model.
analysis/setup_ember2024.sh

# Build the full local MalwareBazaar SHA-256 snapshot.
python analysis/update_malwarebazaar_feed.py --scope full
```

The downloaded model and full threat feed are intentionally excluded from Git.

## Run the project

### Recommended web stack

```bash
source .venv/bin/activate
./start-with-clamav.sh --host 127.0.0.1 --port 8000
```

The script creates or reuses the `sentinel-clamav` container, waits for clamd,
and starts Sentinel. Keep the terminal open, then visit:

- Web UI: <http://127.0.0.1:8000>
- API documentation: <http://127.0.0.1:8000/docs>
- Health status: <http://127.0.0.1:8000/api/health>

Stop Sentinel with `Ctrl+C`. Stop the persistent ClamAV container, if needed,
with `podman stop sentinel-clamav`.

### Core-only web mode

```bash
source .venv/bin/activate
python server.py --host 127.0.0.1 --port 8000
```

This mode works without Podman, but the report will correctly show ClamAV as
unavailable.

### CLI

```bash
python cli.py -f /path/to/file.exe
python cli.py -d /path/to/directory/
python cli.py -f /path/to/file.exe --report html -o report.html
```

The CLI returns exit code `1` when any result reaches 70/100 or higher.

### API

```bash
curl -fsS -F 'file=@/path/to/file.exe' http://127.0.0.1:8000/api/scan -o sentinel-report.json
```

## Optional VirusTotal enrichment

```bash
export SENTINEL_VT_API_KEY='your-server-side-key'
./start-with-clamav.sh --host 127.0.0.1 --port 8000
```

Enable the checkbox for an individual web scan or call
`/api/scan?remote_hash=true`. Sentinel sends only the top-level SHA-256; it
does not upload file bytes or request a rescan. Never commit the API key.

## Verification

```bash
env SENTINEL_CLAMD_HOST=127.0.0.1 SENTINEL_CLAMD_PORT=3310 python3 -m pytest -q

env SENTINEL_CLAMD_HOST=127.0.0.1 SENTINEL_CLAMD_PORT=3310 python analysis/verify_eicar_matrix.py
```

Latest verified results:

- Regression suite: **46/46 passed**.
- EICAR/archive acceptance matrix: **7/7 passed**.
- DikeDataset balanced PE pilot (500 files, score >= 70): **98.8% recall,
  2.4% FPR, 98.21% F1**; see [benchmark results](docs/dike-benchmark-results.md).
- EICAR safe test artifact: **Malicious, 100/100**.
- Known documented MalwareBazaar digest: **Malicious, 95/100** by exact feed match.

## Important interpretation and safety notes

- `No detection` means no configured detector matched; it does not prove a file is safe.
- Real malware must not be executed on the host. Future dynamic analysis belongs
  in a separate Windows VM with snapshot rollback and controlled networking.
- Static analysis can miss runtime decryption, memory-only payloads, delayed
  behaviour, and new variants.
- ZIP is the only supported archive format; encrypted members are reported but
  passwords are not guessed.
- The model is pretrained rather than self-trained, and its score is not a
  calibrated malware probability.
- Local samples, API secrets, the threat-feed snapshot, and downloaded model
  must not be committed to a public repository.

## Reports and further documentation

- [GitHub repository](https://github.com/vuquangtien/prj2)
- [Project 2 report PDF](GRADUATION_THESIS_TEMPLATE__ENG_VER___1_/PROJECT_2_REPORT.pdf)
- [Vietnamese project report](BAO_CAO.md)
- [Architecture](docs/architecture.md)
- [Scanner modules](docs/scanner-modules.md)
- [Scoring and detection](docs/scoring-and-detection.md)
- [API and CLI](docs/api-and-cli.md)
- [Threat model](docs/threat-model.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)
