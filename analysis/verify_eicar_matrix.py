"""Reproducible EICAR coverage and archive-safety acceptance check."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.containers import ArchivePolicy  # noqa: E402
from scanner.core import Scanner  # noqa: E402


EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def zipped(name: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
    return buffer.getvalue()


def main() -> int:
    single = zipped("eicar.com", EICAR)
    cases = {
        "raw-eicar.com": EICAR,
        "renamed-eicar.txt": EICAR,
        "whitespace-eicar.txt": EICAR + b"\r\n",
        "single-layer.zip": single,
        "double-layer.zip": zipped("single-layer.zip", single),
        "content-detected.dat": single,
    }
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scanner = Scanner()
        for name, content in cases.items():
            path = root / name
            path.write_bytes(content)
            result = scanner.scan(path)
            rows.append({
                "case": name,
                "score": result.score,
                "verdict": result.verdict,
                "archive": bool(result.container.get("is_archive")),
                "pass": result.score == 100 and result.verdict_key == "malicious",
            })

        bomb_path = root / "bomb-like.zip"
        bomb_path.write_bytes(zipped("zeros.bin", b"\0" * 1_000_000))
        guarded = Scanner(archive_policy=ArchivePolicy(max_compression_ratio=10.0)).scan(bomb_path)
        rows.append({
            "case": "zip-bomb-guard",
            "score": guarded.score,
            "verdict": guarded.verdict,
            "archive": True,
            "pass": (guarded.container.get("skipped_members") == 1
                     and guarded.verdict_key == "suspicious"),
            "warnings": guarded.container.get("warnings"),
        })

    print(json.dumps({"suite": "EICAR container matrix", "results": rows}, indent=2))
    return 0 if all(row["pass"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
