"""Hash-database lookup. Supports MD5/SHA1/SHA256 with optional label per hash."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional


def file_hashes(path: str | Path) -> dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


class HashDB:
    """JSON-backed hash signature DB.

    Schema:
        {
          "<hash>": {"family": "EICAR-Test-File", "severity": "test", "source": "manual"},
          ...
        }
    Hash key may be MD5, SHA1, or SHA256 (lower-case hex).
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._db: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            self._db = {}
            return
        with open(self.path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        # Normalise keys to lower-case hex
        self._db = {k.lower(): v for k, v in raw.items() if isinstance(v, dict)}

    def lookup(self, hashes: dict[str, str]) -> Optional[dict]:
        """Return signature record if any of the file's hashes match the DB."""
        for algo in ("sha256", "sha1", "md5"):
            h = hashes.get(algo, "").lower()
            if h and h in self._db:
                record = dict(self._db[h])
                record["matched_hash"] = h
                record["matched_algorithm"] = algo
                return record
        return None

    def __len__(self) -> int:
        return len(self._db)
