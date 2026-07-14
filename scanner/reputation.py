"""Exact benign-hash reputation lookup.

This is intentionally narrow: if a file matches a known clean corpus hash, we
use that as a low-risk calibration signal. It is not a filename allowlist.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional


class ReputationDB:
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
        self._db = {k.lower(): v for k, v in raw.items() if isinstance(v, dict)}

    def lookup(self, hashes: dict[str, str]) -> Optional[dict]:
        for algo in ("sha256", "sha1", "md5"):
            digest = (hashes.get(algo) or "").lower()
            if digest and digest in self._db:
                record = dict(self._db[digest])
                record["matched_hash"] = digest
                record["matched_algorithm"] = algo
                record["exact_benign"] = True
                return record
        return None

    def __len__(self) -> int:
        return len(self._db)
