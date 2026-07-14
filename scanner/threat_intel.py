"""Offline exact-hash threat-intelligence feed support."""

from __future__ import annotations

import re
import mmap
from pathlib import Path
from typing import Optional


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class HashFeedDB:
    """Memory-map a sorted newline-delimited SHA-256 feed.

    Comment lines beginning with ``#`` are retained as feed metadata.  Lookup
    is offline and deterministic; updating the feed is a separate explicit
    operation performed by ``analysis/update_malwarebazaar_feed.py``.
    """

    _INDEX_CACHE: dict[tuple, tuple[int, int, list[str]]] = {}

    def __init__(self, path: str | Path, *, provider: str = "MalwareBazaar"):
        self.path = Path(path)
        self.provider = provider
        self.comments: list[str] = []
        self.error: Optional[str] = None
        self._count = 0
        self._data_offset = 0
        self._record_size = 65  # 64 lowercase hex bytes + LF
        self._handle = None
        self._mmap = None
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            self.error = f"Threat feed not found: {self.path}"
            return
        try:
            stat_info = self.path.stat()
            cache_key = (
                str(self.path.resolve()), stat_info.st_dev, stat_info.st_ino,
                stat_info.st_size, stat_info.st_mtime_ns,
            )
            cached = self._INDEX_CACHE.get(cache_key)
            if cached is not None:
                self._data_offset, self._count, cached_comments = cached
                self.comments = list(cached_comments)
                self._handle = open(self.path, "rb")
                self._mmap = mmap.mmap(self._handle.fileno(), 0, access=mmap.ACCESS_READ)
                return
            offset = 0
            previous = b""
            with open(self.path, "rb") as handle:
                for raw_line in handle:
                    stripped = raw_line.strip()
                    if not stripped:
                        offset += len(raw_line)
                        continue
                    if stripped.startswith(b"#") and self._count == 0:
                        text = stripped.lstrip(b"# ").decode("utf-8", errors="replace").strip()
                        if text and set(text) != {"#"}:
                            self.comments.append(text)
                        offset += len(raw_line)
                        continue
                    if self._count == 0:
                        self._data_offset = offset
                    if len(raw_line) != self._record_size or not SHA256_RE.fullmatch(
                        stripped.decode("ascii", errors="ignore")
                    ):
                        raise ValueError("Feed data must be fixed-width SHA256 records with LF endings")
                    digest = stripped.lower()
                    if previous and digest <= previous:
                        raise ValueError("Feed hashes must be unique and sorted")
                    previous = digest
                    self._count += 1
                    offset += len(raw_line)
            if not self._count:
                raise ValueError("Threat feed contains no SHA256 hashes")
            self._handle = open(self.path, "rb")
            self._mmap = mmap.mmap(self._handle.fileno(), 0, access=mmap.ACCESS_READ)
            self._INDEX_CACHE[cache_key] = (
                self._data_offset, self._count, list(self.comments)
            )
        except (OSError, ValueError) as exc:
            self.error = str(exc)
            self._count = 0
            self._close()

    def lookup(self, hashes: dict[str, str]) -> Optional[dict]:
        digest = str(hashes.get("sha256") or "").lower()
        if not SHA256_RE.fullmatch(digest) or self._mmap is None:
            return None
        needle = digest.encode("ascii")
        low, high = 0, self._count
        found = False
        while low < high:
            mid = (low + high) // 2
            start = self._data_offset + mid * self._record_size
            candidate = self._mmap[start:start + 64]
            if candidate < needle:
                low = mid + 1
            elif candidate > needle:
                high = mid
            else:
                found = True
                break
        if found:
            return {
                "known_malicious": True,
                "provider": self.provider,
                "matched_algorithm": "sha256",
                "matched_hash": digest,
                "source": "offline exact-hash feed",
                "feed_path": str(self.path),
            }
        return None

    def _close(self) -> None:
        if self._mmap is not None:
            self._mmap.close()
            self._mmap = None
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def __del__(self):
        self._close()

    @property
    def metadata(self) -> dict:
        last_updated = next(
            (line.split(":", 1)[1].strip().rstrip("#").strip() for line in self.comments
             if line.lower().startswith("last updated:") and ":" in line),
            None,
        )
        return {
            "provider": self.provider,
            "entries": self._count,
            "last_updated": last_updated,
            "path": str(self.path),
            "error": self.error,
            "file_size_bytes": self.path.stat().st_size if self.path.is_file() else 0,
            "lookup_mode": "mmap_binary_search",
        }

    def __len__(self) -> int:
        return self._count
