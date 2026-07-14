"""Safe container inspection primitives.

ZIP members are streamed into private temporary files instead of being
extracted by name.  This makes path traversal impossible and lets the caller
reuse the normal file scanner while enforcing one budget across nested
archives.
"""

from __future__ import annotations

import os
import stat
import tempfile
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Optional


@dataclass(frozen=True)
class ArchivePolicy:
    max_depth: int = 3
    max_members: int = 200
    max_member_bytes: int = 50 * 1024 * 1024
    max_total_extracted_bytes: int = 200 * 1024 * 1024
    max_compression_ratio: float = 200.0
    max_ml_scans: int = 8

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ArchiveBudget:
    members_seen: int = 0
    total_extracted_bytes: int = 0
    ml_scans: int = 0


def detect(path: str | Path) -> Optional[str]:
    """Detect supported containers by content, never by filename alone."""
    try:
        return "zip" if zipfile.is_zipfile(path) else None
    except OSError:
        return None


def _display_name(raw_name: str) -> tuple[str, bool]:
    """Return a harmless display path and whether traversal was neutralised."""
    normalised = raw_name.replace("\\", "/")
    pure = PurePosixPath(normalised)
    unsafe = pure.is_absolute() or any(part == ".." for part in pure.parts)
    parts = [part for part in pure.parts if part not in {"", ".", "..", "/"}]
    return "/".join(parts) or "unnamed-member", unsafe


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def inspect_zip(
    path: str | Path,
    *,
    virtual_path: str,
    depth: int,
    policy: ArchivePolicy,
    budget: ArchiveBudget,
    scan_child: Callable[[Path, str, str, int, ArchiveBudget], dict],
) -> dict:
    """Safely stream and scan ZIP members using ``scan_child``.

    ``depth`` is the depth of this archive, where the uploaded/root archive is
    zero.  The same mutable budget is passed into nested scans.
    """
    result = {
        "is_archive": True,
        "format": "zip",
        "depth": depth,
        "policy": policy.to_dict(),
        "declared_members": 0,
        "scanned_members": 0,
        "skipped_members": 0,
        "total_extracted_bytes": 0,
        "warnings": [],
        "children": [],
    }

    if depth >= policy.max_depth:
        result["warnings"].append(
            f"Archive expansion stopped at configured depth {policy.max_depth}."
        )
        return result

    start_bytes = budget.total_extracted_bytes
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        result["warnings"].append(f"ZIP open failed: {exc}")
        return result

    with archive:
        infos = archive.infolist()
        result["declared_members"] = len(infos)
        for index, info in enumerate(infos):
            if info.is_dir():
                continue
            if budget.members_seen >= policy.max_members:
                result["warnings"].append(
                    f"Global member limit reached ({policy.max_members}); remaining entries skipped."
                )
                result["skipped_members"] += sum(
                    1 for candidate in infos[index:] if not candidate.is_dir()
                )
                break

            budget.members_seen += 1
            display_name, had_traversal = _display_name(info.filename)
            if had_traversal:
                result["warnings"].append(
                    f"Neutralised unsafe member path: {info.filename!r}."
                )
            if info.flag_bits & 0x1:
                result["warnings"].append(f"Encrypted member skipped: {display_name}.")
                result["skipped_members"] += 1
                continue
            if _is_symlink(info):
                result["warnings"].append(f"Symbolic-link member skipped: {display_name}.")
                result["skipped_members"] += 1
                continue
            if info.file_size > policy.max_member_bytes:
                result["warnings"].append(
                    f"Member exceeds {policy.max_member_bytes} byte limit: {display_name}."
                )
                result["skipped_members"] += 1
                continue
            ratio = info.file_size / max(info.compress_size, 1)
            if ratio > policy.max_compression_ratio:
                result["warnings"].append(
                    f"Suspicious compression ratio {ratio:.1f}:1; skipped {display_name}."
                )
                result["skipped_members"] += 1
                continue
            remaining = policy.max_total_extracted_bytes - budget.total_extracted_bytes
            if info.file_size > remaining:
                result["warnings"].append(
                    f"Global extraction budget exhausted before {display_name}."
                )
                result["skipped_members"] += 1
                continue

            suffix = Path(display_name).suffix[:16]
            tmp_path: Optional[Path] = None
            extracted = 0
            try:
                with archive.open(info, "r") as source, tempfile.NamedTemporaryFile(
                    delete=False, suffix=suffix
                ) as target:
                    tmp_path = Path(target.name)
                    while True:
                        chunk = source.read(1 << 16)
                        if not chunk:
                            break
                        extracted += len(chunk)
                        if extracted > policy.max_member_bytes:
                            raise ValueError("member expanded beyond configured size")
                        if budget.total_extracted_bytes + len(chunk) > policy.max_total_extracted_bytes:
                            raise ValueError("global extraction budget exhausted")
                        target.write(chunk)
                        budget.total_extracted_bytes += len(chunk)

                child_virtual_path = f"{virtual_path}!{display_name}"
                child = scan_child(
                    tmp_path, display_name, child_virtual_path, depth + 1, budget
                )
                child["archive_member"] = {
                    "original_name": info.filename,
                    "compressed_size": info.compress_size,
                    "uncompressed_size": extracted,
                    "compression_ratio": round(ratio, 2),
                    "crc32": f"{info.CRC:08x}",
                }
                result["children"].append(child)
                result["scanned_members"] += 1
            except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
                budget.total_extracted_bytes -= extracted
                result["warnings"].append(f"Failed to inspect {display_name}: {exc}")
                result["skipped_members"] += 1
            finally:
                if tmp_path is not None:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

    result["total_extracted_bytes"] = budget.total_extracted_bytes - start_bytes
    return result
