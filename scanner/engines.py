"""Standardized analysis-module results and optional antivirus adapters.

The rows produced here intentionally distinguish Sentinel's correlated static
modules from independent antivirus products.  This makes the report useful in
a VirusTotal-like table without pretending that one scanner is many vendors.
"""

from __future__ import annotations

import re
import os
import shutil
import socket
import struct
import subprocess
import time
from importlib import metadata
from pathlib import Path
from typing import Iterable


FLAGGED_RESULTS = {"malicious", "suspicious"}


def _package_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def _row(
    module_id: str,
    name: str,
    kind: str,
    *,
    status: str = "completed",
    result: str = "undetected",
    detection: str = "No detection",
    evidence: str = "No configured indicator matched.",
    version: str | None = None,
    duration_ms: int = 0,
) -> dict:
    return {
        "id": module_id,
        "name": name,
        "kind": kind,
        "status": status,
        "result": result,
        "flagged": result in FLAGGED_RESULTS,
        "detection": detection,
        "evidence": evidence,
        "version": version,
        "duration_ms": duration_ms,
    }


class ClamAVEngine:
    """Adapter for a local ``clamd`` service or ``clamscan`` binary.

    ``clamd`` is preferred when ``SENTINEL_CLAMD_HOST`` is set because its
    signature database stays resident instead of being loaded for every file.
    Files are transferred with the length-prefixed INSTREAM protocol.
    """

    def __init__(self, binary: str | None = None, timeout_seconds: int = 45):
        self.timeout_seconds = timeout_seconds
        self.clamd_host = os.environ.get("SENTINEL_CLAMD_HOST")
        try:
            self.clamd_port = int(os.environ.get("SENTINEL_CLAMD_PORT", "3310"))
        except ValueError:
            self.clamd_port = 3310
        self.transport = "clamd_instream" if self.clamd_host else "clamscan"
        self.binary = None if self.clamd_host else shutil.which(binary or "clamscan")
        self.version = self._read_version()

    def _read_version(self) -> str | None:
        if self.clamd_host:
            try:
                return self._clamd_command("VERSION", timeout=3)[:160]
            except OSError:
                return None
        if not self.binary:
            return None
        try:
            completed = subprocess.run(
                [self.binary, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        first_line = (completed.stdout or completed.stderr).strip().splitlines()
        return first_line[0][:160] if first_line else None

    def _clamd_command(self, command: str, *, timeout: int | float) -> str:
        if not self.clamd_host:
            raise OSError("clamd host is not configured")
        with socket.create_connection((self.clamd_host, self.clamd_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"z" + command.encode("ascii") + b"\0")
            return self._recv_clamd(sock)

    @staticmethod
    def _recv_clamd(sock: socket.socket) -> str:
        chunks: list[bytes] = []
        total = 0
        while total < 65536:
            chunk = sock.recv(min(4096, 65536 - total))
            if not chunk:
                break
            if b"\0" in chunk:
                before, _sep, _after = chunk.partition(b"\0")
                chunks.append(before)
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace").strip()

    @property
    def metadata(self) -> dict:
        return {
            "name": "ClamAV",
            "kind": "independent_antivirus",
            "available": bool(self.version if self.clamd_host else self.binary),
            "transport": self.transport,
            "binary": self.binary,
            "host": self.clamd_host,
            "port": self.clamd_port if self.clamd_host else None,
            "version": self.version,
            "timeout_seconds": self.timeout_seconds,
        }

    def scan(self, path: str | Path) -> dict:
        if self.clamd_host:
            return self._scan_clamd(path)
        if not self.binary:
            return _row(
                "clamav",
                "ClamAV",
                "independent_antivirus",
                status="unavailable",
                result="unavailable",
                detection="Engine unavailable",
                evidence="Install clamscan to enable this independent antivirus adapter.",
            )

        started = time.perf_counter()
        try:
            completed = subprocess.run(
                [self.binary, "--stdout", "--no-summary", str(path)],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _row(
                "clamav",
                "ClamAV",
                "independent_antivirus",
                status="error",
                result="error",
                detection="Scan timed out",
                evidence=f"ClamAV exceeded the {self.timeout_seconds}-second limit.",
                version=self.version,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        except OSError as exc:
            return _row(
                "clamav",
                "ClamAV",
                "independent_antivirus",
                status="error",
                result="error",
                detection="Engine error",
                evidence=str(exc),
                version=self.version,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )

        duration_ms = int((time.perf_counter() - started) * 1000)
        output = "\n".join(filter(None, (completed.stdout, completed.stderr))).strip()
        if completed.returncode == 1:
            match = re.search(r":\s*(.+?)\s+FOUND\s*$", output, re.MULTILINE)
            signature = match.group(1) if match else "Malware detected"
            return _row(
                "clamav",
                "ClamAV",
                "independent_antivirus",
                result="malicious",
                detection=signature,
                evidence="The local ClamAV engine returned an infected result.",
                version=self.version,
                duration_ms=duration_ms,
            )
        if completed.returncode == 0:
            return _row(
                "clamav",
                "ClamAV",
                "independent_antivirus",
                evidence="The local ClamAV engine returned no detection.",
                version=self.version,
                duration_ms=duration_ms,
            )
        return _row(
            "clamav",
            "ClamAV",
            "independent_antivirus",
            status="error",
            result="error",
            detection="Engine error",
            evidence=(output[-500:] or f"clamscan exited with status {completed.returncode}"),
            version=self.version,
            duration_ms=duration_ms,
        )

    def _scan_clamd(self, path: str | Path) -> dict:
        started = time.perf_counter()
        try:
            with socket.create_connection(
                (self.clamd_host, self.clamd_port), timeout=5
            ) as sock:
                sock.settimeout(self.timeout_seconds)
                sock.sendall(b"zINSTREAM\0")
                with open(path, "rb") as sample:
                    while chunk := sample.read(1 << 20):
                        sock.sendall(struct.pack(">I", len(chunk)))
                        sock.sendall(chunk)
                sock.sendall(struct.pack(">I", 0))
                response = self._recv_clamd(sock)
        except (socket.timeout, TimeoutError):
            return _row(
                "clamav", "ClamAV", "independent_antivirus",
                status="error", result="error", detection="Scan timed out",
                evidence=f"clamd exceeded the {self.timeout_seconds}-second limit.",
                version=self.version,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        except OSError as exc:
            return _row(
                "clamav", "ClamAV", "independent_antivirus",
                status="unavailable", result="unavailable", detection="Engine unavailable",
                evidence=f"clamd connection failed: {exc}", version=self.version,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )

        duration_ms = int((time.perf_counter() - started) * 1000)
        if response.endswith(" FOUND"):
            signature = response.rsplit(":", 1)[-1].removesuffix(" FOUND").strip()
            return _row(
                "clamav", "ClamAV", "independent_antivirus",
                result="malicious", detection=signature or "Malware detected",
                evidence="The local clamd service returned an infected result.",
                version=self.version, duration_ms=duration_ms,
            )
        if response.endswith(" OK"):
            return _row(
                "clamav", "ClamAV", "independent_antivirus",
                evidence="The local clamd service returned no detection.",
                version=self.version, duration_ms=duration_ms,
            )
        return _row(
            "clamav", "ClamAV", "independent_antivirus",
            status="error", result="error", detection="Engine error",
            evidence=response[-500:] or "clamd returned an empty response.",
            version=self.version, duration_ms=duration_ms,
        )


def _local_signature_row(hash_match: dict | None) -> dict:
    if not hash_match:
        return _row(
            "local_hashes", "Sentinel signature database", "exact_hash",
            evidence="No MD5, SHA-1 or SHA-256 entry matched the local signature database.",
        )
    family = hash_match.get("family", "known-bad")
    return _row(
        "local_hashes", "Sentinel signature database", "exact_hash",
        result="malicious", detection=str(family),
        evidence=f"Exact {hash_match.get('matched_algorithm', 'hash').upper()} match.",
    )


def _threat_feed_row(threat_hit: dict | None, feed_metadata: dict) -> dict:
    if feed_metadata.get("error"):
        return _row(
            "malwarebazaar", "MalwareBazaar intelligence", "threat_intelligence",
            status="error", result="error", detection="Feed error",
            evidence=str(feed_metadata["error"]),
        )
    if not feed_metadata.get("entries"):
        return _row(
            "malwarebazaar", "MalwareBazaar intelligence", "threat_intelligence",
            status="unavailable", result="unavailable", detection="Feed unavailable",
            evidence="No MalwareBazaar hashes are loaded.",
        )
    if threat_hit and threat_hit.get("known_malicious"):
        return _row(
            "malwarebazaar", "MalwareBazaar intelligence", "threat_intelligence",
            result="malicious", detection="Known malware",
            evidence=f"Exact SHA-256 match in {feed_metadata.get('entries', 0):,} loaded hashes.",
        )
    return _row(
        "malwarebazaar", "MalwareBazaar intelligence", "threat_intelligence",
        evidence=f"No exact match in {feed_metadata.get('entries', 0):,} loaded hashes.",
    )


def _yara_row(yara_matches: Iterable[dict], compile_error: str | None) -> dict:
    matches = [m for m in yara_matches if m.get("rule") != "_engine_error"]
    engine_errors = [m for m in yara_matches if m.get("rule") == "_engine_error"]
    if compile_error or engine_errors:
        detail = compile_error or engine_errors[0].get("meta", {}).get("error", "YARA error")
        return _row(
            "yara", "YARA rules", "rule_engine", status="error", result="error",
            detection="Engine error", evidence=str(detail), version=_package_version("yara-python"),
        )
    if not matches:
        return _row(
            "yara", "YARA rules", "rule_engine",
            evidence="No compiled YARA rule matched.", version=_package_version("yara-python"),
        )
    severities = {str(m.get("meta", {}).get("severity", "")).lower() for m in matches}
    malicious = bool(severities & {"high", "critical", "test"})
    rules = [str(m.get("rule", "?")) for m in matches]
    return _row(
        "yara", "YARA rules", "rule_engine",
        result="malicious" if malicious else "suspicious",
        detection=", ".join(rules[:3]) + (" …" if len(rules) > 3 else ""),
        evidence=f"{len(rules)} compiled rule(s) matched the file.",
        version=_package_version("yara-python"),
    )


def _pe_row(pe_findings: dict, breakdown: dict) -> dict:
    if not pe_findings.get("is_pe"):
        return _row(
            "pe_structure", "PE structural analysis", "static_analysis",
            status="not_applicable", result="not_applicable", detection="Not applicable",
            evidence="The file is not a Windows PE image.", version=_package_version("pefile"),
        )
    anomalies = pe_findings.get("anomalies") or []
    bucket = int(breakdown.get("pe", 0))
    if bucket >= 14:
        return _row(
            "pe_structure", "PE structural analysis", "static_analysis",
            result="suspicious", detection="Structural anomalies",
            evidence=f"{len(anomalies)} anomaly record(s), structural score {bucket}.",
            version=_package_version("pefile"),
        )
    return _row(
        "pe_structure", "PE structural analysis", "static_analysis",
        evidence=(f"{len(anomalies)} low-weight anomaly record(s)." if anomalies
                  else "No configured high-risk PE anomaly was found."),
        version=_package_version("pefile"),
    )


def _capability_row(pe_findings: dict, breakdown: dict) -> dict:
    if not pe_findings.get("is_pe"):
        return _row(
            "capabilities", "Capability analysis", "static_analysis",
            status="not_applicable", result="not_applicable", detection="Not applicable",
            evidence="Capability imports are only evaluated for PE files.",
        )
    groups = pe_findings.get("suspicious_apis") or {}
    bucket = int(breakdown.get("imports", 0)) + int(breakdown.get("correlation", 0))
    if bucket >= 14:
        return _row(
            "capabilities", "Capability analysis", "static_analysis",
            result="suspicious", detection="Suspicious capability chain",
            evidence=f"{len(groups)} API group(s), capability score {bucket}.",
        )
    return _row(
        "capabilities", "Capability analysis", "static_analysis",
        evidence=(f"Observed {len(groups)} API group(s), but no strong malicious chain."
                  if groups else "No watched capability group was imported."),
    )


def _ioc_row(iocs: dict, breakdown: dict) -> dict:
    flags = iocs.get("behavior_flags") or []
    bucket = int(breakdown.get("behavior", 0))
    if bucket >= 8:
        return _row(
            "embedded_iocs", "Embedded IOC analysis", "static_analysis",
            result="suspicious", detection=str(flags[0]) if flags else "Embedded behavior",
            evidence=f"{len(flags)} behavior flag(s), IOC score {bucket}.",
        )
    return _row(
        "embedded_iocs", "Embedded IOC analysis", "static_analysis",
        evidence="No strong embedded behavior string was found.",
    )


def _archive_row(container: dict) -> dict:
    if not container.get("is_archive"):
        return _row(
            "archive", "Archive inspector", "container_analysis",
            status="not_applicable", result="not_applicable", detection="Not applicable",
            evidence="The file is not a supported archive.",
        )
    children = container.get("children") or []
    strongest = max(children, key=lambda child: int(child.get("score", 0)), default=None)
    strongest_score = int(strongest.get("score", 0)) if strongest else 0
    if strongest_score >= 70:
        return _row(
            "archive", "Archive inspector", "container_analysis",
            result="malicious", detection="Malicious nested content",
            evidence=f"Strongest nested member scored {strongest_score}/100.",
        )
    if strongest_score >= 20 or container.get("warnings") or container.get("skipped_members"):
        return _row(
            "archive", "Archive inspector", "container_analysis",
            result="suspicious", detection="Review required",
            evidence="Nested content was suspicious or could not be fully analyzed.",
        )
    return _row(
        "archive", "Archive inspector", "container_analysis",
        evidence=f"Analyzed {container.get('scanned_members', 0)} member(s) within policy limits.",
    )


def _reputation_row(reputation: dict | None) -> dict:
    if reputation and reputation.get("exact_benign"):
        return _row(
            "benign_reputation", "Benign reputation", "reputation",
            result="trusted", detection="Exact benign match",
            evidence="The file exactly matches the configured clean reference corpus.",
        )
    return _row(
        "benign_reputation", "Benign reputation", "reputation",
        evidence="No exact clean-corpus match. This does not imply maliciousness.",
    )


def build_multi_engine_report(
    *,
    hash_match: dict | None,
    threat_hit: dict | None,
    feed_metadata: dict,
    yara_matches: Iterable[dict],
    yara_compile_error: str | None,
    pe_findings: dict,
    iocs: dict,
    breakdown: dict,
    reputation: dict | None,
    container: dict,
    antivirus_results: Iterable[dict],
    model_results: Iterable[dict],
) -> dict:
    rows = [
        *list(antivirus_results),
        *list(model_results),
        _threat_feed_row(threat_hit, feed_metadata),
        _local_signature_row(hash_match),
        _yara_row(yara_matches, yara_compile_error),
        _pe_row(pe_findings, breakdown),
        _capability_row(pe_findings, breakdown),
        _ioc_row(iocs, breakdown),
        _archive_row(container),
        _reputation_row(reputation),
    ]
    completed = [row for row in rows if row["status"] == "completed"]
    flagged = [row for row in completed if row["flagged"]]
    stats = {
        "flagged": len(flagged),
        "malicious": sum(row["result"] == "malicious" for row in completed),
        "suspicious": sum(row["result"] == "suspicious" for row in completed),
        "undetected": sum(row["result"] == "undetected" for row in completed),
        "trusted": sum(row["result"] == "trusted" for row in completed),
        "available": len(completed),
        "unavailable": sum(row["status"] == "unavailable" for row in rows),
        "errors": sum(row["status"] == "error" for row in rows),
        "not_applicable": sum(row["status"] == "not_applicable" for row in rows),
        "not_analyzed": sum(row["status"] == "not_analyzed" for row in rows),
        "independent_antivirus_available": sum(
            row["kind"] == "independent_antivirus" and row["status"] == "completed"
            for row in rows
        ),
        "machine_learning_available": sum(
            row["kind"] == "machine_learning" and row["status"] == "completed"
            for row in rows
        ),
    }
    return {
        "schema_version": "1.0",
        "mode": "local_static_multi_module",
        "summary": f"{stats['flagged']}/{stats['available']} available analysis modules flagged this file",
        "stats": stats,
        "modules": rows,
        "disclaimer": (
            "Sentinel modules are correlated analysis signals, not independent antivirus vendors. "
            "No detection is not proof that a file is safe."
        ),
    }
