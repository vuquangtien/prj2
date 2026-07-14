"""Top-level orchestration: takes a file path, returns a full ScanResult."""

from __future__ import annotations

import mimetypes
import os
import time
from datetime import datetime, timezone
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Iterable, Optional

from . import containers, engines, hashdb, ml, pe, reputation, scoring, signature, threat_intel
from .yara_engine import YaraEngine

# Anchored at the repo so the CLI works from any cwd.
_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HASH_DB = _ROOT / "data" / "hash_db.json"
DEFAULT_YARA_RULES = _ROOT / "data" / "rules.yar"
DEFAULT_BENIGN_HASH_DB = _ROOT / "data" / "benign_hash_db.json"
DEFAULT_THREAT_FEED = _ROOT / "data" / "malwarebazaar.sha256"

PE_MAGIC = b"MZ"
ENGINE_VERSION = "3.1.0"
REPORT_SCHEMA_VERSION = "3.1"


@dataclass
class ScanResult:
    file: dict
    hashes: dict
    hash_match: Optional[dict]
    pe: dict
    iocs: dict
    yara: list[dict]
    score: int
    verdict: str
    verdict_key: str
    confidence: str
    score_breakdown: dict
    factors: list[dict]
    duration_ms: int
    summary: dict = field(default_factory=dict)
    signature: dict = field(default_factory=dict)
    reputation: dict = field(default_factory=dict)
    attack_behaviors: list[str] = field(default_factory=list)
    baseline: dict = field(default_factory=dict)
    container: dict = field(default_factory=dict)
    provenance: dict = field(default_factory=dict)
    threat_intel: dict = field(default_factory=dict)
    multi_engine: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class Scanner:
    """Reusable engine — compile YARA / load hashes once, scan many files."""

    def __init__(
        self,
        hash_db_path: str | Path = DEFAULT_HASH_DB,
        yara_rules_path: str | Path = DEFAULT_YARA_RULES,
        benign_hash_db_path: str | Path = DEFAULT_BENIGN_HASH_DB,
        archive_policy: containers.ArchivePolicy | None = None,
        threat_feed_path: str | Path = DEFAULT_THREAT_FEED,
    ):
        self.hash_db = hashdb.HashDB(hash_db_path)
        self.yara = YaraEngine(yara_rules_path)
        self.reputation_db = reputation.ReputationDB(benign_hash_db_path)
        self.archive_policy = archive_policy or containers.ArchivePolicy()
        self.threat_db = threat_intel.HashFeedDB(threat_feed_path)
        self.clamav = engines.ClamAVEngine()
        self.ember = ml.Ember2024Engine()

    @property
    def yara_error(self) -> Optional[str]:
        return self.yara.compile_error

    @property
    def hash_db_size(self) -> int:
        return len(self.hash_db)

    @property
    def reputation_db_size(self) -> int:
        return len(self.reputation_db)

    @property
    def capabilities(self) -> dict:
        return {
            "archive_formats": ["zip"],
            "archive_policy": self.archive_policy.to_dict(),
            "content_type_detection": True,
            "recursive_container_scanning": True,
            "engine_version": ENGINE_VERSION,
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "threat_intelligence": self.threat_db.metadata,
            "engine_adapters": [self.clamav.metadata],
            "model_adapters": [self.ember.metadata],
            "multi_engine_reporting": True,
        }

    def scan(self, path: str | Path) -> ScanResult:
        return self._scan_path(
            Path(path),
            display_name=Path(path).name,
            virtual_path=str(Path(path).resolve()),
            archive_depth=0,
            budget=containers.ArchiveBudget(),
        )

    def _scan_path(
        self,
        path: Path,
        *,
        display_name: str,
        virtual_path: str,
        archive_depth: int,
        budget: containers.ArchiveBudget,
    ) -> ScanResult:
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        t0 = time.perf_counter()
        size = path.stat().st_size
        with open(path, "rb") as f:
            magic = f.read(2)
        mime, _ = mimetypes.guess_type(str(path))

        file_meta = {
            "path": virtual_path,
            "name": display_name,
            "size": size,
            "size_human": _human_size(size),
            "mime": mime or "application/octet-stream",
            "magic": magic.hex(),
            "looks_like_pe": magic == PE_MAGIC,
        }

        hashes = hashdb.file_hashes(path)
        hash_match = self.hash_db.lookup(hashes)
        threat_hit = self.threat_db.lookup(hashes)
        signature_info = signature.analyze(path)
        reputation_hit = self.reputation_db.lookup(hashes)
        pe_findings = pe.analyze(str(path)) if magic == PE_MAGIC else {
            "is_pe": False, "error": "File does not start with the MZ PE magic.",
            "headers": {}, "sections": [], "imports": [], "exports": [],
            "delay_imports": [], "resources": [], "overlay": None, "tls_callbacks": [],
            "suspicious_apis": {}, "packer": None, "imphash": None, "anomalies": [],
            "checksum": {}, "entry_point_section": None, "data_directories": [],
        }
        iocs = pe.extract_iocs(str(path))
        yara_matches = self.yara.scan(str(path))
        antivirus_results = [self.clamav.scan(path)]
        if magic == PE_MAGIC and budget.ml_scans >= self.archive_policy.max_ml_scans:
            model_results = [self.ember.skipped_budget()]
        else:
            if magic == PE_MAGIC:
                budget.ml_scans += 1
            model_results = [self.ember.scan(path, is_pe=magic == PE_MAGIC)]

        scored = scoring.compute(
            hash_match=hash_match,
            yara_matches=yara_matches,
            pe_findings=pe_findings,
            iocs=iocs,
            reputation=reputation_hit,
            threat_intel=threat_hit,
            antivirus_results=antivirus_results,
            model_results=model_results,
        )
        summary = _build_summary(path, scored, hash_match, threat_hit, reputation_hit,
                                 signature_info, pe_findings, iocs, yara_matches)
        attack_behaviors = _attack_behaviors(pe_findings, iocs, yara_matches)
        baseline = _baseline(reputation_hit, scored)

        archive_format = containers.detect(path)
        container_info: dict = {}
        if archive_format == "zip":
            container_info = containers.inspect_zip(
                path,
                virtual_path=virtual_path,
                depth=archive_depth,
                policy=self.archive_policy,
                budget=budget,
                scan_child=self._scan_archive_child,
            )
            scored, summary, attack_behaviors = _aggregate_container_result(
                scored, summary, attack_behaviors, container_info
            )

        multi_engine = engines.build_multi_engine_report(
            hash_match=hash_match,
            threat_hit=threat_hit,
            feed_metadata=self.threat_db.metadata,
            yara_matches=yara_matches,
            yara_compile_error=self.yara_error,
            pe_findings=pe_findings,
            iocs=iocs,
            breakdown=scored["breakdown"],
            reputation=reputation_hit,
            container=container_info,
            antivirus_results=antivirus_results,
            model_results=model_results,
        )

        duration_ms = int((time.perf_counter() - t0) * 1000)
        provenance = {
            "engine": "Sentinel",
            "engine_version": ENGINE_VERSION,
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "analysis_mode": "offline_static_multi_module",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "original_file_unchanged": True,
        }
        return ScanResult(
            file=file_meta,
            hashes=hashes,
            hash_match=hash_match,
            pe=pe_findings,
            iocs=iocs,
            yara=yara_matches,
            score=scored["score"],
            verdict=scored["verdict"],
            verdict_key=scored["verdict_key"],
            confidence=scored["confidence"],
            score_breakdown=scored["breakdown"],
            factors=scored["factors"],
            duration_ms=duration_ms,
            summary=summary,
            signature=signature_info,
            reputation=reputation_hit or {},
            attack_behaviors=attack_behaviors,
            baseline=baseline,
            container=container_info,
            provenance=provenance,
            threat_intel=threat_hit or {},
            multi_engine=multi_engine,
        )

    def _scan_archive_child(
        self,
        path: Path,
        display_name: str,
        virtual_path: str,
        archive_depth: int,
        budget: containers.ArchiveBudget,
    ) -> dict:
        return self._scan_path(
            path,
            display_name=display_name,
            virtual_path=virtual_path,
            archive_depth=archive_depth,
            budget=budget,
        ).to_dict()

    def scan_directory(self, dir_path: str | Path,
                       extensions: Iterable[str] = (".exe", ".dll", ".sys", ".scr", ".zip")) -> list[ScanResult]:
        dir_path = Path(dir_path)
        results: list[ScanResult] = []
        for root, _, files in os.walk(dir_path):
            for name in files:
                if name.lower().endswith(tuple(extensions)):
                    try:
                        results.append(self.scan(os.path.join(root, name)))
                    except Exception as e:
                        # Surface the failure as a synthetic record so the caller
                        # still sees the file in the report.
                        results.append(ScanResult(
                            file={"path": os.path.join(root, name), "name": name,
                                  "size": 0, "size_human": "?", "mime": "?",
                                  "magic": "", "looks_like_pe": False},
                            hashes={"md5": "", "sha1": "", "sha256": ""},
                            hash_match=None,
                            pe={"is_pe": False, "error": str(e), "headers": {}, "sections": [],
                                "imports": [], "delay_imports": [], "exports": [], "resources": [],
                                "overlay": None, "tls_callbacks": [], "suspicious_apis": {},
                                "packer": None, "imphash": None, "anomalies": [],
                                "checksum": {}, "entry_point_section": None, "data_directories": []},
                            iocs={"urls": [], "domains": [], "emails": [], "ipv4": [],
                                  "registry_keys": [], "windows_paths": [], "mutexes": [],
                                  "behavior_flags": [], "string_sample": [], "string_count": 0},
                            yara=[],
                            score=0, verdict="Error", verdict_key="error",
                            confidence="low", score_breakdown={}, factors=[],
                            duration_ms=0, summary={}, signature={}, reputation={},
                            attack_behaviors=[], baseline={}, container={}, provenance={}, threat_intel={},
                            multi_engine={},
                        ))
        return results


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} TB"


# Convenience wrappers that build a one-shot Scanner.

def scan_file(path: str | Path) -> ScanResult:
    return Scanner().scan(path)


def scan_directory(path: str | Path) -> list[ScanResult]:
    return Scanner().scan_directory(path)


def _attack_behaviors(pe_findings: dict, iocs: dict, yara_matches: list[dict]) -> list[str]:
    behaviors: list[str] = []
    groups = pe_findings.get("suspicious_apis") or {}
    if "code_injection" in groups:
        behaviors.append("Process injection")
    if "persistence" in groups or any("Run key" in flag for flag in iocs.get("behavior_flags", [])):
        behaviors.append("Persistence")
    if "credential_theft" in groups:
        behaviors.append("Credential access")
    if "network" in groups and (iocs.get("urls") or iocs.get("ipv4")):
        behaviors.append("Network C2")
    if pe_findings.get("packer") or any("entropy" in str(a).lower() for a in pe_findings.get("anomalies", [])):
        behaviors.append("Packing / obfuscation")
    if yara_matches:
        behaviors.append("Rule-based detection")
    return list(dict.fromkeys(behaviors))


def _baseline(reputation_hit: dict | None, scored: dict) -> dict:
    if not reputation_hit:
        return {"kind": "none", "notes": "No exact benign corpus match."}
    return {
        "kind": "exact_benign_hash",
        "notes": "Exact clean-corpus hash match used as a low-risk calibration signal.",
        "cap": 19,
        "applied": scored["score"] <= 19,
    }


def _build_summary(path: Path, scored: dict, hash_match: dict | None, threat_hit: dict | None,
                   reputation_hit: dict | None,
                   signature_info: dict, pe_findings: dict, iocs: dict, yara_matches: list[dict]) -> dict:
    signals = []
    if hash_match:
        signals.append("known-bad hash")
    if threat_hit:
        signals.append("threat-intelligence hash")
    if yara_matches:
        signals.append("YARA")
    if pe_findings.get("packer"):
        signals.append("packer hint")
    if pe_findings.get("suspicious_apis"):
        signals.append("suspicious imports")
    if iocs.get("behavior_flags"):
        signals.append("IOC strings")
    if reputation_hit:
        signals.append("exact benign hash")
    if signature_info.get("present"):
        signals.append("Authenticode present")

    headline = scored["verdict"]
    if hash_match:
        headline = f"Known-bad hash match for {path.name}"
    elif threat_hit:
        headline = f"Known MalwareBazaar sample: {path.name}"
    elif reputation_hit and scored["score"] <= 19:
        headline = f"Low-risk exact benign corpus match for {path.name}"
    elif pe_findings.get("packer"):
        headline = f"Packed or obfuscated PE with {len(signals)} signals"
    elif yara_matches:
        headline = f"YARA-backed static detection with {len(yara_matches)} rule hit(s)"

    detail = ", ".join(signals) if signals else "No notable static indicators were found."
    return {
        "headline": headline,
        "text": detail,
        "signals": signals,
        "verdict": scored["verdict"],
    }


def _aggregate_container_result(
    scored: dict, summary: dict, attack_behaviors: list[str], container_info: dict
) -> tuple[dict, dict, list[str]]:
    children = container_info.get("children") or []
    warnings = container_info.get("warnings") or []
    strongest = max(children, key=lambda child: int(child.get("score", 0)), default=None)
    child_score = int(strongest.get("score", 0)) if strongest else 0

    severe_policy_terms = ("compression ratio", "extraction budget", "member limit")
    policy_score = 45 if any(
        term in warning.lower() for warning in warnings for term in severe_policy_terms
    ) else 20 if container_info.get("skipped_members") or warnings else 0
    aggregate_score = max(child_score, policy_score)
    if aggregate_score <= scored["score"]:
        return scored, summary, attack_behaviors

    key, label = scoring.verdict_for_score(aggregate_score)
    breakdown = dict(scored.get("breakdown") or {})
    breakdown["container"] = aggregate_score
    factors = list(scored.get("factors") or [])
    if child_score >= policy_score and strongest:
        child_path = strongest.get("file", {}).get(
            "path", strongest.get("file", {}).get("name", "member")
        )
        factors.append({
            "category": "Container",
            "label": f"Nested {strongest.get('verdict', label)} content",
            "weight": child_score,
            "detail": f"Strongest nested result: {child_path}",
        })
        headline = f"Nested {label.lower()} content detected"
        detail = f"Archive member evidence propagated from {child_path}."
        confidence = strongest.get("confidence", "high")
        behavior = "Archive-borne payload"
    else:
        factors.append({
            "category": "Container",
            "label": "Archive inspection constrained by safety policy",
            "weight": policy_score,
            "detail": warnings[0] if warnings else "One or more members were not scanned.",
        })
        headline = "Archive requires analyst review"
        detail = "Content was not labelled clean because archive safety limits prevented full inspection."
        confidence = "medium" if policy_score >= 45 else "low"
        behavior = "Constrained archive inspection"
    factors.sort(key=lambda item: item.get("weight", 0), reverse=True)
    aggregated = {
        **scored,
        "score": aggregate_score,
        "verdict": label,
        "verdict_key": key,
        "confidence": confidence,
        "breakdown": breakdown,
        "factors": factors,
    }
    aggregate_summary = {
        "headline": headline,
        "text": detail,
        "signals": list(dict.fromkeys([*(summary.get("signals") or []), "nested archive detection"])),
        "verdict": label,
    }
    behaviors = list(dict.fromkeys([*attack_behaviors, behavior]))
    return aggregated, aggregate_summary, behaviors
