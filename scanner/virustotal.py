"""Optional VirusTotal SHA-256 reputation lookup.

This provider never uploads files and never requests a rescan.  It sends only
the top-level SHA-256 after an explicit per-scan opt-in.  Returned vendor rows
are historical observations from VirusTotal, not locally executed engines.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_ROOT = "https://www.virustotal.com/api/v3"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
VENDOR_CATEGORIES = (
    "malicious", "suspicious", "harmless", "undetected", "timeout",
    "confirmed-timeout", "failure", "type-unsupported",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso_timestamp(value: object) -> str | None:
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _base_result(sha256: str, *, status: str, configured: bool) -> dict:
    return {
        "provider": "VirusTotal",
        "provider_kind": "remote_reputation",
        "status": status,
        "configured": configured,
        "lookup_mode": "sha256_only",
        "queried_hash": sha256,
        "file_uploaded": False,
        "data_shared": [],
        "fetched_at": None,
        "last_analysis_date": None,
        "last_analysis_date_iso": None,
        "first_submission_date": None,
        "last_submission_date": None,
        "times_submitted": None,
        "type_description": None,
        "stats": {},
        "completed_vendor_results": 0,
        "flagged_vendor_results": 0,
        "vendor_results": [],
        "report_url": None,
        "cache_hit": False,
        "retry_after_seconds": None,
        "error": None,
        "disclaimer": (
            "VirusTotal values are cached remote vendor observations from the "
            "reported analysis date, not engines executed by Sentinel."
        ),
    }


class VirusTotalHashLookup:
    """Thread-safe, rate-aware VirusTotal file-report client."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        timeout_seconds: int = 8,
        cache_ttl_seconds: int = 3600,
        min_request_interval_seconds: float = 15.0,
        opener: Callable | None = None,
    ):
        configured_key = api_key if api_key is not None else (
            os.environ.get("SENTINEL_VT_API_KEY")
            or os.environ.get("VT_API_KEY")
            or ""
        )
        self._api_key = configured_key.strip()
        self.timeout_seconds = timeout_seconds
        self.cache_ttl_seconds = cache_ttl_seconds
        self.min_request_interval_seconds = min_request_interval_seconds
        self._opener = opener or urlopen
        self._cache: dict[str, tuple[float, dict]] = {}
        self._last_request_at = 0.0
        self._lock = threading.Lock()

    @property
    def configured(self) -> bool:
        return bool(self._api_key)

    @property
    def metadata(self) -> dict:
        return {
            "provider": "VirusTotal",
            "kind": "remote_reputation",
            "configured": self.configured,
            "lookup_mode": "sha256_only",
            "file_upload_enabled": False,
            "per_scan_opt_in_required": True,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "min_request_interval_seconds": self.min_request_interval_seconds,
            "timeout_seconds": self.timeout_seconds,
        }

    def not_requested(self, sha256: str) -> dict:
        result = _base_result(str(sha256 or "").lower(), status="not_requested",
                              configured=self.configured)
        result["error"] = "External hash lookup was not requested for this scan."
        return result

    def lookup(self, sha256: str) -> dict:
        sha256 = str(sha256 or "").lower()
        if len(sha256) != 64 or any(ch not in "0123456789abcdef" for ch in sha256):
            result = _base_result(sha256, status="invalid_hash", configured=self.configured)
            result["error"] = "A 64-character SHA-256 value is required."
            return result
        if not self.configured:
            result = _base_result(sha256, status="disabled", configured=False)
            result["error"] = "Set SENTINEL_VT_API_KEY to enable opt-in hash lookup."
            return result

        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(sha256)
            if cached and now - cached[0] < self.cache_ttl_seconds:
                result = dict(cached[1])
                result["cache_hit"] = True
                return result
            since_last = now - self._last_request_at
            if self._last_request_at and since_last < self.min_request_interval_seconds:
                result = _base_result(sha256, status="local_rate_limit", configured=True)
                result["retry_after_seconds"] = round(
                    self.min_request_interval_seconds - since_last, 2
                )
                result["error"] = "Local rate guard prevented an API quota burst."
                return result
            self._last_request_at = now

        request = Request(
            f"{API_ROOT}/files/{sha256}",
            headers={"x-apikey": self._api_key, "Accept": "application/json"},
            method="GET",
        )
        try:
            with self._opener(request, timeout=self.timeout_seconds) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                result = _base_result(sha256, status="response_too_large", configured=True)
                result["error"] = "VirusTotal response exceeded the 5 MiB safety limit."
                return result
            payload = json.loads(raw.decode("utf-8"))
            result = self._parse_report(sha256, payload)
        except HTTPError as exc:
            status = {
                401: "authentication_error",
                403: "permission_error",
                404: "not_found",
                429: "rate_limited",
                503: "unavailable",
                504: "unavailable",
            }.get(exc.code, "http_error")
            result = _base_result(sha256, status=status, configured=True)
            result["fetched_at"] = _utc_now()
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            if retry_after:
                try:
                    result["retry_after_seconds"] = int(retry_after)
                except ValueError:
                    pass
            if status != "not_found":
                result["error"] = f"VirusTotal returned HTTP {exc.code}."
        except (URLError, TimeoutError, OSError) as exc:
            result = _base_result(sha256, status="unavailable", configured=True)
            result["fetched_at"] = _utc_now()
            result["error"] = f"VirusTotal lookup unavailable: {type(exc).__name__}."
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            result = _base_result(sha256, status="malformed_response", configured=True)
            result["fetched_at"] = _utc_now()
            result["error"] = "VirusTotal returned an invalid file-report payload."

        # Reaching this point means a request containing the hash was attempted.
        result["data_shared"] = ["sha256"]
        if result["status"] in {"available", "not_found"}:
            with self._lock:
                self._cache[sha256] = (time.monotonic(), dict(result))
        return result

    @staticmethod
    def _parse_report(sha256: str, payload: dict) -> dict:
        data = payload["data"]
        attributes = data["attributes"]
        raw_stats = attributes.get("last_analysis_stats") or {}
        stats = {category: int(raw_stats.get(category, 0) or 0)
                 for category in VENDOR_CATEGORIES}
        raw_results = attributes.get("last_analysis_results") or {}
        vendor_results: list[dict] = []
        for fallback_name, observation in raw_results.items():
            if not isinstance(observation, dict):
                continue
            vendor_results.append({
                "engine_name": str(observation.get("engine_name") or fallback_name),
                "engine_version": observation.get("engine_version"),
                "engine_update": observation.get("engine_update"),
                "category": str(observation.get("category") or "unknown"),
                "method": observation.get("method"),
                "result": observation.get("result"),
                "provenance": "VirusTotal cached file report",
            })
        order = {name: index for index, name in enumerate(VENDOR_CATEGORIES)}
        vendor_results.sort(key=lambda row: (
            order.get(row["category"], 99), row["engine_name"].lower()
        ))
        completed = sum(stats.get(key, 0) for key in
                        ("malicious", "suspicious", "harmless", "undetected"))
        flagged = stats.get("malicious", 0) + stats.get("suspicious", 0)
        result = _base_result(sha256, status="available", configured=True)
        result.update({
            "fetched_at": _utc_now(),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "last_analysis_date_iso": _iso_timestamp(attributes.get("last_analysis_date")),
            "first_submission_date": attributes.get("first_submission_date"),
            "last_submission_date": attributes.get("last_submission_date"),
            "times_submitted": attributes.get("times_submitted"),
            "type_description": attributes.get("type_description"),
            "stats": stats,
            "completed_vendor_results": completed,
            "flagged_vendor_results": flagged,
            "vendor_results": vendor_results,
            "report_url": f"https://www.virustotal.com/gui/file/{sha256}",
        })
        return result


def apply_remote_reputation(report: dict, remote: dict, malicious_threshold: int = 3) -> dict:
    """Attach VT evidence and conservatively elevate a copied API report.

    Vendor observations stay separate from local module counts.  Zero/404/
    failures never lower the local score.  Three malicious observations are
    treated as one remote-reputation factor, not three local AV engines.
    """
    report["external_reputation"] = remote
    if remote.get("status") != "available":
        return report
    malicious = int(remote.get("stats", {}).get("malicious", 0) or 0)
    if malicious < malicious_threshold:
        remote["policy_application"] = {
            "applied": False,
            "threshold": malicious_threshold,
            "reason": "Remote malicious count is below the configured threshold.",
        }
        return report

    remote["policy_application"] = {
        "applied": True,
        "threshold": malicious_threshold,
        "score_floor": 95,
        "reason": "VirusTotal cached report meets the remote-reputation threshold.",
    }
    local_score = int(report.get("score", 0))
    report["local_assessment"] = {
        "score": local_score,
        "verdict": report.get("verdict"),
        "verdict_key": report.get("verdict_key"),
        "confidence": report.get("confidence"),
    }
    breakdown = dict(report.get("score_breakdown") or {})
    breakdown["remote_reputation"] = 95
    report["score_breakdown"] = breakdown
    factors = list(report.get("factors") or [])
    factors.append({
        "category": "External reputation",
        "label": f"VirusTotal: {malicious} malicious vendor observations",
        "weight": 95,
        "detail": (
            "Hash-only lookup of a cached VirusTotal report; the sample was not uploaded "
            "and these vendors did not run inside Sentinel."
        ),
    })
    factors.sort(key=lambda item: int(item.get("weight", 0)), reverse=True)
    report["factors"] = factors
    if local_score < 95:
        report["score"] = 95
        report["verdict"] = "Malicious"
        report["verdict_key"] = "malicious"
        report["confidence"] = "high"
        summary = dict(report.get("summary") or {})
        summary["headline"] = "Known by VirusTotal external reputation"
        summary["text"] = (
            f"VirusTotal's cached report contains {malicious} malicious vendor observations; "
            "local assessment is preserved separately."
        )
        summary["verdict"] = "Malicious"
        summary["signals"] = list(dict.fromkeys([
            *(summary.get("signals") or []), "VirusTotal hash reputation"
        ]))
        report["summary"] = summary
    return report
