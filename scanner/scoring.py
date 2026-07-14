"""Risk scoring with correlated-signal control and an explainable breakdown."""

from __future__ import annotations

from typing import Iterable

from .pe import API_GROUPS

VERDICTS = [
    (0, "clean", "No detection"),
    (20, "low", "Low risk"),
    (45, "suspicious", "Suspicious"),
    (70, "likely", "Likely malicious"),
    (90, "malicious", "Malicious"),
]

SEVERITY_WEIGHTS = {"low": 3, "medium": 7, "high": 14, "critical": 25}
STRONG_ANTI_ANALYSIS = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "NtSetInformationThread", "NtQuerySystemInformation", "ZwQueryInformationProcess",
    "DebugActiveProcess",
}
STRONG_PROCESS = {
    "OpenProcess", "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
    "EnumProcesses", "DebugActiveProcess", "NtSuspendProcess", "NtResumeProcess",
}


def _verdict_for(score: int) -> tuple[str, str]:
    chosen = VERDICTS[0]
    for threshold, key, label in VERDICTS:
        if score >= threshold:
            chosen = (threshold, key, label)
    return chosen[1], chosen[2]


def verdict_for_score(score: int) -> tuple[str, str]:
    """Public verdict mapping used by container result aggregation."""
    return _verdict_for(max(0, min(100, int(score))))


def _factor(category: str, label: str, weight: int, detail: str) -> dict:
    return {"category": category, "label": label, "weight": weight, "detail": detail}


def _api_weight(group_key: str, apis: list[str], all_groups: dict) -> int:
    """Score capability combinations, not ordinary Windows API usage."""
    count = len(apis)
    if group_key == "code_injection":
        return 8 if count == 1 else min(28, 14 + count * 4)
    if group_key == "persistence":
        return 5 if count == 1 else min(22, 8 + count * 3)
    if group_key == "credential_theft":
        return 8 if count == 1 else min(22, 10 + count * 4)
    if group_key == "anti_analysis":
        strong = len(set(apis) & STRONG_ANTI_ANALYSIS)
        return 0 if strong == 0 else min(14, 2 + strong * 4)
    if group_key == "process_manipulation":
        strong = len(set(apis) & STRONG_PROCESS)
        return min(10, strong * 3) if "code_injection" in all_groups else 0
    # Network, crypto, filesystem and dynamic loading are common capabilities.
    # They become meaningful through cross-signal bonuses below.
    return 0


def compute(*, hash_match: dict | None, yara_matches: Iterable[dict],
            pe_findings: dict, iocs: dict, reputation: dict | None = None,
            threat_intel: dict | None = None,
            antivirus_results: Iterable[dict] | None = None,
            model_results: Iterable[dict] | None = None) -> dict:
    factors: list[dict] = []
    breakdown = {"hash": 0, "threat_intel": 0, "antivirus": 0,
                 "machine_learning": 0, "test_signature": 0,
                 "yara": 0, "imports": 0, "pe": 0,
                 "behavior": 0, "correlation": 0}

    # A known hash is authoritative. Test signatures deliberately behave the
    # same way so EICAR remains deterministic in demos and CI.
    if hash_match:
        family = hash_match.get("family", "known-bad")
        severity = str(hash_match.get("severity") or "high").lower()
        delta = 100 if severity in {"critical", "test"} else 95
        label = ("Test signature match" if severity == "test" else "Known-bad hash")
        breakdown["hash"] = delta
        factors.append(_factor(
            "Hash", f"{label} ({family})", delta,
            f"Matched {hash_match.get('matched_algorithm', '?').upper()} "
            f"{hash_match.get('matched_hash', '')[:16]}...",
        ))

    if threat_intel and threat_intel.get("known_malicious"):
        breakdown["threat_intel"] = 95
        factors.append(_factor(
            "Threat intel", f"Known {threat_intel.get('provider', 'feed')} malware hash", 95,
            f"Exact SHA256 match {threat_intel.get('matched_hash', '')[:16]}... "
            f"from {threat_intel.get('source', 'threat feed')}.",
        ))

    for result in antivirus_results or []:
        if result.get("status") != "completed" or result.get("result") != "malicious":
            continue
        breakdown["antivirus"] = max(breakdown["antivirus"], 95)
        factors.append(_factor(
            "Antivirus", f"{result.get('name', 'Antivirus')}: {result.get('detection', 'detected')}", 95,
            str(result.get("evidence") or "An independent antivirus engine detected the file."),
        ))

    for result in model_results or []:
        if result.get("status") != "completed":
            continue
        model_verdict = result.get("result")
        delta = 70 if model_verdict == "malicious" else 45 if model_verdict == "suspicious" else 0
        if not delta:
            continue
        breakdown["machine_learning"] = max(breakdown["machine_learning"], delta)
        factors.append(_factor(
            "Machine learning", f"{result.get('name', 'ML detector')}: {result.get('detection', model_verdict)}",
            delta, str(result.get("evidence") or "A local static model raised the file."),
        ))

    # Use diminishing returns for overlapping YARA rules instead of adding all
    # rules linearly. Engine errors are diagnostics, never detections.
    yara_evidence: list[tuple[int, dict]] = []
    yara_rule_names: set[str] = set()
    standard_test_match: dict | None = None
    for match in yara_matches:
        if match.get("rule") == "_engine_error":
            continue
        meta = match.get("meta", {})
        try:
            weight = int(meta.get("score", 0))
        except (TypeError, ValueError):
            weight = 0
        if weight <= 0:
            weight = SEVERITY_WEIGHTS.get(str(meta.get("severity", "medium")).lower(), 7) * 2
        if str(meta.get("severity", "")).lower() == "test":
            standard_test_match = match
        yara_evidence.append((max(0, min(weight, 70)), match))
        yara_rule_names.add(str(match.get("rule", "")))

    yara_evidence.sort(key=lambda item: item[0], reverse=True)
    if yara_evidence:
        breakdown["yara"] = min(70, yara_evidence[0][0] +
                                sum(max(1, w // 4) for w, _ in yara_evidence[1:]))
        for weight, match in yara_evidence:
            meta = match.get("meta", {})
            factors.append(_factor(
                "YARA", f"Rule {match.get('rule', '?')}", weight,
                str(meta.get("description") or ", ".join(match.get("tags", [])) or "matched"),
            ))

    # An exact standard test-file rule is deterministic even when permitted
    # trailing whitespace changes the hash. Keep this separate from ordinary
    # YARA evidence so a generic high-score rule can never gain authority.
    if standard_test_match and not hash_match:
        breakdown["test_signature"] = 100
        factors.append(_factor(
            "Test signature", "Standard EICAR format", 100,
            "Matched the bounded EICAR test-file format at offset zero.",
        ))

    groups = pe_findings.get("suspicious_apis", {}) if pe_findings.get("is_pe") else {}
    for group_key, apis in groups.items():
        group = API_GROUPS.get(group_key)
        if not group:
            continue
        delta = _api_weight(group_key, apis, groups)
        if delta:
            breakdown["imports"] += delta
            factors.append(_factor(
                "Imports", f"{group['label']} ({len(apis)} APIs)", delta,
                ", ".join(apis[:5]) + (" ..." if len(apis) > 5 else ""),
            ))
    breakdown["imports"] = min(38, breakdown["imports"])

    # Structural hints are weak and highly correlated. Count at most one
    # entropy finding and cap the whole structural bucket.
    seen_entropy = False
    pe_total = 0
    if pe_findings.get("is_pe"):
        for anomaly in pe_findings.get("anomalies", []):
            label = str(anomaly.get("label", "PE anomaly"))
            if label.startswith("High-entropy section"):
                if seen_entropy:
                    continue
                seen_entropy = True
            delta = SEVERITY_WEIGHTS.get(str(anomaly.get("severity", "low")), 3)
            pe_total += delta
            factors.append(_factor("PE anomaly", label, delta,
                                   str(anomaly.get("detail", ""))))
        breakdown["pe"] = min(24, pe_total)
    elif pe_findings.get("error"):
        factors.append(_factor("PE", "Not a Windows PE", 0, str(pe_findings["error"])))

    duplicate_flags = {
        "Encoded PowerShell command": "Suspicious_PowerShell_Encoded",
        "LOLBin download command": "Suspicious_LOLBin_Download",
        "Registry Run key reference": "Suspicious_Persistence_RunKey",
        "AMSI reference": "Suspicious_AMSI_Bypass",
    }
    for flag in iocs.get("behavior_flags", []):
        delta = 2 if duplicate_flags.get(flag) in yara_rule_names else 8
        breakdown["behavior"] += delta
        factors.append(_factor("Behavior", flag, delta,
                               "Embedded content indicates this behavior."))
    breakdown["behavior"] = min(24, breakdown["behavior"])

    # Independent signals reinforce one another. These bonuses model complete
    # behavior chains while leaving ordinary single-purpose applications low.
    correlations: list[tuple[str, int, str]] = []
    if "code_injection" in groups and ("process_manipulation" in groups or
                                       "dynamic_loading" in groups):
        correlations.append(("Process injection capability chain", 10,
                             "Injection APIs appear with process access or dynamic resolution."))
    if "network" in groups and (iocs.get("urls") or iocs.get("ipv4")):
        correlations.append(("Network APIs with embedded endpoint", 8,
                             "Network capability is paired with a URL or IP address."))
    if "persistence" in groups and any("Registry" in f for f in iocs.get("behavior_flags", [])):
        correlations.append(("Persistence API and Run-key evidence", 8,
                             "Imported persistence functions agree with embedded registry evidence."))
    if pe_findings.get("packer") and (yara_evidence or breakdown["imports"] >= 14):
        correlations.append(("Packing plus suspicious behavior", 8,
                             "Packing is reinforced by another independent detection source."))
    for label, delta, detail in correlations:
        breakdown["correlation"] += delta
        factors.append(_factor("Correlation", label, delta, detail))
    breakdown["correlation"] = min(20, breakdown["correlation"])

    if breakdown["hash"]:
        score = breakdown["hash"]
    elif breakdown["threat_intel"]:
        score = breakdown["threat_intel"]
    elif breakdown["test_signature"]:
        score = breakdown["test_signature"]
    elif breakdown["antivirus"]:
        score = breakdown["antivirus"]
    else:
        correlated_total = sum(
            value for key, value in breakdown.items() if key != "machine_learning"
        )
        score = min(100, max(breakdown["machine_learning"], correlated_total))

    if reputation and reputation.get("exact_benign") and not hash_match and not breakdown["threat_intel"]:
        score = min(score, 19 if score < 45 else score)
    key, label = _verdict_for(score)

    active_sources = sum(1 for k in ("yara", "imports", "pe", "behavior") if breakdown[k])
    if (breakdown["hash"] or breakdown["threat_intel"] or breakdown["antivirus"] or
            breakdown["test_signature"] or breakdown["yara"] >= 50 or active_sources >= 3):
        confidence = "high"
    elif active_sources >= 2 or max(breakdown.values(), default=0) >= 20:
        confidence = "medium"
    else:
        confidence = "low"

    factors.sort(key=lambda item: item["weight"], reverse=True)
    return {"score": score, "verdict": label, "verdict_key": key,
            "confidence": confidence, "breakdown": breakdown, "factors": factors}
