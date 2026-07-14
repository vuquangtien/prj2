"""Command-line entry point for Sentinel.

Examples:
    python cli.py -f samples/test.exe
    python cli.py -d samples/ -o report.json
    python cli.py -f samples/test.exe --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scanner.core import Scanner
from scanner.containers import ArchivePolicy
from scanner.reporting import render_report

VERDICT_COLOURS = {
    "clean":      "\033[37m",   # neutral: no detector matched
    "low":        "\033[33m",
    "suspicious": "\033[33m",   # yellow
    "likely":     "\033[33;1m", # bold yellow
    "malicious":  "\033[31;1m", # bold red
    "error":      "\033[35m",
}
RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"


def _print_one(r) -> None:
    colour = VERDICT_COLOURS.get(r.verdict_key, "")
    print(f"\n{BOLD}{r.file['name']}{RESET}  {DIM}({r.file['size_human']}){RESET}")
    print(f"  Verdict: {colour}{r.verdict}{RESET}  ·  Score: {colour}{r.score}/100{RESET}  ·  {r.duration_ms} ms")
    print(f"  SHA256:  {DIM}{r.hashes['sha256']}{RESET}")
    if r.multi_engine:
        stats = r.multi_engine.get("stats", {})
        print(f"  Modules: {stats.get('flagged', 0)}/{stats.get('available', 0)} flagged · "
              f"{stats.get('independent_antivirus_available', 0)} independent AV available")
    if r.hash_match:
        print(f"  Hash hit: {colour}{r.hash_match.get('family')}{RESET} "
              f"({r.hash_match.get('matched_algorithm', '?').upper()})")
    if r.threat_intel:
        print(f"  Threat intel: {colour}{r.threat_intel.get('provider', 'feed')} exact hash{RESET} "
              f"({r.threat_intel.get('matched_algorithm', '?').upper()})")
    if r.yara:
        print(f"  YARA:    {', '.join(m['rule'] for m in r.yara)}")
    if r.pe.get("is_pe"):
        if r.pe.get("packer"):
            print(f"  Packer:  {r.pe['packer']}")
        groups = r.pe.get("suspicious_apis") or {}
        if groups:
            print(f"  Susp. APIs: {', '.join(groups.keys())}")
    if r.container.get("is_archive"):
        print(f"  Archive: {r.container.get('format', '?').upper()} · "
              f"{r.container.get('scanned_members', 0)} scanned · "
              f"{r.container.get('skipped_members', 0)} skipped")
        strongest = max(r.container.get("children", []),
                        key=lambda child: child.get("score", 0), default=None)
        if strongest:
            print(f"  Strongest member: {strongest['file']['path']} "
                  f"({strongest['verdict']}, {strongest['score']}/100)")
    if r.factors:
        print(f"  Top signals:")
        for f in r.factors[:5]:
            print(f"    {DIM}+{f['weight']:>3}{RESET}  {f['category']}: {f['label']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel — multi-engine malware analysis")
    parser.add_argument("-f", "--file", help="Single file to scan")
    parser.add_argument("-d", "--dir", help="Recursively scan a directory")
    parser.add_argument("-o", "--output", help="Write JSON report to FILE")
    parser.add_argument("--json", action="store_true", help="Print JSON to stdout")
    parser.add_argument("--report", choices=("json", "markdown", "html"),
                        help="Select report format for stdout / --output")
    parser.add_argument("--rules", help="Override path to YARA rules (.yar)")
    parser.add_argument("--hash-db", help="Override path to hash DB (.json)")
    parser.add_argument("--threat-feed", help="Override newline-delimited SHA256 threat feed")
    parser.add_argument("--archive-depth", type=int, default=3,
                        help="Maximum nested ZIP depth (default: 3)")
    parser.add_argument("--archive-members", type=int, default=200,
                        help="Global ZIP member budget (default: 200)")
    parser.add_argument("--archive-total-mib", type=int, default=200,
                        help="Global expanded-byte budget in MiB (default: 200)")
    parser.add_argument("--archive-ratio", type=float, default=200.0,
                        help="Maximum ZIP compression ratio (default: 200)")
    args = parser.parse_args()

    if not args.file and not args.dir:
        parser.error("Provide -f <file> or -d <dir>.")

    extra = {}
    if args.rules:    extra["yara_rules_path"] = args.rules
    if args.hash_db:  extra["hash_db_path"] = args.hash_db
    if args.threat_feed: extra["threat_feed_path"] = args.threat_feed
    if args.archive_depth < 0 or args.archive_members < 1 or args.archive_total_mib < 1 or args.archive_ratio <= 0:
        parser.error("Archive policy values must be positive (depth may be zero).")
    extra["archive_policy"] = ArchivePolicy(
        max_depth=args.archive_depth,
        max_members=args.archive_members,
        max_total_extracted_bytes=args.archive_total_mib * 1024 * 1024,
        max_compression_ratio=args.archive_ratio,
    )
    scanner = Scanner(**extra)

    if scanner.yara_error and not args.json:
        print(f"⚠ YARA: {scanner.yara_error}", file=sys.stderr)

    results = []
    if args.file:
        results.append(scanner.scan(args.file))
    if args.dir:
        results.extend(scanner.scan_directory(args.dir))

    payload = [r.to_dict() for r in results]
    report_format = args.report or ("json" if args.json else None)

    if report_format == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif report_format in {"markdown", "html"}:
        if len(payload) != 1:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(render_report(payload[0], report_format))
    else:
        for r in results:
            _print_one(r)
        print()

    if args.output:
        if report_format in {"markdown", "html"} and len(payload) == 1:
            Path(args.output).write_text(render_report(payload[0], report_format), encoding="utf-8")
        else:
            Path(args.output).write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                                         encoding="utf-8")
        if report_format is None:
            print(f"Report written to {args.output}")

    # Non-zero exit when something is malicious — handy for CI hooks.
    worst = max((r.score for r in results), default=0)
    return 1 if worst >= 70 else 0


if __name__ == "__main__":
    raise SystemExit(main())
