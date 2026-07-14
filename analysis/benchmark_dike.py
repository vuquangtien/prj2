"""Reproducible, static-only benchmark of Sentinel on DikeDataset PE files.

The runner never executes a sample and never contacts VirusTotal.  It selects
an equal number of benign and malicious ``.exe`` files using a stable hash
ranking, verifies each sample against DikeDataset's SHA-256 filename/label, and
writes compact JSONL predictions plus aggregate metrics.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import statistics
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner import scoring  # noqa: E402
from scanner.core import ENGINE_VERSION, REPORT_SCHEMA_VERSION, Scanner  # noqa: E402


DATASET_SOURCE = "https://github.com/iosifache/DikeDataset"
BENIGN = 0
MALWARE = 1
DEFAULT_SEED = 20235625
DEFAULT_PER_CLASS = 250
MAX_FILE_BYTES = 100 * 1024 * 1024


@dataclass(frozen=True)
class Sample:
    sample_id: str
    label: int
    path: Path
    relative_path: str
    expected_sha256: str
    malice: float


def _stable_rank(sample: Sample, seed: int) -> str:
    material = f"sentinel-dike-v1|{seed}|{sample.expected_sha256}".encode()
    return hashlib.sha256(material).hexdigest()


def _read_labels(path: Path) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {"hash", "malice"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f"Missing columns in {path}: {sorted(required)}")
        for row in reader:
            digest = str(row.get("hash") or "").strip().lower()
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"Invalid SHA-256 label in {path}: {digest!r}")
            if digest in rows:
                raise ValueError(f"Duplicate SHA-256 label in {path}: {digest}")
            try:
                malice = float(row.get("malice", ""))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Invalid malice value for {digest} in {path}") from exc
            if not math.isfinite(malice) or not 0.0 <= malice <= 1.0:
                raise ValueError(f"Out-of-range malice value for {digest} in {path}")
            rows[digest] = row
    return rows


def _has_pe_signature(path: Path) -> bool:
    """Check DOS magic plus the NT ``PE\0\0`` signature without executing it."""
    try:
        with path.open("rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return False
            nt_offset = int.from_bytes(dos[0x3C:0x40], "little")
            if nt_offset < 64 or nt_offset > path.stat().st_size - 4:
                return False
            handle.seek(nt_offset)
            return handle.read(4) == b"PE\0\0"
    except OSError:
        return False


def collect_pe_samples(dataset_root: Path) -> list[Sample]:
    dataset_root = dataset_root.resolve()
    files_root = dataset_root / "files"
    labels_root = dataset_root / "labels"
    samples: list[Sample] = []

    for class_name, label in (("benign", BENIGN), ("malware", MALWARE)):
        class_root = files_root / class_name
        labels = _read_labels(labels_root / f"{class_name}.csv")
        if not class_root.is_dir():
            raise FileNotFoundError(f"Missing DikeDataset directory: {class_root}")

        for path in sorted(class_root.glob("*.exe")):
            if path.is_symlink() or not path.is_file():
                continue
            if not _has_pe_signature(path):
                continue
            digest = path.stem.lower()
            if digest not in labels:
                raise ValueError(f"No {class_name} label for {path.name}")
            relative = path.relative_to(dataset_root).as_posix()
            samples.append(Sample(
                sample_id=digest,
                label=label,
                path=path,
                relative_path=relative,
                expected_sha256=digest,
                malice=float(labels[digest]["malice"]),
            ))
    seen_labels: dict[str, int] = {}
    for sample in samples:
        previous = seen_labels.get(sample.expected_sha256)
        if previous is not None and previous != sample.label:
            raise ValueError(
                f"Cross-class duplicate SHA-256: {sample.expected_sha256}"
            )
        seen_labels[sample.expected_sha256] = sample.label
    return samples


def select_balanced(samples: Iterable[Sample], per_class: int, seed: int) -> list[Sample]:
    if per_class <= 0:
        raise ValueError("--per-class must be positive")
    grouped = {
        BENIGN: [s for s in samples if s.label == BENIGN],
        MALWARE: [s for s in samples if s.label == MALWARE],
    }
    if any(len(grouped[label]) < per_class for label in (BENIGN, MALWARE)):
        counts = {"benign": len(grouped[BENIGN]), "malware": len(grouped[MALWARE])}
        raise ValueError(f"Requested {per_class} per class, available: {counts}")
    chosen: list[Sample] = []
    for label in (BENIGN, MALWARE):
        chosen.extend(sorted(grouped[label], key=lambda s: _stable_rank(s, seed))[:per_class])
    random.Random(seed).shuffle(chosen)
    return chosen


def _module_map(result: dict) -> dict[str, dict]:
    compact: dict[str, dict] = {}
    for module in (result.get("multi_engine") or {}).get("modules") or []:
        module_id = str(module.get("id") or "")
        if not module_id:
            continue
        row = {
            "status": module.get("status"),
            "result": module.get("result"),
            "flagged": bool(module.get("flagged")),
            "duration_ms": int(module.get("duration_ms") or 0),
        }
        for key in ("model_score", "malicious_threshold", "suspicious_threshold"):
            if key in module:
                row[key] = module[key]
        compact[module_id] = row
    return compact


def _no_exact_score(result: dict, modules: dict[str, dict]) -> int:
    recomputed = scoring.compute(
        hash_match=None,
        yara_matches=result.get("yara") or [],
        pe_findings=result.get("pe") or {},
        iocs=result.get("iocs") or {},
        reputation=None,
        threat_intel=None,
        antivirus_results=[modules["clamav"]] if "clamav" in modules else [],
        model_results=[modules["ember2024"]] if "ember2024" in modules else [],
    )
    return int(recomputed["score"])


def compact_prediction(sample: Sample, result: dict) -> dict:
    modules = _module_map(result)
    digest = str((result.get("hashes") or {}).get("sha256") or "").lower()
    valid_pe = bool((result.get("pe") or {}).get("is_pe"))
    exact_bad = bool(result.get("hash_match"))
    threat_hit = bool((result.get("threat_intel") or {}).get("known_malicious"))
    exact_benign = bool((result.get("reputation") or {}).get("exact_benign"))
    return {
        "sample_id": sample.sample_id,
        "relative_path": sample.relative_path,
        "label": sample.label,
        "label_name": "malware" if sample.label else "benign",
        "dike_malice": sample.malice,
        "sha256": digest,
        "hash_verified": digest == sample.expected_sha256,
        "size": int((result.get("file") or {}).get("size") or 0),
        "valid_pe": valid_pe,
        "score": int(result.get("score") or 0),
        "score_no_exact": _no_exact_score(result, modules),
        "verdict": result.get("verdict"),
        "verdict_key": result.get("verdict_key"),
        "duration_ms": int(result.get("duration_ms") or 0),
        "exact_bad_hash": exact_bad,
        "malwarebazaar_hit": threat_hit,
        "exact_benign_hash": exact_benign,
        "hash_unseen": not (exact_bad or threat_hit or exact_benign),
        "modules": modules,
    }


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _wilson(successes: int, total: int, z: float = 1.959963984540054) -> list[float] | None:
    if total <= 0:
        return None
    proportion = successes / total
    denominator = 1 + z * z / total
    centre = (proportion + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(
        proportion * (1 - proportion) / total + z * z / (4 * total * total)
    ) / denominator
    return [max(0.0, centre - margin), min(1.0, centre + margin)]


def binary_metrics(rows: Iterable[dict], predict: Callable[[dict], bool]) -> dict:
    rows = list(rows)
    tp = sum(r["label"] == MALWARE and predict(r) for r in rows)
    tn = sum(r["label"] == BENIGN and not predict(r) for r in rows)
    fp = sum(r["label"] == BENIGN and predict(r) for r in rows)
    fn = sum(r["label"] == MALWARE and not predict(r) for r in rows)
    total = tp + tn + fp + fn
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)
    f1 = None if precision is None or recall is None or precision + recall == 0 else (
        2 * precision * recall / (precision + recall)
    )
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        "n": total,
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": _ratio(tp + tn, total),
        "precision": precision,
        "recall": recall,
        "recall_ci95_wilson": _wilson(tp, tp + fn),
        "specificity": specificity,
        "fpr": _ratio(fp, fp + tn),
        "fpr_ci95_wilson": _wilson(fp, fp + tn),
        "fnr": _ratio(fn, fn + tp),
        "f1": f1,
        "balanced_accuracy": None if recall is None or specificity is None else (
            recall + specificity
        ) / 2,
        "mcc": (tp * tn - fp * fn) / denominator if denominator else None,
    }


def _module_metrics(rows: list[dict], module_id: str, predicate: Callable[[dict], bool]) -> dict:
    covered = [
        row for row in rows
        if (row.get("modules") or {}).get(module_id, {}).get("status") == "completed"
    ]
    result = binary_metrics(covered, predicate)
    result["covered"] = len(covered)
    result["coverage"] = _ratio(len(covered), len(rows))
    result["statuses"] = dict(Counter(
        (row.get("modules") or {}).get(module_id, {}).get("status", "missing")
        for row in rows
    ))
    return result


def _percentile(values: list[int], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def summarise(rows: list[dict], errors: list[dict], elapsed_seconds: float) -> dict:
    valid = [r for r in rows if r.get("valid_pe") and r.get("hash_verified")]
    hash_unseen = [r for r in valid if r.get("hash_unseen")]
    thresholds = {
        str(threshold): binary_metrics(valid, lambda r, t=threshold: r["score"] >= t)
        for threshold in (45, 70, 90)
    }
    no_exact = {
        str(threshold): binary_metrics(valid, lambda r, t=threshold: r["score_no_exact"] >= t)
        for threshold in (45, 70, 90)
    }
    unseen = {
        str(threshold): binary_metrics(hash_unseen, lambda r, t=threshold: r["score"] >= t)
        for threshold in (45, 70, 90)
    }
    durations = [int(r["duration_ms"]) for r in valid]

    def module_flag(module_id: str) -> Callable[[dict], bool]:
        return lambda r: bool(r["modules"][module_id].get("flagged"))

    ember_07 = _module_metrics(
        valid, "ember2024",
        lambda r: float(r["modules"]["ember2024"].get("model_score", -1)) >= 0.70,
    )
    ember_09 = _module_metrics(
        valid, "ember2024",
        lambda r: float(r["modules"]["ember2024"].get("model_score", -1)) >= 0.90,
    )
    return {
        "selected": len(rows) + len(errors),
        "completed": len(rows),
        "valid": len(valid),
        "errors": len(errors),
        "class_counts": {
            "benign": sum(r["label"] == BENIGN for r in valid),
            "malware": sum(r["label"] == MALWARE for r in valid),
        },
        "exact_overlap": {
            "local_bad_hash": sum(bool(r["exact_bad_hash"]) for r in valid),
            "malwarebazaar": sum(bool(r["malwarebazaar_hit"]) for r in valid),
            "benign_reputation": sum(bool(r["exact_benign_hash"]) for r in valid),
            "hash_unseen": len(hash_unseen),
        },
        "sentinel_full": thresholds,
        "sentinel_no_exact_reputation": no_exact,
        "sentinel_hash_unseen_subset": unseen,
        "components": {
            "ember2024_at_0.70": ember_07,
            "ember2024_at_0.90": ember_09,
            "clamav": _module_metrics(valid, "clamav", module_flag("clamav")),
            "yara": _module_metrics(valid, "yara", module_flag("yara")),
            "malwarebazaar": _module_metrics(
                valid, "malwarebazaar", module_flag("malwarebazaar")
            ),
        },
        "performance": {
            "timing_scope": "warm scanner scan loop; Scanner initialization excluded",
            "elapsed_seconds": elapsed_seconds,
            "samples_per_second": _ratio(len(valid), elapsed_seconds),
            "mean_ms": statistics.fmean(durations) if durations else None,
            "median_ms": statistics.median(durations) if durations else None,
            "p95_ms": _percentile(durations, 0.95),
            "max_ms": max(durations) if durations else None,
        },
    }


def _preflight(sample: Sample) -> str | None:
    try:
        resolved = sample.path.resolve(strict=True)
        class_root = sample.path.parent.resolve(strict=True)
        resolved.relative_to(class_root)
        if sample.path.is_symlink():
            return "symbolic link rejected"
        size = sample.path.stat().st_size
        if size > MAX_FILE_BYTES:
            return f"file exceeds {MAX_FILE_BYTES} bytes"
        if not _has_pe_signature(sample.path):
            return "file does not contain a valid PE signature"
        actual_sha256 = _sha256_file(sample.path)
        if actual_sha256 != sample.expected_sha256:
            return (
                f"SHA-256 mismatch: expected {sample.expected_sha256}, "
                f"got {actual_sha256 or 'unavailable'}"
            )
    except (OSError, ValueError) as exc:
        return str(exc)
    return None


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _engine_preflight(scanner: Scanner) -> tuple[list[str], dict]:
    """Require the complete local benchmark configuration before scanning."""
    clamav = scanner.clamav.metadata
    ember = scanner.ember.metadata
    threat_feed = scanner.threat_db.metadata
    actual_model_sha256 = _sha256_file(scanner.ember.model_path)
    expected_model_sha256 = ember.get("model_artifact_sha256")
    checks = {
        "clamav_available": bool(clamav.get("available")),
        "ember_available": bool(ember.get("available")),
        "ember_model_sha256_actual": actual_model_sha256,
        "ember_model_sha256_expected": expected_model_sha256,
        "ember_model_sha256_match": bool(
            actual_model_sha256
            and expected_model_sha256
            and actual_model_sha256 == expected_model_sha256
        ),
        "yara_compiled": scanner.yara_error is None and scanner.yara.rules is not None,
        "threat_feed_ready": bool(
            threat_feed.get("entries") and not threat_feed.get("error")
        ),
    }
    failures = [
        name for name, passed in (
            ("ClamAV unavailable", checks["clamav_available"]),
            ("EMBER2024 unavailable", checks["ember_available"]),
            ("EMBER2024 model checksum mismatch", checks["ember_model_sha256_match"]),
            ("YARA rules unavailable", checks["yara_compiled"]),
            ("MalwareBazaar feed unavailable", checks["threat_feed_ready"]),
        )
        if not passed
    ]
    return failures, checks


def run(args: argparse.Namespace) -> int:
    dataset_root = args.dataset_root.resolve()
    all_samples = collect_pe_samples(dataset_root)
    selected = select_balanced(all_samples, args.per_class, args.seed)
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    predictions_path = output_dir / "predictions.jsonl"
    errors_path = output_dir / "errors.jsonl"
    selection_path = output_dir / "selection.jsonl"
    status_path = output_dir / "status.json"
    for stale_name in ("metrics.json", "run.json"):
        (output_dir / stale_name).unlink(missing_ok=True)
    status_path.write_text(json.dumps({
        "status": "validating" if args.validate_only else "running",
        "selected": len(selected),
        "started_at": datetime.now(timezone.utc).isoformat(),
    }, indent=2), encoding="utf-8")

    with selection_path.open("w", encoding="utf-8") as handle:
        for sample in selected:
            handle.write(json.dumps({
                "sample_id": sample.sample_id,
                "relative_path": sample.relative_path,
                "label": sample.label,
                "expected_sha256": sample.expected_sha256,
                "dike_malice": sample.malice,
            }, sort_keys=True) + "\n")

    if args.validate_only:
        failures = [
            {"sample_id": sample.sample_id, "error": error}
            for sample in selected if (error := _preflight(sample))
        ]
        (output_dir / "validation.json").write_text(json.dumps({
            "selected": len(selected), "failures": failures,
        }, indent=2), encoding="utf-8")
        status_path.write_text(json.dumps({
            "status": "complete" if not failures else "failed",
            "selected": len(selected),
            "failures": len(failures),
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }, indent=2), encoding="utf-8")
        print(f"Validated {len(selected)} selected files; failures={len(failures)}")
        return 1 if failures else 0

    scanner = Scanner()
    engine_failures, engine_checks = _engine_preflight(scanner)
    if engine_failures:
        raise RuntimeError(
            "Benchmark engine preflight failed: " + "; ".join(engine_failures)
        )
    rows: list[dict] = []
    errors: list[dict] = []
    started = time.perf_counter()
    with predictions_path.open("w", encoding="utf-8") as prediction_file, \
            errors_path.open("w", encoding="utf-8") as error_file:
        for index, sample in enumerate(selected, 1):
            error = _preflight(sample)
            if error:
                row = {"sample_id": sample.sample_id, "label": sample.label, "error": error}
                errors.append(row)
                error_file.write(json.dumps(row, sort_keys=True) + "\n")
                error_file.flush()
                continue
            try:
                result = scanner.scan(sample.path).to_dict()
                row = compact_prediction(sample, result)
                if not row["hash_verified"]:
                    raise ValueError("scanner SHA-256 does not match the selected sample")
                if not row["valid_pe"]:
                    raise ValueError("scanner did not parse the selected sample as PE")
                rows.append(row)
                prediction_file.write(json.dumps(row, sort_keys=True) + "\n")
                prediction_file.flush()
            except Exception as exc:  # keep failures in the benchmark denominator
                row = {
                    "sample_id": sample.sample_id,
                    "label": sample.label,
                    "error": f"{type(exc).__name__}: {exc}",
                }
                errors.append(row)
                error_file.write(json.dumps(row, sort_keys=True) + "\n")
                error_file.flush()
            if index == 1 or index % 10 == 0 or index == len(selected):
                elapsed = time.perf_counter() - started
                print(
                    f"[{index}/{len(selected)}] completed={len(rows)} errors={len(errors)} "
                    f"elapsed={elapsed:.1f}s",
                    flush=True,
                )

    elapsed = time.perf_counter() - started
    metrics = summarise(rows, errors, elapsed)
    quality_gate_passed = (
        not errors
        and metrics["selected"] == len(selected)
        and metrics["completed"] == len(selected)
        and metrics["valid"] == len(selected)
    )
    metrics["quality_gate"] = {
        "passed": quality_gate_passed,
        "requires": "selected == completed == valid and errors == 0",
    }
    metadata = {
        "benchmark_schema": "1.0",
        "dataset": "DikeDataset",
        "dataset_source": DATASET_SOURCE,
        "dataset_root_recorded": False,
        "file_type_scope": "PE .exe only; OLE excluded",
        "selection": {
            "algorithm": "lowest SHA256(sentinel-dike-v1|seed|sample_sha256) per class",
            "seed": args.seed,
            "per_class": args.per_class,
            "eligible_class_counts": {
                "benign": sum(s.label == BENIGN for s in all_samples),
                "malware": sum(s.label == MALWARE for s in all_samples),
            },
        },
        "sentinel_engine_version": ENGINE_VERSION,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "virus_total_used": False,
        "static_only": True,
        "engine_snapshot": {
            "clamav": scanner.clamav.metadata,
            "ember2024": scanner.ember.metadata,
            "preflight": engine_checks,
            "yara_compile_error": scanner.yara_error,
            "threat_feed": scanner.threat_db.metadata,
            "artifacts": {
                "benchmark_runner_sha256": _sha256_file(Path(__file__).resolve()),
                "selection_sha256": _sha256_file(selection_path),
                "predictions_sha256": _sha256_file(predictions_path),
                "errors_sha256": _sha256_file(errors_path),
                "dike_benign_labels_sha256": _sha256_file(
                    dataset_root / "labels" / "benign.csv"
                ),
                "dike_malware_labels_sha256": _sha256_file(
                    dataset_root / "labels" / "malware.csv"
                ),
                "yara_rules_sha256": _sha256_file(ROOT / "data" / "rules.yar"),
                "local_hashes_sha256": _sha256_file(ROOT / "data" / "hash_db.json"),
                "benign_hashes_sha256": _sha256_file(ROOT / "data" / "benign_hash_db.json"),
                "malwarebazaar_feed_sha256": _sha256_file(
                    ROOT / "data" / "malwarebazaar.sha256"
                ),
            },
        },
        "metrics_file": "metrics.json",
    }
    (output_dir / "run.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8"
    )
    (output_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True), encoding="utf-8"
    )
    status_path.write_text(json.dumps({
        "status": "complete" if quality_gate_passed else "failed",
        "selected": len(selected),
        "completed": metrics["completed"],
        "valid": metrics["valid"],
        "errors": metrics["errors"],
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2, sort_keys=True))
    return 0 if quality_gate_passed else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-root", type=Path, default=ROOT / "DikeDataset-main",
        help="Root containing files/{benign,malware} and labels/*.csv",
    )
    parser.add_argument("--per-class", type=int, default=DEFAULT_PER_CLASS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument(
        "--output-dir", type=Path,
        default=ROOT / "analysis" / "results" / "benchmarks" / "dike-pilot",
    )
    parser.add_argument("--validate-only", action="store_true")
    return parser


if __name__ == "__main__":
    raise SystemExit(run(build_parser().parse_args()))
