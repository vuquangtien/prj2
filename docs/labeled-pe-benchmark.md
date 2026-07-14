# DikeDataset PE benchmark

Sentinel is evaluated end to end on the original bytes of labeled Windows PE
files. The benchmark is static only: no sample is executed. Raw dataset files
and generated per-sample results are excluded from Git.

## Corpus and scope

The local `DikeDataset-main` copy contains benign and malicious PE/OLE files.
`analysis/benchmark_dike.py` intentionally selects only modern PE32/PE32+
executables whose bytes contain a valid `PE\0\0` signature. OLE documents,
plain-data files with an `.exe` suffix, DOS-only executables, and NE executables
are outside the scanner's PE model scope and are excluded before sampling.

The runner obtains ground-truth labels from DikeDataset's `labels/benign.csv`
and `labels/malware.csv`, verifies that every selected file's SHA-256 digest
matches its filename, and rejects symbolic links, oversized files, missing
files, and invalid PE inputs. Rejections and engine failures are recorded; they
are never silently counted as clean predictions.

Dataset source and labeling details are documented by the
[DikeDataset repository](https://github.com/iosifache/DikeDataset). Its malware
labels are derived from historical VirusTotal votes, so this is a retrospective
benchmark rather than an independent live VirusTotal comparison.

## Reproduce the balanced pilot

Start the local ClamAV daemon, then run:

```bash
SENTINEL_CLAMD_HOST=127.0.0.1 SENTINEL_CLAMD_PORT=3310 \
python3 analysis/benchmark_dike.py \
  --dataset-root DikeDataset-main \
  --per-class 250 \
  --seed 20235625 \
  --output-dir analysis/results/benchmarks/dike-pe-balanced-250
```

The stable SHA-256-based ranking makes the 250 benign and 250 malicious sample
selection reproducible regardless of filesystem traversal order. To validate
the full balanced PE population without scanning, use:

```bash
python3 analysis/benchmark_dike.py --per-class 962 --validate-only
```

## Outputs and interpretation

The output directory contains:

- `status.json`: explicit running, complete, or failed state so an interrupted
  rerun cannot be mistaken for a completed benchmark;
- `run.json`: corpus counts, seed, engine configuration, artifact hashes, and
  run timing;
- `selection.jsonl`: selected sample IDs, paths, labels, and expected hashes;
- `predictions.jsonl`: compact per-sample scores and module results;
- `errors.jsonl`: validation or scanning failures;
- `metrics.json`: confusion matrices, derived metrics, Wilson confidence
  intervals, module coverage, and latency.

The report separates:

- Sentinel operating points at scores 45, 70, and 90;
- the score after removing exact-hash/reputation evidence;
- the local exact-hash-unseen subset (not an EMBER-training or zero-day claim);
- EMBER2024, ClamAV, YARA, and MalwareBazaar exact-hash components;
- module coverage, scan errors, and timing.

Score 70 is the primary Sentinel operating point because it maps to the
`Likely malicious` decision. Report TP, TN, FP, FN, precision, recall,
specificity, FPR, F1, balanced accuracy, MCC, and coverage. Sentinel and EMBER
scores are model/risk scores, not calibrated probabilities.

This is a class-balanced, random-like pilot. It does not represent real-world malware
prevalence, a temporal/zero-day split, or VirusTotal-equivalent detection. A
larger or deployment-oriented claim requires a separate, recent, deduplicated,
time-split corpus and confidence intervals.
