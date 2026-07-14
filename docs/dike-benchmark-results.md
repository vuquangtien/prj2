# DikeDataset PE pilot results

Run date: 14 July 2026. Sentinel engine: 3.1.0. Primary score threshold: 70.

## Protocol

- Eligible corpus after strict PE validation: 962 benign and 8,970 malicious
  modern PE files; OLE, DOS-only, NE, and mislabeled plain-data files were
  outside scope.
- Deterministic class-balanced selection: 250 benign + 250 malware, seed
  20235625.
- Full balanced eligibility check: 1,924/1,924 files passed PE-signature and
  SHA-256 validation.
- The scan was static-only. VirusTotal was disabled and no sample was executed.
- ClamAV, EMBER2024, YARA, and the offline MalwareBazaar lookup each completed
  on 500/500 selected files; scan errors: 0.
- Exact overlap with the local bad-hash database, benign-hash database, and
  MalwareBazaar snapshot was 0/500. The no-exact-reputation result is therefore
  identical to the full Sentinel result.

## Sentinel threshold results

| Threshold | TP | TN | FP | FN | Recall | FPR | F1 | Balanced accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 45 | 250 | 235 | 15 | 0 | 100.0% | 6.0% | 97.09% | 97.0% |
| **70** | **247** | **244** | **6** | **3** | **98.8%** | **2.4%** | **98.21%** | **98.2%** |
| 90 | 185 | 248 | 2 | 65 | 74.0% | 0.8% | 84.67% | 86.6% |

At threshold 70, the Wilson 95% interval is 96.53--99.59% for malware recall
and 1.10--5.14% for the benign false-positive rate. MCC is 0.9641.

## Component comparison

| Detector / threshold | TP | TN | FP | FN | Recall | FPR | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sentinel score >= 70 | 247 | 244 | 6 | 3 | 98.8% | 2.4% | 98.21% |
| EMBER2024 >= 0.70 | 222 | 246 | 4 | 28 | 88.8% | 1.6% | 93.28% |
| EMBER2024 >= 0.90 | 206 | 249 | 1 | 44 | 82.4% | 0.4% | 90.15% |
| ClamAV | 185 | 249 | 1 | 65 | 74.0% | 0.4% | 84.86% |
| Project YARA rules | 1 | 248 | 2 | 249 | 0.4% | 0.8% | 0.79% |

The comparison shows the value of fusion on this corpus: Sentinel at 70 found
25 more malware samples than EMBER at 0.70 and 62 more than ClamAV, while it
made six false-positive decisions. The small project YARA pack is useful for
specific explainable indicators and EICAR regression, not broad malware-family
coverage.

## Performance and limits

The 500-file warm scan loop took 1,335.79 seconds (22 minutes 15.79 seconds):
median 2,491.5 ms/file, mean 2,668.4 ms/file, p95 3,411.7 ms/file, maximum
15,820 ms, and throughput 0.374 files/second. Scanner initialization is not
included.

This is a class-balanced retrospective pilot, not a prevalence estimate.
DikeDataset malware labels were derived from historical VirusTotal votes, and
the corpus has no temporal or malware-family holdout. The local exact-hash
unseen check does not prove that samples were unseen by ClamAV signatures or
EMBER training. These results support reproducibility and current-pipeline
comparison, but not a claim of VirusTotal-equivalent or zero-day detection.

The reproducible runner and methodology are documented in
analysis/benchmark_dike.py and docs/labeled-pe-benchmark.md. Raw sample-level
predictions remain local and are excluded from Git.
