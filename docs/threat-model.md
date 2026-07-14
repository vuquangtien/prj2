# Threat model: untrusted file and archive scanning

## Security objective

Sentinel accepts attacker-controlled bytes. The primary objective is to
extract useful static evidence without executing the sample, writing to a
path selected by the sample, exhausting host resources, or claiming that
uninspected content is safe.

This is a design contract, not a claim that Sentinel is a complete endpoint
antivirus. Dynamic behaviour, memory-only payloads and unsupported containers
remain outside the detection boundary.

## Trust boundaries

```text
Untrusted upload
      │  HTTP size cap: 100 MiB
      ▼
Private root tempfile
      │  hash / YARA / PE / IOC
      ├─────────────── ordinary file ───────────────▶ score
      │
      └── ZIP detected by content
             │ shared depth/member/byte/ratio budget
             ▼
         private member tempfile ──▶ same scanner pipeline
             │
             └── nested ZIP ───────▶ recurse under same budget
```

The browser and uploaded filename are untrusted. The server replaces its
temporary path with the original name only in the report. The local scan engine
never executes the file and performs no Internet lookup. An optional, explicit
post-scan enrichment may disclose only the top-level SHA-256 to VirusTotal; it
never uploads sample bytes or requests a rescan.

## Archive abuse cases and controls

| Abuse case | Control | Observable result |
|---|---|---|
| ZIP path traversal (`../../x`) | Never call `extract`; stream into a private tempfile and neutralise display path | Warning retained in report |
| Decompression bomb | Pre-check ratio and declared size; enforce actual streamed bytes | Member skipped, archive at least Suspicious for dangerous limits |
| Deep archive nesting | Maximum archive depth, default 3 | Expansion stops; analysis marked incomplete |
| Huge member count | One global member budget, default 200 | Remaining members skipped and counted |
| Aggregate expansion | One global extracted-byte budget, default 200 MiB | Further extraction stops |
| Encrypted member | No password guessing | Member skipped; archive is not labelled Clean silently |
| ZIP symlink | Skip Unix-style symlink entries | Warning retained in report |
| Misleading extension | Detect ZIP from content | `.dat` containing ZIP is still expanded |
| Parser failure | Catch and record error at module boundary | Other independent signals remain usable |
| UI injection via names/strings | Escape all rendered values | Content shown as text, not HTML |

## Fail-soft versus fail-safe

These terms deliberately describe two different behaviours:

- **Fail-soft detection:** failure to parse a PE does not abort hash or YARA
  analysis. A damaged sample can still be detected by independent evidence.
- **Fail-safe completeness:** skipped archive content does not become a false
  safe result. Ordinary incomplete inspection becomes Low risk; compression
  ratio, extraction-budget and member-limit events become Suspicious.

This distinction is important. “No evidence found” and “evidence could not be
collected” are not the same state.

## Verdict propagation

Every member receives a complete `ScanResult`. For a container:

1. Scan the container bytes themselves.
2. Scan each eligible member with the same pipeline.
3. Let nested archives repeat this process under the shared budget.
4. Propagate the strongest child score upward without adding it repeatedly.
5. Add a `Container` factor containing the full virtual path, for example
   `outer.zip!inner.zip!eicar.com`.

The result is an evidence tree rather than a flattened “virus found” flag.
An analyst can identify exactly which nested object caused the parent verdict.

## Auditability and reproducibility

Reports use schema version 3.1 and record engine version, UTC generation time,
analysis mode and the invariant that the original file was not modified. The
health endpoint publishes the active archive policy.

Run the self-contained acceptance matrix:

```bash
python analysis/verify_eicar_matrix.py
```

It generates all samples in a temporary directory and verifies raw EICAR,
renamed and permitted-whitespace content, one-level ZIP, double ZIP, extension
spoofing and a simulated ZIP bomb. No external corpus or live malware is required.

## Residual risks

- Only ZIP containers are supported in version 2.0.
- Password-protected content is not decrypted.
- Static analysis cannot observe runtime-only behaviour.
- EMBER2024 runs in a dedicated subprocess with a 60-second timeout. Its score
  is uncalibrated and can drift on malware families newer than its training set.
- YARA rules and heuristic thresholds require calibration on a labelled,
  representative corpus before operational deployment.
- A production Internet-facing service still needs process isolation,
  authentication, rate limiting, logging and OS-level resource quotas.

## Threat-intelligence trust boundary

Version 2.1 adds a local newline-delimited SHA-256 feed. The updater downloads
the official MalwareBazaar export over HTTPS, validates every non-comment line,
enforces a 100 MiB response limit and atomically replaces the local snapshot.
Scanning never performs a live lookup. An exact feed match contributes 95, not
100, so the report preserves the distinction between bundled test signatures
and third-party intelligence. Feed age and entry count are exposed by the
health endpoint.
The validated file is sorted and memory-mapped. Lookup uses fixed-width binary
search, keeping the full million-entry snapshot exact without constructing a
large Python set or probabilistic Bloom filter.

VirusTotal is a separate optional boundary. It is disabled without
`SENTINEL_VT_API_KEY` and requires `remote_hash=true` for each scan. Only
SHA-256 leaves the host. Results preserve VT analysis time, retrieval time,
raw vendor categories and rate/error/not-found states. A missing or zero-hit
report never lowers the local score, and vendor rows are not counted as local
engines. Public API terms and quota make this enrichment suitable for the
academic demo, not a substitute for a licensed commercial antivirus service.
