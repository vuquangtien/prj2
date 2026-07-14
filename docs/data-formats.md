# Cấu trúc dữ liệu

Tài liệu mô tả từng định dạng dữ liệu Sentinel đọc/ghi:

1. [`data/hash_db.json`](#1-data-hash_dbjson) — DB hash known-bad
2. [`data/rules.yar`](#2-data-rulesyar) — bộ YARA rule
3. [Output `ScanResult`](#3-output-scanresult-json) — JSON từ engine

## 1. `data/hash_db.json`

**Schema**: object phẳng, key là hash hex (lower-case), value là dict
metadata. Hash có thể là MD5 (32 hex), SHA1 (40 hex), hoặc SHA256 (64 hex)
— Sentinel tự nhận diện theo chiều dài.

```json
{
  "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
    "family": "EICAR-Test-File",
    "severity": "test",
    "source": "EICAR official test signature",
    "description": "Industry-standard antivirus test file. Not actual malware."
  },
  "44d88612fea8a8f36de82e1278abb02f": {
    "family": "EICAR-Test-File",
    "severity": "test",
    "source": "EICAR official test signature (MD5)"
  }
}
```

### Trường bắt buộc

| Field | Kiểu | Ý nghĩa |
|-------|------|---------|
| `family` | string | Tên họ malware / tên signature. Hiển thị trong factor và CLI. |
| `severity` | string | `"test"` / `"low"` / `"medium"` / `"high"` / `"critical"`. Quyết định điểm cộng (xem [scoring-and-detection.md](scoring-and-detection.md)). |

### Trường tuỳ chọn

| Field | Kiểu | Ý nghĩa |
|-------|------|---------|
| `source` | string | Nguồn IOC (vendor report, blog, sandbox run …). |
| `description` | string | Mô tả ngắn để analyst hiểu nhanh. |
| `first_seen` | string ISO date | Ngày đầu tiên thấy mẫu. |
| `tags` | string[] | Tag tự do (`"banker"`, `"loader"`, `"apt29"`). |

> Thực tế Sentinel chỉ đọc `family` và `severity`; các field khác sẽ được
> chuyển nguyên si vào output JSON (`hash_match.{...}`) để analyst dùng.

### Khi engine match

Trong `ScanResult.hash_match`, ngoài các field gốc DB còn được bổ sung 2
trường:

```json
{
  "family": "EICAR-Test-File",
  "severity": "test",
  "matched_hash": "275a021b…",         // ← bổ sung
  "matched_algorithm": "sha256"         // ← bổ sung: md5 | sha1 | sha256
}
```

### Quy ước viết entry mới

- Hash **luôn lower-case**. Engine sẽ chuẩn hoá khi load nhưng vẫn nên giữ
  thói quen.
- Ưu tiên SHA256 — chống collision và tương thích với hầu hết feed IOC.
- Khi cùng một mẫu có cả 3 hash, thêm cả 3 entry trỏ về cùng record. Đỡ
  bay khi feed bên ngoài chỉ cho một loại hash.
- `severity = "test"` chỉ dùng cho EICAR / sigs học thuật. Mẫu thật dùng
  `"high"` hoặc `"critical"`.
- Đừng nhồi binary blob hay base64 vào field — đây là DB lookup, chỗ
  context dài để IOC log/Markdown.

Code đọc DB: [`scanner/hashdb.py`](../scanner/hashdb.py).

## 2. `data/rules.yar`

Bộ rule YARA chuẩn. Sentinel đọc thêm metadata để chấm điểm — đây là điểm
khác biệt so với cách dùng YARA "match là match, không có nuance".

### Quy ước meta

```yara
rule My_Detection
{
    meta:
        author      = "tên/handle"
        description = "Một câu giải thích rule này tìm gì"
        severity    = "high"         // bắt buộc nếu không khai score
        score       = 30             // tuỳ chọn — override severity
        reference   = "https://..."  // tuỳ chọn

    strings:
        $a = "..."
        // ...

    condition:
        // ...
}
```

### Field meta engine đọc

| Field | Bắt buộc? | Ý nghĩa |
|-------|-----------|---------|
| `description` | Khuyến cáo | UI hiển thị; analyst hiểu nhanh rule làm gì |
| `severity` | Một trong hai | `"low"` / `"medium"` / `"high"` / `"critical"`. Mặc định `medium` |
| `score` | Một trong hai | Override điểm cộng trực tiếp (đơn vị "điểm trong tổng 100") |
| `author` | Optional | Truy nguyên — ai viết rule |
| `reference` | Optional | Link IOC/report |

**Phải có ít nhất một** trong `severity` hoặc `score`. Nếu cả hai cùng có,
`score` thắng.

Bảng quy đổi `severity → điểm` cho YARA khi không có `score`:

```
low      → 6
medium   → 14
high     → 28
critical → 50
```

Bảng quy đổi `severity → điểm` cho PE anomaly:

```
low      → 3
medium   → 7
high     → 14
critical → 25
```

### Tags

```yara
rule Mimikatz_Markers : credential_theft windows
{ ... }
```

Tag chỉ để tổ chức (UI hiển thị, lọc). Không ảnh hưởng scoring.

### Convention đặt tên rule

- `PascalCase_With_Underscores`.
- Bắt đầu bằng họ malware (`Emotet_*`) hoặc kỹ thuật (`Suspicious_*`,
  `Reflective_*`).
- Tránh tên quá rộng (`Bad_File`, `Generic_Rule`) vì khi UI/log hiển thị
  sẽ không có giá trị.

### Rule "diện rộng" — cẩn thận false positive

Bài học từ phiên bản đầu của project: rule
```yara
rule pe_dos_stub { strings: $s = "This program cannot be run in DOS mode" condition: $s }
```
khớp **mọi** PE hợp lệ. Trước khi merge một rule, **bắt buộc** test trên
tập file lành (Windows/System32, Visual Studio output, Steam game folder…).
Nếu rule fire trên >1% file lành thì hoặc thu hẹp condition, hoặc giảm
severity xuống `low`, hoặc bỏ.

### Imports YARA hữu ích

Sentinel compile YARA với module `pe`. Có thể dùng:

```yara
import "pe"

rule Foo {
    condition:
        pe.is_pe and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.number_of_sections > 6
}
```

Tham khảo: <https://yara.readthedocs.io/en/stable/modules/pe.html>.

### File tổ chức

Hiện toàn bộ rule nằm trong một file `data/rules.yar`. Khi rule pack lớn
(>100 rule), tách theo loại và include:

```yara
include "rules/credential_theft.yar"
include "rules/persistence.yar"
include "rules/packers.yar"
```

YARA tự nối; engine không cần biết.

Code đọc YARA: [`scanner/yara_engine.py`](../scanner/yara_engine.py).

## 3. Output: `ScanResult` JSON

Đây là payload từ `/api/scan` (đồng dạng với `ScanResult.to_dict()`).

```jsonc
{
  "file": {
    "path": "test.exe",                    // tên file (server đã làm sạch để bỏ tempfile path)
    "name": "test.exe",
    "size": 97792,
    "size_human": "95.5 KB",
    "mime": "application/x-msdownload",
    "magic": "4d5a",                        // 2 byte đầu, lower hex
    "looks_like_pe": true                   // magic == "MZ"
  },
  "hashes": {
    "md5":    "…32 hex…",
    "sha1":   "…40 hex…",
    "sha256": "…64 hex…"
  },
  "hash_match": null,                       // hoặc dict (xem section 1)
  "threat_intel": {
    "known_malicious": true,
    "provider": "MalwareBazaar",
    "matched_algorithm": "sha256",
    "matched_hash": "...64 hex...",
    "source": "offline exact-hash feed"
  },
  "pe": {
    "is_pe": true,
    "error": null,
    "headers": {
      "machine": "x64 (AMD64)",
      "machine_raw": 34404,
      "subsystem": "Windows GUI",
      "compile_timestamp": 1577836800,
      "compile_time_iso": "2020-01-01T00:00:00+00:00",
      "image_base": "0x140000000",
      "entry_point": "0x14001a040",
      "size_of_code": 65536,
      "size_of_image": 200704,
      "characteristics": 34,
      "dll": false,
      "is_dotnet": false,
      "linker_version": "14.29",
      "os_version": "6.0"
    },
    "sections": [
      {
        "name": ".text",
        "virtual_address": "0x1000",
        "virtual_size": 50345,
        "raw_size": 50688,
        "entropy": 6.4321,
        "characteristics": "0x60000020",
        "executable": true, "writable": false, "readable": true
      },
      // ... mỗi section một entry
    ],
    "imports": [
      {"dll": "KERNEL32.dll",
       "functions": ["CreateFileW", "ReadFile", "VirtualAllocEx", ...]}
      // ...
    ],
    "exports": [],                          // không có nếu không phải DLL
    "resources": [{"type": "RT_ICON"}, {"type": "RT_VERSION"}],
    "overlay": null,                        // hoặc {offset, size, entropy}
    "tls_callbacks": [],                    // hoặc ["0x140020000"]
    "suspicious_apis": {
      "anti_analysis": ["IsDebuggerPresent", "NtQueryInformationProcess"],
      "code_injection": ["VirtualAllocEx", "WriteProcessMemory"]
    },
    "packer": null,                         // hoặc "UPX", "VMProtect", …
    "imphash": "f34d5f2d4577ed6d9ceec516c1f5a692",
    "anomalies": [
      {"severity": "medium", "label": "TLS callbacks present",
       "detail": "TLS callbacks run before the entry point — often abused for anti-debug."}
    ]
  },
  "iocs": {
    "urls": ["http://example.com/x.bin"],
    "domains": ["example.com"],
    "emails": ["ops@example.com"],
    "ipv4": ["10.20.30.40"],
    "registry_keys": ["HKCU\\Software\\..."],
    "windows_paths": ["C:\\Temp\\payload.exe"],
    "mutexes": ["Global\\SampleMutex"],
    "behavior_flags": ["Encoded PowerShell command"],
    "string_sample": ["…tối đa 300 chuỗi…"],
    "string_count": 1024
  },
  "yara": [
    {
      "rule": "Suspicious_PowerShell_Encoded",
      "namespace": "default",
      "tags": [],
      "meta": {"author": "scanner", "description": "...", "severity": "high", "score": 30},
      "matched_strings": ["$a", "$b", "$c"]
    }
  ],
  "score": 64,
  "confidence": "medium",
  "score_breakdown": {
    "hash": 0, "threat_intel": 0, "antivirus": 0, "test_signature": 0, "yara": 30, "imports": 15,
    "pe": 7, "behavior": 2, "correlation": 10
  },
  "verdict": "Suspicious",
  "verdict_key": "suspicious",
  "factors": [
    {"category": "Imports", "label": "Anti-debug / anti-VM (4 APIs)",
     "weight": 20, "detail": "IsDebuggerPresent, NtQueryInformationProcess, …"},
    // sorted desc by weight
  ],
  "summary": {
    "headline": "YARA-backed static detection with 2 rule hit(s)",
    "text": "YARA, suspicious imports",
    "signals": ["YARA", "suspicious imports"],
    "verdict": "Suspicious"
  },
  "signature": {
    "present": false,
    "status": "absent",
    "certificates": [],
    "notes": []
  },
  "reputation": {
    "exact_benign": true,
    "family": "Sample Notepad",
    "matched_hash": "290a39..."
  },
  "attack_behaviors": ["Persistence"],
  "baseline": {
    "kind": "exact_benign_hash",
    "cap": 19,
    "applied": true
  },
  "multi_engine": {
    "schema_version": "1.0",
    "mode": "local_static_multi_module",
    "summary": "2/6 available analysis modules flagged this file",
    "stats": {
      "flagged": 2,
      "available": 6,
      "independent_antivirus_available": 0,
      "unavailable": 1
    },
    "modules": [
      {
        "id": "clamav",
        "name": "ClamAV",
        "kind": "independent_antivirus",
        "status": "unavailable",
        "result": "unavailable",
        "flagged": false,
        "detection": "Engine unavailable",
        "evidence": "Install clamscan to enable this independent antivirus adapter."
      }
    ]
  },
  "external_reputation": {
    "provider": "VirusTotal",
    "provider_kind": "remote_reputation",
    "status": "available",
    "lookup_mode": "sha256_only",
    "file_uploaded": false,
    "last_analysis_date_iso": "2026-07-01T00:00:00+00:00",
    "fetched_at": "2026-07-13T00:00:00+00:00",
    "stats": {"malicious": 8, "suspicious": 1, "undetected": 61},
    "vendor_results": ["...historical remote observations..."]
  },
  "container": {
    "is_archive": true,
    "format": "zip",
    "depth": 0,
    "declared_members": 1,
    "scanned_members": 1,
    "skipped_members": 0,
    "total_extracted_bytes": 68,
    "warnings": [],
    "policy": {
      "max_depth": 3,
      "max_members": 200,
      "max_member_bytes": 52428800,
      "max_total_extracted_bytes": 209715200,
      "max_compression_ratio": 200.0
    },
    "children": ["...nested ScanResult objects..."]
  },
  "provenance": {
    "engine": "Sentinel",
    "engine_version": "3.1.0",
    "report_schema_version": "3.1",
    "analysis_mode": "offline_static_multi_module",
    "generated_at": "2026-07-11T00:00:00+00:00",
    "original_file_unchanged": true
  },
  "duration_ms": 48
}
```

### Bất biến (invariants) đáng nhớ

- `pe.is_pe == False` ⇒ `pe.headers == {}`, `pe.sections == []`, … và một
  `pe.error` mô tả vì sao.
- `score ∈ [0, 100]` luôn luôn (clamp ở scoring).
- `verdict_key` ∈ `{"clean", "low", "suspicious", "likely", "malicious",
  "error"}`. UI bám theo enum này — đừng tự ý thêm key mới mà không cập
  nhật CSS.
- `factors[]` luôn được sort giảm dần theo `weight`.
- Archive dùng cùng schema đệ quy trong `container.children[]`; đường dẫn
  ảo dùng dấu `!`, ví dụ `outer.zip!inner.zip!eicar.com`.
- Member bị policy chặn không được âm thầm coi là Clean. Chi tiết luôn nằm
  trong `container.warnings` và `skipped_members`.
- Mọi đường dẫn trong JSON là **đường dẫn người-dùng** (basename hoặc full
  path khi dùng CLI), **không** lộ tempfile của server.
- `hash_match` có thể `null`. Khi không null, **chắc chắn** có
  `matched_algorithm` và `matched_hash`.
- `threat_intel` rỗng khi không match. Khi có, đây là exact SHA-256 từ snapshot
  feed; không phải suy luận heuristic và không dựa vào tên file.
- `multi_engine.modules[].status` giữ riêng `completed`, `unavailable`, `error`
  và `not_applicable`. Chỉ module `completed` mới nằm trong mẫu số `available`.
- `kind=independent_antivirus` là engine AV thật; các kind còn lại là module
  phân tích hoặc reputation, không được diễn giải như vendor độc lập.
- `kind=machine_learning` ghi `model_score`, artifact SHA-256, feature schema,
  thresholds và `calibrated_probability=false`.
- `external_reputation` là dữ liệu remote tách riêng. `status=not_found` không
  có nghĩa clean; `vendor_results` không nằm trong local module ratio.

### Nén output cho lưu trữ dài hạn

`string_sample` chiếm phần lớn payload. Khi đẩy vào ELK/Splunk/SQL, bỏ
field này (hoặc cap còn 50). Có thể hậu xử lý bằng `jq`:

```bash
python cli.py -f sample.exe --json | jq 'del(.[].iocs.string_sample)'
```

## Kết luận

3 cấu trúc dữ liệu này là toàn bộ "giao diện" giữa Sentinel với thế giới:

- `hash_db.json` — bạn ghi vào.
- `rules.yar` — bạn ghi vào.
- `ScanResult` JSON — engine ghi ra.

Giữ schema ổn định = downstream (UI, dashboard, log pipeline) không gãy.
Mọi thay đổi schema cần ghi chú trong [extending.md](extending.md).
