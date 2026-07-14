# Đọc sâu từng module trong `scanner/`

Engine gồm các module Python nằm trong [`scanner/`](../scanner/). Tài liệu này
giải thích chi tiết public API, các cấu trúc dữ liệu nội bộ, và lý do mỗi
quyết định kỹ thuật. Tham chiếu code: link trỏ thẳng tới line cụ thể.

| Module | Trách nhiệm | Phụ thuộc |
|--------|-------------|-----------|
| [`core.py`](../scanner/core.py) | Orchestration, `ScanResult`, public API | tất cả các module dưới |
| [`engines.py`](../scanner/engines.py) | Schema kết quả module + ClamAV adapter | stdlib |
| [`pe.py`](../scanner/pe.py) | Parse PE, suspicious-API map, IOC strings | `pefile`, stdlib |
| [`yara_engine.py`](../scanner/yara_engine.py) | Compile + chạy YARA | `yara-python` |
| [`hashdb.py`](../scanner/hashdb.py) | Tính hash file + tra cứu DB | stdlib |
| [`scoring.py`](../scanner/scoring.py) | Quy tắc tính điểm | `pe.py` (chỉ để biết tên nhóm API) |

---

## 1. `scanner/core.py`

### 1.1 `Scanner`

Class wrapper duy nhất giữ trạng thái nặng (rule đã compile, DB đã nạp).
Khởi tạo với hai đường dẫn — mặc định là `data/hash_db.json` và
`data/rules.yar` ở repo root:

```python
from scanner.core import Scanner

s = Scanner()                                # dùng default
s = Scanner(hash_db_path="custom.json",
            yara_rules_path="custom.yar")    # override
result = s.scan("samples/test.exe")          # gọi nhiều lần, cùng instance
```

Properties tiện dụng:

- `s.yara_error` → `None` nếu compile OK, ngược lại là chuỗi mô tả lỗi.
- `s.hash_db_size` → số entry hiện có trong DB.

### 1.2 `Scanner.scan(path)` — orchestrator

Trình tự bên trong (xem [`scanner/core.py:60-100`](../scanner/core.py#L60-L100)):

1. **`stat()` + đọc 2 byte đầu** để xác định magic (`b"MZ"` ↔ PE).
2. **Tính 3 hash đồng thời** trong một lần đọc file
   ([`hashdb.py:file_hashes`](../scanner/hashdb.py#L11-L20)).
3. **Tra DB** — `HashDB.lookup()` thử SHA256 trước, sau đó SHA1, MD5.
4. **Phân tích PE** — `pe.analyze()`. Nếu magic khác `MZ` thì **bỏ qua**
   bước này và trả về dict `{is_pe: False, error: "...", ...}` để downstream
   xử lý nhất quán.
5. **Trích IOC** — `pe.extract_iocs()`. Bước này chạy cả với non-PE (script,
   shell, document) — vẫn có ích.
6. **YARA scan** — `YaraEngine.scan()`. YARA tự đọc lại file bytes.
7. **Scoring** — `scoring.compute()` gộp tất cả.

Đo `time.perf_counter()` đầu/cuối để có `duration_ms`.

### 1.3 `ScanResult` (dataclass)

Một mảnh JSON-friendly, có `to_dict()`. Các trường đầu tiên hiển thị ở UI:

```python
@dataclass
class ScanResult:
    file: dict           # name, size, magic, mime, …
    hashes: dict         # md5, sha1, sha256
    hash_match: dict | None
    pe: dict             # is_pe, headers, sections, imports, …
    iocs: dict           # urls, ipv4, behavior_flags, string_sample
    yara: list[dict]
    score: int           # 0-100
    verdict: str         # "No detection" | "Low risk" | …
    verdict_key: str     # "clean" | "low" | … (dùng cho CSS)
    confidence: str      # "low" | "medium" | "high"
    score_breakdown: dict # hash/yara/imports/pe/behavior/correlation
    factors: list[dict]  # breakdown từng tín hiệu góp điểm
    duration_ms: int
    multi_engine: dict    # standardized per-module results and status
```

Trường `verdict_key` được dùng làm class CSS (`.v-malicious`, `.v-clean`...)
nên giá trị **phải khớp** với CSS đã viết — xem
[`web/style.css`](../web/style.css).

### 1.4 `Scanner.scan_directory()`

Walk đệ quy thư mục, scan các file có đuôi trong tập mặc định
`(.exe, .dll, .sys, .scr)`. Khi một file ném exception, function này
**không** dừng — nó chèn một `ScanResult` "synthetic" với `verdict="Error"`
để tổng kết vẫn có mặt cho mọi file.

Hữu ích khi quét cả thư mục `Program Files` để debug rule false positive.

### 1.5 Convenience helpers

```python
from scanner import scan_file, scan_directory
result = scan_file("a.exe")               # tạo Scanner mới mỗi lần — phù hợp script một lần
results = scan_directory("dump/")
```

Trong code production hay test pipeline, **luôn dùng** `Scanner` instance
chia sẻ để khỏi compile YARA lại.

---

## 2. `scanner/pe.py`

Module phức tạp nhất. Có 3 nhóm hàm: phân tích cấu trúc, dò packer/anomaly,
trích string/IOC.

### 2.1 `analyze(path) -> dict`

Trả về một dict luôn có shape sau, kể cả khi parse lỗi:

```python
{
  "is_pe": bool,
  "error": str | None,
  "headers": {...},          # 12 trường: machine, subsystem, compile_time_iso, …
  "sections": [{...}],       # name, virtual_address, virtual_size, raw_size,
                             # entropy, characteristics, executable, writable, readable
  "imports": [{dll, functions:[...]}],
  "exports": [{name, ordinal, address}],
  "resources": [{type}],
  "overlay": {offset, size, entropy} | None,
  "tls_callbacks": [hex_addr],
  "suspicious_apis": {group_key: [api1, api2, …]},
  "packer": str | None,
  "imphash": str | None,
  "anomalies": [{severity, label, detail}, …],
}
```

Các kiểm tra anomaly thực hiện ở chỗ này
([`scanner/pe.py:155-220`](../scanner/pe.py#L155-L220)):

| Anomaly | Severity | Lý do |
|---------|----------|-------|
| Compile timestamp = 0 | low | Hiện tượng khá phổ biến với tooling Go/Rust nhưng cũng dùng để xoá dấu vết build |
| Compile timestamp ngoài [1995, năm hiện tại + 1] | medium | Backdate / forward-date thường gặp ở malware |
| Section name không in được | low | Dấu hiệu obfuscation hoặc binary chỉnh tay |
| Section entropy > 7.2 và size > 256B | medium | Ngưỡng kinh điển cho "đoạn nén/mã hoá" |
| Section vừa W vừa X | medium | RWX page là kỹ thuật loader/shellcode điển hình |
| Section raw size = 0 nhưng virtual size > 0 | low | Section trống trên đĩa, expand khi load — thường gặp ở stub unpacking |
| Tên section ∈ `PACKER_SECTION_HINTS` | high | UPX/VMProtect/Themida/MPRESS… |
| Có TLS callback | medium | TLS callback chạy trước entrypoint → anti-debug pattern |
| Overlay >4KB và entropy >7.0 | medium | Payload nhúng cuối file (dropper) |

Tất cả ngưỡng đều cố tình **không quá hà khắc** vì có rất nhiều binary lành
(installer, executable đã ký) cũng có entropy cao hoặc TLS callback.
Heuristic là "góp một phần" chứ không phải "kết tội".

### 2.2 `API_GROUPS` — bản đồ suspicious imports

Dict 9 nhóm, mỗi nhóm có:

- `weight` — hệ số nền cho scoring khi nhóm có ít nhất 1 hit.
- `label` — tên hiển thị (UI/CLI).
- `apis` — set các tên hàm Windows API.

```
code_injection       18  VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, …
process_manipulation 12  OpenProcess, EnumProcesses, NtSuspendProcess, …
persistence          14  RegSetValueEx, CreateService, …
anti_analysis        14  IsDebuggerPresent, NtQueryInformationProcess, …
network              10  InternetOpen, WSAConnect, URLDownloadToFile, …
credential_theft     16  GetAsyncKeyState, CryptUnprotectData, LsaEnumerateLogonSessions, …
crypto                8  CryptEncrypt, BCryptDecrypt, …
dynamic_loading       6  LoadLibrary, GetProcAddress, LdrLoadDll, …
filesystem            4  CreateFile, WriteFile, MoveFile, …
```

Khi `analyze()` enumerate `DIRECTORY_ENTRY_IMPORT`, mỗi function được
match ngược về nhóm qua bảng `api_to_group`. Kết quả lưu trong
`suspicious_apis: {group_key: sorted([...])}`.

> **Tại sao là `set`?** Vì nhiều DLL có thể export cùng tên (kernel32 +
> ntdll cùng có một số export). Set giúp đếm distinct.

### 2.3 `PACKER_SECTION_HINTS`

Bảng tên-section → tên packer. Hiện cover 11 packer phổ biến (UPX, ASPack,
VMProtect, Themida, MPRESS, Petite, NsPack, PECompact, Enigma, Yoda's
Crypter, BoomCrypt). Khớp tên section là dấu hiệu mạnh — đa số tool unpack
hợp pháp đều **không** giữ tên gốc, nên hit thường có giá trị thật.

### 2.4 `extract_iocs(path)` — string/IOC extraction

Đọc tới `max_bytes = 20 MiB` và quét bằng regex (bytes mode):

| Pattern | Trả về |
|---------|--------|
| `https?://...` | `urls[]` |
| `\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b` (lọc các octet 0-9 toàn bộ → khử "1.0.0.0", "2.0.0.0" trong version string) | `ipv4[]` |
| `Software\Microsoft\Windows\CurrentVersion\Run` | flag "Registry Run key reference" |
| `powershell ... -enc / -e ` | flag "Encoded PowerShell command" |
| `certutil -urlcache | bitsadmin /transfer | wget http | curl http` | flag "LOLBin download command" |
| `AmsiScanBuffer | amsi.dll` | flag "AMSI reference" |
| `\AppData\Roaming\, \Temp\, \Startup\, drivers\` | flag "Suspicious filesystem path" |

Hai hàm phụ `_ascii_strings` và `_utf16_strings` quét toàn bộ bytes:

- ASCII: chuỗi bytes 0x20–0x7E dài ≥ `min_len=6`.
- UTF-16LE: pattern `<printable>\x00`, dài ≥ 6.

UI chỉ in 300 chuỗi đầu (`string_sample`) để giữ JSON gọn; tổng số được
ghi vào `string_count`.

### 2.5 Bảng tên hiển thị

`SUBSYSTEM_NAMES` và `MACHINE_NAMES` map giá trị raw → tên người-đọc-được
(ví dụ `0x8664` → `"x64 (AMD64)"`). Không dùng cho scoring, chỉ để UI
đẹp hơn.

---

## 3. `scanner/yara_engine.py`

Wrapper rất mỏng quanh `yara-python`. Nhiệm vụ:

- **Compile 1 lần** trong `__init__`. Nếu compile fail (syntax error) thì
  `compile_error` được set và `scan()` về sau trả về `[]` thay vì exception
  — engine vẫn quét được dù YARA hỏng.
- **Đọc meta** từ mỗi match: `severity`, `score`, `description`, `author`,
  `reference` … — đây là kênh để rule điều khiển scoring, xem
  [data-formats.md](data-formats.md).
- **Thu thập tên matched-string** (tối đa 5 cái) cho mục đích explain. Đây
  là string identifier (`$a`, `$b`, …), không phải nội dung — nội dung có
  thể chứa byte raw không in được nên không tiện hiển thị.

```python
from scanner.yara_engine import YaraEngine
e = YaraEngine("data/rules.yar")
print(e.compile_error)            # None hoặc thông báo lỗi
matches = e.scan("file.exe")
for m in matches:
    print(m["rule"], m["meta"].get("severity"))
```

---

## 4. `scanner/hashdb.py`

### 4.1 `file_hashes(path)`

Đọc file một lần (chunk 64KB) và update đồng thời 3 đối tượng hash —
tránh đọc 3 lần file lớn.

```python
{"md5": "...", "sha1": "...", "sha256": "..."}
```

### 4.2 `HashDB`

JSON-backed key-value store. Constructor đọc file vào dict (lower-case
key) một lần. Lookup là `dict.get(hash)` nên O(1).

```python
db = HashDB("data/hash_db.json")
db.lookup({"sha256": "...", "sha1": "...", "md5": "..."})
# → {"family": "EICAR-Test-File", "severity": "test",
#    "matched_hash": "...", "matched_algorithm": "sha256"}
# hoặc None
```

Thứ tự lookup là **SHA256 → SHA1 → MD5** (mạnh xuống yếu). Khi DB chứa
hash của một mẫu duy nhất, MD5 và SHA1 đều dẫn về cùng record.

> **Tại sao không bcrypt/HMAC?** Đây là DB tra cứu **public IOC**, không
> phải password. Hash mật mã chuẩn là đúng tool.

---

## 5. `scanner/scoring.py`

Module thuần thuật toán — không I/O, không side effect. Đầu vào là dict
findings, đầu ra là dict
`{score, verdict, verdict_key, confidence, breakdown, factors}`.

### 5.1 Hằng số

```python
VERDICTS = [
    (0,   "clean",      "No detection"),
    (20,  "low",        "Low risk"),
    (45,  "suspicious", "Suspicious"),
    (70,  "likely",     "Likely malicious"),
    (90,  "malicious",  "Malicious"),
]

SEVERITY_WEIGHTS = {"low": 3, "medium": 7, "high": 14, "critical": 25}
```

5 band, 4 mức severity. Đây là toàn bộ "policy". Muốn nới/siết verdict, sửa
ở đây — không phải sửa khắp engine.

### 5.2 Hàm chính `compute(...)`

Xem chi tiết công thức + ví dụ ở [scoring-and-detection.md](scoring-and-detection.md).
Tóm gọn:

1. **Hash match** — 100 cho `test`/`critical`, 95 cho known-bad còn lại.
2. **Threat intelligence** — exact SHA-256 trong snapshot MalwareBazaar +95.
2. **YARA matches** — rule mạnh nhất cộng đủ; rule sau đóng góp 25%, cap 70.
3. **Suspicious API groups** — tính capability chain; network/filesystem/
   dynamic loading phổ biến không có điểm khi đứng một mình.
4. **PE anomalies** — deduplicate entropy, cap bucket ở 24.
5. **Behavior flags** — +8, giảm còn +2 nếu trùng bằng chứng YARA.
6. **Correlation** — tối đa +20 khi các nguồn độc lập cùng mô tả một hành vi.
7. **Container** — verdict mạnh nhất của member truyền lên archive cha;
   policy limit nguy hiểm tạo kết quả Suspicious thay vì Clean giả.

Cuối cùng: `score = max(0, min(100, score))` rồi map sang verdict.

### 5.3 Vì sao có "factors"?

Mỗi tín hiệu góp điểm sinh ra một entry `{category, label, weight, detail}`.
Đây là kênh duy nhất để UI/CLI trả lời câu hỏi "tại sao file này bị flag?".
Factor được sort giảm dần theo `weight` để đặt tín hiệu mạnh nhất lên đầu.

```json
[
  {"category": "Hash", "label": "Test signature match (EICAR-Test-File)",
   "weight": 100, "detail": "Matched SHA256 275a021bbfb6489…"},
  {"category": "YARA", "label": "Rule EICAR_Test_File",
   "weight": 60, "detail": "EICAR antivirus test file"},
  {"category": "PE", "label": "Not a Windows PE",
   "weight": 0, "detail": "File does not start with the MZ PE magic."}
]
```

Entry `weight = 0` (như "Not a Windows PE") **không** cộng điểm nhưng vẫn
xuất hiện trong factors — UI dùng để giải thích bối cảnh.

---

## Liên kết

- Công thức + ví dụ scoring: [scoring-and-detection.md](scoring-and-detection.md)
- Schema dữ liệu (`hash_db.json`, YARA meta, JSON ScanResult): [data-formats.md](data-formats.md)
- Cách thêm rule / nhóm API mới: [extending.md](extending.md)
