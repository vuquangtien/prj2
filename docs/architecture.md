# Kiến trúc Sentinel

Tài liệu này mô tả mặt cắt tổng thể của project: các thành phần chính, luồng
dữ liệu khi quét một file, và lý do đằng sau những quyết định thiết kế lớn.

## Cây thư mục

```
prj2/
├── scanner/               # Engine — gói Python có thể import
│   ├── __init__.py        # Re-export scan_file, scan_directory, ScanResult
│   ├── core.py            # Lớp Scanner + ScanResult + orchestration
│   ├── engines.py         # Schema module chuẩn + ClamAV adapter tùy chọn
│   ├── ml.py              # Adapter subprocess cho EMBER2024
│   ├── virustotal.py      # Remote reputation SHA-256, opt-in
│   ├── containers.py      # ZIP recursion + shared extraction budget
│   ├── pe.py              # Phân tích PE (headers, sections, imports, IOC)
│   ├── yara_engine.py     # Wrapper compile YARA + đọc meta
│   ├── hashdb.py          # File-hash + tra cứu DB
│   ├── threat_intel.py    # Exact SHA-256 lookup từ feed offline
│   └── scoring.py         # Trọng số + verdict bands
├── data/
│   ├── hash_db.json       # DB hash known-bad (đi kèm EICAR test sigs)
│   ├── malwarebazaar.sha256 # Snapshot threat feed cập nhật tường minh
│   └── rules.yar          # 14 YARA rule có severity/score metadata
├── web/
│   ├── index.html         # Markup UI (drop-zone, gauge, tabs)
│   ├── style.css          # Theme dark, glassmorphism, animations
│   └── app.js             # Drag-drop, gọi API, render JSON → DOM
├── samples/               # File test mẫu
├── server.py              # FastAPI app: GET /, /api/health, POST /api/scan
├── cli.py                 # CLI entrypoint (-f, -d, -o, --json)
├── requirements.txt
└── docs/                  # ← bạn đang ở đây
```

Quy tắc phân tách:

- `scanner/` **không** import `fastapi`, `argparse`, hay bất kỳ HTTP/CLI lib
  nào — đây là thư viện thuần. Nhờ vậy có thể nhúng vào notebook, script, hoặc
  CI test.
- `server.py` và `cli.py` chỉ là **adapter**: gọi `Scanner.scan(path)` rồi
  format output.
- `web/` không có build step. Tải trực tiếp qua `StaticFiles`. Không
  `node_modules`, không bundler — phù hợp với scope project học thuật.

## Sơ đồ luồng (file → verdict)

```
┌──────────────────────┐
│ User upload / CLI    │  một file bất kỳ
└──────────┬───────────┘
           │
           ▼
┌──────────────────────────────────────────────────────────┐
│ Scanner.scan(path)                  scanner/core.py      │
│  1. file metadata (size, magic, mime)                    │
│  2. file_hashes()  → md5 / sha1 / sha256                 │
│  3. HashDB.lookup() → match? family/severity             │
│  3b. HashFeedDB.lookup() → exact MalwareBazaar hash?      │
│  4. pe.analyze()   → is_pe, headers, sections, imports,  │
│                      anomalies, suspicious_apis, packer  │
│     hoặc {is_pe:False} nếu magic ≠ b"MZ"                 │
│  5. pe.extract_iocs() → urls, ipv4, behavior_flags,      │
│                          string_sample                   │
│  6. YaraEngine.scan() → list[{rule, meta, tags, …}]      │
│  7. ClamAV + EMBER2024 → AV/ML result nếu có             │
│  8. scoring.compute() → score 0-100, verdict, factors[]  │
│  9. nếu là ZIP: stream từng member an toàn và lặp lại    │
│     pipeline; verdict mạnh nhất truyền lên container cha │
│ 10. engines.build_multi_engine_report() → bảng module    │
└──────────┬───────────────────────────────────────────────┘
           │
           ▼
       ScanResult ─→ JSON ─→ FastAPI / CLI / Web UI
```

Pipeline trong `Scanner` **idempotent** (không sửa file gốc), **không phụ thuộc
network**, và
**fail-soft** ở parser nhưng **fail-safe** ở container: lỗi parse PE vẫn cho
phép dùng tín hiệu còn lại; archive bị giới hạn hoặc bỏ qua member không được
gắn nhãn Clean một cách im lặng.

Network chỉ xuất hiện ở lệnh updater riêng biệt. Request scan dùng snapshot
đã kiểm định trên đĩa, nhờ vậy kết quả tái lập được và không phụ thuộc API tại
thời điểm demo.
Full feed được sort thành record SHA-256 cố định 65 byte và memory-map read-only;
lookup binary search nên RAM không tăng tuyến tính theo hơn một triệu hash.
ClamAV có thể được gọi qua `clamd INSTREAM` (ưu tiên, database nằm sẵn trong
RAM) hoặc binary `clamscan` cục bộ. Cả hai có timeout và không dùng shell.
Trạng thái thiếu engine, timeout hoặc lỗi luôn được giữ riêng; không trạng thái
nào bị đổi thành `No detection`.

EMBER2024 chạy bằng interpreter trong `.venv-ember2024` qua subprocess argv cố
định, có timeout 60 giây. Model artifact được kiểm SHA-256 và output JSON ghi
rõ `calibrated_probability=false`. Model không thực thi file và không có network.

Sau khi local scan hoàn tất, `server.py` có thể gọi VirusTotal **một lần cho
top-level SHA-256** nếu request đặt `remote_hash=true` và server có key. Việc
này nằm ngoài `_scan_path()` để một archive không tiêu thụ hàng trăm API call.
Vendor result giữ timestamp phân tích của VT và không được cộng vào số engine
local. Mặc định/không tick checkbox thì không có request ra ngoài.

## Mô hình multi-engine trung thực

`multi_engine.modules` chuẩn hóa tất cả kết quả để UI có bảng giống luồng phân
tích của VirusTotal. Tuy nhiên chỉ hàng có `kind=independent_antivirus` mới là
engine AV độc lập. MalwareBazaar là threat intelligence; YARA, PE, capability
và IOC đều là các module tương quan trong Sentinel. Detection ratio trên UI vì
thế được gọi là **analysis modules flagged**, không gọi là số vendor phát hiện.

ClamAV là adapter AV độc lập đầu tiên. Nếu `clamscan` không có trong `PATH`, API
trả `status=unavailable`; hệ thống không tạo một kết quả giả để làm đẹp demo.

## Lớp engine (`scanner/`)

```
┌──────────────────────────────────────────────┐
│  scanner/core.py — Scanner / ScanResult      │   ← public API
├──────────────────────────────────────────────┤
│  scanner/pe.py    │ scanner/yara_engine.py   │
│  - analyze()      │ - YaraEngine.scan()      │   ← detection
│  - extract_iocs() │                          │
├──────────────────────────────────────────────┤
│  scanner/hashdb.py     │ scanner/scoring.py  │
│  - file_hashes()       │ - compute()         │   ← signal storage / aggregation
│  - HashDB              │                     │
└──────────────────────────────────────────────┘
```

`scanner/containers.py` nằm ở ranh giới orchestration. Module phát hiện ZIP
bằng nội dung, stream member vào tempfile riêng, dùng chung một budget xuyên
suốt cây đệ quy và gọi ngược pipeline chuẩn cho từng member. Nó không dùng
`ZipFile.extract()`, vì vậy tên entry như `../../payload.exe` không thể ghi ra
ngoài thư mục dự kiến.

- `core.Scanner` được tạo **một lần** rồi gọi `scan(path)` nhiều lần — YARA
  rule chỉ compile 1 lần, hash DB cũng nạp 1 lần. Đây là điểm khác với cách
  cũ "mỗi lần scan thì compile lại".
- `pe.py` không phụ thuộc `yara_engine`/`hashdb`. Có thể test riêng.
- `scoring.py` không bao giờ đọc file — chỉ nhận dict findings và trả ra
  điểm. Dễ test với mock.

## Lớp adapter (`server.py`, `cli.py`)

Cả hai đều rất mỏng. Quy ước:

- **Server** giữ một instance `Scanner` toàn cục. Mỗi request HTTP ghi file
  upload ra `tempfile`, gọi `scan()`, xoá tempfile, trả JSON. Có cap dung
  lượng (`MAX_UPLOAD_BYTES = 100 MiB`) để tránh DoS chính máy mình.
  Công việc CPU/disk-bound chạy trong thread pool thay vì chặn ASGI event loop.
- **CLI** dùng `argparse`, in màu ANSI, hỗ trợ stdin/stdout pipe nhờ flag
  `--json`. Exit code = 1 nếu file scoring ≥ 70 — tích hợp được vào
  pre-commit hook hay CI.

## Lớp UI (`web/`)

Vanilla HTML/CSS/JS, không bundler. UI chỉ làm 2 việc:

1. POST file lên `/api/scan` qua `FormData` + `fetch`.
2. Render JSON kết quả thành các widget (gauge, factor list, tabs).

Khi UI render, **mọi field đều đi qua `escapeHtml()`** (xem
[`web/app.js`](../web/app.js)) trước khi nhồi vào DOM, kể cả trường người
dùng không kiểm soát như tên DLL trong import. Đây là chốt chặn XSS — file
mã độc có thể có chuỗi `<script>` nhúng mà ta vẫn cần hiển thị an toàn.

## Bốn quyết định thiết kế đáng chú ý

### 1. Vì sao có nhiều lớp tín hiệu thay vì chỉ YARA?

YARA rất mạnh nhưng cần "biết trước". Hash DB nhanh và chính xác cho mẫu đã
biết. Heuristic (entropy, imports) bắt được biến thể chưa từng thấy. Không
lớp nào đủ một mình — Sentinel gộp cả 3 và để scoring quyết định trọng số.

### 2. Vì sao **không** sandbox?

Sandbox đòi hỏi VM/container, snapshot/rollback, chính sách bảo mật riêng,
và dài hơn 1 học kỳ. Static analysis là phần cốt lõi nền tảng phải hiểu
trước. Ngoài ra, kết quả tĩnh là input lý tưởng để **lọc trước** mẫu đáng đưa
vào sandbox đắt đỏ.

### 3. Vì sao dùng FastAPI + vanilla JS thay vì Tkinter / PyQt?

- Web UI chạy được trên mọi OS không cần cài thêm gì ngoài trình duyệt.
- HTML/CSS hiện đại cho phép animations, glassmorphism, responsive — gần
  với một sản phẩm thật, gây ấn tượng tốt hơn ở demo.
- Tách biệt rạch ròi front-end/back-end: cùng `Scanner` engine có thể được
  Slack-bot / VS Code extension / pipeline CI tái sử dụng.

### 4. Vì sao bỏ rule `pe_dos_stub`?

Trong phiên bản gốc, rule này khớp chuỗi `"This program cannot be run in
DOS mode"` — chuỗi xuất hiện trong **mọi** PE hợp lệ do trình link tự chèn.
Hệ quả: bất cứ binary nào cũng được +50 điểm và bị flag "Suspicious 50%".
Rule này không có giá trị phân biệt nên đã được loại bỏ. Bài học: rule
detection mà có recall = 100% trên cả tập sạch lẫn tập bẩn thì giá trị tín
hiệu = 0.

## Phụ thuộc bên ngoài

| Lib | Mục đích | Bắt buộc? |
|-----|----------|-----------|
| `pefile` | Parse cấu trúc PE | ✔ |
| `yara-python` | Engine YARA | ✔ |
| `fastapi` + `uvicorn[standard]` | Web server + ASGI | UI |
| `python-multipart` | Upload form | UI |

Phần lớn dependency có wheel dựng sẵn. `yara-python` là binding của engine
YARA native, vì vậy môi trường không có wheel tương thích có thể cần toolchain;
Docker không phải yêu cầu bắt buộc của project.

## Vòng đời một request scan qua web (chi tiết)

```
Browser ──drop file──▶ FormData
       ──POST /api/scan──▶  server.py:api_scan()
                              ├─ tempfile.NamedTemporaryFile()
                              ├─ stream chunk 64KB, kiểm cap 100MiB
                              ├─ scanner.scan(tmp_path)   ┐
                              │     (xem flow ở trên)     │
                              ├─ payload['file'] = original name
                              └─ JSONResponse(payload)    │
                                                          ▼
                                                    finally: os.unlink(tmp_path)

Browser nhận JSON ──▶ app.js:renderResult(r)
                       ├─ verdictCard CSS class theo verdict_key
                       ├─ gauge stroke-dashoffset = circumference * (1 - score/100)
                       ├─ animateNumber: 0 → score trong 900ms
                       ├─ renderFactors / renderPE / renderImports / renderYara / renderIOCs
                       └─ raw-json.textContent = JSON.stringify(r, null, 2)
```

Tempfile **luôn** bị xoá trong `finally` kể cả khi scan ném exception. Nếu
disk hết chỗ, response sẽ là 5xx và file đó cũng được xoá ngay.

## Kết luận

Engine có **public surface nhỏ** (`Scanner`, `scan_file`, `ScanResult`) và
các module nội bộ rạch ròi. Adapter mỏng. UI thuần khách. Đó là toàn bộ
"hình dáng" project — phần còn lại của bộ tài liệu này đào sâu vào từng module.
