# UI guide

UI là một trang đơn (SPA) thuần HTML/CSS/JS. Không có build step. Phục vụ
qua FastAPI từ thư mục [`web/`](../web/).

| File | Vai trò |
|------|---------|
| [`web/index.html`](../web/index.html) | Markup gốc, drop-zone, gauge, 7 tabs |
| [`web/style.css`](../web/style.css) | Theme dark, glassmorphism, animations |
| [`web/app.js`](../web/app.js) | Drag-drop, gọi API, render JSON → DOM |

## Triết lý

- **Một trang, một mục đích**: nhận file → hiển thị verdict + breakdown.
- **Không state phức tạp**: không có routing, không có session, không có
  store. Khi user upload file mới, kết quả cũ bị thay thế hoàn toàn.
- **Mọi field đi qua escape HTML**: tên rule, tên DLL, chuỗi extracted —
  tất cả escape trước khi nhồi vào DOM. Đây là chốt chặn XSS quan trọng
  vì input đến từ file người dùng tải lên.
- **Không CDN script ngoài fonts**: chỉ Google Fonts (Inter +
  JetBrains Mono). CSS/JS đều nội bộ.

## Bố cục

```
┌─────────────────────────────────────────────────┐
│  [Logo] Sentinel             [● 3 hashes · YARA]│
├─────────────────────────────────────────────────┤
│                                                 │
│  Static analysis for Windows executables.       │
│  Drop an .exe / .dll / .sys file …              │
│                                                 │
│  ┌───────────────────────────────────────────┐  │
│  │       ⬇  Drop file here or click          │  │
│  │       Up to 100 MiB · .exe / .dll / .sys  │  │
│  └───────────────────────────────────────────┘  │
│  [Hash] [YARA] [PE structure] [Entropy] [IOCs]  │
│  [Demo samples: EICAR / Notepad / Test.exe]     │
│                                                 │
└─────────────────────────────────────────────────┘
```

Sau khi user drop file, hero biến mất, một card "Analyzing…" với radar
animation hiện lên. Khi response về, card chuyển sang verdict view.

## Verdict view

```
┌──────────────────────────────────────────────────────────────┐
│   ╭───╮                                                      │
│   │6  │  CLEAN                                               │
│   │/100│ test.exe                                            │
│   ╰───╯  📄 95.5 KB · ⚙ x86 · ⏱ 48 ms                       │
│         [Scan another] [Download JSON] [MD] [HTML]           │
└──────────────────────────────────────────────────────────────┘

[ Overview ] [ PE ] [ Imports ] [ YARA ] [ IOCs ] [ Archive tree ] [ Raw JSON ]
```

### Gauge

SVG circle với `stroke-dasharray = 2π·52 ≈ 326.7`. Khi render:

1. Đặt `strokeDashoffset = 326.7` (gauge rỗng).
2. Sau 60ms, transition đến `326.7 * (1 - score/100)`.
3. Cùng lúc, `animateNumber()` chạy 0 → score trong 900ms với easing
   `1 - (1-p)³` (cubic ease-out).

Màu stroke đổi theo class `.v-clean` / `.v-low` / `.v-suspicious` /
`.v-likely` / `.v-malicious` (xem CSS line 165–169).

### Verdict pill

Pill màu cùng tông với gauge. Text là `r.verdict` từ JSON
(`"Suspicious"`, `"Malicious"`, …).

### Action buttons

- **Scan another** → ẩn result, hiện hero. Reset `<input type=file>`.
- **Download JSON / Markdown / HTML** → tạo report local theo định dạng tương ứng.

## Tabs

8 tabs đều render từ cùng một `ScanResult`. Khi đổi tab, JS chỉ ẩn/hiện
panel — không re-render dữ liệu.

### Tab 1 — Detection

Bảng kiểu VirusTotal hiển thị từng module, loại, trạng thái, kết quả và bằng
chứng. Bộ lọc `All / Flagged / Other` chỉ thay đổi hàng hiển thị. Tỷ lệ ở đầu
báo cáo là số **analysis modules** đã flag trên số module hoàn tất; nó không
được mô tả là số antivirus vendor. Engine thiếu, lỗi và không áp dụng được
hiển thị riêng, không bị tính như `No detection`.

Bên dưới là card **VirusTotal cached report**. Card chỉ có vendor rows khi
người dùng tick checkbox hash enrichment và server có API key. Nó hiển thị rõ
analysis date, retrieval date, cache status và `File uploaded: No · SHA-256
only`. Tỷ lệ này tách biệt hoàn toàn với module ratio local.

### Tab 2 — Overview

3 card:

- **Why this verdict**: list `factors[]`. Mỗi factor là 1 hàng.
- **Analyst summary**: headline + narrative + attack behaviors + baseline.
- **Signature / reputation**: Authenticode context và exact-benign corpus
  match nếu có.
  ```
  [HASH]  Test signature match (EICAR-Test-File)             +100
          Matched SHA256 275a021bbfb6489…
  ```
  Badge màu trái dùng class `cat-Hash` / `cat-YARA` / `cat-Imports` /
  `cat-Behavior` / `cat-PE`.
- **File**: name, size, magic, mime, PE detected, imphash.
- **Hashes**: MD5/SHA1/SHA256 dạng monospace.

### Tab 3 — PE structure

3 card:

- **PE headers**: 12 trường (machine, subsystem, compile time, image base,
  entry point, linker version, image size, code size, .NET, type, packer,
  TLS callbacks).
- **Sections**: bảng — name, VA, virt size, raw size, entropy (kèm thanh
  gradient xanh→vàng→đỏ), flags R/W/X.
- **Anomalies**: list. Mỗi anomaly có thanh dọc trái màu theo severity
  (xám/vàng/cam/đỏ).

### Tab 4 — Imports

2 card:

- **Suspicious API groups**: nhóm các API match được, hiển thị tên nhóm
  + chip code-style cho từng API. Ví dụ:
  ```
  Code injection                    3 APIs
  [VirtualAllocEx] [WriteProcessMemory] [CreateRemoteThread]
  ```
- **All imports**: list collapsible. Click vào tên DLL để xem chi tiết
  function. Phù hợp với binary có hàng trăm import.

### Tab 5 — YARA

List card. Mỗi card:

```
EICAR_Test_File
[severity: test] [score: 60]

EICAR antivirus test file (industry-standard test signature)

[$eicar]
```

Empty state: "No YARA rules matched."

### Tab 6 — Strings & IOCs

4 card:

- **Behaviour flags**: list flag từ `iocs.behavior_flags`. Hiển thị nền
  cam nhạt — báo hiệu đáng chú ý.
- **URLs**: chip cho từng URL. Empty: "None found."
- **IPv4 addresses**: chip cho từng IP.
- **Domains / emails / registry keys / paths / mutexes**: IOC strings bổ
  sung để triage nhanh.
- **String sample (N total)**: monospace pre, scrollable, max-height
  360px. UI in tối đa 300 chuỗi (cap ở backend).

### Tab 7 — Archive tree

Tab chỉ hiện khi input được phát hiện là ZIP. Phần policy cho biết depth,
member, expanded-byte và compression-ratio limit đang dùng. Cây kết quả hiển
thị verdict từng member, kể cả archive lồng nhau; warning giải thích entry bị
chặn do encryption, symlink, depth hoặc nguy cơ decompression bomb.

### Tab 8 — Raw JSON

Pre block với toàn bộ `ScanResult` đã pretty-print bằng
`JSON.stringify(r, null, 2)`. Có max-height 600px + scroll.

### Report download

- JSON: download mặc định.
- Markdown: report analyst-friendly để paste vào note / submission.
- HTML: standalone report để mở trực tiếp trong browser.

## Color system

```
--green        #34d399    Positive/confirmed clean context
--yellow       #facc15    Suspicious, medium severity
--orange       #fb923c    Likely malicious, high severity
--red          #f87171    Critical
--accent       #6366f1    Indigo — neutral highlight (drop-zone hover, links)
```

Background:

- Layer 1: `#060812` (gần đen).
- Layer 2: `#0b0f1f` overlay.
- Lưới `bg-grid` mờ 56×56px với mask radial fade ở đỉnh.

## Animations

- **Drop-zone hover/drag**: scale(1.005) + viền tô đậm + nền tím nhạt.
- **Gauge fill**: 1s cubic-bezier transition.
- **Score number**: 900ms cubic ease-out interpolation.
- **Tab panel**: fade-in 250ms khi đổi tab.
- **Radar (loading)**: 2 vòng tròn quay với chu kỳ 1.2s và 2s, lệch pha.
- **Status dot (loading)**: pulse opacity 0.4 ↔ 1 trong 1.4s.

Tất cả dùng CSS thuần, không animation library.

## Responsive

Breakpoint duy nhất: `max-width: 900px`. Khi vượt:

- Hero h1 từ 44px → 32px.
- Verdict card đổi từ grid 2 cột thành cột dọc, gauge canh giữa.
- Panel grid 3 cột → 1 cột.

UI dùng được trên tablet, hơi chật trên smartphone (gauge và verdict pill
vẫn đọc được nhưng panel raw JSON cần scroll ngang).

## Khi DỮ LIỆU rỗng / lỗi

| Tình huống | UI hiển thị |
|------------|-------------|
| File không phải PE | Tab "PE structure" hiển thị hint trắng-mờ với nội dung `pe.error` |
| Không có YARA match | "No YARA rules matched." |
| Không có URL | "None found." |
| Engine offline | Header dot đỏ + "Engine offline" |
| Upload quá cap | Toast đỏ ở góc dưới-phải, biến mất sau 5s |
| Scan exception | Toast đỏ với message lỗi |

Toast là một div `position: fixed` được toggle class `.hidden`. Không có
animation slide — đơn giản, đủ dùng.

## Customisation cơ bản

| Thay đổi | File / dòng |
|----------|-------------|
| Đổi màu verdict | `web/style.css` — biến `--green/yellow/orange/red` |
| Đổi font | `web/style.css` — `--font-sans / --font-mono` |
| Đổi cap upload UI | text "Up to 100 MiB" trong [`web/index.html`](../web/index.html) (cap thực tế ở `server.py`) |
| Thêm tab mới | thêm `<button class="tab" data-tab="...">` + `<div class="tab-panel" data-panel="...">` + render function trong `app.js` |
| Đổi label nhóm API | `API_GROUP_LABELS` trong [`web/app.js`](../web/app.js#L160-L170) |

## Hạn chế đã biết

- **Không hỗ trợ scan nhiều file song song trên UI** (cố ý — tránh chạy
  CPU 100% từ một tab). Muốn batch thì dùng CLI.
- **Không có history**. Reload trang là mất kết quả; cần download JSON
  trước.
- **Drop-zone chỉ nhận file đầu tiên**. Drop nhiều file thì các file sau
  bị bỏ qua.
- **String sample có thể cắt giữa từ**: 300 chuỗi đầu, không cố tình
  preview "thông minh".
