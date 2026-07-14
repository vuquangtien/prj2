# Mở rộng Sentinel

Hướng dẫn từng bước cho 6 tình huống mở rộng phổ biến nhất.

| Tình huống | Mục |
|-----------|-----|
| Thêm hash known-bad mới | [§1](#1-thêm-một-hash-known-bad) |
| Viết YARA rule mới | [§2](#2-viết-yara-rule-mới) |
| Bổ sung Windows API vào watchlist | [§3](#3-bổ-sung-windows-api-vào-watchlist) |
| Thêm packer detection | [§4](#4-thêm-packer-detection) |
| Thêm anomaly check mới | [§5](#5-thêm-anomaly-check-mới) |
| Thêm tab/widget UI mới | [§6](#6-thêm-tab-ui-mới) |
| Đóng gói triển khai | [§7](#7-đóng-gói--triển-khai) |

## 1. Thêm một hash known-bad

Mở [`data/hash_db.json`](../data/hash_db.json), thêm entry mới:

```json
{
  "...": { "..." },
  "a4f9b2e1c8d3f7d2e1a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7": {
    "family": "Emotet",
    "severity": "high",
    "source": "Internal sandbox run 2026-04-29",
    "description": "Emotet loader variant — observed dropping IcedID",
    "first_seen": "2026-04-29",
    "tags": ["loader", "emotet"]
  }
}
```

Sau đó:

- **Server**: restart (`Ctrl+C` rồi `python server.py`). Engine **không**
  watch file — restart là chốt.
- **CLI**: chạy lại `python cli.py …` là load DB mới ngay.

Smoke test:

```bash
python cli.py -f /path/to/sample.exe
# Kết quả phải có "Hash hit: Emotet (SHA256)" trong factors
```

> Đừng commit hash của mẫu khách hàng, mẫu nội bộ chưa được phép share, v.v.
> File này nếu được share thì là một feed IOC — đảm bảo có quyền publish.

## 2. Viết YARA rule mới

### Bước 1 — chọn signal đáng phát hiện

Quy tắc: rule **chỉ có giá trị** khi nó phân biệt được nhóm bẩn với nhóm
sạch. Tránh rule "khớp mọi binary" (ví dụ rule cũ `pe_dos_stub`).

### Bước 2 — viết rule với meta đầy đủ

Append vào [`data/rules.yar`](../data/rules.yar):

```yara
rule Suspicious_Discord_C2_Webhook
{
    meta:
        author      = "tienvu"
        description = "References Discord webhook URL — used for low-cost C2 by infostealers"
        severity    = "medium"
        score       = 22
        reference   = "https://attack.mitre.org/techniques/T1102/"
    strings:
        $a = "discord.com/api/webhooks/" nocase
        $b = "discordapp.com/api/webhooks/" nocase
    condition:
        any of them
}
```

Quy ước meta xem [data-formats.md](data-formats.md#2-data-rulesyar).

### Bước 3 — kiểm syntax với CLI yara

```bash
python -c "import yara; yara.compile(filepath='data/rules.yar'); print('OK')"
```

Nếu sai, thông báo sẽ chỉ rõ dòng lỗi.

### Bước 4 — kiểm false positive trên tập sạch

```bash
# Dùng samples/ hoặc một thư mục chứa exe lành (Windows/System32, …)
python cli.py -d samples/ --json | jq '.[] | select(.yara | length > 0) | {name: .file.name, rules: [.yara[].rule]}'
```

Nếu rule mới khớp >1% file lành thì:

- Thu hẹp condition (thêm `pe.is_pe` + ngữ cảnh khác).
- Hoặc giảm `severity` xuống `low`.
- Hoặc bỏ — không phải mọi pattern đều xứng làm rule.

### Bước 5 — restart server và test với mẫu thật

## 3. Bổ sung Windows API vào watchlist

Sửa `API_GROUPS` trong [`scanner/pe.py`](../scanner/pe.py).

### Trường hợp A — thêm vào nhóm đã có

```python
API_GROUPS["network"]["apis"].update({
    "WinHttpReceiveResponse",
    "InternetReadFileExA",
})
```

Không cần thay đổi gì khác — engine pick lên ngay.

### Trường hợp B — thêm nhóm mới

```python
API_GROUPS["registry_hives"] = {
    "weight": 10,
    "label": "Registry hives",
    "apis": {
        "RegOpenHiveA",
        "RegLoadKeyW",
        "RegSaveKeyExW",
    },
}
```

Ba việc cần làm thêm:

1. **UI label**: cập nhật `API_GROUP_LABELS` trong
   [`web/app.js`](../web/app.js#L160-L170):
   ```js
   const API_GROUP_LABELS = {
     // ...
     registry_hives: 'Registry hives',
   };
   ```
2. **Tinh chỉnh weight**: 10 là default safe; nếu nhóm mới gồm các API
   "rất hiếm gặp ở phần mềm hợp pháp", cân nhắc 14–18.
3. **Test**: scan một mẫu được biết có chuỗi API đó để chắc hit; scan
   thêm mẫu lành để xem có false positive không.

## 4. Thêm packer detection

Sửa `PACKER_SECTION_HINTS` trong [`scanner/pe.py`](../scanner/pe.py):

```python
PACKER_SECTION_HINTS.update({
    ".tls": "Themida-Tiger64",     # ví dụ
    ".gentee": "Gentee",
})
```

Khi `analyze()` gặp section có tên trong dict, nó set `pe.packer = "Tên"`
và thêm anomaly severity=high. Không cần touch scoring — engine tự xử.

> Cẩn thận với tên section trùng với binary lành. Ví dụ một số DRM hợp
> pháp cũng dùng tên section riêng. Verify trước khi merge.

## 5. Thêm anomaly check mới

Anomaly check sống trong `pe.analyze()`. Format:

```python
out["anomalies"].append({
    "severity": "low" | "medium" | "high" | "critical",
    "label": "Tên ngắn",
    "detail": "Câu giải thích cho analyst",
})
```

Ví dụ — thêm check "binary có entry point ngoài section nào":

```python
# Trong pe.analyze(), sau vòng for sections:
ep = oh.AddressOfEntryPoint
if ep and not any(
    sec.VirtualAddress <= ep < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
    for sec in pe.sections
):
    out["anomalies"].append({
        "severity": "high",
        "label": "Entry point outside any section",
        "detail": f"Entry point {hex(ep)} does not lie within any section — typical of patched binaries.",
    })
```

Scoring tự cộng theo `SEVERITY_WEIGHTS[severity]`. UI tự render trong tab
"PE structure" → "Anomalies". Không cần đổi gì khác.

## 6. Thêm tab UI mới

Ví dụ: thêm tab "Resources" hiển thị danh sách resource entry.

### Bước 1 — markup trong [`web/index.html`](../web/index.html)

Thêm vào `<nav class="tabs">`:

```html
<button class="tab" data-tab="resources">Resources</button>
```

Thêm panel ngay trước tab "Raw JSON":

```html
<div class="tab-panel" data-panel="resources">
  <div class="card">
    <div class="card-title">Resources</div>
    <div id="resources-list" class="ioc-list"></div>
  </div>
</div>
```

### Bước 2 — render trong [`web/app.js`](../web/app.js)

Trong `renderResult(r)`, thêm:

```js
renderResources(r);
```

Định nghĩa hàm:

```js
function renderResources(r) {
  const root = $('#resources-list');
  if (!r.pe.resources || r.pe.resources.length === 0) {
    root.innerHTML = '<div class="empty-hint">No resources.</div>';
    return;
  }
  root.innerHTML = r.pe.resources
    .map(res => `<span>${escapeHtml(res.type)}</span>`).join('');
}
```

Tab logic ở `#tabs.addEventListener('click', …)` đã generic — không cần
sửa.

### Bước 3 — reload trình duyệt

Server đã serve `web/` qua `StaticFiles`. Force-reload (Ctrl+Shift+R) để
qua cache trình duyệt.

## 7. Đóng gói & triển khai

### Đóng gói cho chính mình (single-file install)

```bash
pip install -r requirements.txt
```

Đó là toàn bộ. Cây thư mục project tự đủ — không cần `setup.py`.

### Đóng gói thành Python package

Nếu muốn `pip install sentinel-scanner` hoạt động:

1. Tạo `pyproject.toml`:
   ```toml
   [project]
   name = "sentinel-scanner"
   version = "1.0.0"
   dependencies = ["pefile>=2024.8.26", "yara-python>=4.5",
                   "fastapi>=0.115", "uvicorn[standard]>=0.34",
                   "python-multipart>=0.0.20"]

   [project.scripts]
   sentinel = "cli:main"
   ```
2. `pip install build && python -m build` → wheel + sdist trong `dist/`.

### Docker

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scanner/ scanner/
COPY data/    data/
COPY web/     web/
COPY server.py cli.py ./
EXPOSE 8000
CMD ["python", "server.py", "--host", "0.0.0.0"]
```

Build & chạy:

```bash
docker build -t sentinel .
docker run --rm -p 8000:8000 sentinel
```

> Khi đóng gói, **đừng quên** `data/` và `web/`. Engine resolve đường dẫn
> bằng `Path(__file__).resolve().parents[1]` — phải có cây thư mục đúng.

### Windows EXE đơn (PyInstaller)

Cho phần CLI:

```bash
pip install pyinstaller
pyinstaller --onefile --name sentinel --add-data "data:data" cli.py
```

Output: `dist/sentinel.exe` — chạy không cần Python.

UI server qua PyInstaller phức tạp hơn (uvicorn + reload + static files);
khuyến cáo giữ web mode chạy bằng `python server.py`.

## Checklist trước khi merge thay đổi lớn

- [ ] `python cli.py -f samples/notepad.exe` vẫn ra "Low risk" ≤ 30
- [ ] `python cli.py -f /tmp/eicar.com` vẫn ra "Malicious" 100
- [ ] `curl /api/health` báo `yara_compiled: true`
- [ ] Các test sample điển hình giữ verdict cũ (không sai lệch quá ±10
      điểm)
- [ ] UI render được mọi tab không có console error
- [ ] Không có rule mới fire trên >1% file lành trong tập test
- [ ] `factors[]` vẫn sort giảm dần theo `weight`
- [ ] JSON schema không bị break (xem [data-formats.md](data-formats.md))

## Hướng phát triển dài hạn

- **VirusTotal hash enrichment** đã có ở `scanner/virustotal.py`: opt-in,
  hash-only, cache + rate guard, chỉ áp dụng factor khi malicious count >= 3.
- **Mở rộng external-provider jobs** — chuyển remote lookup sang SQLite-backed
  async job nếu triển khai multi-user hoặc thêm sandbox polling.
- **PDF / Office macro** — thêm module `scanner/office.py`, share scoring
  + factors interface.
- **Sandbox bridge** — sau khi static scan ra "Suspicious", tự gửi sang
  Cuckoo / CAPE / DRAKVUF qua REST.
- **Persistent history** — SQLite DB lưu mọi scan, UI có trang
  `/history`.
- **Multi-file batch upload trên UI** — đẩy queue bên client, hiển thị
  progress per-file.
- **Auth + audit log** cho deployment đa người.

Mọi hướng đều **không phá** signature engine hiện tại — chỉ thêm lớp.
