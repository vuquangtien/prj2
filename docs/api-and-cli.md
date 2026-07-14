# API và CLI reference

Sentinel có **hai** entrypoint: HTTP server (FastAPI) và CLI. Cả hai đều
chỉ là adapter mỏng quanh `Scanner.scan()`. Output JSON giống hệt nhau —
xem schema đầy đủ ở [data-formats.md](data-formats.md).

## HTTP API

Khởi động server:

```bash
python server.py                 # 127.0.0.1:8000
python server.py --port 9000     # đổi port
python server.py --host 0.0.0.0  # nghe tất cả interface (cẩn thận khi dùng)
python server.py --reload        # hot reload khi sửa code (dev)
```

Code: [`server.py`](../server.py).

### `GET /` — Web UI

Trả về [`web/index.html`](../web/index.html). Mọi tài sản tĩnh (CSS, JS,
font) phục vụ qua `/static/...`. Mặc định cache control của `StaticFiles`
là rất ngắn — thoải mái sửa CSS rồi reload.

### `GET /api/health` — health check

```bash
curl -s http://127.0.0.1:8000/api/health
```

```json
{
  "status": "ok",
  "engine_version": "3.1.0",
  "report_schema_version": "3.1",
  "hash_db_size": 3,
  "reputation_db_size": 5,
  "threat_feed_size": 1105690,
  "yara_compiled": true,
  "yara_error": null,
  "capabilities": {
    "archive_formats": ["zip"],
    "recursive_container_scanning": true,
    "engine_version": "3.1.0",
    "report_schema_version": "3.1",
    "archive_policy": {"max_depth": 3, "max_members": 200}
  }
}
```

| Field | Ý nghĩa |
|-------|---------|
| `status` | luôn `"ok"` nếu process còn sống — chủ yếu để liveness probe |
| `hash_db_size` | số entry trong DB hiện tại |
| `reputation_db_size` | số entry clean-corpus trong DB reputation |
| `threat_feed_size` | số SHA-256 trong snapshot threat-intelligence đang nạp |
| `yara_compiled` | `true` nếu `data/rules.yar` compile thành công khi server start |
| `yara_error` | message lỗi nếu compile fail (ví dụ syntax error trong rule mới) |
| `capabilities` | version engine/schema, format container và policy đang hoạt động |
| `external_reputation` | metadata cấu hình VT; không bao giờ chứa API key |

### `GET /api/engines` — module và adapter status

Trả danh sách module phân tích nội bộ cùng metadata của adapter antivirus độc
lập. Endpoint này giúp UI và monitoring phân biệt `available`, `unavailable`
và lỗi thay vì suy diễn từ verdict.

> **Khi `yara_compiled=false`**: engine vẫn quét được nhưng không có YARA
> match. Sửa rule rồi restart server — server **không** tự reload rule khi
> file thay đổi. Hot reload code thì có (uvicorn --reload), reload rule
> thì cần restart.

### `POST /api/scan` — quét một file

```bash
curl -F "file=@samples/test.exe" http://127.0.0.1:8000/api/scan
```

Opt-in hash lookup (chỉ SHA-256, không upload file):

```bash
curl -F "file=@samples/test.exe" \
  'http://127.0.0.1:8000/api/scan?remote_hash=true'
```

| Khía cạnh | Giá trị |
|-----------|---------|
| Method | `POST` |
| Content-Type | `multipart/form-data` |
| Field bắt buộc | `file` (chính file binary) |
| Query tùy chọn | `remote_hash=true` để lookup VT khi server đã cấu hình key |
| Cap dung lượng | **100 MiB** (`MAX_UPLOAD_BYTES` trong [`server.py`](../server.py#L21)) |
| Response | `application/json` — `ScanResult`, gồm `multi_engine` |

`external_reputation.status` phân biệt `not_requested`, `disabled`,
`available`, `not_found`, `rate_limited`, `authentication_error` và lỗi mạng.
VT 404 hoặc zero detection không bao giờ hạ score local. Khi cached report có
ít nhất ba quan sát `malicious`, Sentinel áp dụng đúng **một** remote-reputation
factor 95 và giữ assessment local trong `local_assessment`.

#### Status code

| Code | Khi nào |
|------|---------|
| `200` | OK, body là `ScanResult` |
| `400` | Thiếu field `file` |
| `413` | File quá cap |
| `500` | Engine ném exception (rất hiếm; bug analyzer cần fix) |

Body lỗi luôn theo dạng `{"detail": "<message>"}` đúng convention FastAPI.

### `GET /api/corpus-summary` — corpus benchmark summary

Trả về file `analysis/results/summary.json` nếu có sẵn. Dùng cho demo và
giải thích false-positive regression trong UI.

### `GET /api/demo-samples` — danh sách mẫu demo

Trả về các mẫu whitelisted (`eicar`, `notepad`, `test`) để UI hiển thị nút
scan nhanh.

### `POST /api/demo-samples/{id}/scan` — quét mẫu demo whitelisted

Quét trực tiếp file demo trên server, không cần upload. Chỉ chấp nhận ID
trong danh sách `/api/demo-samples`.

#### Bộ xử lý nội bộ

```
client uploads → tempfile.NamedTemporaryFile(suffix=upload_suffix)
              → stream chunk 64KB → kiểm cap
              → scanner.scan(tmp_path)
              → nếu ZIP: scan member đệ quy trong shared resource budget
              → payload['file']['name'] = upload.filename       (dấu hiệu nguyên gốc)
              → JSONResponse
              → finally: os.unlink(tmp_path)
```

Tempfile **luôn** bị xoá. Nếu disk full hay scan exception, nhánh
`finally` vẫn chạy.
Scan CPU/disk-bound chạy trong worker thread để request không chặn ASGI event
loop. ZIP được phát hiện theo nội dung, không phụ thuộc extension upload.

#### Ví dụ Python client

```python
import requests
with open("test.exe", "rb") as f:
    r = requests.post("http://127.0.0.1:8000/api/scan",
                      files={"file": ("test.exe", f)})
r.raise_for_status()
report = r.json()
print(report["verdict"], report["score"])
```

#### Bảo mật khi expose ra mạng

Server **không** có auth. Nó được thiết kế chạy localhost cho học tập.
Nếu cần expose:

- Đặt sau reverse proxy (Nginx/Caddy) có HTTP basic auth.
- Bật rate limit cấp proxy (mỗi IP < 10 req/phút).
- Cân nhắc đóng `/static/*` khi không cần UI; API client thuần chỉ cần
  `/api/scan` và `/api/health`.
- **Không dùng** với `--host 0.0.0.0` trên server có IP public mà chưa có
  các biện pháp trên.

#### CORS

Hiện không bật. Nếu UI ở origin khác, thêm middleware:

```python
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://your-frontend"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)
```

## CLI

Code: [`cli.py`](../cli.py). Chạy từ repo root.

### Flag

| Flag | Tham số | Mô tả |
|------|---------|-------|
| `-f`, `--file` | path | Quét **một** file |
| `-d`, `--dir` | path | Walk thư mục, quét file có đuôi `.exe`/`.dll`/`.sys`/`.scr` |
| `-o`, `--output` | path | Ghi JSON report ra FILE |
| `--json` | | Print JSON ra stdout (pipe-friendly) |
| `--report` | `json`/`markdown`/`html` | Chọn format report cho stdout / `-o` |
| `--rules` | path | Override `data/rules.yar` |
| `--hash-db` | path | Override `data/hash_db.json` |
| `--threat-feed` | path | Override newline-delimited SHA-256 feed |
| `--archive-depth` | int | Độ sâu ZIP tối đa, mặc định 3 |
| `--archive-members` | int | Member budget toàn cây, mặc định 200 |
| `--archive-total-mib` | int | Expanded-byte budget toàn cây, mặc định 200 MiB |
| `--archive-ratio` | float | Tỷ lệ nén tối đa, mặc định 200:1 |

Bắt buộc có ít nhất một trong `-f` hoặc `-d`. Có thể kết hợp.

### Exit code

| Code | Ý nghĩa |
|------|---------|
| `0` | Tất cả file scoring < 70 |
| `1` | Có ít nhất một file scoring ≥ 70 (Likely / Malicious) |
| `2` | Lỗi argparse (FailureException của Python) |

Hữu dụng cho:

- Pre-commit hook: refuse commit nếu binary trong repo bị flag.
- Pipeline CI: fail build nếu artefact bị flag.
- Cron job quét `Downloads/` định kỳ rồi gửi alert nếu exit `1`.

### Ví dụ pipeline CI (GitHub Actions)

```yaml
- name: Scan release artefact
  run: |
    pip install -r requirements.txt
    python cli.py -f dist/installer.exe --json > scan-report.json
- name: Upload report
  uses: actions/upload-artifact@v4
  with:
    name: sentinel-report
    path: scan-report.json
```

Bước `python cli.py` sẽ exit 1 nếu binary bị flag → CI tự fail.

### Report formats

- `--json` giữ nguyên hành vi cũ.
- `--report markdown` hoặc `--report html` xuất report analyst-friendly
  khi scan một file đơn.
- Nếu scan nhiều file với `-d`, CLI vẫn ưu tiên JSON để tránh sinh report
  hỗn hợp khó đọc.

### Output dạng pretty (mặc định)

```
test.exe  (95.5 KB)
  Verdict: No detection  ·  Score: 6/100  ·  175 ms
  SHA256:  6b4195e640a85ac32eb6f9628822a622057df1e459df7c17a12f97aeabc9415b
  Top signals:
    +  6  Imports: Anti-debug / anti-VM (4 APIs)
```

Màu ANSI:

- xám: `clean` key, hiển thị `No detection`; vàng: `low`
- vàng: `suspicious`
- vàng đậm: `likely`
- đỏ đậm: `malicious`

Khi stdout không phải TTY (pipe vào file/grep), terminal sẽ in mã ANSI thô.
Nếu khó chịu, thêm `--json` để có output thuần JSON sạch.

### Nhúng vào script Python

```python
from scanner.core import Scanner

s = Scanner()
res = s.scan("a.exe")
print(res.verdict, res.score)
print([f["label"] for f in res.factors[:3]])
```

Constructor không tốn nhiều thời gian, nhưng **mỗi lần** tạo `Scanner` mới
sẽ compile lại YARA. Trong vòng lặp quét nhiều file, tạo **một** instance
rồi `for path in paths: s.scan(path)`.

## Tốc độ tham khảo

Trên Linux, Python 3.12, file ~100 KB:

| Thao tác | Thời gian |
|----------|-----------|
| Tính 3 hash | 1–3 ms |
| Parse PE | 5–30 ms tuỳ phức tạp |
| YARA scan | 5–15 ms với rule pack hiện tại |
| Trích IOC | 10–40 ms (phụ thuộc kích thước) |
| **Tổng** | **30–100 ms** |

File lớn hơn (200–500 MB) thì IOC extraction là bottleneck — đã cap đọc
20 MiB đầu trong `extract_iocs()` để tránh treo.

## Tóm tắt

| Khi cần | Dùng |
|---------|------|
| Demo trực quan, UI đẹp | Web (`python server.py`) |
| Tự động hoá CI / pre-commit | CLI với `--json` + exit code |
| Tích hợp tool khác trong Python | Import `scanner.core.Scanner` |
| Slack bot / Discord bot | Gọi `/api/scan` từ bot, render `factors[]` thành Markdown |

Tất cả đều dùng cùng engine.
