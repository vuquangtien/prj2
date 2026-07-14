# Sentinel — Tài liệu kỹ thuật

Bộ tài liệu này mô tả chi tiết kiến trúc, thuật toán phát hiện, cấu trúc
dữ liệu, API, UI và cách mở rộng tool quét malware tĩnh **Sentinel**.

> Sentinel là tool phân tích **tĩnh** (static analysis). Nó **không** thực thi
> file mục tiêu và **không** sandbox. Pipeline local mặc định không kết nối ra
> Internet. Chỉ khi server có API key và người dùng bật tùy chọn cho lần quét,
> lớp enrichment mới gửi SHA-256 top-level tới VirusTotal; byte của mẫu không
> được upload hoặc yêu cầu quét lại.

## Mục lục

| # | Tài liệu | Nội dung chính |
|---|----------|----------------|
| 1 | [architecture.md](architecture.md) | Tổng quan, data flow, ranh giới module, các quyết định thiết kế |
| 2 | [scanner-modules.md](scanner-modules.md) | Đọc sâu các module scanner; README/architecture là nguồn chuẩn cho adapter v3.1 mới |
| 3 | [scoring-and-detection.md](scoring-and-detection.md) | Bảng trọng số, công thức tính 0–100, các nhóm tín hiệu, ví dụ minh hoạ |
| 4 | [data-formats.md](data-formats.md) | Schema `hash_db.json`, quy ước viết YARA rule, kiểu dữ liệu `ScanResult` |
| 5 | [api-and-cli.md](api-and-cli.md) | Tham chiếu HTTP API và CLI |
| 6 | [ui-guide.md](ui-guide.md) | Luồng UI, mô tả từng widget, ý nghĩa các trường hiển thị |
| 7 | [extending.md](extending.md) | Cách thêm rule, hash, nhóm API, packer, đóng gói triển khai |
| 8 | [threat-model.md](threat-model.md) | Trust boundaries, archive recursion, resource budgets, residual risks |

## Đọc từ đâu trước

- **Mới làm quen project**: đọc [architecture.md](architecture.md) → [scoring-and-detection.md](scoring-and-detection.md) là đủ nắm "cách hoạt động".
- **Muốn thêm rule / signature mới**: nhảy thẳng [extending.md](extending.md) và tham chiếu [data-formats.md](data-formats.md).
- **Muốn dùng tool**: README chính ở thư mục gốc đã có quickstart; [api-and-cli.md](api-and-cli.md) là tham chiếu đầy đủ.
- **Build UI / tích hợp tiếp**: [ui-guide.md](ui-guide.md) + [api-and-cli.md](api-and-cli.md).

## Quy ước trong tài liệu

- Đường dẫn file luôn tính từ **gốc repo** (`prj2/`).
- Khi tham chiếu một dòng code cụ thể, ghi dạng [`scanner/scoring.py:42`](../scanner/scoring.py#L42).
- Ví dụ shell viết trên Linux/macOS; Windows thay `python` bằng `py` nếu cần.
- Mọi snippet JSON trong tài liệu đều rút gọn — JSON thực tế từ engine có thể
  có thêm trường (xem [data-formats.md](data-formats.md)).

## Phạm vi & giới hạn

Sentinel có các lớp tín hiệu chính sau:

1. **Hash signature** — match SHA256/SHA1/MD5 với DB nội bộ. Mạnh nhưng giòn:
   chỉ cần đổi 1 byte là không khớp.
2. **YARA rule** — pattern matching trên bytes + cấu trúc PE. Tổng quát hơn
   hash, nhưng phụ thuộc chất lượng rule.
3. **Heuristic tĩnh** — entropy section, suspicious imports, anomalies cấu
   trúc PE, IOC string. Bắt được mẫu chưa từng thấy nhưng hay false positive
   ở một số binary hợp lệ (compilers, installer, packed legitimate apps).
4. **Threat intelligence** — exact SHA-256 từ snapshot MalwareBazaar offline.
5. **Engine/model adapter** — ClamAV độc lập và EMBER2024 score chưa hiệu chuẩn.
6. **External reputation tùy chọn** — báo cáo VirusTotal theo SHA-256, tách khỏi
   số module local và không upload mẫu.

Một lớp orchestration bổ sung đi qua container ZIP: mỗi member được đưa lại
vào cùng pipeline, kết quả mạnh nhất được truyền lên archive cha, còn member
không thể quét vì giới hạn an toàn được đánh dấu rõ thay vì trả về Clean.

Sentinel **không** phát hiện:

- Mã được giải mã / sinh ra ở runtime.
- Behaviour-based artefacts (cần sandbox).
- Macro / script bên trong tài liệu Office (project chỉ tập trung PE).
- Các kỹ thuật living-off-the-land thuần script không có file PE.

Nó được thiết kế cho mục đích **học thuật và phòng thủ**: hiểu cách AV tĩnh
chấm điểm, làm bài tập lớp, dùng nội bộ để triage nhanh trước khi đẩy mẫu
sang sandbox đầy đủ.
