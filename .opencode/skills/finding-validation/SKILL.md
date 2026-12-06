---
name: finding-validation
description: "Cách xác minh finding từ nuclei/header/TLS: đọc evidence, nhận diện false positive (soft-404, WAF/CDN, wildcard DNS, chỉ khớp version), ngưỡng confidence, mẫu ghi chú. Dùng khi triage hoặc đổi status một finding."
---

# Xác minh finding

Nguyên tắc: **không có evidence thì không có finding**. Nhiệm vụ của bạn là loại bỏ báo nhầm, không phải làm báo cáo trông đáng sợ hơn.

## Thang confidence của ReconPilot

| Thành phần | Điểm |
|---|---|
| Base: đo trực tiếp (header, TLS) | 80 |
| Base: template có matcher nội dung/extractor | 60 |
| Base: chỉ khớp theo version | 30 |
| Tái hiện được khi chạy lại | +20 |
| Có tín hiệu thứ hai độc lập | +10 |
| Response trùng trang soft-404 | −40 |
| Nằm sau WAF/CDN và bị chặn | −30 |
| Host sinh ra từ wildcard DNS | −40 |

Status: `confirmed` ≥ 70, `likely` 40–69, `unverified` < 40. Tool **từ chối** đặt `confirmed` khi confidence < 70. Đừng cố vượt; hãy gọi `validate_finding` để chấm lại.

## Quy trình cho mỗi finding

1. `findings_query` với `severity_min="medium"` trước, sau đó tới `low`. Ưu tiên `status` là `new`, `likely`, `unverified`.
2. `evidence_get` (mặc định 40 dòng, tối đa 80) và đọc kỹ theo checklist bên dưới.
3. `validate_finding` để chạy lại. Đọc `signals` trả về.
4. `finding_update` với status phù hợp và **ghi chú có lý do**.

## Checklist đọc evidence

- `matched_at` có đúng host/URL trong scope không?
- Nội dung khớp có **đặc trưng** không? `[core]` + `repositoryformatversion` là `.git/config` thật; một trang HTML 200 chung chung thì không.
- Status code: 200 với body là trang chủ/trang lỗi tuỳ biến là dấu hiệu soft-404.
- Có header của WAF/CDN (`cf-ray`, `x-akamai-*`, `x-sucuri-id`, `server: AkamaiGHost`) và status 403/406/429 không? Nếu có, kết quả có thể là trang chặn, không phải ứng dụng.
- Finding CVE chỉ dựa trên version: có extractor/matcher hành vi không, hay chỉ so chuỗi version?

## Mẫu false positive theo loại

| Loại | Thường là FP khi | Thường là thật khi |
|---|---|---|
| Exposure file (`.git`, `.env`, backup) | Body là HTML, trùng soft-404, độ dài giống trang 404 | Body đúng định dạng file (INI, KEY=VALUE, SQL dump) |
| Panel / login | Chỉ là trang đăng nhập SSO chung | Panel quản trị của sản phẩm cụ thể, có version |
| CVE theo version | Distro backport (RHEL, Debian, Ubuntu LTS); banner giả | Template có bước kiểm tra hành vi, tái hiện được |
| Header thiếu (`hdr-*`) | Endpoint API chỉ trả JSON (CSP ít ý nghĩa), redirect 301/302 | Trang HTML thật trả về cho người dùng |
| Cookie thiếu cờ | Cookie phân tích/không nhạy cảm | Cookie phiên đăng nhập |
| TLS (`tls-*`) | Host nội bộ/legacy đã được chấp nhận rủi ro (hỏi người dùng) | Dịch vụ công khai cho khách hàng |
| Takeover | CNAME vẫn trỏ tới tài nguyên đang hoạt động | Fingerprint "NoSuchBucket", "There isn't a GitHub Pages site here" |

## Severity

Không tự nâng severity. Có thể **ghi chú** khi ngữ cảnh làm giảm mức độ (ví dụ thiếu CSP trên trang tĩnh không có input), để reporter diễn đạt đúng.

## Mẫu ghi chú (`note` của `finding_update`)

```
[confirmed] Tái hiện được; body khớp định dạng git config ([core], remote url). Evidence 42, sha256 1c24…
[false_positive] Response trùng soft-404 của host (cùng độ dài/hash), không phải file thật.
[likely] Version Apache 2.4.7 khớp CVE nhưng không có kiểm tra hành vi; có thể đã backport. Cần xác minh thủ công.
```

Luôn nhắc `finding_id` và `evidence_id` khi báo lại.
