---
name: report-writing
description: "Cách viết executive summary và diễn đạt finding cho báo cáo recon bằng tiếng Việt: cấu trúc, ngôn ngữ rủi ro, khuyến nghị khắc phục cho các finding phổ biến, giới hạn phạm vi, không phóng đại. Dùng khi xuất báo cáo bằng report_build."
---

# Viết báo cáo recon

Người đọc chính là người ra quyết định, không phải pentester. Báo cáo phải nói **cái gì**, **nghiêm trọng tới đâu**, **làm gì tiếp**, và chỉ dựa trên dữ liệu có evidence.

## Thu thập

1. `findings_query` với `severity_min="low"`. Chỉ đưa vào phần chính finding `confirmed` và `likely`; `unverified` gom vào phụ lục "cần xác minh thêm"; `false_positive` đã bị loại.
2. `diff` nếu có ≥ 2 run, để có phần "thay đổi so với lần trước".
3. Xuất bằng `report_build`, truyền `executive_summary` (Markdown).

## Khung executive summary

```markdown
## Tóm tắt

**Phạm vi:** <engagement>, <số host/IP>, thời gian <từ–đến>, profile <standard/deep>.
**Kết luận chính:** <1–2 câu: mức rủi ro tổng thể và lý do>.

| Mức độ | Đã xác nhận | Có khả năng |
|---|---|---|
| High | 0 | 0 |
| Medium | 1 | 0 |
| Low | 2 | 0 |

### Ưu tiên khắc phục
1. <finding nặng nhất>: <hành động cụ thể>, <ai làm>.
2. ...

### Thay đổi so với lần trước
- <asset mới / finding mới / finding đã sửa>

### Giới hạn
- Chỉ quét top-1000 port TCP; chưa quét UDP, IPv6.
- <stage nào partial/timeout>.
- Đây là kết quả recon tự động, không phải kiểm thử xâm nhập đầy đủ.
```

## Ngôn ngữ

- Dùng "phát hiện", "quan sát được", "có khả năng"; tránh "hệ thống bị hack", "nghiêm trọng" khi severity chỉ là low.
- Một finding `likely` thì viết "có khả năng" và nêu điều kiện xác minh, không viết như đã chắc chắn.
- Không có finding high/critical thì nói thẳng như vậy, kèm phần giới hạn để không tạo cảm giác "an toàn tuyệt đối".
- Mỗi khẳng định gắn với `finding_id`; báo cáo HTML/JSON đã kèm evidence và sha256.

## Khuyến nghị mẫu cho finding phổ biến

| Finding | Khuyến nghị |
|---|---|
| Lộ `/.git/` | Chặn truy cập thư mục ẩn ở web server (`location ~ /\. { deny all; }` với nginx); kiểm tra lịch sử git có lộ secret không và xoay vòng secret nếu có |
| Lộ `.env` / file backup | Xoá khỏi webroot, xoay vòng mọi credential trong file, thêm vào quy trình deploy bước kiểm tra |
| Thiếu Content-Security-Policy | Bắt đầu bằng `Content-Security-Policy-Report-Only`, thu thập vi phạm rồi chuyển sang chế độ thực thi |
| Thiếu HSTS | `Strict-Transport-Security: max-age=31536000; includeSubDomains` sau khi chắc mọi subdomain có HTTPS |
| Cookie thiếu HttpOnly/Secure | Đặt `HttpOnly; Secure; SameSite=Lax` cho cookie phiên |
| SSH thuật toán yếu | Tắt CBC, `hmac-sha1`, `diffie-hellman-group1/14-sha1`; nâng OpenSSH; giới hạn nguồn truy cập |
| TLS cũ / chứng chỉ sắp hết hạn | Tắt TLS 1.0/1.1; gia hạn tự động (ACME) |
| Phần mềm cũ (theo version) | Xác minh bản vá của distro trước khi nâng cấp; lên kế hoạch cập nhật |
| DB/cache lộ ra Internet | Đóng port ở firewall, chỉ cho mạng nội bộ/VPN; bật xác thực |
| Panel quản trị công khai | Đặt sau VPN/allowlist IP, bật MFA |

## Không được

- Đưa vào báo cáo thông tin về host ngoài scope.
- Tự gán CVE/CVSS khi finding không có sẵn.
- Bỏ phần "Giới hạn".
- Dán nguyên evidence dài; báo cáo đã có phần evidence riêng.
