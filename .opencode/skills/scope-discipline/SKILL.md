---
name: scope-discipline
description: "Cách suy luận về scope khi recon: include/exclude, wildcard, CNAME tới bên thứ ba, IP CDN/cloud dùng chung, cửa sổ thời gian, xử lý ScopeError. Dùng mỗi khi phân vân một host/IP có được phép đụng tới hay không."
---

# Kỷ luật scope

Scope Controller của ReconPilot là cổng cứng: tool sẽ từ chối mọi thứ ngoài scope. Skill này giúp **bạn** suy luận đúng, để không đề xuất, không giao việc và không viết báo cáo dựa trên tài sản không thuộc khách hàng.

## Luật cốt lõi

1. **Exclude luôn thắng include.** Một host khớp cả hai là ngoài scope.
2. `*.example.com` chỉ khớp **subdomain**, không khớp `example.com`. Muốn cả hai thì scope phải liệt kê cả hai.
3. Domain được chuẩn hoá IDNA: `bücher.example` và `xn--bcher-kva.example` là một.
4. IP được phép chỉ khi nằm trong `include.cidrs`. Domain trong scope **không** kéo theo mọi IP nó trỏ tới (xem mục bên thứ ba).
5. Ngoài khoảng `valid_from`–`valid_until` hoặc `mode: passive`: không có hoạt động active nào, kể cả "chỉ một request".

Luôn kiểm tra bằng `scope_show` thay vì nhớ.

## Tài sản bên thứ ba (chỉ passive)

Host trong scope nhưng trỏ CNAME sang dịch vụ của bên khác **và** IP nằm ngoài CIDR được cấp phép thì bị đánh dấu `third_party`:

| Dấu hiệu CNAME | Nhà cung cấp | Hệ quả |
|---|---|---|
| `*.cloudfront.net`, `*.akamaiedge.net`, `*.fastly.net`, `*.cdn.cloudflare.net` | CDN | Không quét port/vuln vào IP CDN; header web vẫn quan sát được qua stage http nếu host trong scope |
| `*.herokuapp.com`, `*.azurewebsites.net`, `*.github.io`, `*.s3.amazonaws.com`, `*.zendesk.com` | PaaS/SaaS | Không quét. **Ngoại lệ đáng chú ý:** CNAME trỏ tới tài nguyên không tồn tại là ứng viên **subdomain takeover**; ghi nhận để báo cáo, không tự "claim" tài nguyên |

Không bao giờ đề xuất quét IP của CDN/cloud chỉ vì một host trong scope dùng nó: IP đó phục vụ hàng nghìn khách hàng khác.

## Khi gặp từ chối

| Thông báo | Ý nghĩa | Việc nên làm |
|---|---|---|
| `ScopeError: empty target list` | Sau lọc scope không còn target | Bình thường với scope hẹp; ghi nhận, không tìm cách vòng qua |
| `asset ngoài scope hoặc third-party` | Asset bị loại khỏi targeted scan | Bỏ asset đó khỏi danh sách, giải thích lý do cho người dùng |
| `active bị từ chối: ...` | Ngoài cửa sổ thời gian hoặc mode passive | Dừng mọi đề xuất active, báo người dùng cần cấp phép mới |

## Câu hỏi tự kiểm tra trước khi đề xuất bất kỳ hành động nào

- Host/IP này có trong `include` và không có trong `exclude` không?
- Nó có bị đánh dấu `third_party` không?
- Bây giờ có nằm trong cửa sổ cấp phép không?
- Hành động có vượt `limits` (port, rps, severity, tag bị cấm) không?

Chỉ cần một câu "không chắc" là không làm, và hỏi lại người dùng.

## Không bao giờ

- Gợi ý người dùng "thêm tạm" host vào scope để quét cho tiện.
- Suy diễn quyền từ quan hệ ("cùng công ty mẹ", "cùng dải IP /24").
- Dùng kết quả từ host ngoài scope làm căn cứ cho finding.
