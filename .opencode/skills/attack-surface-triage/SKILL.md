---
name: attack-surface-triage
description: "Rubric xếp hạng bề mặt tấn công sau recon và chọn targeted scan (nmap_sv, nuclei_tags, screenshot) trong ngân sách 3 lần/run, 20 asset/lần. Dùng khi cần quyết định asset nào đáng đào sâu."
---

# Xếp hạng bề mặt tấn công

Ngân sách rất hẹp: **3 targeted scan mỗi run, mỗi lần ≤ 20 asset**. Mục tiêu là tiêu ngân sách vào nơi có xác suất tìm ra vấn đề thật cao nhất, và giải thích được vì sao.

## Bước 1: thu thập (rẻ, không tạo request mới)

1. `assets_query` với `type="service"` → danh sách ip:port.
2. `assets_query` với `type="url"` → web endpoint.
3. `assets_query` với `type="subdomain"`, và `new_since=<run_id>` nếu đã có run trước → asset mới xuất hiện.
4. `asset_detail` cho các ứng viên → service/version, tech, web status, finding hiện có, quan hệ.

Dùng `cursor` để phân trang; đừng gọi `asset_detail` cho mọi asset, chỉ cho ứng viên sau bước lọc tên/port.

## Bước 2: chấm điểm

Cộng điểm theo bảng (một asset có thể dính nhiều dòng):

| Tín hiệu | Điểm | Ví dụ |
|---|---|---|
| Service quản trị/dữ liệu lộ ra ngoài | +5 | 6379 Redis, 9200 Elasticsearch, 27017 MongoDB, 2375 Docker API, 5432/3306 DB, 11211 Memcached |
| Giao diện quản trị / đăng nhập | +4 | title/đường dẫn chứa admin, login, dashboard, jenkins, grafana, kibana, phpmyadmin, wp-admin |
| Subdomain gợi ý môi trường không phải production | +3 | dev, staging, test, uat, beta, old, legacy, backup, internal, vpn, git, ci |
| Phiên bản cũ đã biết | +3 | OpenSSH < 8, Apache 2.2/2.4.<50, nginx < 1.20, PHP 5/7, IIS 7.x, Tomcat 7/8.0 |
| Port không chuẩn chạy HTTP | +2 | 8080, 8443, 8000, 8888, 9000, 3000, 5000 |
| Asset mới so với run trước | +2 | có trong `new_since` |
| Công nghệ có template nuclei riêng | +2 | có trong bảng tag ở dưới |
| Đã có finding `confirmed` | −2 | đã biết, ưu tiên chỗ chưa biết |
| Web trả 404/403 ở mọi đường dẫn, không có tech | −2 | ít bề mặt |

## Bước 3: chọn action

| Action | Dùng khi | Asset nên truyền |
|---|---|---|
| `nmap_sv` | Service chưa có version, hoặc port lạ cần nhận diện | `service` hoặc `ip` |
| `nuclei_tags` | Đã biết công nghệ, muốn chạy template chuyên biệt | `url` (hoặc subdomain có url) |
| `screenshot` | Nhiều web endpoint, cần nhìn nhanh trang nào là panel/login/default page | `url` |

Thứ tự hợp lý trong 3 lượt: (1) `nmap_sv` cho các service điểm cao chưa có version → (2) `nuclei_tags` theo công nghệ vừa xác định → (3) giữ lượt cuối cho phát hiện bất ngờ.

## Map công nghệ → tag nuclei

| Công nghệ | Tag |
|---|---|
| WordPress | `wordpress`, `wp-plugin` |
| Jenkins / GitLab / Grafana / Kibana | `jenkins` / `gitlab` / `grafana` / `kibana` |
| Apache Tomcat | `tomcat` |
| Spring Boot | `springboot`, `spring` |
| Laravel / Django / PHP | `laravel` / `django` / `php` |
| Confluence / Jira | `confluence` / `jira` |
| Exchange / SharePoint | `exchange` / `sharepoint` |
| Thiết bị biên (Citrix, Fortinet, F5) | `citrix` / `fortinet` / `bigip` |
| Lộ file/cấu hình chung | `exposure`, `config`, `backup` |
| Subdomain takeover | `takeover` |

Tag phải khớp `^[a-z0-9][a-z0-9_-]{0,40}$`. Các tag bị cấm theo scope (thường `dos`, `fuzz`, `intrusive`, `brute-force`) sẽ bị từ chối, nên **đừng thử**. Không dùng `default-login`: template đó thử mật khẩu.

## Bước 4: theo dõi và báo lại

- Gọi `job_status` thưa (30–60 giây), tới khi `done` hoặc `failed`.
- Báo lại cho planner theo mẫu:

```
Đã chọn (lượt 1/3, nmap_sv): asset_id 12, 15, 18
  - 12  10.0.0.5:6379   +5 Redis lộ ra ngoài, chưa có version
  - 15  10.0.0.5:9200   +5 Elasticsearch
Kết quả: job j1a2b3c4 done, 12 → Redis 6.0.9
Đề xuất lượt 2: nuclei_tags [redis, exposure] cho ... (lý do)
```

Luôn kèm `asset_id` và lý do. Không khẳng định có lỗ hổng: việc đó thuộc validator.
