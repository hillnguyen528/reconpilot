---
name: service-playbook
description: "Bảng tra port → dịch vụ → rủi ro thường gặp → việc nên làm trong phạm vi recon thụ động/nhẹ của ReconPilot. Dùng khi phân tích service tìm được từ stage ports hoặc nmap -sV."
---

# Playbook theo dịch vụ

Chỉ ra **vì sao** một service đáng chú ý và **bước kế tiếp được phép** trong ReconPilot. Recon không phải khai thác: không thử đăng nhập, không brute-force, không gửi payload phá hoại.

## Dịch vụ quản trị từ xa

| Port | Dịch vụ | Rủi ro thường gặp | Bước kế tiếp |
|---|---|---|---|
| 22 | SSH | Thuật toán yếu (CBC, hmac-md5/sha1, diffie-hellman-group1), OpenSSH cũ | `nmap_sv` lấy version; finding thuật toán yếu do nuclei/ssh template đưa ra |
| 23 | Telnet | Plaintext, thiết bị mạng cũ | Ghi nhận; bản thân việc lộ ra đã đáng báo cáo |
| 3389 | RDP | Lộ trực tiếp ra Internet, NLA tắt | `nmap_sv`; báo cáo việc lộ |
| 5900 | VNC | Không xác thực hoặc mật khẩu yếu | `nmap_sv`; không thử kết nối |
| 2375 / 2376 | Docker API | 2375 không TLS = chiếm quyền host | Ưu tiên cao nhất; `nuclei_tags` `docker`, `exposure` |
| 6443 / 10250 | Kubernetes API / kubelet | Truy cập ẩn danh | `nuclei_tags` `kubernetes`, `k8s` |

## Cơ sở dữ liệu và cache

| Port | Dịch vụ | Rủi ro | Bước kế tiếp |
|---|---|---|---|
| 3306 / 5432 / 1433 / 1521 | MySQL / PostgreSQL / MSSQL / Oracle | DB lộ ra Internet | `nmap_sv`; báo cáo việc lộ |
| 6379 | Redis | Thường không xác thực | `nuclei_tags` `redis`, `exposure` |
| 9200 / 9300 | Elasticsearch | API mở, đọc được index | `nuclei_tags` `elasticsearch`, `exposure` |
| 27017 | MongoDB | Không xác thực | `nuclei_tags` `mongodb`, `exposure` |
| 11211 | Memcached | Không xác thực; UDP dùng để khuếch đại | `nmap_sv`; ghi chú: naabu chỉ quét TCP |

## Web và ứng dụng

| Port | Thường là | Chú ý |
|---|---|---|
| 80 / 443 | Web chính | Header bảo mật, TLS, công nghệ do httpx nhận diện |
| 8080 / 8443 / 8000 / 8888 | App server, proxy, panel dev | Tomcat manager, Jenkins, Spring Actuator; `screenshot` để nhận diện nhanh |
| 3000 / 5000 / 9000 | Grafana, Flask/Node dev, SonarQube/Portainer | Hay là môi trường dev quên tắt |
| 9090 | Prometheus, Cockpit | Lộ metrics/thông tin nội bộ |

## Truyền file và thư mục

| Port | Dịch vụ | Rủi ro |
|---|---|---|
| 21 | FTP | Anonymous login, plaintext. Chỉ ghi nhận; không thử đăng nhập |
| 445 / 139 | SMB | Lộ ra Internet là vấn đề tự thân |
| 389 / 636 | LDAP | Bind ẩn danh, lộ cấu trúc thư mục |
| 2049 | NFS | Export không giới hạn |

## Cách đọc version

- Version chỉ là **tín hiệu**. CVE "khớp theo version" có base confidence thấp (30) vì nhiều distro backport bản vá mà không đổi số version (ví dụ OpenSSH 7.4 trên RHEL/CentOS đã vá nhiều CVE).
- Banner có thể bị sửa hoặc giấu. Thiếu version không có nghĩa là an toàn.
- Ghi version vào báo cáo như *quan sát*, để validator/reporter quyết định mức độ.

## Port lạ

Port không có trong bảng (ví dụ 9929, 31337) thì truyền vào `targeted_scan` action `nmap_sv` để nhận diện trước khi kết luận gì.
