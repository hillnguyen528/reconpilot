# Kiến trúc ReconPilot

## Tổng quan

Có hai lối vào là CLI và OpenCode (qua MCP), nhưng chỉ có **một đường ra mạng**:

```
CLI ─────────┐
             ├─> Pipeline / Targeted job ─> Runner ─> Scope Controller ─> tool (naabu, httpx, nuclei...)
OpenCode ─MCP┘                                │
                                              ├─> evidence/<run>/<stage>/*.jsonl (sha256)
                                              └─> SQLite (recon.db): assets, findings, audit_log...
```

LLM không bao giờ gọi tool scan trực tiếp. MCP tool chỉ nhận tham số có kiểu (enum, id).

## Scope Controller (`scope.py`)

1. Exclude luôn thắng include.
2. Domain được chuẩn hóa (lowercase, bỏ dấu chấm cuối, IDNA). `*.acme.vn` khớp subdomain nhưng không khớp `acme.vn.evil.com`.
3. Host có CNAME sang bên thứ ba và IP nằm ngoài CIDR được gắn `third_party`, chỉ cho phép stage passive.
4. Ngoài khoảng `valid_from`–`valid_until`, hoặc khi `mode: passive`, mọi stage active bị từ chối.
5. Tool chỉ nhận file target do `filter_targets()` sinh ra.

Runner kiểm tra lại cả hai điều kiện (active được phép, target hợp lệ) ngay trước khi chạy. Đây là lớp phòng thủ thứ hai.

## Stage

| # | Stage | Chế độ | Tool | Ghi vào |
|---|---|---|---|---|
| 1 | subdomains | passive | subfinder (chỉ khi scope có `*.domain`) | assets |
| 2 | dns | passive | dnsx (dự phòng: resolver Python), phát hiện wildcard | assets, relations, dns_records |
| 3 | scope_filter | – | scope.py | assets.in_scope, scope_decisions |
| 4 | ports | active | naabu (dự phòng: nmap -sT); deep: nmap -sV | services |
| 5 | http | active | httpx + baseline soft-404 | web_endpoints, technologies |
| 6 | crawl | passive/active | gau (passive), katana (active) | urls |
| 7 | vulns | active | nuclei, chọn tag theo công nghệ | findings |
| 8 | tls_headers | active | tlsx + check header nội bộ | findings |
| 9 | validate | active | chạy lại nuclei/tlsx/header, tính điểm | findings.confidence/status |
| 10 | diff | – | so snapshot trong bảng `seen` | changes |

Mỗi stage ghi trạng thái vào `stage_runs` (`running/done/skipped/failed/interrupted`). Khi chạy `--resume`, stage đã `done` được bỏ qua.

## Điểm tin cậy (`scoring.py`)

| Tín hiệu | Điểm |
|---|---|
| Header/TLS đo trực tiếp | 80 (điểm gốc) |
| nuclei có matcher/extractor | 60 (điểm gốc) |
| Chỉ khớp theo phiên bản | 30 (điểm gốc) |
| Chạy lại tái hiện được | +20 |
| Tín hiệu độc lập thứ hai (httpx + nmap) | +10 |
| Trùng trang soft-404 | −40 |
| Trang chặn của WAF/CDN | −30 |
| Host từ wildcard DNS | −40 |

Status: `confirmed` khi ≥ 70, `likely` khi 40–69, `unverified` khi < 40. Báo cáo chính chỉ gồm finding ≥ 40.

## Dữ liệu

`workspace/<engagement>/`
- `recon.db`: SQLite (WAL). Schema nằm ở `src/reconpilot/db/migrations/`.
- `evidence/<run>/<stage>/`: stdout, stderr và danh sách target của từng lần gọi tool.
- `reports/<run>/`: `report.md`, `report.html`, `findings.json`.
- `runs/`: pid và log của run đang chạy.

Bảng `seen(run_id, kind, key, value)` lưu snapshot asset, finding và công nghệ của từng run, nhờ đó diff được hai run bất kỳ.

## MCP tools

`scope_show`, `run_start`, `run_status`, `assets_query`, `asset_detail`, `findings_query`, `evidence_get`,
`targeted_scan`, `job_status`, `validate_finding`, `finding_update`, `diff`, `report_build`.

Mọi response ≤ 4 KB và phân trang bằng `cursor`. `targeted_scan` bị giới hạn: tối đa 20 asset mỗi lần,
3 lần mỗi run, tag nuclei phải khớp regex và không nằm trong danh sách cấm.

## Agent OpenCode và kiểm thử

Mỗi agent trong `.opencode/agent/*.md` khai báo `permissions` theo least-privilege: rule đầu là `* → deny`,
sau đó allow đúng các tool `reconpilot_<tool>` của vai trò đó. Planner được thêm quyền `subagent` cho analyst,
validator và reporter. `tests/unit/test_agent_contract.py` giữ cho cấu hình này luôn khớp với bảng trong spec
và với danh sách tool thật của MCP server.

Lệnh `/recon <target>` (`.opencode/command/recon.md`) chạy bằng planner. Planner hỏi người dùng xác nhận cấp phép
qua tool `question`, rồi mới gọi `engagement_init`. Tool này (`quickstart.py`) chuẩn hóa target, sinh `scope.yaml`
hẹp nhất có thể vào `workspace/<target>/`, tạo DB và đặt engagement hiện hành. Không có `authorized_by` và
`authorization_ref` thì tool từ chối. MCP server không gắn cứng với một workspace: mỗi lần gọi tool, nó đọc
engagement hiện hành (trừ khi chạy với `--workspace`).

Skill trong `.opencode/skills/<tên>/SKILL.md` là kiến thức theo vai trò (phương pháp recon, kỷ luật scope, xếp hạng
bề mặt tấn công, playbook dịch vụ, xác minh finding, viết báo cáo). Agent nạp skill qua quyền `skill` theo tên.
Vì agent bị chặn `read`, mỗi skill phải gói gọn trong một file `SKILL.md`, không có file phụ.

`tests/e2e/` dựng một lab local gồm web app có `/.git/config` lộ, thiếu CSP, cookie thiếu HttpOnly, cùng một server
bẫy mà lab có link trỏ tới nhưng nằm ngoài scope. Test chạy đúng chuỗi tool mà 4 agent được phép gọi, qua MCP
stdio thật, rồi kiểm tra kết quả bằng DB, audit_log và số request server bẫy nhận được.
