# Changelog

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/), phiên bản theo [SemVer](https://semver.org/lang/vi/).

## [0.1.0] - 2026-12-06

### Thêm
- Scope Controller: include/exclude domain và CIDR, thời hạn cấp phép, mode passive/active, phát hiện CNAME bên thứ ba.
- Pipeline 10 stage, có checkpoint, `--resume`, `--stages`, timeout theo stage và kill switch (`reconpilot stop`).
- Runner: audit log, evidence có sha256, token-bucket rate limit.
- Parser cho subfinder, dnsx, naabu, nmap (XML), httpx, katana, gau, nuclei, tlsx.
- Chọn template nuclei theo công nghệ (`tech_tags.yaml`).
- Check header (HSTS, CSP, cờ cookie) và TLS (hết hạn, tự ký, sai hostname).
- Điểm tin cậy 0–100 và status confirmed/likely/unverified.
- Diff giữa hai run bất kỳ.
- Báo cáo Markdown, HTML tự chứa, JSON.
- MCP server (12 tool) và 4 agent OpenCode (planner, analyst, validator, reporter).
- Dockerfile và docker-compose với phiên bản tool cố định.
- 60 unit test: scope, parser (fixture thật), DB/diff/MCP.
