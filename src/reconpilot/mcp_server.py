"""MCP server (stdio, FastMCP): cổng duy nhất giữa LLM và mạng.

- Tool chỉ nhận tham số có kiểu (enum, id), không nhận chuỗi lệnh.
- Mọi response ≤ 4 KB JSON, phân trang bằng `cursor`.
"""
from __future__ import annotations

import functools
import inspect
import json
import secrets
import subprocess
import sys
from typing import Literal, Optional

try:  # mcp >= 2: FastMCP đổi tên thành MCPServer
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP

from .db.repo import now
from .scoring import SEV_RANK
from .workspace import Workspace

MAX_BYTES = 4096


def _fit(payload: dict, list_key: str | None = None, offset: int = 0) -> str:
    """Cắt danh sách cho tới khi JSON ≤ 4 KB; trả next_cursor nếu còn."""
    items = payload.get(list_key) if list_key else None
    if items is not None:
        total = len(items)
        n = total
        while True:
            payload[list_key] = items[:n]
            payload["next_cursor"] = str(offset + n) if offset + n < offset + total else None
            s = json.dumps(payload, ensure_ascii=False, default=str)
            if len(s.encode()) <= MAX_BYTES or n == 0:
                return s
            n = max(0, n - max(1, n // 4))
    s = json.dumps(payload, ensure_ascii=False, default=str)
    if len(s.encode()) > MAX_BYTES:
        s = json.dumps({"truncated": True, "partial": s.encode()[:MAX_BYTES // 2].decode("utf-8", "ignore")},
                       ensure_ascii=False)
    return s


NO_ENGAGEMENT = ("chưa có engagement. Hỏi người dùng target và xác nhận cấp phép, rồi gọi engagement_init "
                 "(hoặc chạy `reconpilot init --scope <file>`).")


def _current_changed(ws: Workspace) -> bool:
    """Người dùng vừa `reconpilot init` engagement khác từ CLI thì server đổi theo."""
    try:
        return Workspace.resolve().path != ws.path
    except FileNotFoundError:
        return False


class NoEngagement(RuntimeError):
    pass


def _guard(fn):
    """Chưa có engagement -> trả JSON hướng dẫn thay vì lỗi chung chung của MCP."""
    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def aw(*a, **k):
            try:
                return await fn(*a, **k)
            except NoEngagement:
                return _fit({"error": NO_ENGAGEMENT})
        return aw

    @functools.wraps(fn)
    def w(*a, **k):
        try:
            return fn(*a, **k)
        except NoEngagement:
            return _fit({"error": NO_ENGAGEMENT})
    return w


def build_server(ws: Workspace | None = None) -> FastMCP:
    _mcp = FastMCP("reconpilot")

    class _Reg:
        def tool(self):
            return lambda fn: _mcp.tool()(_guard(fn))

    mcp = _Reg()
    state: dict = {"ws": ws, "fixed": ws is not None}

    def W() -> Workspace:
        """Workspace hiện hành: cố định nếu server chạy với --workspace, nếu không thì đọc workspace/.current."""
        if state["fixed"] or state["ws"] is not None and not _current_changed(state["ws"]):
            return state["ws"]
        try:
            state["ws"] = Workspace.resolve()
        except FileNotFoundError:
            raise NoEngagement(NO_ENGAGEMENT) from None
        return state["ws"]

    def repo():
        return W().repo()

    def latest_run() -> str | None:
        r = repo().one("SELECT id FROM runs ORDER BY id DESC LIMIT 1")
        return r["id"] if r else None

    @mcp.tool()
    def engagement_init(target: str, authorized_by: str, authorization_ref: str,
                        mode: Literal["passive", "active"] = "active", hours: int = 8,
                        include_subdomains: bool = True,
                        ports: Literal["none", "top-100", "top-1000"] = "top-1000") -> str:
        """Tạo engagement cho MỘT target (IP, CIDR ≤ /24, domain hoặc URL) và chuyển sang nó.
        CHỈ gọi sau khi người dùng xác nhận có quyền quét target; ghi rõ ai cấp phép và căn cứ."""
        from .quickstart import TargetError, create_engagement
        try:
            new_ws, data = create_engagement(target, authorized_by, authorization_ref, mode=mode, hours=hours,
                                             include_subdomains=include_subdomains, ports=ports)
        except (TargetError, ValueError) as e:
            return _fit({"error": str(e)})
        state["ws"] = new_ws
        state["fixed"] = True   # các tool sau dùng đúng engagement vừa tạo
        new_ws.repo().audit(None, "mcp:planner", "engagement_init",
                            [data["engagement"], data["authorized_by"], data["authorization_ref"]], None, 0, 0)
        sc = new_ws.scope()
        a = sc.active_allowed()
        return _fit({"engagement": data["engagement"], "workspace": str(new_ws.path),
                     "include": data["include"], "mode": mode, "valid_until": data["valid_until"],
                     "limits": data["limits"], "active_allowed": a.allowed, "reason": a.reason})

    @mcp.tool()
    def scope_show() -> str:
        """Scope rút gọn, mode, thời hạn cấp phép và việc active có được phép lúc này không."""
        sc = W().scope()
        a = sc.active_allowed()
        c = sc.cfg
        return _fit({"engagement": c.engagement, "authorized_by": c.authorized_by, "authorization_ref": c.authorization_ref,
                     "valid_from": c.valid_from, "valid_until": c.valid_until, "mode": c.mode,
                     "active_allowed": a.allowed, "reason": a.reason, "include": c.include.model_dump(),
                     "exclude": c.exclude.model_dump(), "limits": c.limits.model_dump()})

    @mcp.tool()
    def run_start(profile: Literal["passive", "standard", "deep"] = "standard",
                  stages: Optional[list[Literal["subdomains", "dns", "scope_filter", "ports", "http", "crawl", "vulns",
                                                "tls_headers", "validate", "diff"]]] = None) -> str:
        """Chạy pipeline nền. Trả run_id; theo dõi bằng run_status."""
        from .pipeline import new_run_id
        rid = new_run_id()
        cmd = [sys.executable, "-m", "reconpilot.cli", "run", "--workspace", str(W().path), "--profile", profile,
               "--run-id", rid, "--actor", "mcp:planner"]
        if stages:
            cmd += ["--stages", ",".join(stages)]
        log = open(W().runs_dir / f"{rid}.log", "ab")
        subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        return _fit({"run_id": rid, "profile": profile, "stages": stages, "log": str(W().runs_dir / f"{rid}.log")})

    @mcp.tool()
    def run_status(run_id: Optional[str] = None) -> str:
        """Trạng thái từng stage, số đếm asset/finding của một run (mặc định run mới nhất)."""
        r = repo()
        run_id = run_id or latest_run()
        run = r.one("SELECT * FROM runs WHERE id=?", run_id)
        if not run:
            return _fit({"error": f"không có run {run_id}"})
        stages = [{"stage": s["stage"], "status": s["status"], "note": (s["error"] or "")[:120]}
                  for s in r.q("SELECT * FROM stage_runs WHERE run_id=? AND stage!='init' ORDER BY rowid", run_id)]
        assets = {x["type"]: x["c"] for x in r.q(
            "SELECT a.type, COUNT(*) c FROM seen s JOIN assets a ON a.id=CAST(s.key AS INTEGER) "
            "WHERE s.run_id=? AND s.kind='asset' GROUP BY a.type", run_id)}
        findings = {f"{x['severity']}/{x['status']}": x["c"] for x in r.q(
            "SELECT severity, status, COUNT(*) c FROM findings WHERE last_seen_run=? GROUP BY 1,2", run_id)}
        return _fit({"run_id": run_id, "profile": run["profile"], "status": run["status"],
                     "running": (W().runs_dir / f"{run_id}.pid").exists(), "stages": stages,
                     "assets": assets, "findings": findings})

    @mcp.tool()
    def assets_query(type: Optional[Literal["domain", "subdomain", "ip", "service", "url"]] = None,
                     in_scope: Optional[bool] = True, tech: Optional[str] = None, port: Optional[int] = None,
                     new_since: Optional[str] = None, limit: int = 50, cursor: Optional[str] = None) -> str:
        """Danh sách asset tóm tắt. Lọc theo loại, scope, công nghệ (chuỗi con), port, first_seen_run >= new_since."""
        sql = "SELECT DISTINCT a.id, a.type, a.value, a.in_scope, a.third_party, a.first_seen_run FROM assets a "
        where, args = [], []
        if tech:
            sql += "JOIN technologies t ON t.asset_id=a.id "
            where.append("LOWER(t.name) LIKE ?")
            args.append(f"%{tech.lower()}%")
        if port is not None:
            sql += "LEFT JOIN services s ON s.asset_id=a.id "
            where.append("(s.port=? OR a.value LIKE ?)")
            args += [port, f"%:{port}%"]
        if type:
            where.append("a.type=?")
            args.append(type)
        if in_scope is not None:
            where.append("a.in_scope=?")
            args.append(int(in_scope))
        if new_since:
            where.append("a.first_seen_run>=?")
            args.append(new_since)
        off = int(cursor or 0)
        limit = max(1, min(limit, 200))
        rows = repo().q(sql + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY a.id LIMIT ? OFFSET ?",
                        *args, limit, off)
        return _fit({"assets": [dict(x) for x in rows]}, "assets", off)

    @mcp.tool()
    def asset_detail(asset_id: int) -> str:
        """Quan hệ, service, công nghệ, web endpoint và finding của một asset."""
        r = repo()
        a = r.one("SELECT * FROM assets WHERE id=?", asset_id)
        if not a:
            return _fit({"error": "không có asset"})
        rel = [dict(x) for x in r.q(
            "SELECT rel.kind, 'out' dir, b.id, b.type, b.value FROM relations rel JOIN assets b ON b.id=rel.dst WHERE rel.src=? "
            "UNION ALL SELECT rel.kind, 'in', b.id, b.type, b.value FROM relations rel JOIN assets b ON b.id=rel.src "
            "WHERE rel.dst=? LIMIT 40", asset_id, asset_id)]
        return _fit({
            "asset": dict(a),
            "service": dict(s) if (s := r.one("SELECT * FROM services WHERE asset_id=?", asset_id)) else None,
            "web": dict(w) if (w := r.one("SELECT * FROM web_endpoints WHERE asset_id=?", asset_id)) else None,
            "tech": [dict(x) for x in r.q("SELECT name, version, source FROM technologies WHERE asset_id=?", asset_id)],
            "findings": [dict(x) for x in r.q("SELECT id, title, severity, status, confidence FROM findings WHERE asset_id=?",
                                              asset_id)],
            "relations": rel,
        })

    @mcp.tool()
    def findings_query(severity_min: Literal["info", "low", "medium", "high", "critical"] = "low",
                       status: Optional[Literal["new", "confirmed", "likely", "unverified", "false_positive", "fixed"]] = None,
                       new_only: bool = False, limit: int = 50, cursor: Optional[str] = None) -> str:
        """Danh sách finding tóm tắt, sắp theo severity × confidence."""
        r = repo()
        rows = r.q("SELECT f.id, f.title, f.severity, f.status, f.confidence, f.template_id, f.matched_at, f.cve, "
                   "f.evidence_id, f.first_seen_run, f.last_seen_run FROM findings f")
        lr = latest_run()
        out = [dict(x) for x in rows if SEV_RANK.get(x["severity"], 0) >= SEV_RANK[severity_min]
               and (status is None or x["status"] == status) and (not new_only or x["first_seen_run"] == lr)]
        out.sort(key=lambda f: (-SEV_RANK.get(f["severity"], 0), -(f["confidence"] or 0)))
        off = int(cursor or 0)
        return _fit({"total": len(out), "findings": out[off:off + max(1, min(limit, 100))]}, "findings", off)

    @mcp.tool()
    def evidence_get(evidence_id: int, max_lines: int = 40) -> str:
        """Đoạn raw output đã cắt của một evidence (≤ 80 dòng, mỗi dòng ≤ 300 ký tự)."""
        e = repo().one("SELECT * FROM evidence WHERE id=?", evidence_id)
        if not e:
            return _fit({"error": "không có evidence"})
        n = max(1, min(max_lines, 80))
        lines = [l[:300] for l in (e["excerpt"] or "").splitlines()[:n]]
        return _fit({"evidence_id": e["id"], "tool": e["tool"], "stage": e["stage"], "file": e["path"],
                     "sha256": e["sha256"], "line_no": e["line_no"], "lines": lines}, "lines")

    @mcp.tool()
    def targeted_scan(asset_ids: list[int], action: Literal["nmap_sv", "nuclei_tags", "screenshot"],
                      tags: Optional[list[str]] = None) -> str:
        """Đào sâu tối đa 20 asset in-scope. Trả job_id (chạy nền). Từ chối nếu asset ngoài scope.
        Giới hạn cứng: 3 targeted scan mỗi run."""
        from .targeted import ACTIONS, MAX_ASSETS, MAX_JOBS_PER_RUN, TAG_RE
        r = repo()
        sc = W().scope()
        a = sc.active_allowed()
        if not a.allowed:
            return _fit({"error": f"active bị từ chối: {a.reason}"})
        if action not in ACTIONS or not asset_ids or len(asset_ids) > MAX_ASSETS:
            return _fit({"error": f"cần 1–{MAX_ASSETS} asset_ids và action thuộc {ACTIONS}"})
        bad = [i for i in asset_ids if not (x := r.one("SELECT in_scope, third_party FROM assets WHERE id=?", i))
               or not x["in_scope"] or x["third_party"]]
        if bad:
            return _fit({"error": "asset ngoài scope hoặc third-party", "asset_ids": bad})
        if action == "nuclei_tags":
            excl = set(sc.cfg.limits.nuclei_exclude_tags)
            if not tags or any(not TAG_RE.match(t) or t in excl for t in tags):
                return _fit({"error": f"tags không hợp lệ hoặc bị cấm ({sorted(excl)})"})
        run_id = latest_run()
        if not run_id:
            return _fit({"error": "chưa có run"})
        n = r.one("SELECT COUNT(*) c FROM jobs WHERE run_id=?", run_id)["c"]
        if n >= MAX_JOBS_PER_RUN:
            return _fit({"error": f"đã đủ {MAX_JOBS_PER_RUN} targeted scan cho run {run_id}"})
        jid = f"j{secrets.token_hex(4)}"
        r.x("INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?)", jid, run_id, action, json.dumps(asset_ids),
            json.dumps(tags or []), "queued", now(), None, None)
        log = open(W().runs_dir / f"{jid}.log", "ab")
        subprocess.Popen([sys.executable, "-m", "reconpilot.cli", "job", jid, "--workspace", str(W().path)],
                         stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        return _fit({"job_id": jid, "run_id": run_id, "action": action, "assets": asset_ids})

    @mcp.tool()
    def job_status(job_id: str) -> str:
        """Trạng thái và kết quả của một targeted scan."""
        j = repo().one("SELECT * FROM jobs WHERE id=?", job_id)
        return _fit(dict(j) if j else {"error": "không có job"})

    @mcp.tool()
    async def validate_finding(finding_id: int) -> str:
        """Chạy lại kiểm tra cho một finding, trả điểm tin cậy mới và các tín hiệu."""
        from .pipeline import make_context
        from .stages.validate import validate_findings
        r = repo()
        f = r.one("SELECT * FROM findings WHERE id=?", finding_id)
        if not f:
            return _fit({"error": "không có finding"})
        ctx = make_context(W(), f["last_seen_run"], actor="mcp:validator", log=lambda *_: None)
        if not ctx.scope.active_allowed().allowed:
            return _fit({"error": "active bị từ chối, không chạy lại được"})
        res = await validate_findings(ctx, [f], rerun=True, tag=f"f{finding_id}")
        return _fit(res[0])

    @mcp.tool()
    def finding_update(finding_id: int, status: Literal["confirmed", "likely", "unverified", "false_positive"],
                       note: str) -> str:
        """Đặt status + ghi chú. Không được nâng lên confirmed khi confidence < 70."""
        r = repo()
        f = r.one("SELECT * FROM findings WHERE id=?", finding_id)
        if not f:
            return _fit({"error": "không có finding"})
        if status == "confirmed" and (f["confidence"] or 0) < 70:
            return _fit({"error": f"confidence {f['confidence']} < 70, không được confirmed"})
        r.x("UPDATE findings SET status=?, analyst_note=? WHERE id=?", status, note[:2000], finding_id)
        r.audit(f["last_seen_run"], "mcp:validator", "finding_update", [str(finding_id), status], None, 0, 0)
        f = r.one("SELECT id, title, severity, status, confidence, analyst_note FROM findings WHERE id=?", finding_id)
        return _fit(dict(f))

    @mcp.tool()
    def diff(run_a: Optional[str] = None, run_b: Optional[str] = None) -> str:
        """Asset/finding mới, mất, đổi phiên bản giữa hai run (mặc định hai run gần nhất)."""
        from .stages.diff import compute_diff
        r = repo()
        if not (run_a and run_b):
            runs = [x["id"] for x in r.q("SELECT id FROM runs WHERE status IN ('done','partial') ORDER BY id DESC LIMIT 2")]
            if len(runs) < 2:
                return _fit({"error": "cần ít nhất hai run đã xong"})
            run_b, run_a = runs
        d = compute_diff(r, run_a, run_b)
        summary = {k: len(v) for k, v in d.items() if isinstance(v, list)}
        flat = [{"kind": k, **x} for k, v in d.items() if isinstance(v, list) for x in v]
        return _fit({"run_a": run_a, "run_b": run_b, "counts": summary, "items": flat}, "items")

    @mcp.tool()
    def report_build(run_id: Optional[str] = None, format: Literal["md", "html", "json"] = "html",
                     executive_summary: Optional[str] = None) -> str:
        """Xuất báo cáo. executive_summary (Markdown, tùy chọn) thay cho đoạn tóm tắt cố định."""
        from .report.builder import build
        run_id = run_id or latest_run()
        if executive_summary:
            d = W().reports / run_id
            d.mkdir(parents=True, exist_ok=True)
            (d / "executive_summary.md").write_text(executive_summary[:20000], encoding="utf-8")
        return _fit({"path": str(build(W(), run_id, format))})

    return _mcp


def serve(ws: Workspace | None) -> None:
    build_server(ws).run()
