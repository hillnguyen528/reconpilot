"""E2E: MCP client thật nói chuyện với `reconpilot mcp` qua stdio, đi đúng quy trình 4 agent trên lab local.

Không cần LLM: test đóng vai planner -> analyst -> validator -> reporter bằng cách gọi đúng các MCP tool
mà từng agent được phép dùng (.opencode/agent/*.md), rồi kiểm tra các tiêu chí nghiệm thu của spec:
  - 0 request tới host ngoài scope (server bẫy)
  - mọi finding có evidence, finding thật được confirmed
  - mọi response MCP ≤ 4 KB
  - giới hạn cứng của targeted_scan (ngoài scope, tag cấm, tối đa 3 lần/run)
  - audit_log ghi đúng actor của từng agent
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from reconpilot.mcp_server import MAX_BYTES

pytestmark = pytest.mark.e2e

EXPECTED_TOOLS = {
    "engagement_init", "scope_show", "run_start", "run_status", "assets_query", "asset_detail", "findings_query", "evidence_get",
    "targeted_scan", "job_status", "validate_finding", "finding_update", "diff", "report_build",
}
RUN_TIMEOUT = 900


class Client:
    """Bọc ClientSession: kiểm tra mọi response ≤ 4 KB và là JSON hợp lệ."""

    def __init__(self, session: ClientSession):
        self.s = session
        self.calls: list[str] = []

    async def __call__(self, tool: str, **args) -> dict:
        res = await self.s.call_tool(tool, args)
        assert not getattr(res, "isError", False), f"{tool} lỗi: {res.content}"
        text = res.content[0].text
        assert len(text.encode()) <= MAX_BYTES, f"{tool}: response {len(text.encode())} byte > 4 KB"
        self.calls.append(tool)
        return json.loads(text)

    async def wait_run(self, run_id: str) -> dict:
        deadline = time.monotonic() + RUN_TIMEOUT
        while time.monotonic() < deadline:
            st = await self("run_status", run_id=run_id)
            if st.get("status") in ("done", "partial", "stopped") and not st.get("running"):
                return st
            await asyncio.sleep(2)
        pytest.fail(f"run {run_id} chưa xong sau {RUN_TIMEOUT}s")

    async def wait_job(self, job_id: str) -> dict:
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            j = await self("job_status", job_id=job_id)
            if j.get("status") in ("done", "failed"):
                return j
            await asyncio.sleep(2)
        pytest.fail(f"job {job_id} chưa xong")


def _db(ws) -> sqlite3.Connection:
    con = sqlite3.connect(ws.db_path, timeout=30)
    con.row_factory = sqlite3.Row
    return con


async def _scenario(lab: dict) -> None:
    ws = lab["ws"]
    params = StdioServerParameters(command=sys.executable, env=lab["env"],
                                   args=["-m", "reconpilot.cli", "mcp", "--workspace", str(ws.path)])
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        call = Client(session)

        # ---------- server công bố đúng bộ tool ----------
        names = {t.name for t in (await session.list_tools()).tools}
        assert names == EXPECTED_TOOLS

        # ---------- planner: scope -> run_start -> run_status ----------
        scope = await call("scope_show")
        assert scope["active_allowed"] is True and scope["include"]["cidrs"] == ["127.0.0.1/32"]
        run = await call("run_start", profile="standard")
        st = await call.wait_run(run["run_id"])
        assert st["status"] == "done", st
        stages = {s["stage"]: s["status"] for s in st["stages"]}
        for must in ("scope_filter", "ports", "http", "vulns", "tls_headers", "validate"):
            assert stages[must] == "done", stages
        assert stages["dns"] == "skipped"            # scope chỉ có CIDR, không có domain

        # ---------- analyst: xem bề mặt tấn công, targeted scan ----------
        urls = (await call("assets_query", type="url"))["assets"]
        assert [u["value"] for u in urls] == [lab["url"]]
        svc = (await call("assets_query", type="service"))["assets"]
        assert len(svc) == 1
        detail = await call("asset_detail", asset_id=urls[0]["id"])
        assert detail["web"]["status"] == 200 and detail["findings"]

        job = await call("targeted_scan", asset_ids=[svc[0]["id"]], action="nmap_sv")
        j = await call.wait_job(job["job_id"])
        assert j["status"] == "done", j
        assert (await call("asset_detail", asset_id=svc[0]["id"]))["service"]["name"]   # nmap -sV đã điền

        # giới hạn cứng
        con = _db(ws)
        outside = con.execute("INSERT INTO assets(type,value,in_scope) VALUES ('ip','198.51.100.7',0)").lastrowid
        con.commit()
        assert "error" in await call("targeted_scan", asset_ids=[outside], action="nmap_sv")
        assert "error" in await call("targeted_scan", asset_ids=[urls[0]["id"]], action="nuclei_tags", tags=["dos"])
        assert "error" in await call("targeted_scan", asset_ids=[urls[0]["id"]], action="nuclei_tags", tags=["a b"])
        assert "error" in await call("targeted_scan", asset_ids=list(range(1, 30)), action="nmap_sv")
        for i in range(2):  # đã có 1 job thật -> thêm 2 để chạm trần 3
            con.execute("INSERT INTO jobs(id,run_id,action,asset_ids,status) VALUES (?,?,?,?,?)",
                        (f"jfake{i}", run["run_id"], "nmap_sv", "[]", "done"))
        con.commit()
        r = await call("targeted_scan", asset_ids=[svc[0]["id"]], action="nmap_sv")
        assert "đã đủ 3" in r.get("error", ""), r

        # ---------- validator ----------
        fs = (await call("findings_query", severity_min="low"))["findings"]
        by_tid = {f["template_id"]: f for f in fs}
        assert {"git-config", "hdr-missing-csp", "hdr-cookie-no-httponly"} <= set(by_tid), by_tid.keys()
        git = by_tid["git-config"]
        assert git["severity"] == "medium" and git["status"] == "confirmed" and git["confidence"] >= 70
        assert all(f["evidence_id"] for f in fs)                         # không có evidence thì không có finding

        ev = await call("evidence_get", evidence_id=git["evidence_id"], max_lines=80)
        assert any(".git/config" in line for line in ev["lines"]) and len(ev["sha256"]) == 64
        v = await call("validate_finding", finding_id=git["id"])
        assert v["confidence"] >= 70 and any("tái hiện" in s for s in v["signals"])

        fp = by_tid["hdr-cookie-no-httponly"]
        upd = await call("finding_update", finding_id=fp["id"], status="false_positive", note="cookie lab, không nhạy cảm")
        assert upd["status"] == "false_positive"
        con.execute("UPDATE findings SET confidence=30 WHERE id=?", (by_tid["hdr-missing-csp"]["id"],))
        con.commit()
        r = await call("finding_update", finding_id=by_tid["hdr-missing-csp"]["id"], status="confirmed", note="x")
        assert "error" in r                                              # < 70 không được confirmed

        # ---------- reporter ----------
        rep = await call("report_build", run_id=run["run_id"], format="html",
                         executive_summary="## Tóm tắt e2e\nLộ `.git/config` trên lab.")
        html = Path(rep["path"]).read_text()
        assert "Tóm tắt e2e" in html and "Git Config" in html and "<script" not in html.lower()
        data = json.loads(Path((await call("report_build", run_id=run["run_id"], format="json"))["path"]).read_text())
        assert all(f["evidence"]["sha256"] for f in data["findings"])
        assert not any(f["id"] == fp["id"] for f in data["findings"])    # false_positive bị loại khỏi báo cáo

        # ---------- planner: run lần 2 + diff ----------
        run2 = await call("run_start", profile="standard", stages=["ports", "http", "diff"])
        assert (await call.wait_run(run2["run_id"]))["status"] == "done"
        d = await call("diff")
        assert d["run_a"] == run["run_id"] and d["run_b"] == run2["run_id"]
        assert d["counts"]["assets_gone"] == 0

        # ---------- nghiệm thu ----------
        assert lab["trap"].hits == [], f"host ngoài scope nhận request: {lab['trap'].hits}"
        assert "/.git/config" in lab["app"].hits
        actors = {r["actor"] for r in con.execute("SELECT DISTINCT actor FROM audit_log")}
        assert {"mcp:planner", "mcp:analyst", "mcp:validator"} <= actors, actors
        hosts = {json.loads(r["argv"])[0] for r in con.execute("SELECT argv FROM audit_log WHERE tool='http_get'")}
        assert all(h.startswith(lab["url"]) for h in hosts), hosts
        con.close()


def test_agent_workflow_over_mcp(lab_workspace):
    asyncio.run(_scenario(lab_workspace))
