"""Targeted scan do agent yêu cầu qua MCP: nmap_sv | nuclei_tags | screenshot. Chạy nền như một job."""
from __future__ import annotations

import asyncio
import json
import re

from . import parsers
from .db.repo import now
from .pipeline import make_context
from .stages.active import Ports
from .stages.vulns import NUCLEI_BASE, save_nuclei_event
from .workspace import Workspace

ACTIONS = ("nmap_sv", "nuclei_tags", "screenshot")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
MAX_ASSETS = 20
MAX_JOBS_PER_RUN = 3


def _targets(ctx, asset_ids: list[int]) -> tuple[list[str], dict[str, set[int]]]:
    """Trả về (danh sách base URL, {ip: {port}}) từ các asset được chọn."""
    r = ctx.repo
    urls: list[str] = []
    ports: dict[str, set[int]] = {}
    for aid in asset_ids:
        a = r.one("SELECT * FROM assets WHERE id=?", aid)
        if not a or not a["in_scope"]:
            continue
        if a["type"] == "url":
            urls.append(a["value"])
            for s in r.q("SELECT s.ip, s.port FROM relations rel JOIN services s ON s.asset_id=rel.src "
                         "WHERE rel.dst=? AND rel.kind='serves'", aid):
                ports.setdefault(s["ip"], set()).add(s["port"])
        elif a["type"] == "service":
            s = r.one("SELECT ip, port FROM services WHERE asset_id=?", aid)
            ports.setdefault(s["ip"], set()).add(s["port"])
            urls += [u["value"] for u in r.q("SELECT a.value FROM relations rel JOIN assets a ON a.id=rel.dst "
                                             "WHERE rel.src=? AND rel.kind='serves'", aid)]
        elif a["type"] == "ip":
            for s in r.q("SELECT port FROM services WHERE ip=?", a["value"]):
                ports.setdefault(a["value"], set()).add(s["port"])
        elif a["type"] in ("domain", "subdomain"):
            urls += [u["value"] for u in r.q("SELECT value FROM assets WHERE type='url' AND in_scope=1 AND "
                                             "(value LIKE ? OR value LIKE ?)", f"http://{a['value']}%",
                                             f"https://{a['value']}%")]
    return sorted(set(urls)), ports


async def _run(ws: Workspace, job: dict) -> dict:
    ctx = make_context(ws, job["run_id"], actor="mcp:analyst")
    asset_ids = json.loads(job["asset_ids"])
    urls, ports = _targets(ctx, asset_ids)
    action = job["action"]
    if action == "nmap_sv":
        ips = ctx.scope.filter_targets(list(ports))
        allp = sorted({p for s in ports.values() for p in s})
        res = await ctx.runner.exec(stage="targeted", tool="nmap", active=True, targets=ips, input_flag="-iL",
                                    out_name=f"nmap_sv_{job['id']}.xml", timeout_s=3600,
                                    args=["-sV", "-Pn", "-T3", "--open", "-p", ",".join(map(str, allp)), "-oX", "-"])
        found = [f for f in parsers.nmap_xml(res.path.read_text()) if f["port"] in ports.get(f["ip"], set())]
        for f in found:
            Ports._save(ctx, f)
        return {"services": [f"{f['ip']}:{f['port']} {f['product'] or ''} {f['version'] or ''}".strip() for f in found]}
    if action == "nuclei_tags":
        tags = [t for t in json.loads(job["tags"] or "[]")]
        res = await ctx.runner.exec(
            stage="targeted", tool="nuclei", active=True, targets=urls, out_name=f"nuclei_{job['id']}.jsonl",
            timeout_s=3600,
            args=[*NUCLEI_BASE, "-tags", ",".join(tags), "-severity", ",".join(ctx.nuclei_severity or ["medium"]),
                  "-etags", ",".join(ctx.scope.cfg.limits.nuclei_exclude_tags), "-rl", str(ctx.rps), "-c", "10"])
        ids = [fid for ln, ev in parsers.nuclei(res.lines)
               if (fid := save_nuclei_event(ctx, "targeted", res.path, res.sha256, ln, ev))]
        return {"finding_ids": ids}
    if action == "screenshot":
        out = ctx.runner.stage_dir("targeted") / f"screens_{job['id']}"
        await ctx.runner.exec(stage="targeted", tool="httpx", active=True, targets=urls,
                              out_name=f"httpx_ss_{job['id']}.jsonl", timeout_s=1200,
                              args=["-json", "-silent", "-nc", "-ss", "-srd", str(out), "-rl", str(ctx.rps)])
        return {"screenshots_dir": str(out)}
    raise ValueError(action)


def run_job(ws: Workspace, job_id: str) -> None:
    repo = ws.repo()
    job = dict(repo.one("SELECT * FROM jobs WHERE id=?", job_id))
    repo.x("UPDATE jobs SET status='running', started_at=? WHERE id=?", now(), job_id)
    try:
        result = asyncio.run(_run(ws, job))
        repo.x("UPDATE jobs SET status='done', finished_at=?, result=? WHERE id=?", now(),
               json.dumps(result, ensure_ascii=False), job_id)
    except BaseException as e:
        repo.x("UPDATE jobs SET status='failed', finished_at=?, result=? WHERE id=?", now(),
               json.dumps({"error": f"{type(e).__name__}: {e}"}), job_id)
        raise
