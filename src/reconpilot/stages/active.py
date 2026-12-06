"""Stage 4–6: ports, http, crawl."""
from __future__ import annotations

import secrets
from collections import defaultdict

from .. import parsers
from ..pipeline import RunContext, Stage, StageSkipped
from ..runner import ToolMissing
from ..scope import ScopeError, host_of

TOP = {"top-100": ["-tp", "100"], "top-1000": ["-tp", "1000"], "full": ["-p", "-"]}
NMAP_TOP = {"top-100": ["--top-ports", "100"], "top-1000": ["--top-ports", "1000"], "full": ["-p-"]}


class Ports(Stage):
    name = "ports"
    active = True
    timeout_s = 3600

    async def run(self, ctx: RunContext) -> dict:
        if ctx.ports == "none":
            raise StageSkipped("ports=none")
        ips = ctx.in_scope_ips()
        t = ctx.timeout(self.name, self.timeout_s)
        try:
            res = await ctx.runner.exec(stage=self.name, tool="naabu", active=True, targets=ips,
                                        args=["-json", "-silent", "-nc", *TOP.get(ctx.ports, ["-p", ctx.ports]),
                                              "-rate", str(ctx.profile.naabu_rate), "-c", str(ctx.concurrency)],
                                        timeout_s=t)
            found = parsers.naabu(res.lines)
            src = "naabu"
        except ToolMissing:
            ctx.log("    naabu không có -> nmap -sT")
            res = await ctx.runner.exec(stage=self.name, tool="nmap", active=True, targets=ips, input_flag="-iL",
                                        args=["-sT", "-Pn", "-T3", "--open", *NMAP_TOP.get(ctx.ports, ["-p", ctx.ports]), "-oX", "-"],
                                        out_name="nmap_ports.xml", timeout_s=t)
            found = parsers.nmap_xml(res.path.read_text())
            src = "nmap"

        n = 0
        by_ip: dict[str, set[int]] = defaultdict(set)
        for f in found:
            if not ctx.scope.check(f["ip"]).allowed:
                continue
            self._save(ctx, f)
            by_ip[f["ip"]].add(f["port"])
            n += 1

        sv = 0
        if ctx.profile.nmap_sv and by_ip:
            ports = sorted({p for s in by_ip.values() for p in s})
            res = await ctx.runner.exec(stage=self.name, tool="nmap", active=True, targets=list(by_ip),
                                        input_flag="-iL", out_name="nmap_sv.xml", timeout_s=t,
                                        args=["-sV", "-Pn", "-T3", "--open", "-p", ",".join(map(str, ports)), "-oX", "-"])
            for f in parsers.nmap_xml(res.path.read_text()):
                if f["port"] in by_ip.get(f["ip"], set()):
                    self._save(ctx, f)
                    sv += 1
        return {"source": src, "open_ports": n, "nmap_sv": sv}

    @staticmethod
    def _save(ctx: RunContext, f: dict) -> None:
        r = ctx.repo
        value = f"{f['ip']}:{f['port']}/{f['proto']}"
        sid = r.asset("service", value, ctx.run_id, in_scope=1)
        iid = r.asset("ip", f["ip"], ctx.run_id)
        r.relate(iid, sid, "has_service", ctx.run_id)
        old = r.one("SELECT * FROM services WHERE asset_id=?", sid)
        name = f.get("name") or (old["name"] if old else None)
        product = f.get("product") or (old["product"] if old else None)
        version = f.get("version") or (old["version"] if old else None)
        r.x("INSERT OR REPLACE INTO services VALUES (?,?,?,?,?,?,?)", sid, f["ip"], f["port"], f["proto"],
            name, product, version)
        if f.get("product"):
            r.set_tech(ctx.run_id, sid, f["product"], f.get("version"), "nmap", 70)
        r.seen(ctx.run_id, "service", str(sid), f"{product or ''} {version or ''}".strip())


HTTPX_ARGS = ["-json", "-silent", "-nc", "-sc", "-title", "-server", "-td", "-cdn", "-favicon",
              "-hash", "sha256", "-tls-grab", "-timeout", "10", "-retries", "1"]


class Http(Stage):
    name = "http"
    active = True
    timeout_s = 1800

    async def run(self, ctx: RunContext) -> dict:
        r = ctx.repo
        last_ports = ctx.last_run_of("ports")
        services = r.q("SELECT s.* FROM services s JOIN assets a ON a.id=s.asset_id WHERE a.last_seen_run=?", last_ports)
        hosts_by_ip: dict[str, list[str]] = defaultdict(list)
        for row in r.q("SELECT h.value AS host, i.value AS ip FROM relations rel JOIN assets h ON h.id=rel.src "
                       "JOIN assets i ON i.id=rel.dst WHERE rel.kind='resolves_to' AND h.in_scope=1 "
                       "AND h.third_party=0 AND h.wildcard=0"):
            hosts_by_ip[row["ip"]].append(row["host"])

        targets: list[str] = []
        for s in services:
            if s["proto"] != "tcp":
                continue
            names = hosts_by_ip.get(s["ip"]) or [s["ip"]]   # ưu tiên hostname (vhost), không có thì IP
            targets += [f"{n}:{s['port']}" for n in names]
        if not services:
            targets = ctx.in_scope_hosts() or ctx.in_scope_ips()   # chưa quét port: probe 80/443 mặc định
        targets = ctx.scope.filter_targets(targets)

        res = await ctx.runner.exec(stage=self.name, tool="httpx", active=True, targets=targets,
                                    args=[*HTTPX_ARGS, "-rl", str(ctx.rps), "-t", str(ctx.concurrency)],
                                    timeout_s=ctx.timeout(self.name, self.timeout_s))
        eps = parsers.httpx(res.lines)
        n_tech = 0
        for e in eps:
            if not ctx.scope.check(e["url"]).allowed:
                continue
            uid = r.asset("url", e["url"], ctx.run_id, in_scope=1)
            r.x("UPDATE assets SET in_scope=1 WHERE id=?", uid)
            old = r.one("SELECT soft404_hash FROM web_endpoints WHERE asset_id=?", uid)
            r.x("INSERT OR REPLACE INTO web_endpoints VALUES (?,?,?,?,?,?,?,?,?)", uid, e["status"], e["title"],
                e["server"], e["cdn"], e["tls_issuer"], e["content_hash"], old["soft404_hash"] if old else None,
                str(e["favicon"]) if e["favicon"] else None)
            ip = e["ip"] or (e["ips"][0] if e["ips"] else None)
            port = e["port"] or (443 if e["scheme"] == "https" else 80)
            if ip:
                svc = r.one("SELECT id FROM assets WHERE type='service' AND value=?", f"{ip}:{port}/tcp")
                if svc:
                    r.relate(svc["id"], uid, "serves", ctx.run_id)
            for name, ver in e["tech"]:
                r.set_tech(ctx.run_id, uid, name, ver, "httpx", 80)
                n_tech += 1
            r.x("INSERT INTO evidence(run_id,stage,tool,path,sha256,line_no,excerpt) VALUES (?,?,?,?,?,?,?)",
                ctx.run_id, self.name, "httpx", str(res.path), res.sha256, e["line"], e["url"])

        # baseline soft-404: một đường dẫn ngẫu nhiên mỗi endpoint
        urls = [e["url"] for e in eps if ctx.scope.check(e["url"]).allowed]
        n404 = 0
        if urls:
            token = f"rp-{secrets.token_hex(6)}-404check"
            res2 = await ctx.runner.exec(stage=self.name, tool="httpx", active=True, out_name="httpx_soft404.jsonl",
                                         targets=[f"{u}/{token}" for u in urls],
                                         args=["-json", "-silent", "-nc", "-sc", "-hash", "sha256", "-timeout", "10",
                                               "-rl", str(ctx.rps), "-t", str(ctx.concurrency)],
                                         timeout_s=ctx.timeout(self.name, self.timeout_s))
            for e in parsers.httpx(res2.lines):
                base = e["url"].split(f"/{token}")[0]
                row = r.one("SELECT id FROM assets WHERE type='url' AND value=?", base)
                if row and e["content_hash"]:
                    r.x("UPDATE web_endpoints SET soft404_hash=? WHERE asset_id=?", e["content_hash"], row["id"])
                    n404 += 1
        return {"probed": len(targets), "web_endpoints": len(urls), "tech": n_tech, "soft404_baselines": n404}


class Crawl(Stage):
    """gau là passive (nguồn công khai), katana là active và tự bị chặn khi không được active."""
    name = "crawl"
    active = False
    timeout_s = 1800

    async def run(self, ctx: RunContext) -> dict:
        r = ctx.repo
        stats = {}
        urls: list[tuple[str, str]] = []

        roots = ctx.scope.root_domains()
        subs = any(d.startswith("*.") for d in ctx.scope.cfg.include.domains)
        if roots:
            try:
                res = await ctx.runner.exec(stage=self.name, tool="gau", active=False, input_flag="stdin",
                                            targets=roots, timeout_s=600,
                                            args=["--json", "--threads", "2", "--providers", "wayback,commoncrawl,otx",
                                                  *(["--subs"] if subs else [])])
                got = parsers.gau(res.lines)
                urls += [(u, "gau") for u in got]
                stats["gau"] = len(got)
            except ToolMissing:
                stats["gau"] = "missing"

        if ctx.scope.active_allowed().allowed and "http" in ctx.profile.stages:  # profile passive không chạy katana
            eps = [e["url"] for e in ctx.web_endpoints()]
            if eps:
                try:
                    res = await ctx.runner.exec(
                        stage=self.name, tool="katana", active=True, targets=eps, input_flag="-list",
                        timeout_s=ctx.timeout(self.name, self.timeout_s),
                        args=["-jsonl", "-silent", "-nc", "-d", str(ctx.profile.katana_depth), "-jc", "-fs", "fqdn",
                              "-rl", str(ctx.rps), "-c", str(min(ctx.concurrency, 10)), "-ct", "10m"])
                    got = parsers.katana(res.lines)
                    urls += [(u, "katana") for u in got]
                    stats["katana"] = len(got)
                except (ToolMissing, ScopeError) as e:
                    stats["katana"] = f"skip({e})"
        else:
            stats["katana"] = "skip(passive)"

        kept = 0
        base_by_host = {host_of(e["url"]): e["id"] for e in ctx.web_endpoints()}
        for u, src in urls[:20000]:
            try:
                if not ctx.scope.check(u, active=False).allowed:
                    continue
                h = host_of(u)
            except ValueError:
                continue
            r.x("INSERT INTO urls(url,source,web_asset_id,first_seen_run,last_seen_run) VALUES (?,?,?,?,?) "
                "ON CONFLICT(url) DO UPDATE SET last_seen_run=excluded.last_seen_run",
                u, src, base_by_host.get(h), ctx.run_id, ctx.run_id)
            kept += 1
        stats["urls_in_scope"] = kept
        return stats
