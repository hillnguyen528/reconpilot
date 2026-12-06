"""Stage 1–3: subdomains, dns, scope_filter (passive)."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import secrets
import socket

from .. import parsers
from ..pipeline import RunContext, Stage
from ..runner import ToolMissing
from ..scope import norm_host


class Subdomains(Stage):
    name = "subdomains"
    active = False
    timeout_s = 900

    async def run(self, ctx: RunContext) -> dict:
        roots = ctx.scope.root_domains()
        for r in roots:
            ctx.repo.asset("domain", r, ctx.run_id)
        wild_roots = [norm_host(d[2:]) for d in ctx.scope.cfg.include.domains if d.startswith("*.")]
        if not wild_roots:
            return {"roots": len(roots), "note": "không có *.domain trong scope, bỏ qua subfinder"}
        try:
            res = await ctx.runner.exec(stage=self.name, tool="subfinder", active=False, input_flag="-dL",
                                        args=["-all", "-silent", "-oJ", "-max-time", "10"], targets=wild_roots,
                                        timeout_s=ctx.timeout(self.name, self.timeout_s))
            found = parsers.subfinder(res.lines)
        except ToolMissing:
            ctx.log("    subfinder không có, chỉ dùng root domain")
            found = []
        n = 0
        for h in found:
            if h not in roots:
                ctx.repo.asset("subdomain", h, ctx.run_id)
                n += 1
        return {"roots": len(roots), "subdomains": n}


def _py_resolve(host: str) -> dict:
    """Fallback khi không có dnsx: getaddrinfo + canonical name để đoán CNAME."""
    a, aaaa, cname = set(), set(), []
    try:
        canon, aliases, _ = socket.gethostbyname_ex(host)
        if canon.lower().rstrip(".") != host:
            cname = [canon.lower().rstrip(".")]
        for fam, *_, addr in socket.getaddrinfo(host, None):
            (a if fam == socket.AF_INET else aaaa).add(addr[0])
    except (socket.gaierror, socket.herror, UnicodeError):
        pass
    return {"host": host, "a": sorted(a), "aaaa": sorted(aaaa), "cname": cname}


class Dns(Stage):
    name = "dns"
    active = False
    timeout_s = 900

    async def run(self, ctx: RunContext) -> dict:
        repo = ctx.repo
        # DNS là passive: resolve mọi host khớp include.domains (đánh giá lại scope ở stage sau)
        sc = ctx.scope
        hosts = [r["value"] for r in repo.q("SELECT value FROM assets WHERE type IN ('domain','subdomain')")
                 if sc.domain_included(r["value"]) and not sc.domain_excluded(r["value"])]
        if not hosts:
            from ..scope import ScopeError
            raise ScopeError("empty target list")
        try:
            res = await ctx.runner.exec(stage=self.name, tool="dnsx", active=False, targets=hosts, prefiltered=True,
                                        args=["-a", "-aaaa", "-cname", "-resp", "-json", "-silent",
                                              "-rl", str(max(ctx.rps * 10, 50))],
                                        timeout_s=ctx.timeout(self.name, self.timeout_s))
            records = parsers.dnsx(res.lines)
            source = "dnsx"
        except ToolMissing:
            records = await asyncio.gather(*(asyncio.to_thread(_py_resolve, h) for h in hosts))
            d = ctx.runner.stage_dir(self.name) / "pyresolve.jsonl"
            d.write_text("\n".join(json.dumps(r) for r in records) + "\n")
            source = "python"

        # phát hiện wildcard DNS cho từng root có *.
        wild: dict[str, set[str]] = {}
        for p in ctx.scope.cfg.include.domains:
            if p.startswith("*."):
                root = norm_host(p[2:])
                probe = await asyncio.to_thread(_py_resolve, f"rp-{secrets.token_hex(6)}.{root}")
                if probe["a"] or probe["aaaa"]:
                    wild[root] = set(probe["a"]) | set(probe["aaaa"])
                    ctx.log(f"    wildcard DNS: *.{root} -> {sorted(wild[root])}")

        n_ip = n_wild = 0
        for rec in records:
            row = repo.one("SELECT id, type FROM assets WHERE value=? AND type IN ('domain','subdomain')", rec["host"])
            if not row:
                continue
            hid = row["id"]
            repo.asset(row["type"], rec["host"], ctx.run_id)
            ips = rec["a"] + rec["aaaa"]
            for ip in ips:
                iid = repo.asset("ip", str(ipaddress.ip_address(ip)), ctx.run_id)
                repo.relate(hid, iid, "resolves_to", ctx.run_id)
                n_ip += 1
            for rtype, vals in (("A", rec["a"]), ("AAAA", rec["aaaa"]), ("CNAME", rec["cname"])):
                for v in vals:
                    repo.x("INSERT OR REPLACE INTO dns_records VALUES (?,?,?,?)", hid, rtype, v, ctx.run_id)
            for c in rec["cname"]:
                cid = repo.asset("subdomain", c, ctx.run_id)
                repo.relate(hid, cid, "cname", ctx.run_id)
            is_wild = any(rec["host"].endswith("." + root) and ips and set(ips) <= wips for root, wips in wild.items())
            repo.x("UPDATE assets SET wildcard=? WHERE id=?", int(is_wild), hid)
            n_wild += int(is_wild)
        return {"source": source, "resolved": len(records), "ips": n_ip, "wildcard_hosts": n_wild}


class ScopeFilter(Stage):
    name = "scope_filter"
    active = False
    timeout_s = 300

    async def run(self, ctx: RunContext) -> dict:
        repo, scope, run = ctx.repo, ctx.scope, ctx.run_id

        # CIDR trong scope (nhỏ) -> asset ip để stage ports quét được cả IP không có tên miền
        for c in scope.inc_nets:
            if c.num_addresses <= 1024:
                for ip in (c.hosts() if c.num_addresses > 2 else c):
                    repo.asset("ip", str(ip), run)

        allowed_hosts = third = denied = 0
        good_ips: set[int] = set()
        for h in repo.q("SELECT id, value FROM assets WHERE type IN ('domain','subdomain')"):
            ips = [r["value"] for r in repo.q(
                "SELECT a.value FROM relations r JOIN assets a ON a.id=r.dst WHERE r.src=? AND r.kind='resolves_to'", h["id"])]
            cn = [r["value"] for r in repo.q(
                "SELECT a.value FROM relations r JOIN assets a ON a.id=r.dst WHERE r.src=? AND r.kind='cname'", h["id"])]
            d = scope.check_host(h["value"], ips, cn)
            repo.x("UPDATE assets SET in_scope=?, third_party=? WHERE id=?", int(d.allowed), int(d.third_party), h["id"])
            repo.x("INSERT OR REPLACE INTO scope_decisions VALUES (?,?,?,?,?)", run, h["id"], int(d.allowed),
                   int(d.third_party), d.reason)
            if d.allowed and not d.third_party:
                allowed_hosts += 1
                for r in repo.q("SELECT dst FROM relations WHERE src=? AND kind='resolves_to'", h["id"]):
                    good_ips.add(r["dst"])
            elif d.allowed:
                third += 1
            else:
                denied += 1

        ip_ok = 0
        for ip in repo.q("SELECT id, value FROM assets WHERE type='ip'"):
            d = scope.check_ip(ip["value"])
            ok = d.allowed or (ip["id"] in good_ips and not scope.ip_excluded(ip["value"]))
            reason = d.reason if d.allowed or ip["id"] not in good_ips else "resolve từ host in-scope"
            if scope.ip_excluded(ip["value"]):
                ok, reason = False, "exclude.cidrs"
            repo.x("UPDATE assets SET in_scope=?, third_party=0 WHERE id=?", int(ok), ip["id"])
            repo.x("INSERT OR REPLACE INTO scope_decisions VALUES (?,?,?,?,?)", run, ip["id"], int(ok), 0, reason)
            ip_ok += int(ok)
        return {"hosts_in_scope": allowed_hosts, "third_party": third, "hosts_denied": denied, "ips_in_scope": ip_ok}
