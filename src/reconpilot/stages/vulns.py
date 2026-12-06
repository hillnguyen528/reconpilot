"""Stage 7–8: vulns (nuclei theo tech tag) và tls_headers (tlsx + check header nội bộ)."""
from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .. import parsers, scoring
from ..pipeline import RunContext, Stage, StageSkipped
from ..runner import ToolMissing, sha256_file
from ..scope import ScopeError, host_of

DYNAMIC_PARAMS = {"_", "t", "ts", "timestamp", "cb", "cachebuster", "nonce", "rand", "r"}


def normalize_url(u: str) -> str:
    """Bỏ query động, sắp xếp tham số, bỏ port mặc định, lowercase host."""
    if "://" not in u:
        return u.strip().lower()
    s = urlsplit(u)
    host = (s.hostname or "").lower()
    port = s.port
    if port and not ((s.scheme == "http" and port == 80) or (s.scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    q = sorted((k, v) for k, v in parse_qsl(s.query, keep_blank_values=True) if k.lower() not in DYNAMIC_PARAMS)
    return urlunsplit((s.scheme.lower(), host, s.path or "/", urlencode(q), ""))


def fingerprint(template_id: str, target: str, matcher: str | None) -> str:
    return hashlib.sha1(f"{template_id}|{normalize_url(target)}|{matcher or ''}".encode()).hexdigest()


def excerpt(text: str | None, max_lines: int = 30) -> str:
    if not text:
        return ""
    lines = [l if len(l) <= 300 else l[:300] + " …" for l in text.splitlines()]
    return "\n".join(lines[:max_lines]) + (f"\n... ({len(lines) - max_lines} dòng bị cắt)" if len(lines) > max_lines else "")


def asset_for_target(ctx: RunContext, target: str) -> int | None:
    """Tìm asset url (base URL) chứa target; không có thì theo host."""
    r = ctx.repo
    best = None
    for row in r.q("SELECT id, value FROM assets WHERE type='url'"):
        if target.startswith(row["value"]) and (best is None or len(row["value"]) > len(best[1])):
            best = (row["id"], row["value"])
    if best:
        return best[0]
    try:
        h = host_of(target)
    except ValueError:
        return None
    row = r.one("SELECT id FROM assets WHERE value=? AND type IN ('subdomain','domain','ip')", h)
    return row["id"] if row else None


def tags_for(ctx: RunContext, techs: list[str]) -> list[str]:
    mapping = {k.lower(): v for k, v in (ctx.tech_tags.get("tech") or {}).items()}
    tags = list(ctx.tech_tags.get("common") or [])
    for t in techs:
        tl = t.lower()
        for k, v in mapping.items():
            if k == tl or k in tl:
                tags += v if isinstance(v, list) else [v]
    excl = set(ctx.scope.cfg.limits.nuclei_exclude_tags)
    out = []
    for t in tags:
        if t not in out and t not in excl:
            out.append(t)
    return out


NUCLEI_BASE = ["-jsonl", "-silent", "-nc", "-duc", "-ni", "-timeout", "10", "-retries", "1", "-mhe", "30"]


def save_nuclei_event(ctx: RunContext, stage: str, path, sha: str, line_no: int, ev: dict) -> int | None:
    info = ev.get("info") or {}
    target = ev.get("matched-at") or ev.get("url") or ev.get("host") or ""
    if not ctx.scope.check(target, active=False).allowed:
        return None
    cls = info.get("classification") or {}
    cves = cls.get("cve-id") or []
    cves = [cves] if isinstance(cves, str) else cves
    raw = "\n".join(x for x in [ev.get("request"), ev.get("response")] if x)
    ex = excerpt(raw) or json.dumps({k: ev.get(k) for k in ("matched-at", "matcher-name", "extracted-results")})
    eid = ctx.repo.evidence(ctx.run_id, stage, "nuclei", str(path), sha, line_no, ex)
    base = scoring.nuclei_base(ev)
    tid = ev["template-id"]
    refs = info.get("reference") or []
    return ctx.repo.upsert_finding(
        ctx.run_id, fingerprint=fingerprint(tid, target, ev.get("matcher-name")),
        asset_id=asset_for_target(ctx, target), source="nuclei", template_id=tid,
        title=info.get("name") or tid, severity=(info.get("severity") or "unknown").lower(),
        cve=",".join(c.upper() for c in cves if c) or None, cvss=cls.get("cvss-score"),
        confidence=base, evidence_id=eid, matched_at=target,
        extra={"base": base, "host": ev.get("host"), "target": ev.get("url") or ev.get("host"),
               "matcher": ev.get("matcher-name"),
               "extracted": ev.get("extracted-results"), "description": info.get("description"),
               "remediation": info.get("remediation"), "references": refs if isinstance(refs, list) else [refs],
               "tags": info.get("tags"), "repro": f"nuclei -id {tid} -u {target}"})


class Vulns(Stage):
    name = "vulns"
    active = True
    timeout_s = 3600

    async def run(self, ctx: RunContext) -> dict:
        eps = ctx.web_endpoints()
        if not eps:
            raise StageSkipped("không có web endpoint")
        sev = ctx.nuclei_severity
        if not sev:
            raise StageSkipped("không có severity nào được phép")
        techs = sorted({t["name"] for t in ctx.repo.q(
            f"SELECT DISTINCT name FROM technologies WHERE asset_id IN ({','.join(str(e['id']) for e in eps)})")})
        tags = tags_for(ctx, techs)
        targets = ctx.scope.filter_targets([e["url"] for e in eps])
        rl = ctx.rps * max(1, min(len(targets), ctx.concurrency))
        res = await ctx.runner.exec(
            stage=self.name, tool="nuclei", active=True, targets=targets,
            args=[*NUCLEI_BASE, "-tags", ",".join(tags), "-severity", ",".join(sev),
                  "-etags", ",".join(ctx.scope.cfg.limits.nuclei_exclude_tags),
                  "-rl", str(rl), "-c", str(min(ctx.concurrency, 25)), "-bs", str(ctx.concurrency)],
            timeout_s=ctx.timeout(self.name, self.timeout_s))
        n = 0
        for line_no, ev in parsers.nuclei(res.lines):
            if save_nuclei_event(ctx, self.name, res.path, res.sha256, line_no, ev):
                n += 1
        return {"targets": len(targets), "tags": len(tags), "severity": ",".join(sev), "findings": n}


# ---------------- tls_headers ----------------

HEADER_CHECKS = {
    "missing-hsts": ("Thiếu header Strict-Transport-Security (HSTS)", "low",
                     "Thêm `Strict-Transport-Security: max-age=31536000; includeSubDomains` cho mọi response HTTPS."),
    "missing-csp": ("Thiếu header Content-Security-Policy", "low",
                    "Khai báo Content-Security-Policy tối thiểu `default-src 'self'` và siết dần theo ứng dụng."),
    "cookie-no-secure": ("Cookie thiếu cờ Secure trên HTTPS", "low",
                         "Đặt cờ `Secure` cho mọi cookie phát qua HTTPS."),
    "cookie-no-httponly": ("Cookie thiếu cờ HttpOnly", "low",
                           "Đặt cờ `HttpOnly` cho cookie phiên để JavaScript không đọc được."),
}

TLS_CHECKS = {
    "expired": ("Chứng chỉ TLS đã hết hạn", "medium", "Gia hạn chứng chỉ và bật tự động gia hạn."),
    "self_signed": ("Chứng chỉ TLS tự ký", "low", "Dùng chứng chỉ do CA tin cậy cấp (ví dụ Let's Encrypt)."),
    "mismatched": ("Chứng chỉ TLS không khớp hostname", "medium", "Cấp chứng chỉ có SAN chứa đúng hostname."),
}


def header_issues(resp) -> list[str]:
    issues = []
    https = resp.url.startswith("https://")
    ctype = ",".join(resp.header("content-type")).lower()
    if https and not resp.header("strict-transport-security"):
        issues.append("missing-hsts")
    if "html" in ctype and not resp.header("content-security-policy"):
        issues.append("missing-csp")
    for c in resp.header("set-cookie"):
        cl = c.lower()
        if https and "secure" not in cl:
            issues.append("cookie-no-secure")
        if "httponly" not in cl:
            issues.append("cookie-no-httponly")
    return sorted(set(issues))


class TlsHeaders(Stage):
    name = "tls_headers"
    active = True
    timeout_s = 1200

    async def run(self, ctx: RunContext) -> dict:
        eps = ctx.web_endpoints()
        if not eps:
            raise StageSkipped("không có web endpoint")
        d = ctx.runner.stage_dir(self.name)
        hfile = d / "headers.jsonl"
        n_hdr = 0
        lines = []
        results = []
        for e in eps:
            try:
                resp = await ctx.runner.http_get(e["url"], stage=self.name)
            except ScopeError:
                continue
            except OSError as err:
                ctx.log(f"    {e['url']}: {err}")
                continue
            lines.append(json.dumps({"url": e["url"], "status": resp.status, "headers": resp.headers}))
            results.append((len(lines), e, resp))
        hfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
        sha = sha256_file(hfile)
        for line_no, e, resp in results:
            for issue in header_issues(resp):
                title, sev, fix = HEADER_CHECKS[issue]
                hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers)
                eid = ctx.repo.evidence(ctx.run_id, self.name, "headers", str(hfile), sha, line_no,
                                        excerpt(f"GET {e['url']}\nHTTP {resp.status}\n{hdrs}"))
                ctx.repo.upsert_finding(
                    ctx.run_id, fingerprint=fingerprint(f"hdr-{issue}", e["url"], None), asset_id=e["id"],
                    source="headers", template_id=f"hdr-{issue}", title=title, severity=sev, cve=None, cvss=None,
                    confidence=scoring.BASE_DIRECT, evidence_id=eid, matched_at=e["url"],
                    extra={"base": scoring.BASE_DIRECT, "remediation": fix, "repro": f"curl -sI {e['url']}",
                           "references": ["https://owasp.org/www-project-secure-headers/"]})
                n_hdr += 1

        n_tls = 0
        https = [f"{host_of(e['url'])}:{urlsplit(e['url']).port or 443}" for e in eps if e["url"].startswith("https://")]
        if https:
            try:
                res = await ctx.runner.exec(stage=self.name, tool="tlsx", active=True, targets=https,
                                            args=["-json", "-silent", "-nc", "-ex", "-ss", "-mm", "-tv",
                                                  "-c", str(ctx.concurrency)],
                                            timeout_s=ctx.timeout(self.name, self.timeout_s))
                n_tls = save_tlsx(ctx, self.name, res)
            except ToolMissing:
                ctx.log("    tlsx không có, bỏ qua check chứng chỉ")
        return {"endpoints": len(eps), "header_findings": n_hdr, "tls_findings": n_tls}


def save_tlsx(ctx: RunContext, stage: str, res, only_fp: set[str] | None = None) -> int:
    n = 0
    for line_no, ev in parsers.tlsx(res.lines):
        target = f"{ev['host']}:{ev.get('port', 443)}"
        url = f"https://{ev['host']}" + (f":{ev.get('port')}" if str(ev.get("port", "443")) != "443" else "")
        for key, (title, sev, fix) in TLS_CHECKS.items():
            if not ev.get(key):
                continue
            fp = fingerprint(f"tls-{key}", url, None)
            if only_fp is not None and fp not in only_fp:
                continue
            eid = ctx.repo.evidence(ctx.run_id, stage, "tlsx", str(res.path), res.sha256, line_no,
                                    excerpt(json.dumps(ev, indent=1)))
            ctx.repo.upsert_finding(
                ctx.run_id, fingerprint=fp, asset_id=asset_for_target(ctx, url), source="tlsx",
                template_id=f"tls-{key}", title=title, severity=sev, cve=None, cvss=None,
                confidence=scoring.BASE_DIRECT, evidence_id=eid, matched_at=target,
                extra={"base": scoring.BASE_DIRECT, "remediation": fix,
                       "repro": f"tlsx -u {target} -ex -ss -mm", "tls_version": ev.get("tls_version")})
            n += 1
    return n
