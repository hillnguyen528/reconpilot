"""Stage 9: validate — chạy lại, so soft-404, WAF, wildcard, tín hiệu thứ hai -> confidence + status."""
from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit

from .. import parsers, scoring
from ..pipeline import RunContext, Stage, StageSkipped
from ..runner import ToolMissing
from ..scope import ScopeError, host_of
from .vulns import NUCLEI_BASE, TLS_CHECKS, fingerprint, header_issues


async def _rerun_nuclei(ctx: RunContext, rows: list, tag: str) -> set[str]:
    ids = sorted({r["template_id"] for r in rows})
    targets = sorted({(json.loads(r["extra"] or "{}").get("target") or r["matched_at"]) for r in rows})
    targets = ctx.scope.filter_targets(targets, allow_empty=True)
    if not targets:
        return set()
    res = await ctx.runner.exec(stage="validate", tool="nuclei", active=True, targets=targets,
                                out_name=f"nuclei_rerun_{tag}.jsonl", timeout_s=1800,
                                args=[*NUCLEI_BASE, "-id", ",".join(ids), "-rl", str(ctx.rps), "-c", "5"])
    return {fingerprint(ev["template-id"], ev.get("matched-at") or ev.get("host") or "", ev.get("matcher-name"))
            for _, ev in parsers.nuclei(res.lines)}


async def _rerun_tlsx(ctx: RunContext, rows: list, tag: str) -> set[str]:
    targets = ctx.scope.filter_targets({r["matched_at"] for r in rows}, allow_empty=True)
    if not targets:
        return set()
    res = await ctx.runner.exec(stage="validate", tool="tlsx", active=True, targets=targets,
                                out_name=f"tlsx_rerun_{tag}.jsonl", timeout_s=600,
                                args=["-json", "-silent", "-nc", "-ex", "-ss", "-mm"])
    out = set()
    for _, ev in parsers.tlsx(res.lines):
        url = f"https://{ev['host']}" + (f":{ev.get('port')}" if str(ev.get("port", "443")) != "443" else "")
        out |= {fingerprint(f"tls-{k}", url, None) for k in TLS_CHECKS if ev.get(k)}
    return out


async def validate_findings(ctx: RunContext, rows: list, rerun: bool = True, tag: str = "stage") -> list[dict]:
    r = ctx.repo
    reproduced: set[str] = set()
    if rerun:
        for src, fn in (("nuclei", _rerun_nuclei), ("tlsx", _rerun_tlsx)):
            sub = [x for x in rows if x["source"] == src]
            if sub:
                try:
                    reproduced |= await fn(ctx, sub, tag)
                except (ToolMissing, ScopeError) as e:
                    ctx.log(f"    rerun {src}: {e}")

    results = []
    for f in rows:
        extra = json.loads(f["extra"] or "{}")
        score = int(extra.get("base", f["confidence"] or 30))
        signals = [f"base {score}"]
        url_asset = r.one("SELECT a.value, w.* FROM assets a LEFT JOIN web_endpoints w ON w.asset_id=a.id "
                          "WHERE a.id=?", f["asset_id"]) if f["asset_id"] else None

        # 1) tái hiện
        if f["source"] == "headers" and rerun and url_asset:
            try:
                resp = await ctx.runner.http_get(url_asset["value"], stage="validate")
                if f["template_id"].removeprefix("hdr-") in header_issues(resp):
                    reproduced.add(f["fingerprint"])
            except (OSError, ScopeError) as e:
                ctx.log(f"    re-check header {url_asset['value']}: {e}")
        if f["fingerprint"] in reproduced:
            score += scoring.REPRODUCED
            signals.append(f"tái hiện được +{scoring.REPRODUCED}")

        # 2) soft-404: response trùng trang catch-all
        if f["source"] == "nuclei" and url_asset and url_asset["soft404_hash"] and rerun:
            m = f["matched_at"] or ""
            if m.startswith("http") and urlsplit(m).path not in ("", "/"):
                try:
                    resp = await ctx.runner.http_get(m, stage="validate")
                    if hashlib.sha256(resp.body).hexdigest() == url_asset["soft404_hash"]:
                        score += scoring.SOFT404
                        signals.append(f"trùng soft404_hash {scoring.SOFT404}")
                except (OSError, ScopeError):
                    pass

        # 3) WAF/CDN trả trang chặn chung
        if url_asset and url_asset["cdn"] and (url_asset["status"] in (403, 406, 429, 503)):
            score += scoring.WAF_BLOCK
            signals.append(f"sau WAF/CDN {url_asset['cdn']} status {url_asset['status']} {scoring.WAF_BLOCK}")

        # 4) host sinh ra từ wildcard DNS
        try:
            h = host_of(f["matched_at"] or "")
            w = r.one("SELECT wildcard FROM assets WHERE value=? AND type IN ('domain','subdomain')", h)
            if w and w["wildcard"]:
                score += scoring.WILDCARD
                signals.append(f"host từ wildcard DNS {scoring.WILDCARD}")
        except ValueError:
            pass

        # 5) tín hiệu độc lập thứ hai: httpx và nmap cùng báo một công nghệ có trong tag của template
        if f["asset_id"] and f["source"] == "nuclei":
            tags = extra.get("tags") or []
            tags = [t.lower() for t in (tags.split(",") if isinstance(tags, str) else tags)]
            srcs: dict[str, set[str]] = {}
            for t in r.q("SELECT t.name, t.source FROM technologies t WHERE t.asset_id=? UNION "
                         "SELECT t.name, t.source FROM technologies t JOIN relations rel ON rel.src=t.asset_id "
                         "WHERE rel.dst=? AND rel.kind='serves'", f["asset_id"], f["asset_id"]):
                srcs.setdefault(t["name"].split()[0].lower(), set()).add(t["source"])
            if any(len(s) >= 2 and n in tags for n, s in srcs.items()):
                score += scoring.SECOND_SIGNAL
                signals.append(f"tín hiệu thứ hai +{scoring.SECOND_SIGNAL}")

        score = scoring.clamp(score)
        status = f["status"] if f["status"] == "false_positive" else scoring.status_for(score)
        extra["validation"] = signals
        r.x("UPDATE findings SET confidence=?, status=?, extra=? WHERE id=?", score, status,
            json.dumps(extra, ensure_ascii=False), f["id"])
        results.append({"finding_id": f["id"], "confidence": score, "status": status, "signals": signals})
    return results


class Validate(Stage):
    name = "validate"
    active = True
    timeout_s = 2400

    async def run(self, ctx: RunContext) -> dict:
        rows = ctx.repo.q("SELECT * FROM findings WHERE last_seen_run=? AND status!='false_positive'", ctx.run_id)
        if not rows:
            raise StageSkipped("không có finding trong run này")
        # chỉ chạy lại tool cho finding từ medium trở lên (tiết kiệm request); còn lại chấm điểm theo tín hiệu
        hi = [x for x in rows if scoring.SEV_RANK.get(x["severity"], 0) >= 2 or x["source"] == "headers"]
        lo = [x for x in rows if x not in hi]
        res = await validate_findings(ctx, hi, rerun=True) + await validate_findings(ctx, lo, rerun=False)
        c = {s: sum(1 for x in res if x["status"] == s) for s in ("confirmed", "likely", "unverified", "false_positive")}
        return {"validated": len(res), **c}
