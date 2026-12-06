"""Stage 10: diff — so sánh hai run bằng snapshot trong bảng `seen`."""
from __future__ import annotations

from ..db.repo import Repo
from ..pipeline import RunContext, Stage, StageSkipped

# loại asset -> stage sinh ra nó; chỉ coi là "biến mất" khi stage đó xong ở cả hai run
TYPE_STAGE = {"domain": "subdomains", "subdomain": "subdomains", "ip": "dns", "service": "ports", "url": "http"}
FINDING_STAGES = {"nuclei": "vulns", "headers": "tls_headers", "tlsx": "tls_headers"}


def _done(repo: Repo, run: str) -> set[str]:
    return {r["stage"] for r in repo.q("SELECT stage FROM stage_runs WHERE run_id=? AND status='done'", run)}


def _seen(repo: Repo, run: str, kind: str) -> dict[str, str]:
    return {r["key"]: r["value"] for r in repo.q("SELECT key, value FROM seen WHERE run_id=? AND kind=?", run, kind)}


def compute_diff(repo: Repo, a: str, b: str) -> dict:
    da, db = _done(repo, a), _done(repo, b)
    aa, ab = _seen(repo, a, "asset"), _seen(repo, b, "asset")
    fa, fb = _seen(repo, a, "finding"), _seen(repo, b, "finding")
    ta, tb = _seen(repo, a, "tech"), _seen(repo, b, "tech")

    def aval(aid: str) -> dict:
        r = repo.one("SELECT id, type, value FROM assets WHERE id=?", int(aid))
        return {"asset_id": r["id"], "type": r["type"], "value": r["value"]}

    new_assets = [aval(k) for k in ab.keys() - aa.keys()]
    gone_assets = [aval(k) for k, t in aa.items() if k not in ab and TYPE_STAGE.get(t) in da & db]

    versions = []
    for key in ta.keys() & tb.keys():
        if (ta[key] or "") != (tb[key] or ""):
            aid, name = key.split("|", 1)
            versions.append({**aval(aid), "tech": name, "old": ta[key], "new": tb[key]})

    def fval(fid: str) -> dict:
        r = repo.one("SELECT id, title, severity, source, asset_id, matched_at FROM findings WHERE id=?", int(fid))
        return {"finding_id": r["id"], "title": r["title"], "severity": r["severity"], "source": r["source"],
                "asset_id": r["asset_id"], "target": r["matched_at"]}

    new_f = [fval(k) for k in fb.keys() - fa.keys()]
    fixed = []
    for k in fa.keys() - fb.keys():
        f = fval(k)
        stage = FINDING_STAGES.get(f["source"])
        asset_alive = f["asset_id"] is None or str(f["asset_id"]) in ab
        if stage in db and asset_alive:
            fixed.append(f)
    return {"run_a": a, "run_b": b, "assets_new": new_assets, "assets_gone": gone_assets,
            "version_changed": versions, "findings_new": new_f, "findings_fixed": fixed}


def record_changes(repo: Repo, d: dict) -> None:
    run = d["run_b"]
    repo.x("DELETE FROM changes WHERE run_id=?", run)
    for x in d["assets_new"]:
        repo.x("INSERT INTO changes(run_id,asset_id,kind,new_value) VALUES (?,?,?,?)", run, x["asset_id"], "asset_new", x["value"])
    for x in d["assets_gone"]:
        repo.x("INSERT INTO changes(run_id,asset_id,kind,old_value) VALUES (?,?,?,?)", run, x["asset_id"], "asset_gone", x["value"])
    for x in d["version_changed"]:
        repo.x("INSERT INTO changes(run_id,asset_id,kind,old_value,new_value) VALUES (?,?,?,?,?)", run, x["asset_id"],
               "version_changed", f"{x['tech']} {x['old']}".strip(), f"{x['tech']} {x['new']}".strip())
    for x in d["findings_new"]:
        repo.x("INSERT INTO changes(run_id,finding_id,asset_id,kind,new_value) VALUES (?,?,?,?,?)", run,
               x["finding_id"], x["asset_id"], "finding_new", x["title"])
    for x in d["findings_fixed"]:
        repo.x("INSERT INTO changes(run_id,finding_id,asset_id,kind,old_value) VALUES (?,?,?,?,?)", run,
               x["finding_id"], x["asset_id"], "finding_fixed", x["title"])
        repo.x("UPDATE findings SET status='fixed' WHERE id=? AND status!='false_positive'", x["finding_id"])


class Diff(Stage):
    name = "diff"
    active = False
    timeout_s = 300

    async def run(self, ctx: RunContext) -> dict:
        prev = ctx.repo.previous_run(ctx.run_id)
        if not prev:
            raise StageSkipped("run đầu tiên, chưa có gì để so")
        d = compute_diff(ctx.repo, prev, ctx.run_id)
        record_changes(ctx.repo, d)
        return {"vs": prev, **{k: len(v) for k, v in d.items() if isinstance(v, list)}}
