"""Report Engine: sinh report.md / report.html / findings.json từ DB bằng Jinja2."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from ..db.repo import Repo
from ..scoring import SEV_RANK
from ..workspace import Workspace

MIN_CONFIDENCE_MAIN = 40


def collect(ws: Workspace, repo: Repo, run_id: str) -> dict:
    run = repo.one("SELECT * FROM runs WHERE id=?", run_id)
    if not run:
        raise SystemExit(f"Không có run {run_id}")
    scope = ws.scope().cfg
    stages = [dict(r) for r in repo.q("SELECT * FROM stage_runs WHERE run_id=? ORDER BY rowid", run_id)]

    def count(t: str) -> int:
        return repo.one("SELECT COUNT(*) c FROM seen s JOIN assets a ON a.id=CAST(s.key AS INTEGER) "
                        "WHERE s.run_id=? AND s.kind='asset' AND a.type=? AND a.in_scope=1", run_id, t)["c"]

    surface = {"subdomain": count("subdomain") + count("domain"), "ip": count("ip"), "service": count("service"),
               "url": count("url"),
               "crawled_urls": repo.one("SELECT COUNT(*) c FROM urls WHERE last_seen_run=?", run_id)["c"]}
    services = [dict(r) for r in repo.q(
        "SELECT s.* FROM services s JOIN seen x ON x.key=CAST(s.asset_id AS TEXT) AND x.kind='asset' "
        "WHERE x.run_id=? ORDER BY s.ip, s.port", run_id)]
    endpoints = [dict(r) for r in repo.q(
        "SELECT a.value AS url, w.* FROM web_endpoints w JOIN assets a ON a.id=w.asset_id "
        "JOIN seen x ON x.key=CAST(a.id AS TEXT) AND x.kind='asset' WHERE x.run_id=? ORDER BY a.value", run_id)]
    tech = Counter()
    for r in repo.q("SELECT key, value FROM seen WHERE run_id=? AND kind='tech'", run_id):
        name = r["key"].split("|", 1)[1]
        tech[f"{name} {r['value']}".strip()] += 1

    rows = repo.q("SELECT f.*, a.value AS asset, e.excerpt, e.path AS ev_path, e.sha256 AS ev_sha, e.line_no "
                  "FROM findings f LEFT JOIN assets a ON a.id=f.asset_id LEFT JOIN evidence e ON e.id=f.evidence_id "
                  "WHERE f.last_seen_run=? AND f.status!='false_positive'", run_id)
    findings = []
    for r in rows:
        d = dict(r)
        d["extra"] = json.loads(d["extra"] or "{}")
        d["excerpt"] = "\n".join(l if len(l) <= 300 else l[:300] + " …" for l in (d["excerpt"] or "").splitlines()[:30])
        d["ev_path"] = str(Path(d["ev_path"]).relative_to(ws.path)) if d["ev_path"] and d["ev_path"].startswith(str(ws.path)) else d["ev_path"]
        findings.append(d)

    # gom: nhiều host cùng content_hash + cùng template -> một nhóm
    hashes = {e["asset_id"]: e["content_hash"] for e in endpoints}
    groups: dict[tuple, list] = defaultdict(list)
    for f in findings:
        groups[(f["template_id"], hashes.get(f["asset_id"]) or f["fingerprint"])].append(f)
    grouped = []
    for items in groups.values():
        head = dict(items[0])
        head["also"] = [i["matched_at"] for i in items[1:]]
        grouped.append(head)
    grouped.sort(key=lambda f: (-SEV_RANK.get(f["severity"], 0) * 100 - (f["confidence"] or 0), f["title"]))
    main = [f for f in grouped if (f["confidence"] or 0) >= MIN_CONFIDENCE_MAIN]
    appendix = [f for f in grouped if (f["confidence"] or 0) < MIN_CONFIDENCE_MAIN]

    sev_counts = {s: {"total": 0, "confirmed": 0, "likely": 0, "unverified": 0}
                  for s in ("critical", "high", "medium", "low", "info")}
    for f in grouped:
        c = sev_counts.setdefault(f["severity"], {"total": 0, "confirmed": 0, "likely": 0, "unverified": 0})
        c["total"] += 1
        if f["status"] in c:
            c[f["status"]] += 1

    changes = [dict(r) for r in repo.q("SELECT * FROM changes WHERE run_id=? ORDER BY kind", run_id)]
    audit = [dict(r) for r in repo.q("SELECT ts, actor, tool, argv, targets_sha256, exit_code, duration_ms "
                                     "FROM audit_log WHERE run_id=? ORDER BY id", run_id)]
    for a in audit:
        a["argv"] = " ".join(json.loads(a["argv"]))
    assets = [dict(r) for r in repo.q(
        "SELECT a.type, a.value, a.in_scope, a.third_party, a.wildcard, d.reason FROM seen s "
        "JOIN assets a ON a.id=CAST(s.key AS INTEGER) LEFT JOIN scope_decisions d ON d.asset_id=a.id "
        "AND d.run_id=(SELECT MAX(run_id) FROM scope_decisions WHERE asset_id=a.id AND run_id<=?) "
        "WHERE s.run_id=? AND s.kind='asset' ORDER BY a.type, a.value", run_id, run_id)]

    summary_file = ws.reports / run_id / "executive_summary.md"
    top = [f for f in main if f["severity"] not in ("info",)][:5]
    return {
        "run": dict(run), "scope": scope, "stages": stages, "surface": surface, "services": services,
        "endpoints": endpoints, "tech": tech.most_common(15), "findings": main, "appendix": appendix,
        "sev_counts": sev_counts, "changes": changes, "audit": audit, "assets": assets, "top": top,
        "executive_summary": summary_file.read_text(encoding="utf-8") if summary_file.exists() else None,
        "min_conf": MIN_CONFIDENCE_MAIN,
    }


def build(ws: Workspace, run_id: str, fmt: str = "md") -> Path:
    repo = ws.repo()
    data = collect(ws, repo, run_id)
    out_dir = ws.reports / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        out = out_dir / "findings.json"
        payload = [{
            "id": f["id"], "title": f["title"], "severity": f["severity"], "cve": f["cve"], "cvss": f["cvss"],
            "confidence": f["confidence"], "status": f["status"], "asset": f["asset"], "target": f["matched_at"],
            "also_affected": f["also"], "source": f["source"], "template_id": f["template_id"],
            "evidence": {"file": f["ev_path"], "sha256": f["ev_sha"], "line": f["line_no"], "excerpt": f["excerpt"]},
            "repro": f["extra"].get("repro"), "remediation": f["extra"].get("remediation"),
            "references": f["extra"].get("references"), "validation": f["extra"].get("validation"),
        } for f in data["findings"] + data["appendix"]]
        out.write_text(json.dumps({"run": data["run"], "findings": payload}, indent=2, ensure_ascii=False, default=str),
                       encoding="utf-8")
        return out
    env = Environment(loader=PackageLoader("reconpilot.report", "templates"),
                      autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    tpl = env.get_template("report.html.j2" if fmt == "html" else "report.md.j2")
    out = out_dir / ("report.html" if fmt == "html" else "report.md")
    out.write_text(tpl.render(**data), encoding="utf-8")
    return out
