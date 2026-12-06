"""DB, diff, scoring và MCP (không cần mạng)."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from reconpilot import scoring
from reconpilot.mcp_server import MAX_BYTES, _fit, build_server
from reconpilot.stages.diff import compute_diff, record_changes
from reconpilot.workspace import Workspace


@pytest.fixture()
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONPILOT_HOME", str(tmp_path / "workspace"))
    now = datetime.now(timezone.utc)
    scope = {"engagement": "t1", "authorized_by": "x", "authorization_ref": "y",
             "valid_from": (now - timedelta(days=1)).isoformat(), "valid_until": (now + timedelta(days=1)).isoformat(),
             "mode": "active", "include": {"domains": ["*.lab.test", "lab.test"], "cidrs": ["10.0.0.0/24"]}}
    p = tmp_path / "scope.yaml"
    p.write_text(yaml.safe_dump(scope))
    return Workspace.create(p)


def _seed(repo, run, versions="2.4.7", with_finding=True):
    repo.create_run(run, "t1", "standard", "x")
    for st in ("subdomains", "dns", "ports", "http", "vulns", "tls_headers"):
        repo.set_stage(run, st, "running")
        repo.set_stage(run, st, "done")
    h = repo.asset("subdomain", "www.lab.test", run, in_scope=1)
    u = repo.asset("url", "http://www.lab.test", run, in_scope=1)
    repo.x("UPDATE assets SET in_scope=1 WHERE id IN (?,?)", h, u)
    repo.set_tech(run, u, "Apache HTTP Server", versions, "httpx", 80)
    fid = None
    if with_finding:
        eid = repo.evidence(run, "vulns", "nuclei", "/tmp/x", "abc", 1, "GET / ...")
        fid = repo.upsert_finding(run, fingerprint="fp1", asset_id=u, source="nuclei", template_id="t-1", title="Bad",
                                  severity="medium", cve=None, cvss=None, confidence=60, evidence_id=eid,
                                  matched_at="http://www.lab.test/x", extra={"base": 60})
    repo.finish_run(run, "done")
    return u, fid


def test_migration_and_diff(ws):
    repo = ws.repo()
    _seed(repo, "r1")
    _, _ = _seed(repo, "r2", versions="2.4.58", with_finding=False)
    repo.asset("subdomain", "new.lab.test", "r2")
    d = compute_diff(repo, "r1", "r2")
    assert [x["value"] for x in d["assets_new"]] == ["new.lab.test"]
    assert d["version_changed"][0]["new"] == "2.4.58"
    assert len(d["findings_fixed"]) == 1
    record_changes(repo, d)
    assert repo.one("SELECT status FROM findings WHERE fingerprint='fp1'")["status"] == "fixed"


def test_finding_reappears_after_fixed(ws):
    repo = ws.repo()
    _seed(repo, "r1")
    repo.x("UPDATE findings SET status='fixed'")
    _seed(repo, "r2")
    assert repo.one("SELECT status FROM findings")["status"] == "new"


def test_scoring_status():
    assert scoring.status_for(80) == "confirmed"
    assert scoring.status_for(60) == "likely"
    assert scoring.status_for(20) == "unverified"
    assert scoring.clamp(130) == 100 and scoring.clamp(-5) == 0


def test_fit_limits_and_paginates():
    s = _fit({"items": [{"v": "x" * 100} for _ in range(200)]}, "items")
    d = json.loads(s)
    assert len(s.encode()) <= MAX_BYTES and d["next_cursor"]


def _call(server, name, **kw):
    res = asyncio.run(server.call_tool(name, kw))
    content = getattr(res, "content", None) or (res[0] if isinstance(res, tuple) else res)
    return json.loads(content[0].text)


def test_mcp_rules(ws):
    repo = ws.repo()
    _, fid = _seed(repo, "r1")
    srv = build_server(ws)
    assert _call(srv, "scope_show")["active_allowed"] is True
    assert _call(srv, "findings_query", severity_min="medium")["total"] == 1
    # confidence 60 -> không được confirmed
    assert "error" in _call(srv, "finding_update", finding_id=fid, status="confirmed", note="x")
    assert _call(srv, "finding_update", finding_id=fid, status="false_positive", note="catch-all")["status"] == "false_positive"
    # asset ngoài scope bị từ chối
    bad = repo.asset("subdomain", "evil.com", "r1", in_scope=0)
    repo.x("UPDATE assets SET in_scope=0 WHERE id=?", bad)
    assert "error" in _call(srv, "targeted_scan", asset_ids=[bad], action="nmap_sv")
    # tag bị cấm
    u = repo.one("SELECT id FROM assets WHERE type='url'")["id"]
    assert "error" in _call(srv, "targeted_scan", asset_ids=[u], action="nuclei_tags", tags=["dos"])
    assert "error" in _call(srv, "targeted_scan", asset_ids=[u], action="nuclei_tags", tags=["x; rm -rf /"])
    ev = _call(srv, "evidence_get", evidence_id=1, max_lines=500)
    assert ev["lines"]
