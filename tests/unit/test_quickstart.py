"""engagement_init / lệnh /recon: từ một target sinh scope hẹp, có hạn, bắt buộc thông tin cấp phép."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import pytest

from reconpilot.mcp_server import NO_ENGAGEMENT, build_server
from reconpilot.quickstart import TargetError, build_scope, create_engagement, parse_target
from reconpilot.scope import Scope

AUTH = {"authorized_by": "Nmap Project", "authorization_ref": "http://scanme.nmap.org/"}


@pytest.mark.parametrize("raw,expected", [
    ("scanme.nmap.org", ("domain", "scanme.nmap.org")),
    ("https://Scanme.Nmap.org:443/a/b?x=1", ("domain", "scanme.nmap.org")),
    ("scanme.nmap.org.", ("domain", "scanme.nmap.org")),
    ("bücher.example", ("domain", "xn--bcher-kva.example")),
    ("45.33.32.156", ("ip", "45.33.32.156")),
    ("http://45.33.32.156:8080/admin", ("ip", "45.33.32.156")),
    ("45.33.32.156/32", ("ip", "45.33.32.156")),
    ("45.33.32.0/24", ("cidr", "45.33.32.0/24")),
    ("[2600:3c01::f03c:91ff:fe18:bb2f]:443", ("ip", "2600:3c01::f03c:91ff:fe18:bb2f")),
])
def test_parse_target(raw, expected):
    assert parse_target(raw) == expected


@pytest.mark.parametrize("raw", ["", "  ", "*.example.com", "a.com b.com", "a.com,b.com", "10.0.0.0/16",
                                 "0.0.0.0", "224.0.0.1", "localhost", "-bad-.com", "999.1.1.1"])
def test_parse_target_rejects(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_build_scope_domain():
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    d = build_scope("scanme.nmap.org", now=now, **AUTH)
    assert d["engagement"] == "scanme.nmap.org"
    assert d["include"] == {"domains": ["scanme.nmap.org", "*.scanme.nmap.org"], "cidrs": []}
    assert d["mode"] == "active" and d["limits"]["rps_per_host"] == 5 and d["limits"]["ports"] == "top-1000"
    assert {"dos", "fuzz", "intrusive", "brute-force"} <= set(d["limits"]["nuclei_exclude_tags"])
    assert d["valid_until"].startswith("2026-12-06T20:00")
    assert build_scope("scanme.nmap.org", include_subdomains=False, **AUTH)["include"]["domains"] == ["scanme.nmap.org"]


def test_build_scope_ip_and_cidr():
    assert build_scope("45.33.32.156", **AUTH)["include"] == {"domains": [], "cidrs": ["45.33.32.156/32"]}
    d = build_scope("45.33.32.0/24", **AUTH)
    assert d["include"]["cidrs"] == ["45.33.32.0/24"] and d["engagement"] == "45.33.32.0_24"


@pytest.mark.parametrize("kw", [
    {"authorized_by": "", "authorization_ref": "x"},
    {"authorized_by": "ai đó", "authorization_ref": " "},
    {**AUTH, "hours": 0}, {**AUTH, "hours": 100},
    {**AUTH, "mode": "aggressive"},
    {**AUTH, "ports": "full"}, {**AUTH, "ports": "1-2000"},
])
def test_build_scope_rejects(kw):
    with pytest.raises((TargetError, ValueError)):
        build_scope("scanme.nmap.org", **kw)


def test_generated_scope_is_enforced(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONPILOT_HOME", str(tmp_path / "ws"))
    ws, _ = create_engagement("scanme.nmap.org", **AUTH)
    sc = Scope.load(ws.meta["scope_path"])
    assert sc.active_allowed().allowed
    assert sc.check("http://scanme.nmap.org/").allowed and sc.check("a.scanme.nmap.org").allowed
    assert not sc.check("nmap.org").allowed and not sc.check("8.8.8.8").allowed
    assert (tmp_path / "ws" / ".current").read_text() == "scanme.nmap.org"


def _text(res) -> dict:
    c = res[0] if isinstance(res, tuple) else res
    c = getattr(c, "content", c)
    return json.loads(c[0].text)


def test_mcp_without_engagement_then_init(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONPILOT_HOME", str(tmp_path / "ws"))
    srv = build_server(None)

    async def go():
        assert (_text(await srv.call_tool("scope_show", {})))["error"] == NO_ENGAGEMENT
        assert "error" in _text(await srv.call_tool("engagement_init", {"target": "scanme.nmap.org",
                                                                        "authorized_by": "", "authorization_ref": ""}))
        assert "error" in _text(await srv.call_tool("engagement_init", {"target": "10.0.0.0/8", **AUTH}))
        r = _text(await srv.call_tool("engagement_init", {"target": "45.33.32.156", **AUTH}))
        assert r["engagement"] == "45.33.32.156" and r["active_allowed"] is True
        sc = _text(await srv.call_tool("scope_show", {}))
        assert sc["include"]["cidrs"] == ["45.33.32.156/32"] and sc["authorized_by"] == "Nmap Project"
        assert _text(await srv.call_tool("run_status", {}))["error"].startswith("không có run")
        # chế độ động: report_build phải dùng engagement vừa tạo (trước đây lỗi vì còn sót biến `ws` = None)
        from reconpilot.workspace import Workspace
        Workspace.resolve().repo().x("INSERT INTO runs VALUES (?,?,?,?,?,?,?)", "r1", "45.33.32.156", "passive",
                                     "2026-12-06T00:00:00+00:00", "2026-12-06T00:01:00+00:00", "done", "x")
        for fmt in ("json", "html"):
            out = _text(await srv.call_tool("report_build", {"run_id": "r1", "format": fmt,
                                                             "executive_summary": "## Tóm tắt\nKhông có finding."}))
            assert out["path"].endswith(("findings.json", "report.html")) and "45.33.32.156" in out["path"]

    asyncio.run(go())
    from reconpilot.workspace import Workspace
    rows = Workspace.resolve().repo().q("SELECT actor, tool, argv FROM audit_log WHERE tool='engagement_init'")
    assert rows and rows[0]["actor"] == "mcp:planner" and "Nmap Project" in rows[0]["argv"]


def test_build_server_has_no_stale_workspace_refs():
    """Trong build_server mọi tool phải lấy workspace qua W(), không dùng tham số `ws` (có thể là None)."""
    import inspect
    import re

    import reconpilot.mcp_server as m
    src = inspect.getsource(m.build_server)
    stray = [ln.strip() for ln in src.splitlines() if re.search(r"\bws\b", ln) and "state" not in ln
             and not ln.strip().startswith("def build_server")]
    assert not stray, stray
