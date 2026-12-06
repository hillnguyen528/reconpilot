"""Contract giữa cấu hình OpenCode (opencode.json, .opencode/agent/*.md) và MCP server.

Bắt các lỗi kiểu: agent được cấp tool không tồn tại, prompt bảo agent gọi tool nó không có quyền,
quyền rộng hơn spec, hoặc shell/webfetch bị mở.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from reconpilot.mcp_server import build_server
from reconpilot.workspace import Workspace

ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = ROOT / ".opencode" / "agent"

# Bảng "4 agent OpenCode" trong spec: agent -> MCP tool được dùng
SPEC = {
    "planner": {"scope_show", "run_start", "run_status", "diff"},
    "analyst": {"scope_show", "assets_query", "asset_detail", "targeted_scan", "job_status"},
    "validator": {"findings_query", "evidence_get", "validate_finding", "finding_update"},
    "reporter": {"findings_query", "diff", "report_build"},
}
FORBIDDEN = {"shell", "webfetch", "websearch", "browser", "edit", "read", "glob", "grep"}


def load_agent(name: str) -> tuple[dict, str]:
    text = (AGENT_DIR / f"{name}.md").read_text(encoding="utf-8")
    _, fm, body = text.split("---", 2)
    return yaml.safe_load(fm), body


def allowed(meta: dict) -> list[dict]:
    return [p for p in meta["permissions"] if p["effect"] == "allow"]


@pytest.fixture(scope="module")
def mcp_tools(tmp_path_factory) -> set[str]:
    tmp = tmp_path_factory.mktemp("ws")
    (tmp / "scope.yaml").write_text(yaml.safe_dump({
        "engagement": "contract", "authorized_by": "x", "authorization_ref": "y",
        "valid_from": "2026-01-01T00:00:00+00:00", "valid_until": "2030-01-01T00:00:00+00:00",
        "include": {"cidrs": ["127.0.0.1/32"]}}))
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("RECONPILOT_HOME", str(tmp / "workspace"))
        ws = Workspace.create(tmp / "scope.yaml")
    tools = asyncio.run(build_server(ws).list_tools())
    tools = getattr(tools, "tools", tools)
    return {t.name for t in tools}


def test_agent_files_exist():
    assert {p.stem for p in AGENT_DIR.glob("*.md")} == set(SPEC)


def test_opencode_json():
    cfg = json.loads((ROOT / "opencode.json").read_text())
    srv = cfg["mcp"]["servers"]["reconpilot"]
    assert srv["type"] == "local" and srv["command"][:2] == ["reconpilot", "mcp"]
    deny = {p["action"] for p in cfg["permissions"] if p["effect"] == "deny"}
    assert {"shell", "webfetch", "websearch"} <= deny


@pytest.mark.parametrize("name", sorted(SPEC))
def test_least_privilege(name, mcp_tools):
    meta, _ = load_agent(name)
    first = meta["permissions"][0]
    assert first == {"action": "*", "resource": "*", "effect": "deny"}, "rule đầu phải chặn mọi thứ"
    tools = {p["action"].removeprefix("reconpilot_") for p in allowed(meta) if p["action"].startswith("reconpilot_")}
    assert tools == SPEC[name], f"{name}: quyền khác spec"
    assert tools <= mcp_tools, f"{name}: tool không tồn tại trên MCP server: {tools - mcp_tools}"
    assert not any("*" in p["action"] for p in allowed(meta)), "không allow bằng wildcard"
    assert not {p["action"] for p in allowed(meta)} & FORBIDDEN


@pytest.mark.parametrize("name", sorted(SPEC))
def test_prompt_only_mentions_allowed_tools(name, mcp_tools):
    meta, body = load_agent(name)
    mentioned = {t for t in mcp_tools if re.search(rf"\b{t}\b", body)}
    assert mentioned <= SPEC[name], f"{name}: prompt nhắc tool không được phép {mentioned - SPEC[name]}"


def test_planner_delegates_only_to_subagents():
    meta, _ = load_agent("planner")
    assert meta["mode"] == "primary"
    subs = {p["resource"] for p in allowed(meta) if p["action"] == "subagent"}
    assert subs == {"analyst", "validator", "reporter"}
    for s in subs:
        assert load_agent(s)[0]["mode"] == "subagent"


def test_agents_md_rules():
    text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for must in ("evidence_id", "scope", "confirmed", "targeted_scan"):
        assert must in text


@pytest.mark.skipif(not shutil.which("opencode"), reason="chưa cài OpenCode")
def test_opencode_parses_agents():
    """OpenCode thật đọc được 4 agent và áp dụng rule deny-all của chúng."""
    out = subprocess.run(["opencode", "debug", "agents", "--standalone"], cwd=ROOT, capture_output=True,
                         text=True, timeout=120)
    agents = {a["id"]: a for a in json.loads(out.stdout)}
    for name in SPEC:
        perms = [(p["action"], p["effect"]) for p in agents[name]["permissions"]]
        assert ("*", "deny") in perms
        assert ("shell", "deny") in perms
