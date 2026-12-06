"""Contract giữa cấu hình OpenCode (opencode.json, .opencode/agent/*.md, .opencode/skills/*/SKILL.md) và MCP server.

Bắt các lỗi kiểu: agent được cấp tool không tồn tại, prompt hoặc skill bảo agent gọi tool nó không có quyền,
quyền rộng hơn spec, skill hỏng frontmatter, hoặc shell/webfetch bị mở.
"""
from __future__ import annotations

import asyncio
import fnmatch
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
SKILL_DIR = ROOT / ".opencode" / "skills"

# Bảng "4 agent OpenCode" trong spec: agent -> MCP tool được dùng (+ engagement_init cho lệnh /recon)
SPEC = {
    "planner": {"engagement_init", "scope_show", "run_start", "run_status", "diff"},
    "analyst": {"scope_show", "assets_query", "asset_detail", "targeted_scan", "job_status"},
    "validator": {"findings_query", "evidence_get", "validate_finding", "finding_update"},
    "reporter": {"findings_query", "diff", "report_build"},
}
# agent -> skill được phép nạp
SKILLS = {
    "planner": {"recon-methodology", "scope-discipline"},
    "analyst": {"scope-discipline", "attack-surface-triage", "service-playbook"},
    "validator": {"finding-validation"},
    "reporter": {"report-writing"},
}
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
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


def load_skill(name: str) -> tuple[dict, str]:
    text = (SKILL_DIR / name / "SKILL.md").read_text(encoding="utf-8")
    _, fm, body = text.split("---", 2)
    return yaml.safe_load(fm), body


def test_agent_files_exist():
    assert {p.stem for p in AGENT_DIR.glob("*.md")} == set(SPEC)


def test_opencode_json():
    cfg = json.loads((ROOT / "opencode.json").read_text())
    srv = cfg["mcp"]["servers"]["reconpilot"]
    assert srv["type"] == "local" and srv["command"] == [".venv/bin/reconpilot", "mcp"]
    deny = {p["action"] for p in cfg["permissions"] if p["effect"] == "deny"}
    assert {"shell", "webfetch", "websearch"} <= deny
    # agent không thuộc ReconPilot (build, plan, general...) không được chạm tool mạng, kể cả qua code mode
    assert {"reconpilot_*", "execute", "subagent"} <= deny
    assert cfg["default_agent"] == "planner"


def effective(perms: list[dict], action: str, resource: str = "*") -> str | None:
    """Rule khớp sau cùng thắng (cách OpenCode áp dụng permissions)."""
    eff = None
    for p in perms:
        if fnmatch.fnmatchcase(action, p["action"]) and fnmatch.fnmatchcase(resource, p["resource"]):
            eff = p["effect"]
    return eff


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


def test_recon_command(mcp_tools):
    """/recon <target> [profile]: chạy bằng planner, bắt buộc hỏi cấp phép trước engagement_init."""
    text = (ROOT / ".opencode" / "command" / "recon.md").read_text(encoding="utf-8")
    _, fm, body = text.split("---", 2)
    meta = yaml.safe_load(fm)
    assert meta["agent"] == "planner" and "$1" in body and "$2" in body
    assert "!`" not in body, "không chạy shell trong command"
    assert body.index("`question`") < body.index("`engagement_init`"), "phải hỏi cấp phép trước khi tạo engagement"
    mentioned = {t for t in mcp_tools if re.search(rf"\b{t}\b", body)}
    assert "engagement_init" in mentioned and mentioned <= SPEC["planner"], mentioned


def test_planner_can_ask_user():
    meta, _ = load_agent("planner")
    assert {"action": "question", "resource": "*", "effect": "allow"} in meta["permissions"]
    for name in ("analyst", "validator", "reporter"):
        assert not any(p["action"] == "question" for p in allowed(load_agent(name)[0]))


def test_planner_delegates_only_to_subagents():
    meta, _ = load_agent("planner")
    assert meta["mode"] == "primary"
    subs = {p["resource"] for p in allowed(meta) if p["action"] == "subagent"}
    assert subs == {"analyst", "validator", "reporter"}
    for s in subs:
        assert load_agent(s)[0]["mode"] == "subagent"


def test_skill_files_valid():
    names = {p.name for p in SKILL_DIR.iterdir() if p.is_dir()}
    assert names == set().union(*SKILLS.values()), "skill không agent nào dùng, hoặc agent trỏ tới skill không có"
    for name in names:
        meta, body = load_skill(name)
        assert meta["name"] == name and SKILL_NAME_RE.match(name) and len(name) <= 64
        assert 20 <= len(meta["description"]) <= 1024
        assert len(body.strip()) > 500
        # agent bị chặn `read`, nên skill phải gói gọn trong SKILL.md (không file phụ)
        assert [p.name for p in (SKILL_DIR / name).iterdir()] == ["SKILL.md"], name


@pytest.mark.parametrize("name", sorted(SPEC))
def test_agent_skill_permissions(name):
    meta, body = load_agent(name)
    granted = {p["resource"] for p in allowed(meta) if p["action"] == "skill"}
    assert granted == SKILLS[name]
    mentioned = {s for s in set().union(*SKILLS.values()) if re.search(rf"`{s}`", body)}
    assert mentioned == granted, f"{name}: prompt nhắc skill {mentioned}, được cấp {granted}"


@pytest.mark.parametrize("name", sorted(SPEC))
def test_skills_only_mention_agent_tools(name, mcp_tools):
    """Skill không được hướng dẫn agent gọi MCP tool mà agent đó không có quyền."""
    for skill in SKILLS[name]:
        meta, body = load_skill(skill)
        text = meta["description"] + body
        mentioned = {t for t in mcp_tools if re.search(rf"\b{t}\b", text)}
        assert mentioned <= SPEC[name], f"skill {skill} (agent {name}) nhắc {mentioned - SPEC[name]}"


def test_skill_nuclei_tags_allowed():
    """Tag nuclei gợi ý trong skill phải hợp lệ với targeted_scan và không thuộc nhóm bị cấm mặc định."""
    from reconpilot.targeted import TAG_RE
    banned = {"dos", "fuzz", "intrusive", "brute-force", "default-login"}
    _, body = load_skill("attack-surface-triage")
    table = body.split("## Map công nghệ → tag nuclei", 1)[1].split("##", 1)[0]
    rows = [ln.split("|")[2] for ln in table.splitlines() if ln.startswith("|") and "---" not in ln][1:]
    tags = {t for r in rows for t in re.findall(r"`([^`]+)`", r)}
    assert tags and all(TAG_RE.match(t) for t in tags) and not tags & banned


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
        skills = {p["resource"] for p in agents[name]["permissions"] if p["action"] == "skill" and p["effect"] == "allow"}
        assert skills == SKILLS[name]
    # quyền hiệu lực sau khi gộp rule gốc + rule agent: mỗi tool chỉ mở cho đúng agent trong SPEC
    all_tools = set().union(*SPEC.values())
    for aid, a in agents.items():
        for tool in all_tools:
            want = "allow" if tool in SPEC.get(aid, set()) else "deny"
            assert effective(a["permissions"], f"reconpilot_{tool}") == want, (aid, tool)
        assert effective(a["permissions"], "execute") == "deny", aid
