"""Pipeline: thứ tự stage, checkpoint trong stage_runs, resume, kill switch."""
from __future__ import annotations

import asyncio
import os
import signal
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from .config import PORT_LIMIT, PORT_ORDER, SEVERITIES, Profile, load_profiles, load_tech_tags, port_count
from .db.repo import Repo
from .runner import Runner, ToolMissing
from .scope import Scope, ScopeError
from .workspace import Workspace


class StageSkipped(Exception):
    pass


@dataclass
class RunContext:
    ws: Workspace
    repo: Repo
    scope: Scope
    runner: Runner
    run_id: str
    profile: Profile
    tech_tags: dict
    log: Callable[[str], None] = print
    stats: dict = field(default_factory=dict)

    @property
    def rps(self) -> int:
        return min(self.profile.rps, self.scope.cfg.limits.rps_per_host)

    @property
    def concurrency(self) -> int:
        return self.scope.cfg.limits.max_concurrency

    @property
    def ports(self) -> str:
        """Port thực tế: scope luôn là trần. Danh sách tùy chỉnh trong scope là tuyệt đối;
        danh sách tùy chỉnh trong profile chỉ được dùng khi không vượt số port scope cho phép."""
        a, b = self.profile.ports, self.scope.cfg.limits.ports
        if "none" in (a, b):
            return "none"
        if b not in PORT_ORDER:
            return b
        if a not in PORT_ORDER:
            return a if port_count(a) <= PORT_LIMIT[b] else b
        return a if PORT_ORDER[a] <= PORT_ORDER[b] else b

    @property
    def nuclei_severity(self) -> list[str]:
        allowed = set(self.scope.cfg.limits.nuclei_severity)
        return [s for s in SEVERITIES if s in self.profile.nuclei_severity and s in allowed]

    def timeout(self, stage: str, default: int) -> int:
        return self.profile.stage_timeouts.get(stage, default)

    def refresh_scope(self) -> None:
        """Nạp kết quả scope_filter từ DB vào Scope Controller."""
        r = self.repo
        self.scope.derived_ips = {x["value"] for x in r.q(
            "SELECT value FROM assets WHERE type='ip' AND in_scope=1 AND third_party=0")}
        self.scope.third_party_hosts = {x["value"] for x in r.q(
            "SELECT value FROM assets WHERE type IN ('domain','subdomain') AND third_party=1")}
        self.scope.blocked = {x["value"]: "out-of-scope" for x in r.q(
            "SELECT value FROM assets WHERE type IN ('domain','subdomain','ip') AND in_scope=0")}

    # ---- truy vấn hay dùng ----
    def in_scope_hosts(self) -> list[str]:
        return [x["value"] for x in self.repo.q(
            "SELECT value FROM assets WHERE type IN ('domain','subdomain') AND in_scope=1 AND third_party=0 "
            "AND wildcard=0 ORDER BY value")]

    def in_scope_ips(self) -> list[str]:
        return [x["value"] for x in self.repo.q(
            "SELECT value FROM assets WHERE type='ip' AND in_scope=1 AND third_party=0 ORDER BY value")]

    def web_endpoints(self) -> list:
        return self.repo.q(
            "SELECT a.id, a.value AS url, w.* FROM assets a JOIN web_endpoints w ON w.asset_id=a.id "
            "WHERE a.type='url' AND a.in_scope=1 AND a.last_seen_run=? ORDER BY a.value", self.last_run_of("http"))

    def last_run_of(self, stage: str) -> str:
        """Run gần nhất (kể cả run hiện tại) đã chạy xong stage — để `--stages vulns` dùng lại dữ liệu cũ."""
        r = self.repo.one("SELECT run_id FROM stage_runs WHERE stage=? AND status='done' ORDER BY run_id DESC LIMIT 1", stage)
        return r["run_id"] if r else self.run_id


class Stage:
    name: str = ""
    requires: list[str] = []
    active: bool = False
    timeout_s: int = 1800

    async def run(self, ctx: RunContext) -> dict:  # pragma: no cover
        raise NotImplementedError


def new_run_id() -> str:
    return datetime.now().strftime("r%Y%m%d-%H%M%S")


class Pipeline:
    def __init__(self, ws: Workspace, log: Callable[[str], None] = print, actor: str = "cli"):
        from .stages import ALL_STAGES
        self.ws = ws
        self.log = log
        self.actor = actor
        self.stages: list[Stage] = [s() for s in ALL_STAGES]
        self.profiles = load_profiles(ws.configs_dir)

    def run(self, profile: str = "standard", stages: list[str] | None = None, resume: str | None = None,
            run_id: str | None = None) -> str:
        return asyncio.run(self._run(profile, stages, resume, run_id))

    async def _run(self, profile_name: str, only: list[str] | None, resume: str | None, run_id: str | None) -> str:
        ws = self.ws
        repo = ws.repo()
        scope = ws.scope()

        if resume:
            row = repo.one("SELECT * FROM runs WHERE id=?", resume)
            if not row:
                raise SystemExit(f"Không có run {resume}")
            run_id, profile_name = resume, row["profile"]
            repo.x("UPDATE runs SET status='running', finished_at=NULL WHERE id=?", run_id)
            done = {r["stage"] for r in repo.q("SELECT stage FROM stage_runs WHERE run_id=? AND status IN ('done','skipped')", run_id)}
            only_row = repo.one("SELECT error FROM stage_runs WHERE run_id=? AND stage='init'", run_id)
            if only_row and only_row["error"] and only_row["error"].startswith("stages="):
                only = only_row["error"][7:].split(",")
        else:
            run_id = run_id or new_run_id()
            done = set()
            if profile_name not in self.profiles:
                raise SystemExit(f"Profile không tồn tại: {profile_name}. Có: {', '.join(self.profiles)}")
            repo.create_run(run_id, scope.cfg.engagement, profile_name, scope.sha256)
            repo.set_stage(run_id, "init", "running")
            repo.set_stage(run_id, "init", "done", f"stages={','.join(only)}" if only else None)

        profile = self.profiles[profile_name]
        selected = [s for s in self.stages if s.name in (only or profile.stages)]
        unknown = set(only or []) - {s.name for s in self.stages}
        if unknown:
            raise SystemExit(f"Stage không tồn tại: {', '.join(sorted(unknown))}")

        runner = Runner(repo, scope, run_id, ws.evidence, rps=min(profile.rps, scope.cfg.limits.rps_per_host),
                        concurrency=scope.cfg.limits.max_concurrency, actor=self.actor)
        ctx = RunContext(ws, repo, scope, runner, run_id, profile, load_tech_tags(ws.configs_dir), self.log)
        pid_file = ws.runs_dir / f"{run_id}.pid"
        pid_file.write_text(str(os.getpid()))

        act = scope.active_allowed()
        self.log(f"[run {run_id}] engagement={scope.cfg.engagement} profile={profile_name} "
                 f"active={'yes' if act.allowed else 'no (' + act.reason + ')'} rps={ctx.rps} ports={ctx.ports}")
        failed = False
        try:
            ctx.refresh_scope()
            for st in selected:
                if st.name in done:
                    self.log(f"  - {st.name:<12} đã xong, bỏ qua (resume)")
                    continue
                if st.active and not act.allowed:
                    repo.set_stage(run_id, st.name, "running")
                    repo.set_stage(run_id, st.name, "skipped", f"active bị từ chối: {act.reason}")
                    self.log(f"  - {st.name:<12} SKIP (active bị từ chối: {act.reason})")
                    continue
                repo.set_stage(run_id, st.name, "running")
                self.log(f"  > {st.name:<12} ...")
                try:
                    res = await asyncio.wait_for(st.run(ctx), timeout=ctx.timeout(st.name, st.timeout_s))
                    repo.set_stage(run_id, st.name, "done")
                    self.log(f"  ✓ {st.name:<12} {_fmt(res)}")
                except (ScopeError, ToolMissing, StageSkipped) as e:
                    msg = f"ToolMissing: {e}" if isinstance(e, ToolMissing) else f"{type(e).__name__}: {e}"
                    repo.set_stage(run_id, st.name, "skipped", msg)
                    self.log(f"  - {st.name:<12} SKIP ({msg})")
                except asyncio.TimeoutError:
                    failed = True
                    repo.set_stage(run_id, st.name, "failed", "timeout")
                    self.log(f"  ✗ {st.name:<12} timeout")
                except (KeyboardInterrupt, asyncio.CancelledError):
                    repo.set_stage(run_id, st.name, "interrupted")
                    raise
                except Exception as e:  # stage lỗi không làm chết cả run
                    failed = True
                    repo.set_stage(run_id, st.name, "failed", f"{type(e).__name__}: {e}")
                    self.log(f"  ✗ {st.name:<12} {type(e).__name__}: {e}")
                    if os.environ.get("RECONPILOT_DEBUG"):
                        traceback.print_exc()
                ctx.refresh_scope()
            repo.finish_run(run_id, "partial" if failed else "done")
            self.log(f"[run {run_id}] {'partial' if failed else 'done'}")
        except (KeyboardInterrupt, asyncio.CancelledError):
            repo.finish_run(run_id, "stopped")
            self.log(f"[run {run_id}] stopped — tiếp tục bằng: reconpilot run --resume {run_id}")
            raise
        finally:
            pid_file.unlink(missing_ok=True)
        return run_id


def _fmt(res: dict | None) -> str:
    if not res:
        return ""
    return " ".join(f"{k}={v}" for k, v in res.items())


def install_sigterm() -> None:
    def _h(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _h)


def make_context(ws: Workspace, run_id: str, actor: str, log: Callable[[str], None] = print) -> RunContext:
    """Context cho tác vụ ngoài pipeline (targeted scan, validate_finding từ MCP)."""
    repo = ws.repo()
    scope = ws.scope()
    row = repo.one("SELECT profile FROM runs WHERE id=?", run_id)
    profiles = load_profiles(ws.configs_dir)
    profile = profiles.get(row["profile"] if row else "standard") or profiles["standard"]
    runner = Runner(repo, scope, run_id, ws.evidence, rps=min(profile.rps, scope.cfg.limits.rps_per_host),
                    concurrency=scope.cfg.limits.max_concurrency, actor=actor)
    ctx = RunContext(ws, repo, scope, runner, run_id, profile, load_tech_tags(ws.configs_dir), log)
    ctx.refresh_scope()
    return ctx
