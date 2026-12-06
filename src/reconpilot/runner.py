"""Runner: cổng duy nhất ra mạng. Mọi tool và mọi HTTP request nội bộ đều qua đây.

- Lọc target qua Scope Controller (ném ScopeError nếu rỗng).
- Ghi target ra file, chạy tool, lưu stdout vào evidence/<run>/<stage>/<tool>.jsonl, tính sha256.
- Ghi audit_log (lệnh, tham số, hash danh sách target, exit code, thời gian).
- Timeout theo stage; rate limit token-bucket theo host cho request nội bộ.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import os
import shutil
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .db.repo import Repo
from .scope import Scope, ScopeError, host_of


class ToolMissing(Exception):
    pass


GO_BIN = Path(os.environ.get("GOPATH", Path.home() / "go")) / "bin"


def which(tool: str) -> str | None:
    p = shutil.which(tool)
    if tool == "httpx" and p and not _is_pd_httpx(p):
        p = None  # trùng tên với httpx của Python
    if p:
        return p
    cand = GO_BIN / tool
    return str(cand) if cand.exists() else None


def _is_pd_httpx(path: str) -> bool:
    try:
        import subprocess
        out = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=10)
        return "projectdiscovery" in (out.stdout + out.stderr).lower() or "current version" in (out.stdout + out.stderr).lower()
    except Exception:
        return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ToolResult:
    tool: str
    path: Path
    sha256: str
    exit_code: int
    lines: list[str] = field(default_factory=list)


class TokenBucket:
    def __init__(self, rate: float):
        self.rate = max(rate, 0.1)
        self.tokens: dict[str, float] = {}
        self.ts: dict[str, float] = {}

    async def take(self, key: str) -> None:
        while True:
            now = time.monotonic()
            tok = min(self.rate, self.tokens.get(key, self.rate) + (now - self.ts.get(key, now)) * self.rate)
            self.ts[key] = now
            if tok >= 1:
                self.tokens[key] = tok - 1
                return
            self.tokens[key] = tok
            await asyncio.sleep((1 - tok) / self.rate)


@dataclass
class HttpResp:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]


class Runner:
    def __init__(self, repo: Repo, scope: Scope, run_id: str | None, evidence_root: Path,
                 rps: int, concurrency: int, actor: str = "cli"):
        self.repo = repo
        self.scope = scope
        self.run_id = run_id
        self.evidence_root = evidence_root
        self.rps = rps
        self.concurrency = concurrency
        self.actor = actor
        self.bucket = TokenBucket(rps)
        self.sem = asyncio.Semaphore(concurrency)

    def stage_dir(self, stage: str) -> Path:
        d = self.evidence_root / (self.run_id or "adhoc") / stage
        d.mkdir(parents=True, exist_ok=True)
        return d

    async def exec(self, *, stage: str, tool: str, args: list[str], targets: list[str] | None,
                   active: bool, input_flag: str | None = "-l", out_name: str | None = None,
                   timeout_s: int = 3600, prefiltered: bool = False) -> ToolResult:
        if active:
            a = self.scope.active_allowed()
            if not a.allowed:
                raise ScopeError(f"stage active bị từ chối: {a.reason}")
        binary = which(tool)
        if not binary:
            raise ToolMissing(tool)

        d = self.stage_dir(stage)
        out_path = d / (out_name or f"{tool}.jsonl")
        argv = [binary, *args]
        targets_sha = None
        stdin_data = None
        if targets is not None:
            safe = targets if prefiltered else self.scope.filter_targets(targets, active=active)
            tfile = out_path.with_suffix(".targets.txt")
            tfile.write_text("\n".join(safe) + "\n", encoding="utf-8")
            targets_sha = hashlib.sha256(tfile.read_bytes()).hexdigest()
            if input_flag == "stdin":
                stdin_data = tfile.read_bytes()
            elif input_flag:
                argv += [input_flag, str(tfile)]

        t0 = time.monotonic()
        code: int | None = None
        err_path = out_path.with_suffix(".stderr.log")
        with open(out_path, "wb") as out, open(err_path, "wb") as err:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdout=out, stderr=err,
                stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
            )
            try:
                if stdin_data is not None:
                    proc.stdin.write(stdin_data)
                    await proc.stdin.drain()
                    proc.stdin.close()
                code = await asyncio.wait_for(proc.wait(), timeout=timeout_s)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 10)
                except asyncio.TimeoutError:
                    proc.kill()
                code = -15
                raise
            finally:
                self.repo.audit(self.run_id, self.actor, tool, [Path(argv[0]).name, *argv[1:]], targets_sha,
                                code, int((time.monotonic() - t0) * 1000))
        lines = [l for l in out_path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        return ToolResult(tool, out_path, sha256_file(out_path), code or 0, lines)

    # ---------- HTTP nội bộ (check header, soft-404, validate) ----------
    async def http_get(self, url: str, *, stage: str, timeout: float = 15, max_body: int = 512 * 1024) -> HttpResp:
        d = self.scope.check(url, active=True)
        if not d.allowed:
            raise ScopeError(f"{url}: {d.reason}")
        host = host_of(url)
        await self.bucket.take(host)
        async with self.sem:
            t0 = time.monotonic()
            code = None
            try:
                resp = await asyncio.to_thread(_get, url, timeout, max_body)
                code = resp.status
                return resp
            finally:
                self.repo.audit(self.run_id, self.actor, "http_get", [url, f"stage={stage}"], None, code,
                                int((time.monotonic() - t0) * 1000))


def _get(url: str, timeout: float, max_body: int) -> HttpResp:
    u = urlsplit(url)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "reconpilot/0.1", "Accept": "*/*", "Connection": "close"})
        r = conn.getresponse()
        body = r.read(max_body)
        return HttpResp(url, r.status, list(r.getheaders()), body)
    finally:
        conn.close()
