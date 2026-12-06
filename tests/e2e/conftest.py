"""Lab e2e chạy hoàn toàn trên máy: một web app có lỗ hổng biết trước + một server "bẫy" ngoài scope.

Lab (127.0.0.1:<port ngẫu nhiên>) cố tình có:
  - /.git/config lộ ra ngoài         -> nuclei `git-config` (medium)
  - không có Content-Security-Policy -> hdr-missing-csp (low)
  - cookie thiếu HttpOnly            -> hdr-cookie-no-httponly (low)
  - link tới server bẫy (localhost:<port khác>) -> không được phép nhận request nào
"""
from __future__ import annotations

import os
import socket
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from reconpilot.runner import which

E2E_TOOLS = ["naabu", "httpx", "nuclei", "katana", "nmap"]

GIT_CONFIG = b"""[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = https://example.invalid/lab/app.git
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, handler_factory):
        self.port = _free_port()
        self.hits: list[str] = []
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), handler_factory(self))
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def _lab_handler(trap_port: int):
    def factory(server: Server):
        class H(BaseHTTPRequestHandler):
            server_version = "LabServer/1.0"

            def log_message(self, *args):
                pass

            def _send(self, code: int, body: bytes, ctype: str, cookie: bool = False):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if cookie:
                    self.send_header("Set-Cookie", "session=lab123; Path=/")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_GET(self):
                server.hits.append(self.path)
                if self.path in ("/", "/index.html"):
                    html = (f'<html><head><title>ReconPilot Lab</title></head><body><h1>Lab</h1>'
                            f'<a href="/about">about</a> <a href="http://localhost:{trap_port}/leak">trap</a>'
                            f'</body></html>').encode()
                    self._send(200, html, "text/html; charset=utf-8", cookie=True)
                elif self.path == "/about":
                    self._send(200, b"<html><body>about</body></html>", "text/html")
                elif self.path == "/.git/config":
                    self._send(200, GIT_CONFIG, "text/plain")
                else:
                    self._send(404, b"not found", "text/plain")

            do_HEAD = do_GET

            def do_POST(self):
                self.do_GET()

        return H
    return factory


def _trap_handler(server: Server):
    class T(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            server.hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        do_HEAD = do_POST = do_GET

    return T


@pytest.fixture()
def lab():
    with Server(_trap_handler) as trap, Server(_lab_handler(trap.port)) as app:
        yield app, trap


def require_tools():
    missing = [t for t in E2E_TOOLS if not which(t)]
    if missing:
        pytest.skip(f"thiếu tool cho e2e: {', '.join(missing)} (xem README → Cài đặt)")


@pytest.fixture()
def lab_workspace(tmp_path, lab, monkeypatch):
    """Workspace trỏ vào lab: scope 127.0.0.1/32, chỉ port của lab; profile standard rút gọn để chạy nhanh."""
    require_tools()
    app, trap = lab
    home = tmp_path / "workspace"
    configs = tmp_path / "configs"
    configs.mkdir()
    monkeypatch.setenv("RECONPILOT_HOME", str(home))
    now = datetime.now(timezone.utc)
    (configs / "scope.yaml").write_text(yaml.safe_dump({
        "engagement": "lab-e2e",
        "authorized_by": "pytest (lab local)",
        "authorization_ref": "tests/e2e",
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(hours=2)).isoformat(),
        "mode": "active",
        "include": {"domains": [], "cidrs": ["127.0.0.1/32"]},
        "limits": {"rps_per_host": 50, "max_concurrency": 10, "ports": str(app.port),
                   "nuclei_severity": ["low", "medium", "high", "critical"]},
    }))
    (configs / "profiles.yaml").write_text(yaml.safe_dump({
        "standard": {"stages": ["subdomains", "dns", "scope_filter", "ports", "http", "crawl", "vulns",
                                "tls_headers", "validate", "diff"],
                     "ports": "top-1000", "nuclei_severity": ["medium", "high", "critical"], "rps": 50,
                     "naabu_rate": 500, "katana_depth": 1,
                     "stage_timeouts": {"vulns": 600, "crawl": 120}},
    }))
    # chỉ nhóm exposure để test nhanh nhưng vẫn là template thật của nuclei
    (configs / "tech_tags.yaml").write_text(yaml.safe_dump({"common": ["exposure"], "tech": {}}))

    from reconpilot.workspace import Workspace
    ws = Workspace.create(configs / "scope.yaml")
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), str(Path.home() / "go" / "bin"), env.get("PATH", "")])
    return {"ws": ws, "app": app, "trap": trap, "env": env, "url": f"http://127.0.0.1:{app.port}"}
