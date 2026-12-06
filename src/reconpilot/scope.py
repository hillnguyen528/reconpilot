"""Scope Controller: hard gate bằng code cho mọi target trước khi tới tool.

Luật:
 1. Exclude luôn thắng include.
 2. Domain khớp theo hậu tố đã chuẩn hóa (lowercase, bỏ dấu chấm cuối, IDNA).
    `acme.vn` chỉ khớp chính nó; `*.acme.vn` khớp mọi subdomain (không khớp `acme.vn.evil.com`).
 3. Host CNAME sang bên thứ ba và IP ngoài mọi CIDR -> third_party, chỉ cho passive.
 4. Ngoài valid_from–valid_until, mọi stage active bị từ chối.
 5. mode: passive chỉ cho chạy stage passive.
 6. Tool chỉ nhận danh sách target do filter_targets() trả về.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .config import ScopeConfig, load_scope_file


class ScopeError(Exception):
    pass


@dataclass
class Decision:
    allowed: bool
    reason: str
    third_party: bool = False


def norm_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        raise ValueError("empty host")
    if _is_ip(h):
        return str(ipaddress.ip_address(h))
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ValueError(f"bad hostname {host!r}") from e
    return h


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def host_of(target: str) -> str:
    """Lấy host từ host | ip | host:port | ip:port/tcp | URL | [v6]:port."""
    t = target.strip()
    if "://" in t:
        return norm_host(urlsplit(t).hostname or "")
    t = t.split("/", 1)[0]
    if t.startswith("["):
        return norm_host(t[1:t.index("]")])
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return norm_host(t)


def match_domain(host: str, pattern: str) -> bool:
    p = pattern.strip().lower().rstrip(".")
    if p.startswith("*."):
        base = norm_host(p[2:])
        return host.endswith("." + base)
    return host == norm_host(p)


class Scope:
    def __init__(self, cfg: ScopeConfig, sha256: str = ""):
        self.cfg = cfg
        self.sha256 = sha256
        self.inc_nets = [ipaddress.ip_network(c, strict=False) for c in cfg.include.cidrs]
        self.exc_nets = [ipaddress.ip_network(c, strict=False) for c in cfg.exclude.cidrs]
        # IP/host được dẫn xuất từ DB sau stage scope_filter (host in-scope resolve ra IP)
        self.derived_ips: set[str] = set()
        self.third_party_hosts: set[str] = set()
        self.blocked: dict[str, str] = {}   # host/ip -> lý do scope_filter loại

    @classmethod
    def load(cls, path: Path | str) -> "Scope":
        cfg, sha = load_scope_file(Path(path))
        return cls(cfg, sha)

    # ---------- thời gian / mode ----------
    def active_allowed(self, now: datetime | None = None) -> Decision:
        now = now or datetime.now(timezone.utc)
        if self.cfg.mode != "active":
            return Decision(False, "mode=passive")
        if now < self.cfg.valid_from:
            return Decision(False, f"chưa tới valid_from {self.cfg.valid_from.isoformat()}")
        if now > self.cfg.valid_until:
            return Decision(False, f"đã hết hạn cấp phép valid_until {self.cfg.valid_until.isoformat()}")
        return Decision(True, "ok")

    # ---------- domain / IP ----------
    def domain_excluded(self, host: str) -> bool:
        return any(match_domain(host, p) for p in self.cfg.exclude.domains)

    def domain_included(self, host: str) -> bool:
        return any(match_domain(host, p) for p in self.cfg.include.domains)

    def ip_excluded(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.exc_nets)

    def ip_in_cidrs(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.inc_nets)

    def root_domains(self) -> list[str]:
        out: list[str] = []
        for d in self.cfg.include.domains:
            r = norm_host(d[2:] if d.startswith("*.") else d)
            if r not in out:
                out.append(r)
        return out

    def check_host(self, host: str, ips: list[str] | None = None, cnames: list[str] | None = None) -> Decision:
        """Quyết định cho một hostname đã resolve (dùng ở stage scope_filter)."""
        h = norm_host(host)
        if _is_ip(h):
            return self.check_ip(h)
        if self.domain_excluded(h):
            return Decision(False, "exclude.domains")
        if not self.domain_included(h):
            return Decision(False, "không khớp include.domains")
        ips = ips or []
        if any(self.ip_excluded(i) for i in ips):
            return Decision(False, "resolve tới IP trong exclude.cidrs")
        if not ips:
            return Decision(True, "domain in-scope nhưng không resolve (chỉ passive)", third_party=True)
        foreign_cname = [c for c in (cnames or []) if not self.domain_included(norm_host(c))]
        outside = self.inc_nets and not all(self.ip_in_cidrs(i) for i in ips)
        if foreign_cname and (outside or not self.inc_nets):
            return Decision(True, f"CNAME bên thứ ba ({foreign_cname[0]}) -> chỉ passive", third_party=True)
        return Decision(True, "include.domains")

    def check_ip(self, ip: str) -> Decision:
        ip = norm_host(ip)
        if self.ip_excluded(ip):
            return Decision(False, "exclude.cidrs")
        if self.ip_in_cidrs(ip):
            return Decision(True, "include.cidrs")
        if ip in self.derived_ips:
            return Decision(True, "resolve từ host in-scope")
        return Decision(False, "IP ngoài include.cidrs và không thuộc host in-scope")

    def check(self, target: str, active: bool = True) -> Decision:
        """Kiểm tra target bất kỳ (host, ip, host:port, URL) trước khi gửi cho tool."""
        if active:
            a = self.active_allowed()
            if not a.allowed:
                return a
        try:
            h = host_of(target)
        except ValueError as e:
            return Decision(False, str(e))
        if "*" in target:
            return Decision(False, "wildcard không được phép làm target")
        if h in self.blocked:
            return Decision(False, f"scope_filter: {self.blocked[h]}")
        if _is_ip(h):
            return self.check_ip(h)
        if self.domain_excluded(h):
            return Decision(False, "exclude.domains")
        if not self.domain_included(h):
            return Decision(False, "không khớp include.domains")
        if active and h in self.third_party_hosts:
            return Decision(False, "third_party: chỉ passive")
        return Decision(True, "include.domains")

    def filter_targets(self, targets, active: bool = True, allow_empty: bool = False) -> list[str]:
        out, seen = [], set()
        for t in targets:
            t = str(t).strip()
            if not t or t in seen:
                continue
            seen.add(t)
            if self.check(t, active=active).allowed:
                out.append(t)
        if not out and not allow_empty:
            raise ScopeError("empty target list")
        return out
