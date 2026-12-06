"""Tạo engagement từ một target (IP, CIDR nhỏ, domain hoặc URL) cho lệnh `/recon` của OpenCode.

Không bỏ qua cổng cấp phép: người gọi phải cung cấp `authorized_by` và `authorization_ref`; scope sinh ra
chỉ chứa đúng target đó (domain kèm subdomain nếu được chọn), có hạn giờ và giới hạn thận trọng.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from .config import PORT_LIMIT, check_ports, port_count
from .scope import norm_host
from .workspace import Workspace, workspace_root

MAX_IPV4_PREFIX = 24          # CIDR lớn nhất cho phép: /24 (256 địa chỉ)
MAX_IPV6_PREFIX = 120
MAX_HOURS = 72
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


class TargetError(ValueError):
    pass


def parse_target(raw: str) -> tuple[str, str]:
    """Trả về (kind, value): kind là 'ip', 'cidr' hoặc 'domain'. URL được rút về host."""
    t = (raw or "").strip().strip("/")
    if not t:
        raise TargetError("target rỗng")
    if "*" in t or any(c.isspace() for c in t) or "," in t:
        raise TargetError("chỉ nhận một target, không wildcard / dấu cách / dấu phẩy")
    if "://" in t:
        t = t.split("://", 1)[1]
    if "/" in t and not re.match(r"^[0-9a-fA-F:.]+/\d{1,3}$", t):
        t = t.split("/", 1)[0]              # bỏ path của URL
    if t.startswith("[") and "]" in t:      # [IPv6]:port
        t = t[1:t.index("]")]
    elif t.count(":") == 1:                 # host:port
        t = t.split(":", 1)[0]
    if "/" in t:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            raise TargetError(f"CIDR không hợp lệ: {raw}") from None
        limit = MAX_IPV4_PREFIX if net.version == 4 else MAX_IPV6_PREFIX
        if net.prefixlen < limit:
            raise TargetError(f"CIDR quá rộng (tối đa /{limit}); dùng scope.yaml + `reconpilot init` cho dải lớn")
        return ("ip", f"{net.network_address}") if net.num_addresses == 1 else ("cidr", str(net))
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        pass
    else:
        if ip.is_unspecified or ip.is_multicast or (ip.version == 4 and str(ip) == "255.255.255.255"):
            raise TargetError(f"địa chỉ không quét được: {ip}")
        return "ip", str(ip)
    host = norm_host(t)
    if not DOMAIN_RE.match(host) or host.rsplit(".", 1)[-1].isdigit():
        raise TargetError(f"không phải IP, CIDR hay domain hợp lệ: {raw}")
    return "domain", host


def engagement_name(kind: str, value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", value)


def build_scope(target: str, authorized_by: str, authorization_ref: str, mode: str = "active", hours: int = 8,
                include_subdomains: bool = True, ports: str = "top-1000", now: datetime | None = None) -> dict:
    kind, value = parse_target(target)
    if len(authorized_by.strip()) < 3 or len(authorization_ref.strip()) < 3:
        raise TargetError("cần authorized_by và authorization_ref (ai cấp phép, căn cứ: hợp đồng/ticket/email/URL)")
    if mode not in ("passive", "active"):
        raise TargetError("mode phải là passive hoặc active")
    if not 1 <= hours <= MAX_HOURS:
        raise TargetError(f"hours phải trong 1–{MAX_HOURS}")
    ports = check_ports(ports)
    if ports == "full" or (ports not in PORT_LIMIT and port_count(ports) > PORT_LIMIT["top-1000"]):
        raise TargetError("ports tối đa top-1000 khi tạo nhanh; quét full port cần scope.yaml riêng")
    now = now or datetime.now(timezone.utc)
    include: dict[str, list[str]] = {"domains": [], "cidrs": []}
    if kind == "domain":
        include["domains"] = [value] + ([f"*.{value}"] if include_subdomains else [])
    else:
        net = ipaddress.ip_network(value, strict=False)
        include["cidrs"] = [str(net)]
    return {
        "engagement": engagement_name(kind, value),
        "authorized_by": authorized_by.strip()[:200],
        "authorization_ref": authorization_ref.strip()[:500],
        "valid_from": (now - timedelta(minutes=5)).isoformat(timespec="seconds"),
        "valid_until": (now + timedelta(hours=hours)).isoformat(timespec="seconds"),
        "mode": mode,
        "include": include,
        "exclude": {"domains": [], "cidrs": []},
        "limits": {"rps_per_host": 5, "max_concurrency": 10, "ports": ports,
                   "nuclei_severity": ["low", "medium", "high", "critical"],
                   "nuclei_exclude_tags": ["dos", "fuzz", "intrusive", "brute-force"]},
    }


def create_engagement(target: str, authorized_by: str, authorization_ref: str, **kw) -> tuple[Workspace, dict]:
    """Ghi scope vào workspace/<engagement>/scope.yaml, tạo (hoặc cập nhật) workspace và đặt làm hiện hành."""
    data = build_scope(target, authorized_by, authorization_ref, **kw)
    d = workspace_root() / data["engagement"]
    d.mkdir(parents=True, exist_ok=True)
    path: Path = d / "scope.yaml"
    header = ("# Sinh tự động bởi engagement_init (lệnh /recon). Sửa tay được; chạy lại /recon sẽ ghi đè.\n")
    path.write_text(header + yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return Workspace.create(path), data
