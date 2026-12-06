"""Parser cho output của từng tool. Mỗi hàm nhận các dòng thô, trả về dict chuẩn hóa.

Parser đọc theo dòng, bỏ qua dòng hỏng (không làm chết stage).
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Iterable, Iterator


def _jsonl(lines: Iterable[str]) -> Iterator[tuple[int, dict]]:
    for i, line in enumerate(lines, 1):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            yield i, json.loads(line)
        except json.JSONDecodeError:
            continue


def subfinder(lines: Iterable[str]) -> list[str]:
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                line = json.loads(line).get("host", "")
            except json.JSONDecodeError:
                continue
        if line:
            out.append(line.lower().rstrip("."))
    return sorted(set(out))


def dnsx(lines: Iterable[str]) -> list[dict]:
    out = []
    for _, e in _jsonl(lines):
        host = (e.get("host") or "").lower().rstrip(".")
        if not host:
            continue
        out.append({
            "host": host,
            "a": e.get("a") or [],
            "aaaa": e.get("aaaa") or [],
            "cname": [c.lower().rstrip(".") for c in (e.get("cname") or [])],
            "status": e.get("status_code"),
        })
    return out


def naabu(lines: Iterable[str]) -> list[dict]:
    out = []
    for _, e in _jsonl(lines):
        port = e.get("port")
        if isinstance(port, dict):  # định dạng cũ
            port = port.get("Port")
        ip = e.get("ip") or e.get("host")
        if not ip or not port:
            continue
        out.append({"host": e.get("host") or ip, "ip": ip, "port": int(port),
                    "proto": (e.get("protocol") or "tcp").lower()})
    return out


def nmap_xml(text: str) -> list[dict]:
    out = []
    if not text.strip():
        return out
    root = ET.fromstring(text)
    for h in root.iter("host"):
        addr = next((a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        for p in h.iter("port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            out.append({
                "ip": addr, "port": int(p.get("portid")), "proto": p.get("protocol", "tcp"),
                "name": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": " ".join(x for x in [svc.get("version"), svc.get("extrainfo")] if x) if svc is not None else None,
                "cpe": [c.text for c in svc.iter("cpe")] if svc is not None else [],
            })
    return out


def split_tech(t: str) -> tuple[str, str | None]:
    if ":" in t:
        name, ver = t.rsplit(":", 1)
        return name.strip(), ver.strip() or None
    return t.strip(), None


def _looks_ip(v) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(v or "")
        return True
    except ValueError:
        return False


def strip_default_port(url: str) -> str:
    for scheme, port in (("http://", ":80"), ("https://", ":443")):
        if url.startswith(scheme):
            rest = url[len(scheme):]
            host, sep, path = rest.partition("/")
            if host.endswith(port):
                host = host[: -len(port)]
            return scheme + host + (sep + path if sep else "")
    return url


def httpx(lines: Iterable[str]) -> list[dict]:
    out = []
    for i, e in _jsonl(lines):
        url = e.get("url")
        if not url:
            continue
        tls = e.get("tls") or {}
        hashes = e.get("hash") or {}
        out.append({
            "line": i,
            "url": strip_default_port(url.rstrip("/")),
            "input": e.get("input"),
            "host": e.get("host"),
            "port": int(e["port"]) if str(e.get("port", "")).isdigit() else None,
            "scheme": e.get("scheme"),
            "status": e.get("status_code"),
            "title": e.get("title"),
            "server": e.get("webserver"),
            "tech": [split_tech(t) for t in (e.get("tech") or [])],
            "cdn": e.get("cdn_name") or (e.get("cdn_type") if e.get("cdn") else None),
            "tls_issuer": tls.get("issuer_cn") or tls.get("issuer_dn"),
            "content_hash": hashes.get("body_sha256") or hashes.get("body_md5"),
            "favicon": e.get("favicon"),
            "ip": e.get("host_ip") or (e.get("host") if _looks_ip(e.get("host")) else None),
            "ips": e.get("a") or [],
        })
    return out


def katana(lines: Iterable[str]) -> list[str]:
    out = []
    for _, e in _jsonl(lines):
        u = (e.get("request") or {}).get("endpoint") or e.get("endpoint")
        if u:
            out.append(u)
    return out


def gau(lines: Iterable[str]) -> list[str]:
    out = []
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            try:
                line = json.loads(line).get("url", "")
            except json.JSONDecodeError:
                continue
        if line.startswith(("http://", "https://")):
            out.append(line)
    return out


def nuclei(lines: Iterable[str]) -> list[tuple[int, dict]]:
    return [(i, e) for i, e in _jsonl(lines) if e.get("template-id")]


def tlsx(lines: Iterable[str]) -> list[tuple[int, dict]]:
    return [(i, e) for i, e in _jsonl(lines) if e.get("host")]
