"""Điểm tin cậy 0–100 cho finding (bảng tín hiệu trong spec)."""
from __future__ import annotations

BASE_DIRECT = 80        # header / TLS misconfig đo trực tiếp
BASE_CONTENT = 60       # template nuclei có matcher nội dung hoặc extractor
BASE_VERSION = 30       # chỉ khớp theo phiên bản

REPRODUCED = 20
SECOND_SIGNAL = 10
SOFT404 = -40
WAF_BLOCK = -30
WILDCARD = -40

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 0}


def clamp(v: int) -> int:
    return max(0, min(100, v))


def status_for(score: int) -> str:
    if score >= 70:
        return "confirmed"
    if score >= 40:
        return "likely"
    return "unverified"


def nuclei_base(event: dict) -> int:
    """Phân loại base score từ một dòng JSONL của nuclei."""
    info = event.get("info") or {}
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    has_extract = bool(event.get("extracted-results"))
    has_matcher = bool(event.get("matcher-name")) or event.get("matcher-status") is True
    version_only = ("cve" in tags or info.get("classification", {}).get("cve-id")) and \
        any(t in tags for t in ("version", "tech", "detect")) and not has_extract
    if version_only:
        return BASE_VERSION
    if has_extract or has_matcher or event.get("type") in ("http", "network", "ssl", "dns"):
        return BASE_CONTENT
    return BASE_VERSION
