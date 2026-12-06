"""Parser test với output thật (quét scanme.nmap.org, 2026-12-06)."""
from pathlib import Path

from reconpilot import parsers
from reconpilot.stages.vulns import fingerprint, normalize_url

FX = Path(__file__).resolve().parent.parent / "fixtures"


def lines(name: str) -> list[str]:
    return (FX / name).read_text(encoding="utf-8").splitlines()


def test_dnsx():
    recs = parsers.dnsx(lines("dnsx.jsonl"))
    assert recs[0]["host"] == "scanme.nmap.org"
    assert "45.33.32.156" in recs[0]["a"]
    assert recs[0]["aaaa"]


def test_naabu():
    ports = {p["port"] for p in parsers.naabu(lines("naabu.jsonl"))}
    assert {22, 80} <= ports


def test_naabu_old_format():
    out = parsers.naabu(['{"host":"a","ip":"1.2.3.4","port":{"Port":443,"Protocol":0}}'])
    assert out == [{"host": "a", "ip": "1.2.3.4", "port": 443, "proto": "tcp"}]


def test_httpx():
    e = parsers.httpx(lines("httpx.jsonl"))[0]
    assert e["url"] == "http://scanme.nmap.org"          # bỏ :80 mặc định
    assert e["status"] == 200
    assert e["ip"] == "45.33.32.156"
    assert ("Apache HTTP Server", "2.4.7") in e["tech"]
    assert e["content_hash"] and e["favicon"]


def test_katana():
    urls = parsers.katana(lines("katana.jsonl"))
    assert urls and all(u.startswith("http://scanme.nmap.org") for u in urls)


def test_gau():
    assert parsers.gau(lines("gau.jsonl"))[0] == "http://scanme.nmap.org/robots.txt"


def test_nmap_xml():
    xml = (FX / "nmap_sv.xml").read_text()
    svc = {p["port"]: p for p in parsers.nmap_xml(xml)}
    assert svc[22]["product"] == "OpenSSH"
    assert svc[80]["name"] == "http"


def test_nuclei():
    evs = parsers.nuclei(lines("nuclei.jsonl"))
    assert evs and all("template-id" in e for _, e in evs)


def test_bad_lines_ignored():
    assert parsers.dnsx(["not json", "{broken", ""]) == []


def test_normalize_url():
    assert normalize_url("HTTP://Example.com:80/a?b=2&a=1&_=123") == "http://example.com/a?a=1&b=2"
    assert normalize_url("https://x.com:443") == "https://x.com/"
    assert normalize_url("https://x.com:8443/") == "https://x.com:8443/"


def test_fingerprint_stable():
    assert fingerprint("t", "http://a.com/?_=1", "m") == fingerprint("t", "http://A.com:80/", "m")
