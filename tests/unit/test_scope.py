from datetime import datetime, timedelta, timezone

import pytest

from reconpilot.config import ScopeConfig
from reconpilot.scope import Scope, ScopeError, host_of, match_domain, norm_host

NOW = datetime.now(timezone.utc)


def make(mode="active", valid_from=None, valid_until=None, **over) -> Scope:
    data = {
        "engagement": "acme-2026-12", "authorized_by": "A", "authorization_ref": "SOW-1",
        "valid_from": valid_from or NOW - timedelta(days=1), "valid_until": valid_until or NOW + timedelta(days=1),
        "mode": mode,
        "include": {"domains": ["acme.vn", "*.acme.vn"], "cidrs": ["203.0.113.0/26"]},
        "exclude": {"domains": ["payment.acme.vn", "*.internal.acme.vn"], "cidrs": ["203.0.113.8/29"]},
    }
    data.update(over)
    return Scope(ScopeConfig.model_validate(data))


S = make()


@pytest.mark.parametrize("target,allowed", [
    ("acme.vn", True),
    ("www.acme.vn", True),
    ("a.b.c.acme.vn", True),
    ("WWW.ACME.VN", True),                       # lowercase
    ("www.acme.vn.", True),                      # dấu chấm cuối
    ("acme.vn.evil.com", False),                 # hậu tố giả
    ("evilacme.vn", False),                      # không phải subdomain
    ("acme.vn.", True),
    ("example.com", False),
    ("payment.acme.vn", False),                  # exclude thắng include
    ("PAYMENT.acme.vn", False),
    ("x.internal.acme.vn", False),               # exclude wildcard
    ("internal.acme.vn", True),                  # *.internal không khớp chính nó
    ("https://www.acme.vn/login?x=1", True),     # URL
    ("http://payment.acme.vn/", False),
    ("www.acme.vn:8443", True),                  # host:port
    ("203.0.113.5", True),                       # trong CIDR
    ("203.0.113.63", True),
    ("203.0.113.64", False),                     # ngoài /26
    ("203.0.113.9", False),                      # exclude CIDR thắng
    ("203.0.113.5:443/tcp", True),
    ("http://203.0.113.10:8080/", False),
    ("198.51.100.1", False),
    ("*.acme.vn", False),                        # wildcard không phải target
    ("", False),
    ("bücher.acme.vn", True),                    # IDNA
    ("[2001:db8::1]:443", False),
])
def test_check(target, allowed):
    assert S.check(target).allowed is allowed


def test_norm_host_idna():
    assert norm_host("Bücher.acme.vn.") == "xn--bcher-kva.acme.vn"


def test_host_of_variants():
    assert host_of("https://WWW.acme.vn:8443/a") == "www.acme.vn"
    assert host_of("1.2.3.4:80/tcp") == "1.2.3.4"
    assert host_of("[2001:db8::1]:443") == "2001:db8::1"


def test_match_domain_wildcard_not_root():
    assert not match_domain("acme.vn", "*.acme.vn")
    assert match_domain("x.acme.vn", "*.acme.vn")


def test_passive_mode_blocks_active():
    s = make(mode="passive")
    assert not s.check("www.acme.vn").allowed
    assert s.check("www.acme.vn", active=False).allowed


def test_expired_blocks_active():
    s = make(valid_from=NOW - timedelta(days=10), valid_until=NOW - timedelta(days=1))
    d = s.check("www.acme.vn")
    assert not d.allowed and "hết hạn" in d.reason
    assert s.check("www.acme.vn", active=False).allowed


def test_not_yet_valid():
    s = make(valid_from=NOW + timedelta(days=1), valid_until=NOW + timedelta(days=2))
    assert not s.active_allowed().allowed


def test_third_party_cname_passive_only():
    d = S.check_host("cdn.acme.vn", ips=["104.16.1.1"], cnames=["acme.cdn.cloudflare.net"])
    assert d.allowed and d.third_party


def test_cname_inside_scope_not_third_party():
    d = S.check_host("a.acme.vn", ips=["203.0.113.5"], cnames=["b.acme.vn"])
    assert d.allowed and not d.third_party


def test_resolves_to_excluded_cidr():
    assert not S.check_host("x.acme.vn", ips=["203.0.113.9"]).allowed


def test_unresolved_host_passive_only():
    d = S.check_host("ghost.acme.vn", ips=[])
    assert d.allowed and d.third_party


def test_third_party_host_blocked_for_active():
    s = make()
    s.third_party_hosts = {"cdn.acme.vn"}
    assert not s.check("https://cdn.acme.vn/").allowed
    assert s.check("https://cdn.acme.vn/", active=False).allowed


def test_derived_ip_allowed():
    s = make()
    assert not s.check("192.0.2.10").allowed
    s.derived_ips = {"192.0.2.10"}
    assert s.check("192.0.2.10").allowed


def test_blocked_by_scope_filter():
    s = make()
    s.blocked = {"old.acme.vn": "out-of-scope"}
    assert not s.check("old.acme.vn").allowed


def test_filter_targets_empty_raises():
    with pytest.raises(ScopeError):
        S.filter_targets(["evil.com", "payment.acme.vn"])


def test_filter_targets_dedup_and_filter():
    assert S.filter_targets(["www.acme.vn", "www.acme.vn", "evil.com"]) == ["www.acme.vn"]


def test_root_domains():
    assert S.root_domains() == ["acme.vn"]


def test_naive_datetime_rejected():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        make(valid_from=datetime(2026, 1, 1), valid_until=datetime(2027, 1, 1))
