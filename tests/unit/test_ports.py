"""Port thực tế = giao của profile và scope; scope luôn là trần."""
from types import SimpleNamespace

import pytest

from reconpilot.config import Limits, Profile, port_count
from reconpilot.pipeline import RunContext


def eff(profile_ports: str, scope_ports: str) -> str:
    ctx = SimpleNamespace(profile=Profile(stages=[], ports=profile_ports),
                          scope=SimpleNamespace(cfg=SimpleNamespace(limits=Limits(ports=scope_ports))))
    return RunContext.ports.fget(ctx)


@pytest.mark.parametrize("profile,scope,expected", [
    ("full", "top-1000", "top-1000"),          # scope hạ thấp profile
    ("top-100", "full", "top-100"),
    ("full", "8080", "8080"),                  # danh sách trong scope là tuyệt đối
    ("80,443", "top-100", "80,443"),           # danh sách trong profile nằm trong trần
    ("1-5000", "top-1000", "top-1000"),        # vượt trần -> dùng trần của scope
    ("top-1000", "none", "none"),
    ("none", "full", "none"),
])
def test_effective_ports(profile, scope, expected):
    assert eff(profile, scope) == expected


def test_port_count():
    assert port_count("80,443,8000-8009") == 12


@pytest.mark.parametrize("bad", ["80;id", "0", "70000", "90-80", "top-5", "80,,81"])
def test_bad_ports_rejected(bad):
    with pytest.raises(ValueError):
        Limits(ports=bad)
