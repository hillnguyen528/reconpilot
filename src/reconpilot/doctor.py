"""reconpilot doctor: binary, phiên bản, nuclei templates, quyền naabu, workspace, scope."""
from __future__ import annotations

import os
import platform
import re
import subprocess
import time
from pathlib import Path

from .runner import which

TOOLS = {
    # tool: (min version, cờ in version, lệnh cài)
    "subfinder": ("2.6.0", "-version", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    "dnsx": ("1.2.0", "-version", "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    "naabu": ("2.3.0", "-version", "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    "httpx": ("1.6.0", "-version", "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    "katana": ("1.1.0", "-version", "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    "nuclei": ("3.2.0", "-version", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    "tlsx": ("1.1.0", "-version", "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest"),
    "gau": ("2.2.0", "--version", "go install github.com/lc/gau/v2/cmd/gau@latest"),
    "nmap": ("7.80", "--version", "brew install nmap  # hoặc: sudo apt install -y nmap"),
}
REQUIRED = {"nmap"}   # thiếu tool khác thì stage tương ứng bị skip / dùng fallback


def _ver(text: str) -> str | None:
    m = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", text)
    return m.group(1) if m else None


def _ge(a: str, b: str) -> bool:
    pa, pb = [int(x) for x in a.split(".")], [int(x) for x in b.split(".")]
    pa += [0] * (3 - len(pa))
    pb += [0] * (3 - len(pb))
    return pa >= pb


def run_doctor(ws=None) -> int:
    errors = 0
    ok, warn, bad = "\033[32m✓\033[0m", "\033[33m!\033[0m", "\033[31m✗\033[0m"
    print("Binary:")
    for tool, (minv, flag, fix) in TOOLS.items():
        path = which(tool)
        if not path:
            mark = bad if tool in REQUIRED else warn
            errors += tool in REQUIRED
            print(f"  {mark} {tool:<10} không tìm thấy  -> {fix}")
            continue
        try:
            out = subprocess.run([path, flag], capture_output=True, text=True, timeout=20)
            v = _ver(re.sub(r"\x1b\[[0-9;]*m", "", out.stdout + out.stderr))
        except Exception:
            v = None
        if v and not _ge(v, minv):
            print(f"  {warn} {tool:<10} {v} < {minv} (tối thiểu)  -> {fix}")
        else:
            print(f"  {ok} {tool:<10} {v or '?'}  {path}")

    print("Nuclei templates:")
    tdirs = [Path.home() / "nuclei-templates", Path.home() / ".local/nuclei-templates"]
    tdir = next((d for d in tdirs if d.exists()), None)
    if not tdir:
        print(f"  {warn} chưa có templates -> nuclei -update-templates")
    else:
        age = (time.time() - max((tdir / f).stat().st_mtime for f in ("TEMPLATES-STATS.json", ".")
                                  if (tdir / f).exists())) / 86400
        print(f"  {ok if age <= 7 else warn} {tdir} cập nhật {age:.1f} ngày trước"
              + ("" if age <= 7 else "  -> nuclei -update-templates"))

    print("Quyền naabu (SYN scan):")
    naabu = which("naabu")
    if naabu:
        if getattr(os, "geteuid", lambda: -1)() == 0:
            print(f"  {ok} chạy bằng root")
        elif platform.system() == "Linux":
            caps = subprocess.run(["getcap", naabu], capture_output=True, text=True).stdout
            if "cap_net_raw" in caps:
                print(f"  {ok} {caps.strip()}")
            else:
                print(f"  {warn} thiếu CAP_NET_RAW, sẽ dùng connect scan  -> sudo setcap cap_net_raw,cap_net_admin=eip {naabu}")
        else:
            print(f"  {warn} {platform.system()}: không root -> connect scan (chậm hơn, vẫn đúng)"
                  + ("; Windows nên chạy trong WSL2" if platform.system() == "Windows" else ""))

    print("Workspace / scope:")
    if ws is None:
        print(f"  {warn} chưa init  -> reconpilot init --scope configs/scope.yaml")
    else:
        try:
            test = ws.path / ".write_test"
            test.write_text("x")
            test.unlink()
            print(f"  {ok} {ws.path} ghi được")
        except OSError as e:
            errors += 1
            print(f"  {bad} {ws.path} không ghi được: {e}")
        try:
            sc = ws.scope()
            a = sc.active_allowed()
            print(f"  {ok} scope hợp lệ: {sc.cfg.engagement}, mode={sc.cfg.mode}, hạn tới {sc.cfg.valid_until}")
            if not a.allowed:
                print(f"  {warn} stage active sẽ bị từ chối: {a.reason}")
        except Exception as e:
            errors += 1
            print(f"  {bad} scope lỗi: {e}  -> sửa {ws.meta.get('scope_path')}")
    print("OK" if not errors else f"{errors} lỗi cần sửa")
    return errors
