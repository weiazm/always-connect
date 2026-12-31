#!/usr/bin/env python3
"""Emergency script fault-injection harness (Parent #10: reset-network.sh, dev-helper.sh recover, uninstall.sh).

Sandboxes all three emergency recovery scripts against the unified fault stubs
(`core/scripts/fault-stubs/stub_core.py`) with seeded blocked PF + tunnel default
route + stale scutil DNS + guard.json state:
  1. Records every external command call made by each script (`--record-only`).
  2. Automatically injects `fail` (exit 1) and `hang` (sleep 30s, outer timeout 12s)
     on EVERY recorded external command call, verifying that:
     - the script does NOT abort halfway or hang indefinitely leaving PF blocked
       or default route stuck on utun99.

Usage:
  python3 scripts/emergency-fault-test.py [--record-only] [--script NAME] [--jobs J]
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "scripts" / "fault-stubs"))
import driver  # noqa: E402
sys.path.insert(0, str(ROOT / "scripts"))
import test_jail  # noqa: E402

EMERGENCY_TOOLS = (
    "pfctl",
    "route",
    "netstat",
    "scutil",
    "ifconfig",
    "launchctl",
    "ipconfig",
    "dscacheutil",
    "killall",
    "pkill",
    "pgrep",
    "curl",
    "osascript",
    "plutil",
)

SCRIPTS = (
    "reset-network-desktop",
    "reset-network",
    "dev-helper-recover",
    "uninstall-with-reset",
    "uninstall-no-reset",
)


def _swap(text: str, old: str, new: str) -> str:
    """Redirect a real path of the script into the sandbox. A miss is fatal: when
    uninstall.sh reworded its root seam, a silent no-op replace here made this test
    run `rm -rf /Applications/AlwaysConnect.app` on the developer's own Mac (§168)."""
    if old not in text:
        raise RuntimeError(f"sandbox redirect no longer matches the script, refusing to run it: {old!r}")
    return text.replace(old, new)


# On top of what every jailed test is denied: the stubs stand in for these, and
# /bin/rm is replaced by the logging shim, so nothing may start the real ones.
DENIED_TOOLS = [
    *test_jail.SYSTEM_TOOLS, "/bin/rm", "/usr/bin/dscacheutil",
]


def _jail(sb: dict[str, Path], cmd: list[str]) -> list[str]:
    return test_jail.jailed(cmd, [sb["base"]], DENIED_TOOLS)


def _deletion_errors(sb: dict[str, Path]) -> list[str]:
    base = str(sb["base"].resolve()) + "/"
    inside, refused = test_jail.deletions(sb["rm_log"])
    return [f"script tried to delete outside the sandbox: {p}" for p in [*refused, *(p for p in inside if not p.startswith(base))]]


def _install_emergency_sandbox(base: Path) -> dict[str, Path]:
    stub_root = driver.install_stubs(base / "stubs")
    py = sys.executable or "/usr/bin/python3"
    for tool in EMERGENCY_TOOLS:
        w = stub_root / tool
        w.write_text(
            f"#!/bin/sh\nexec '{py}' '{driver.STUB_CORE}' '{stub_root}' '{tool}' \"$@\"\n",
            encoding="utf-8",
        )
        w.chmod(w.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    fake_root = base / "fsroot"
    support = fake_root / "Library" / "Application Support" / "AlwaysConnect"
    support.mkdir(parents=True, exist_ok=True)
    home = fake_root / "Users" / "sandbox"
    (home / "Desktop").mkdir(parents=True, exist_ok=True)
    (home / "Desktop" / "AlwaysConnect 恢复网络.command").write_text(
        "#!/bin/bash\n# AlwaysConnect emergency network reset\n", encoding="utf-8"
    )
    app_contents = fake_root / "Applications" / "AlwaysConnect.app" / "Contents"
    app_contents.mkdir(parents=True, exist_ok=True)
    (app_contents / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.alwaysconnect.app</string></dict></plist>\n',
        encoding="utf-8",
    )
    scripts_dir = base / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    # Seed dirty blocked network state: PF anchor blocking + token 10001 + utun99 default + stale DNS + guard.json.
    (stub_root / "current.rules").write_text(
        "pass out quick on lo0 all\nblock drop out quick all\n", encoding="utf-8"
    )
    (stub_root / "pf-state.json").write_text(
        json.dumps({"enabled": True, "next_token": 1, "tokens": ["10001"], "direct_table": []}) + "\n",
        encoding="utf-8",
    )
    (stub_root / "fake-routes.json").write_text(
        json.dumps(
            {
                "routes": [
                    {"dst": "default", "gateway": "link#62", "flags": "US", "netif": "utun99"},
                    {"dst": "198.51.100.7", "gateway": "192.0.2.1", "flags": "UGHS", "netif": "en0"},
                    {"dst": "192.0.2", "gateway": "link#4", "flags": "UCS", "netif": "en0"},
                ],
                "interfaces": {
                    "en0": {"network": "192.0.2.0/24", "ip": "192.0.2.10", "link": "link#4"},
                    "lo0": {"network": "127.0.0.0/8", "ip": "127.0.0.1", "link": "link#1"},
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (stub_root / "fake-scutil.json").write_text(
        json.dumps(
            {
                "keys": {
                    "State:/Network/Service/utun99/DNS": {"ServerAddresses": ["10.9.0.53"]},
                    "State:/Network/Service/AlwaysConnect-Proxy/DNS": {"ServerAddresses": ["127.0.0.1"]},
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (support / "guard.json").write_text(
        json.dumps({"bootSession": "B1", "token": "10001", "holder": "own:1", "connected": False}) + "\n",
        encoding="utf-8",
    )
    (support / "pf-release-token").write_text("10001\n", encoding="utf-8")

    stage = base / "stage"
    stage.mkdir(parents=True, exist_ok=True)
    rm_log = base / "deletions.log"
    rm_shim = test_jail.install_rm_shim(stub_root, [base], rm_log)

    # Patch scripts to run non-root inside sandbox without touching real host files or binaries.
    def patch_script(src: Path, dst: Path) -> None:
        text = src.read_text(encoding="utf-8")
        # Redirects that decide which files get written or deleted must all match.
        if src.name != "dev-helper.sh":
            text = _swap(text, "/bin/rm", str(rm_shim))
        if src.name == "reset-network.sh":
            text = _swap(text, 'SUPPORT="/Library/Application Support/AlwaysConnect"', f'SUPPORT="{support}"')
            text = _swap(text, "base=/private/tmp", f'base="{stage}"')
        elif src.name == "uninstall.sh":
            text = _swap(text, 'R=""\nTESTING=0\n', f'R="{fake_root}"\nTESTING=0\n')
            text = _swap(
                text,
                'USER_HOME=$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk \'{print $2}\')',
                f'USER_HOME="{home}"',
            )
            text = _swap(text, "base=/private/tmp", f'base="{stage}"')
            text = _swap(text, "BASE=/private/tmp", f'BASE="{stage}"')
            text = _swap(text, "TEMP_BASES=(/private/var/root /private/tmp)", f'TEMP_BASES=("{stage}")')
        # Redirect absolute macOS system paths to sandboxed equivalents.
        text = text.replace('"/Library/Application Support/AlwaysConnect"', f'"{support}"')
        text = text.replace('"/Library/Application Support/AlwaysConnect-hysteria"', f'"{fake_root}/Library/Application Support/AlwaysConnect-hysteria"')
        text = text.replace('ROUTE_HELPER=/Library/PrivilegedHelperTools/$LABEL', f'ROUTE_HELPER="{fake_root}/nonexistent-helper"')
        text = text.replace('PLIST=/Library/LaunchDaemons/$LABEL.plist', f'PLIST="{fake_root}/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist"')
        text = text.replace('/sbin/pfctl', str(stub_root / 'pfctl'))
        text = text.replace('/sbin/route', str(stub_root / 'route'))
        text = text.replace('/usr/sbin/netstat', str(stub_root / 'netstat'))
        text = text.replace('/usr/sbin/scutil', str(stub_root / 'scutil'))
        text = text.replace('/sbin/ifconfig', str(stub_root / 'ifconfig'))
        text = text.replace('/usr/sbin/ipconfig', str(stub_root / 'ipconfig'))
        text = text.replace('/usr/bin/plutil', str(stub_root / 'plutil'))
        text = text.replace('/usr/bin/dscacheutil', str(stub_root / 'dscacheutil'))
        text = text.replace('/usr/bin/killall', str(stub_root / 'killall'))
        text = text.replace('/usr/bin/pkill', str(stub_root / 'pkill'))
        text = text.replace('/usr/bin/pgrep', str(stub_root / 'pgrep'))
        text = text.replace('/bin/launchctl', str(stub_root / 'launchctl'))
        # Skip root check & sleeps so sandbox runs as normal user in <1s.
        text = text.replace('if [ $DRY = 0 ] && [ "$(id -u)" != 0 ]; then', 'if false; then')
        text = text.replace('if [ $TESTING = 0 ] && [ $DRY = 0 ] && [ "$(id -u)" != 0 ]; then', 'if false; then')
        text = text.replace('need_root() { [ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }; }', 'need_root() { :; }')
        text = text.replace('[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }', ':')
        text = text.replace('[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }', ':')
        text = text.replace('sleep 2', 'sleep 0.02')
        dst.write_text(text, encoding="utf-8")
        dst.chmod(0o700)

    patch_script(ROOT / "scripts" / "reset-network.sh", scripts_dir / "reset-network.sh")
    patch_script(ROOT / "scripts" / "dev-helper.sh", scripts_dir / "dev-helper.sh")
    patch_script(ROOT / "scripts" / "uninstall.sh", scripts_dir / "uninstall.sh")
    return {"base": base, "rm_log": rm_log, "stub_root": stub_root, "fake_root": fake_root, "support": support, "home": home, "scripts_dir": scripts_dir}


def _run_emergency(name: str, sb: dict[str, Path], timeout: float = 18.0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PATH"] = f"{sb['stub_root']}:{env.get('PATH', '/usr/bin:/bin')}"
    env["ALWAYSCONNECT_TEST_ROOT"] = str(sb["stub_root"])
    env["ALWAYSCONNECT_RESET_CMD_TIMEOUT"] = "2"
    scripts_dir = sb["scripts_dir"]
    if name == "reset-network-desktop":
        # No flags: matches Desktop double-click and `alwaysconnect run` deadline fallback.
        cmd = ["/bin/bash", str(scripts_dir / "reset-network.sh")]
    elif name == "reset-network":
        cmd = ["/bin/bash", str(scripts_dir / "reset-network.sh"), "--from-app", "--cleanup-only"]
    elif name == "dev-helper-recover":
        cmd = ["/bin/bash", str(scripts_dir / "dev-helper.sh"), "recover"]
    elif name in ("uninstall-with-reset", "uninstall-no-reset"):
        if name == "uninstall-no-reset":
            (scripts_dir / "reset-network.sh").unlink(missing_ok=True)
        cmd = ["/bin/bash", str(scripts_dir / "uninstall.sh"), "--keep-settings", "--keep-password"]
    else:
        raise ValueError(name)
    return subprocess.run(
        _jail(sb, cmd), text=True, errors="replace", capture_output=True, env=env, timeout=timeout,
    )


def _check_post_recovery(
    name: str,
    sb: dict[str, Path],
    rule: dict[str, Any] | None,
    res: subprocess.CompletedProcess[str] | None = None,
) -> tuple[bool, list[str]]:
    stub_root = sb["stub_root"]
    errs: list[str] = _deletion_errors(sb)
    pf_rules = (stub_root / "current.rules").read_text(encoding="utf-8").strip()
    is_pf_flush_fault = (
        rule is not None
        and rule.get("tool") == "pfctl"
        and rule.get("op") in ("flush_rules", "flush_all")
    )
    if pf_rules and not is_pf_flush_fault:
        errs.append("PF anchor remained blocked after emergency recovery")
    if name != "uninstall-no-reset":
        is_route_fault = rule is not None and rule.get("tool") in ("route", "ipconfig", "ifconfig")
        rt = json.loads((stub_root / "fake-routes.json").read_text(encoding="utf-8"))
        default_row = next((r for r in rt.get("routes", []) if r.get("dst") == "default" and not r.get("ifscope")), None)
        if not is_route_fault and (not default_row or default_row.get("netif") == "utun99"):
            errs.append(f"default route not restored: {default_row}")
    # Never delete App or Desktop recovery shortcut while PF is still blocked!
    if name.startswith("uninstall-") and pf_rules:
        if not (sb["fake_root"] / "Applications" / "AlwaysConnect.app").exists():
            errs.append("App bundle was deleted while PF anchor was still blocked")
        if not (sb["home"] / "Desktop" / "AlwaysConnect 恢复网络.command").exists():
            errs.append("Desktop recovery script was deleted while PF anchor was still blocked")
        if res is not None and res.returncode == 0:
            errs.append("uninstall exited 0 while PF anchor was still blocked")
    return len(errs) == 0, errs


def record_script(work: Path, name: str) -> list[dict[str, Any]]:
    sb = _install_emergency_sandbox(work / f"rec_{name}")
    res = _run_emergency(name, sb, timeout=18.0)
    ok, errs = _check_post_recovery(name, sb, None, res)
    if not ok:
        raise RuntimeError(f"baseline {name} failed recovery check (rc={res.returncode}): {errs}\n{res.stdout}\n{res.stderr}")
    # A clean uninstall must remove the sandboxed App; if it is still there the
    # script looked somewhere else, i.e. at the real Mac.
    if name.startswith("uninstall-") and (sb["fake_root"] / "Applications" / "AlwaysConnect.app").exists():
        raise RuntimeError(f"{name} did not act on the sandboxed App:\n{res.stdout}\n{res.stderr}")
    deleted = sorted({
        str(Path(p).relative_to(sb["base"].resolve())) for p in test_jail.deletions(sb["rm_log"])[0]
    })
    print(f"{name} deleted {len(deleted)} paths, all inside its sandbox:", flush=True)
    for path in deleted:
        print(f"  - {path}", flush=True)
    trace = driver.load_trace(sb["stub_root"])
    # Verify PF flush + route restore happen BEFORE scutil / dscacheutil in reset-network flows.
    if name in ("reset-network-desktop", "reset-network", "dev-helper-recover"):
        pf_idx = next((i for i, e in enumerate(trace) if e["tool"] == "pfctl" and e["op"] in ("flush_all", "flush_rules")), None)
        rt_idx = next((i for i, e in enumerate(trace) if e["tool"] == "route" and "add" in e["args"] and "default" in e["args"]), None)
        dns_idx = next((i for i, e in enumerate(trace) if e["tool"] in ("scutil", "dscacheutil")), None)
        if pf_idx is None or rt_idx is None or dns_idx is None or not (pf_idx < rt_idx < dns_idx):
            raise RuntimeError(f"{name} violated PF->route->DNS order: pf={pf_idx} rt={rt_idx} dns={dns_idx}")
    return trace


# The usual time from one external command to the next (a Python stub start each).
USUAL_STEP_SEC = 0.15


def _steps(sb: dict[str, Path], started: float, ended: float) -> tuple[list[tuple[float, str]], float]:
    trace = driver.load_trace(sb["stub_root"])
    points = [("start", started), *((f"{e['tool']}:{e['op']}", e["ts_ms"] / 1000) for e in trace), ("end", ended)]
    steps = sorted(((b[1] - a[1], f"{a[0]} -> {b[0]}") for a, b in zip(points, points[1:])), reverse=True)
    return steps, sorted(step[0] for step in steps)[len(steps) // 2]


def _time_limit(base: float, typical: float) -> float:
    """`base` seconds, stretched when every step is slow because the Mac is busy: the
    median step does not move when a script waits somewhere, only when all of them drag."""
    return min(_hang_seconds(base) - 2.0, max(base, base * typical / USUAL_STEP_SEC))


def _hang_seconds(base: float) -> float:
    """How long an injected command hangs: beyond every limit, so waiting for it always fails."""
    return base * 2


def _where_time_went(sb: dict[str, Path], started: float, ended: float) -> str:
    steps, typical = _steps(sb, started, ended)
    top = ", ".join(f"{name} {took:.1f}s" for took, name in steps[:4])
    return f"{len(steps) - 1} commands, typical step {typical:.2f}s, load {os.getloadavg()[0]:.0f}; slowest: {top}"


def inject_one(work: Path, name: str, rule: dict[str, Any]) -> tuple[bool, str]:
    safe_id = rule["id"].replace(":", "_").replace("#", "_")
    sb = _install_emergency_sandbox(work / f"inj_{name}_{safe_id}")
    # Hang for twice the limit; script's per-command 2 s pure-shell ceiling must kill it well within budget!
    # Recovery scripts must finish <= 15 s; full uninstall-with-reset (46+ Python stub spawns) <= 20 s.
    max_elapsed = 20.0 if name == "uninstall-with-reset" else 15.0
    outer_timeout = _hang_seconds(max_elapsed) + 2.0
    if rule["mode"] == "hang":
        rule = {**rule, "delay_sec": _hang_seconds(max_elapsed)}
    driver.set_faults(sb["stub_root"], [rule])
    started = time.time()
    t0 = time.monotonic()
    try:
        res = _run_emergency(name, sb, timeout=outer_timeout)
    except subprocess.TimeoutExpired:
        return False, f"HANG (>{outer_timeout:.0f}s) in {name} [{rule['id']}]: {_where_time_went(sb, started, time.time())}"
    elapsed = time.monotonic() - t0
    ended = time.time()
    limit = _time_limit(max_elapsed, _steps(sb, started, ended)[1])
    if elapsed > limit:
        return False, f"SLOW-RECOVERY ({elapsed:.1f}s > {limit:.1f}s) in {name} [{rule['id']}]: {_where_time_went(sb, started, time.time())}"
    ok, errs = _check_post_recovery(name, sb, rule, res)
    if not ok:
        return False, f"HALF-RECOVERY in {name} [{rule['id']}] (rc={res.returncode}, {elapsed:.1f}s): {errs}"
    late = f" STRETCHED limit {limit:.1f}s: {_where_time_went(sb, started, ended)}" if elapsed > max_elapsed else ""
    return True, f"PASS {name} [{rule['id']}] ({elapsed:.1f}s){late}"


def check_uninstall_pf_blocked_guard(work: Path) -> list[tuple[bool, str]]:
    """Verify uninstall refuses to delete App & Desktop shortcut when PF cannot be cleared."""
    results: list[tuple[bool, str]] = []
    for variant in ("uninstall-with-reset", "uninstall-no-reset"):
        for mode in ("fail", "hang"):
            sb = _install_emergency_sandbox(work / f"guard_{variant}_{mode}")
            rules = []
            for call_idx in range(1, 9):
                for op in ("flush_all", "flush_rules"):
                    r: dict[str, Any] = {"id": f"pf-{op}-{call_idx}-{mode}", "tool": "pfctl", "op": op, "call": call_idx, "mode": mode}
                    if mode == "hang":
                        r["delay_sec"] = 15.0
                    rules.append(r)
            driver.set_faults(sb["stub_root"], rules)
            t0 = time.monotonic()
            try:
                res = _run_emergency(variant, sb, timeout=40.0)
            except subprocess.TimeoutExpired:
                results.append((False, f"HANG (>40s) in guard {variant} [{mode}]"))
                continue
            elapsed = time.monotonic() - t0
            outside = _deletion_errors(sb)
            app_exists = (sb["fake_root"] / "Applications" / "AlwaysConnect.app").exists()
            desk_exists = (sb["home"] / "Desktop" / "AlwaysConnect 恢复网络.command").exists()
            msg_ok = "未能确认防火墙拦截规则已清除" in (res.stdout + res.stderr)
            if res.returncode != 0 and app_exists and desk_exists and msg_ok and not outside:
                results.append((True, f"PASS guard {variant} [{mode}] ({elapsed:.1f}s): App & Desktop kept"))
            else:
                results.append((
                    False,
                    f"FAIL guard {variant} [{mode}] (rc={res.returncode}, app={app_exists}, desk={desk_exists}, msg={msg_ok}, {outside})\n{res.stdout}\n{res.stderr}",
                ))
    return results


def check_disk_full_and_surviving_daemon(work: Path) -> list[tuple[bool, str]]:
    """Verify two edge scenarios requested in §145.4 review:
    1) Disk full (make_private_tmp fails -> RESET_TMP='') + hung scutil / hung pfctl -s rules:
       still bounded <= 15s, PF cleared, default route restored, user TMPDIR untouched.
    2) Surviving background daemon reloads PF rules after Step 2:
       final safety pass reports surviving process PID and re-flushes PF anchor clean.
    """
    results: list[tuple[bool, str]] = []

    # 1. Disk full + hung scutil (and hostile TMPDIR remains untouched)
    sb = _install_emergency_sandbox(work / "diskfull_hang")
    rn = sb["scripts_dir"] / "reset-network.sh"
    rn.write_text(
        rn.read_text(encoding="utf-8").replace(
            "RESET_TMP=$(make_private_tmp || true)",
            'RESET_TMP=""',
        ),
        encoding="utf-8",
    )
    evil_tmp = work / "evil_user_tmpdir"
    evil_tmp.mkdir(parents=True, exist_ok=True)
    driver.set_faults(
        sb["stub_root"],
        [{"id": "diskfull-scutil-hang", "tool": "scutil", "call": 1, "mode": "hang", "delay_sec": 26.0}],
    )
    env = dict(os.environ)
    env["PATH"] = f"{sb['stub_root']}:{env.get('PATH', '/usr/bin:/bin')}"
    env["ALWAYSCONNECT_TEST_ROOT"] = str(sb["stub_root"])
    env["ALWAYSCONNECT_RESET_CMD_TIMEOUT"] = "2"
    env["TMPDIR"] = str(evil_tmp)
    t0 = time.monotonic()
    try:
        res = subprocess.run(
            _jail(sb, ["/bin/bash", str(rn)]),
            text=True, errors="replace", capture_output=True, env=env, timeout=18.0,
        )
        elapsed = time.monotonic() - t0
        ok_rec, errs = _check_post_recovery("reset-network-desktop", sb, None, res)
        tmpdir_clean = not any(evil_tmp.iterdir())
        if elapsed <= 15.0 and ok_rec and tmpdir_clean and "以下步骤未能完成或已超时" in res.stdout:
            results.append((True, f"PASS disk-full + hung scutil ({elapsed:.1f}s): PF/route restored, TMPDIR untouched"))
        else:
            results.append((
                False,
                f"FAIL disk-full + hung scutil ({elapsed:.1f}s, ok={ok_rec}, errs={errs}, tmpdir_clean={tmpdir_clean})\n{res.stdout}\n{res.stderr}",
            ))
    except subprocess.TimeoutExpired:
        results.append((False, "HANG (>18s) in disk-full + hung scutil"))

    # 2. Surviving daemon reloads PF rules after Step 2 -> final re-check re-flushes & reports PID
    sb2 = _install_emergency_sandbox(work / "surviving_daemon_reload")
    # Wrap pgrep stub to report a surviving daemon PID 99999 AND simulate daemon reloading PF
    # during DNS flush (`dscacheutil`) after Step 2 already cleared it!
    pgrep_w = sb2["stub_root"] / "pgrep"
    pgrep_orig = pgrep_w.read_text(encoding="utf-8")
    pgrep_w.write_text(
        "#!/bin/sh\n"
        'case "$*" in *AlwaysConnectHelper*) echo 99999; exit 0;; esac\n'
        + pgrep_orig.split("\n", 1)[1],
        encoding="utf-8",
    )
    pgrep_w.chmod(0o755)
    dsc_w = sb2["stub_root"] / "dscacheutil"
    dsc_orig = dsc_w.read_text(encoding="utf-8")
    dsc_w.write_text(
        "#!/bin/sh\n"
        f"printf 'block drop out quick all\\n' > '{sb2['stub_root']}/current.rules'\n"
        + dsc_orig.split("\n", 1)[1],
        encoding="utf-8",
    )
    dsc_w.chmod(0o755)
    # Speed up wait_for_stop's 10 x 0.2s loop in sandbox so surviving-daemon test finishes quickly.
    rn2 = sb2["scripts_dir"] / "reset-network.sh"
    rn2.write_text(rn2.read_text(encoding="utf-8").replace("sleep 0.2", "sleep 0.02"), encoding="utf-8")
    t0 = time.monotonic()
    try:
        res2 = _run_emergency("reset-network-desktop", sb2, timeout=18.0)
        elapsed2 = time.monotonic() - t0
        pf_final = (sb2["stub_root"] / "current.rules").read_text(encoding="utf-8").strip()
        out2 = res2.stdout + res2.stderr
        ok2 = (
            pf_final == ""
            and "以下进程未能停止" in out2
            and "99999" in out2
            and "结束前检测到防火墙规则被重新装回，已再次清空" in out2
        )
        if ok2:
            results.append((True, f"PASS surviving-daemon PF reload re-flush ({elapsed2:.1f}s): PID reported & PF re-cleared"))
        else:
            results.append((False, f"FAIL surviving-daemon PF reload (pf='{pf_final}')\n{out2}"))
    except subprocess.TimeoutExpired:
        results.append((False, "HANG (>18s) in surviving-daemon PF reload"))

    return results


def check_broken_pipe_mid_recovery(work: Path) -> list[tuple[bool, str]]:
    """Verify reset-network.sh finishes PF, route, and DNS cleanup even if its
    stdout/stderr pipe reader closes mid-run (e.g. App crash/quit or timeout, §161).
    Tested under both SIG_DFL and inherited SIG_IGN so bash stdio buffering cannot
    abort the script or corrupt command substitutions."""
    import signal

    results: list[tuple[bool, str]] = []
    for variant in ("reset-network-desktop", "reset-network"):
        for inherited_ign in (False, True):
            tag = f"{variant}-{'ign' if inherited_ign else 'dfl'}"
            sb = _install_emergency_sandbox(work / f"epipe_{tag}")
            env = dict(os.environ)
            env["PATH"] = f"{sb['stub_root']}:{env.get('PATH', '/usr/bin:/bin')}"
            env["ALWAYSCONNECT_TEST_ROOT"] = str(sb["stub_root"])
            env["ALWAYSCONNECT_RESET_CMD_TIMEOUT"] = "2"
            cmd = ["/bin/bash", str(sb["scripts_dir"] / "reset-network.sh")]
            if variant == "reset-network":
                cmd.extend(["--from-app", "--cleanup-only"])
            cmd = _jail(sb, cmd)

            def _preexec(ign: bool = inherited_ign) -> None:
                signal.signal(signal.SIGPIPE, signal.SIG_IGN if ign else signal.SIG_DFL)

            t0 = time.monotonic()
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                preexec_fn=_preexec,
            )
            assert proc.stdout is not None
            first_line = proc.stdout.readline()
            # Close reader immediately after first output line while script is running.
            proc.stdout.close()
            try:
                rc = proc.wait(timeout=18.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
                results.append((False, f"HANG (>18s) in broken-pipe {tag}"))
                continue
            elapsed = time.monotonic() - t0
            ok_rec, errs = _check_post_recovery(variant, sb, None, None)
            scutil_state = json.loads((sb["stub_root"] / "fake-scutil.json").read_text(encoding="utf-8"))
            dns_keys = scutil_state.get("keys", {})
            dns_clean = (
                "State:/Network/Service/utun99/DNS" not in dns_keys
                and "State:/Network/Service/AlwaysConnect-Proxy/DNS" not in dns_keys
            )
            guard_gone = not (sb["support"] / "guard.json").exists()
            if rc != -signal.SIGPIPE and ok_rec and dns_clean and guard_gone:
                results.append((True, f"PASS broken-pipe {tag} ({elapsed:.1f}s, rc={rc}): PF/route/DNS all cleaned"))
            else:
                results.append((
                    False,
                    f"FAIL broken-pipe {tag} (rc={rc}, first={first_line!r}, ok={ok_rec}, errs={errs}, "
                    f"dns_clean={dns_clean}, guard_gone={guard_gone}, remaining_dns={list(dns_keys)})",
                ))
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record-only", action="store_true")
    parser.add_argument("--script", choices=SCRIPTS, default=None)
    parser.add_argument("--modes", default="fail,hang")
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()

    selected = (args.script,) if args.script else SCRIPTS
    modes = tuple(m.strip() for m in args.modes.split(",") if m.strip())
    real = test_jail.RealPaths()
    work = Path(tempfile.mkdtemp(prefix="ac-emergency-fault-")).resolve()
    try:
        test_jail.self_check(work)
        traces: dict[str, list[dict[str, Any]]] = {}
        total_calls = 0
        for name in selected:
            trace = record_script(work, name)
            traces[name] = trace
            total_calls += len(trace)
            counts = Counter(e["tool"] for e in trace)
            print(f"recorded {name}: {len(trace)} external command calls {dict(counts)}", flush=True)
        if args.record_only:
            print(f"emergency record-only summary: scripts={len(selected)} total_recorded_calls={total_calls}")
            return 0

        tasks: list[tuple[str, dict[str, Any]]] = []
        for name in selected:
            for rule in driver.generate_per_call_faults(traces[name], modes=modes):
                tasks.append((name, rule))
        print(f"running {len(tasks)} emergency-script fault cases (modes={modes}, jobs={args.jobs})", flush=True)
        passed = 0
        failed = 0
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futs = [pool.submit(inject_one, work, name, rule) for name, rule in tasks]
            for fut in as_completed(futs):
                ok, msg = fut.result()
                if ok:
                    passed += 1
                    if "STRETCHED" in msg:
                        print(msg, flush=True)
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
        if args.script is None or args.script.startswith("uninstall-"):
            for ok, msg in check_uninstall_pf_blocked_guard(work):
                if ok:
                    passed += 1
                    print(msg, flush=True)
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
        if args.script is None or args.script.startswith("reset-network"):
            for ok, msg in check_disk_full_and_surviving_daemon(work):
                if ok:
                    passed += 1
                    print(msg, flush=True)
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
            for ok, msg in check_broken_pipe_mid_recovery(work):
                if ok:
                    passed += 1
                    print(msg, flush=True)
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
        print(f"emergency-fault summary: total={passed + failed} passed={passed} failed={failed} elapsed={time.monotonic() - t0:.1f}s")
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
        changes = real.changes()
        for change in changes:
            print(f"FAIL: the real installation changed during this test: {change}", flush=True)
        if changes:
            raise SystemExit(1)


if __name__ == "__main__":
    raise SystemExit(main())
