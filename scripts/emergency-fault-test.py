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
    "reset-network",
    "dev-helper-recover",
    "uninstall-with-reset",
    "uninstall-no-reset",
)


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
    home.mkdir(parents=True, exist_ok=True)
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

    # Patch scripts to run non-root inside sandbox without touching real host files or binaries.
    def patch_script(src: Path, dst: Path) -> None:
        text = src.read_text(encoding="utf-8")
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
        text = text.replace('BASE=/private/tmp', f'BASE="{base}/stage"')
        text = text.replace('sleep 2', 'sleep 0.02')
        dst.write_text(text, encoding="utf-8")
        dst.chmod(0o700)

    patch_script(ROOT / "scripts" / "reset-network.sh", scripts_dir / "reset-network.sh")
    patch_script(ROOT / "scripts" / "dev-helper.sh", scripts_dir / "dev-helper.sh")
    patch_script(ROOT / "scripts" / "uninstall.sh", scripts_dir / "uninstall.sh")
    (base / "stage").mkdir(parents=True, exist_ok=True)
    return {"stub_root": stub_root, "fake_root": fake_root, "support": support, "home": home, "scripts_dir": scripts_dir}


def _run_emergency(name: str, sb: dict[str, Path], timeout: float = 12.0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PATH"] = f"{sb['stub_root']}:{env.get('PATH', '/usr/bin:/bin')}"
    env["ALWAYSCONNECT_TEST_ROOT"] = str(sb["stub_root"])
    scripts_dir = sb["scripts_dir"]
    if name == "reset-network":
        cmd = ["/bin/bash", str(scripts_dir / "reset-network.sh"), "--from-app", "--cleanup-only"]
    elif name == "dev-helper-recover":
        cmd = ["/bin/bash", str(scripts_dir / "dev-helper.sh"), "recover"]
    elif name == "uninstall-with-reset":
        # Run uninstall with patched reset-network.sh present (TESTING=0, sandboxed paths).
        cmd = ["/bin/bash", str(scripts_dir / "uninstall.sh"), "--keep-settings", "--keep-password"]
        # Rewrite uninstall.sh $R to sandbox root so it only deletes inside sandbox!
        u_path = scripts_dir / "uninstall.sh"
        u_txt = u_path.read_text(encoding="utf-8")
        u_txt = u_txt.replace("R=${ALWAYSCONNECT_UNINSTALL_ROOT:-}", f'R="{sb["fake_root"]}"')
        u_txt = u_txt.replace("[ -n \"$R\" ] && TESTING=1", "TESTING=0")
        u_path.write_text(u_txt, encoding="utf-8")
    elif name == "uninstall-no-reset":
        (scripts_dir / "reset-network.sh").unlink(missing_ok=True)
        u_path = scripts_dir / "uninstall.sh"
        u_txt = u_path.read_text(encoding="utf-8")
        u_txt = u_txt.replace("R=${ALWAYSCONNECT_UNINSTALL_ROOT:-}", f'R="{sb["fake_root"]}"')
        u_txt = u_txt.replace("[ -n \"$R\" ] && TESTING=1", "TESTING=0")
        u_path.write_text(u_txt, encoding="utf-8")
        cmd = ["/bin/bash", str(scripts_dir / "uninstall.sh"), "--keep-settings", "--keep-password"]
    else:
        raise ValueError(name)
    return subprocess.run(cmd, text=True, capture_output=True, env=env, timeout=timeout)


def _check_post_recovery(name: str, sb: dict[str, Path], rule: dict[str, Any] | None) -> tuple[bool, list[str]]:
    stub_root = sb["stub_root"]
    errs: list[str] = []
    # Check PF anchor cleared (unless the injected fault targeted pfctl flush itself).
    pf_rules = (stub_root / "current.rules").read_text(encoding="utf-8").strip()
    is_pf_flush_fault = (
        rule is not None
        and rule.get("tool") == "pfctl"
        and rule.get("op") in ("flush_rules", "flush_all")
    )
    if pf_rules and not is_pf_flush_fault:
        errs.append("PF anchor remained blocked after emergency recovery")
    # For reset-network / dev-helper-recover / uninstall-with-reset, check default route restored
    # (unless the injected fault targeted route/ipconfig/ifconfig itself).
    if name != "uninstall-no-reset":
        is_route_fault = rule is not None and rule.get("tool") in ("route", "ipconfig", "ifconfig")
        rt = json.loads((stub_root / "fake-routes.json").read_text(encoding="utf-8"))
        default_row = next((r for r in rt.get("routes", []) if r.get("dst") == "default" and not r.get("ifscope")), None)
        if not is_route_fault and (not default_row or default_row.get("netif") == "utun99"):
            errs.append(f"default route not restored: {default_row}")
    return len(errs) == 0, errs


def record_script(work: Path, name: str) -> list[dict[str, Any]]:
    sb = _install_emergency_sandbox(work / f"rec_{name}")
    res = _run_emergency(name, sb, timeout=15.0)
    ok, errs = _check_post_recovery(name, sb, None)
    if not ok:
        raise RuntimeError(f"baseline {name} failed recovery check (rc={res.returncode}): {errs}\n{res.stdout}\n{res.stderr}")
    return driver.load_trace(sb["stub_root"])


def inject_one(work: Path, name: str, rule: dict[str, Any]) -> tuple[bool, str]:
    safe_id = rule["id"].replace(":", "_").replace("#", "_")
    sb = _install_emergency_sandbox(work / f"inj_{name}_{safe_id}")
    # Use a 6 s hang so any unbounded command hits the 5 s script-hang check quickly.
    if rule["mode"] == "hang":
        rule = {**rule, "delay_sec": 12.0}
    driver.set_faults(sb["stub_root"], [rule])
    t0 = time.monotonic()
    try:
        res = _run_emergency(name, sb, timeout=8.0)
    except subprocess.TimeoutExpired:
        return False, f"HANG (>8s) in {name} [{rule['id']}]"
    elapsed = time.monotonic() - t0
    ok, errs = _check_post_recovery(name, sb, rule)
    if not ok:
        return False, f"HALF-RECOVERY in {name} [{rule['id']}] (rc={res.returncode}, {elapsed:.1f}s): {errs}"
    return True, f"PASS {name} [{rule['id']}] ({elapsed:.1f}s)"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record-only", action="store_true")
    parser.add_argument("--script", choices=SCRIPTS, default=None)
    parser.add_argument("--modes", default="fail,hang")
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()

    selected = (args.script,) if args.script else SCRIPTS
    modes = tuple(m.strip() for m in args.modes.split(",") if m.strip())
    work = Path(tempfile.mkdtemp(prefix="ac-emergency-fault-"))
    try:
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
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
        print(f"emergency-fault summary: total={passed + failed} passed={passed} failed={failed} elapsed={time.monotonic() - t0:.1f}s")
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
