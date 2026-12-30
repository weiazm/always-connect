#!/usr/bin/env python3
"""C-01 (non-pfctl slow matrix) + C-02 + C-03 automatic record-then-inject harness.

1. Builds Rust core with `--features test-stubs` into an isolated target dir
   (so production release artifacts are never touched) and links FaultInjectionHarness.
2. C-01 (`--mode c01`): table-driven overlap matrix across slow route, slow scutil,
   slow managed-proxy startup, and slow gateway/openconnect crossed with concurrent
   user & system actions (60 cells).
3. C-02 (`--mode c02`): records each flow's external command trace (`stub-trace.jsonl`),
   then automatically injects `fail`, `hang` (bounded timeout), and `fake_success`
   on EVERY recorded external command call.
4. C-03 (`--mode c03`): injects `kill_before` and `kill_after` (`SIGKILL` to the
   harness PID) on EVERY recorded external command call PLUS 15 persisted-file
   mid-write crash states, then runs a fresh `recover-after-crash` restart.

Usage:
  python3 scripts/fault-injection-test.py [--mode c01|c02|c03|all] [--profile full|ci] [--flow NAME] [--shard K/N] [--jobs J] [--no-build]
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "scripts" / "fault-stubs"))
import driver  # noqa: E402

FLOWS = (
    "connect-disconnect",
    "routes-direct-lifecycle",
    "drop-toggle",
    "proxy-only-lifecycle",
    "drop-reconnect-on",
    "drop-reconnect-off",
    "switch-server",
    "prelogin-approval-and-challenge",
    "egress-lifecycle",
    "split-direct-and-proxy-change",
    "sleep-wake",
    "service-update-and-sigterm",
    "recover-quit-and-run-fallback",
    "external-pf-tamper",
)

# Flow #6: recordable now; full fault injection waits for Batch 丁 route fix merge.
PENDING_ROUTE_FIX_FLOWS = ("network-change-and-reip",)
ALL_FLOWS = FLOWS + PENDING_ROUTE_FIX_FLOWS

# C-01 non-pfctl slow-command overlap matrix (60 cells):
#   (phase, fault_tool, fault_op, actions)
C01_MATRIX: list[tuple[str, str | None, str | None, tuple[str, ...]]] = [
    ("slow-route-add", "route", "add", ("status", "disconnect", "drop-off", "allow-networks", "direct-rules", "network-change")),
    ("slow-route-change", "route", "change", ("status", "disconnect", "drop-off", "allow-networks", "direct-rules", "network-change")),
    ("slow-route-delete", "route", "delete", ("status", "disconnect", "drop-off", "allow-networks", "direct-rules", "system-wake")),
    ("slow-scutil-set", "scutil", "set", ("status", "disconnect", "drop-off", "allow-networks", "direct-rules", "proxy-only-off")),
    ("slow-scutil-remove", "scutil", "remove", ("status", "disconnect", "drop-off", "allow-networks", "direct-rules", "proxy-only-off")),
    ("slow-proxy-start", "managed-proxy", "spawn", ("status", "disconnect", "connect-same", "connect-switch", "drop-off", "drop-on", "direct-rules", "proxy-only-off")),
    ("slow-gateway-connect", "openconnect", "spawn", ("status", "connect-same", "connect-switch", "disconnect", "drop-off", "drop-on", "proxy-only-on", "allow-networks", "direct-rules", "network-change", "system-wake")),
    ("slow-gateway-stop", None, None, ("status", "connect-same", "connect-switch", "disconnect", "drop-off", "drop-on", "proxy-only-on", "allow-networks", "direct-rules", "network-change", "system-wake")),
]

# C-03 persisted disk-write crash states (5 files x 3 stages = 15 cases).
DISK_CRASH_FILES = (
    "guard.json",
    "direct-routes",
    "route-ledger",
    "session.json",
    "login-gateway-cache.json",
)


def build_harness(work: Path, no_build: bool) -> Path:
    target_dir = ROOT / "core" / "target-test-stubs"
    lib = target_dir / "release" / "libalwaysconnect_core.a"
    if not no_build or not lib.is_file():
        cargo_jobs = os.environ.get("FAULT_CARGO_JOBS", os.environ.get("CARGO_BUILD_JOBS", "4"))
        cmd = [
            "cargo", "build", "--release", "--quiet",
            "--features", "test-stubs",
            "--target-dir", str(target_dir),
            "-j", cargo_jobs,
        ]
        subprocess.run(cmd, cwd=ROOT / "core", check=True)
    harness = work / "fault_harness"
    helper_sources = sorted(
        str(p) for p in (ROOT / "Sources" / "Helper").glob("*.swift")
        if p.name != "HelperMain.swift"
    )
    shared_sources = sorted(str(p) for p in (ROOT / "Sources" / "Shared").glob("*.swift"))
    swift_cmd = [
        "swiftc", "-O", "-parse-as-library", "-module-name", "FaultInjectionHarness",
        *helper_sources, *shared_sources,
        str(ROOT / "core" / "scripts" / "FaultInjectionHarness.swift"),
        str(lib), "-o", str(harness),
    ]
    res = subprocess.run(swift_cmd, text=True, capture_output=True)
    if res.returncode != 0 or not harness.is_file():
        sys.stderr.write(res.stdout + res.stderr)
        raise SystemExit("FAIL building FaultInjectionHarness")
    return harness


def run_harness(harness: Path, run_root: Path, *args: str, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["ALWAYSCONNECT_TEST_ROOT"] = str(run_root)
    env["ALWAYSCONNECT_NO_ROUTES"] = "1"
    env["ALWAYSCONNECT_TEST_GRACE"] = "2"
    env["FAKE_UP_SECONDS"] = "600"
    return subprocess.run(
        [str(harness), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=timeout,
    )


def record_flow(harness: Path, work: Path, flow: str) -> list[dict]:
    rec_root = driver.install_stubs(work / f"record_{flow}")
    res = run_harness(harness, rec_root, flow, timeout=25.0)
    if res.returncode != 0:
        raise RuntimeError(f"baseline record failed for {flow}:\n{res.stdout}\n{res.stderr}")
    ok_v2, errs = driver.verify_v2_clean_release(rec_root)
    if not ok_v2:
        raise RuntimeError(f"baseline V2 failed for {flow}: {errs}")
    return driver.load_trace(rec_root)


def execute_c01_cell(
    harness: Path, work: Path, phase: str, tool: str | None, op: str | None, action: str
) -> tuple[bool, str]:
    run_root = driver.install_stubs(work / f"c01_{phase}__{action}")
    if tool is not None and op is not None:
        driver.set_faults(
            run_root,
            [{"id": f"c01:{phase}:{tool}:{op}", "tool": tool, "op": op, "mode": "slow", "delay_sec": 0.55, "once": True}],
        )
    t0 = time.monotonic()
    try:
        res = run_harness(harness, run_root, "c01-overlap", phase, action, timeout=25.0)
    except subprocess.TimeoutExpired:
        return False, f"C-01 TIMEOUT {phase} x {action}"
    driver.clear_faults(run_root)
    if res.returncode != 0:
        return False, f"C-01 FAIL {phase} x {action}:\n{res.stdout}\n{res.stderr}"
    ok_v2, errs = driver.verify_v2_clean_release(run_root)
    elapsed = time.monotonic() - t0
    if not ok_v2:
        return False, f"C-01 V2 FAIL {phase} x {action} ({elapsed:.1f}s): {errs}"
    return True, f"PASS C-01 {phase} x {action} ({elapsed:.1f}s)"


def execute_injection(harness: Path, work: Path, flow: str, rule: dict) -> tuple[bool, str]:
    safe_id = rule["id"].replace(":", "_").replace("#", "_")
    run_root = driver.install_stubs(work / f"inj_{flow}_{safe_id}")
    driver.set_faults(run_root, [rule])
    mode = rule["mode"]
    t0 = time.monotonic()
    try:
        res = run_harness(harness, run_root, flow, timeout=22.0)
    except subprocess.TimeoutExpired:
        return False, f"TIMEOUT (>22s deadlock/hang) on {flow} [{rule['id']}]"

    driver.clear_faults(run_root)

    if mode in ("kill_before", "kill_after"):
        try:
            rec = run_harness(harness, run_root, "recover-after-crash", timeout=15.0)
        except subprocess.TimeoutExpired:
            return False, f"C-03 TIMEOUT on recover-after-crash for {flow} [{rule['id']}]"
        if rec.returncode != 0:
            return False, f"C-03 recover-after-crash failed for {flow} [{rule['id']}]:\n{rec.stdout}\n{rec.stderr}"
    else:
        if res.returncode != 0 or not driver.verify_v2_clean_release(run_root)[0]:
            try:
                rec = run_harness(harness, run_root, "recover-after-crash", timeout=15.0)
            except subprocess.TimeoutExpired:
                return False, f"C-02 recovery TIMEOUT for {flow} [{rule['id']}]"
            if rec.returncode != 0:
                return False, f"C-02 recovery failed for {flow} [{rule['id']}]:\n{rec.stdout}\n{rec.stderr}"

    ok_v2, errs = driver.verify_v2_clean_release(run_root)
    elapsed = time.monotonic() - t0
    if not ok_v2:
        # Two irreducible macOS pfctl CLI atomicity boundaries (DESIGN §145.3):
        # 1) SIGKILL inside `pfctl -E` before stderr delivers the new token string to Rust;
        # 2) `pfctl -X` fake_success (exit 0 without decrementing kernel refcount; pfctl has no list-tokens query).
        # Blocking rules, routes, and scutil MUST still be 100% clean in both cases.
        os_token_boundary = (
            (rule.get("tool") == "pfctl" and rule.get("op") == "enable" and mode == "kill_after")
            or (rule.get("tool") == "pfctl" and rule.get("op") == "release_token" and mode == "fake_success")
        )
        only_token_err = all(e.startswith("unreleased PF enable tokens:") for e in errs)
        if os_token_boundary and only_token_err:
            return True, f"OS_BOUNDARY {flow} [{rule['id']}] ({elapsed:.1f}s): {errs}"
        return False, f"V2 failed after {flow} [{rule['id']}] ({elapsed:.1f}s): {errs}"
    return True, f"PASS {flow} [{rule['id']}] ({elapsed:.1f}s)"


def execute_disk_crash_case(harness: Path, work: Path, filename: str, stage: str) -> tuple[bool, str]:
    run_root = driver.install_stubs(work / f"disk_{filename}_{stage}")
    support = run_root / "support"
    target = support / filename
    t0 = time.monotonic()
    if stage == "half_written":
        target.write_text('{"boot_session":"B1","partial":', encoding="utf-8")
        (support / f"{filename}.tmp.99999").write_text('{"truncated":', encoding="utf-8")
    elif stage == "empty_file":
        target.write_text("", encoding="utf-8")
    elif stage == "post_write_with_active_route":
        subprocess.run(
            [str(run_root / "route-helper"), "routes", "connect", "198.51.100.7", "utun99", "10.9.0.2"],
            env={**os.environ, "ALWAYSCONNECT_TEST_ROOT": str(run_root)},
            capture_output=True,
            text=True,
        )
        if filename == "direct-routes":
            subprocess.run(
                [str(run_root / "route"), "-n", "add", "-host", "203.0.113.20", "192.0.2.1"],
                env={**os.environ, "ALWAYSCONNECT_TEST_ROOT": str(run_root)},
                capture_output=True,
                text=True,
            )
            target.write_text("boot=B1\n203.0.113.20\n", encoding="utf-8")
        elif filename == "session.json":
            target.write_text('{"server":"vpn.example.test","cookie":"webvpn=stale"}\n', encoding="utf-8")
        elif filename == "login-gateway-cache.json":
            target.write_text('{"entries":[]}\n', encoding="utf-8")

    try:
        rec = run_harness(harness, run_root, "recover-after-crash", timeout=15.0)
    except subprocess.TimeoutExpired:
        return False, f"C-03 disk-crash TIMEOUT on {filename} ({stage})"
    if rec.returncode != 0:
        return False, f"C-03 disk-crash recover failed on {filename} ({stage}):\n{rec.stdout}\n{rec.stderr}"
    ok_v2, errs = driver.verify_v2_clean_release(run_root)
    elapsed = time.monotonic() - t0
    if not ok_v2:
        return False, f"C-03 disk-crash V2 failed on {filename} ({stage}) ({elapsed:.1f}s): {errs}"
    return True, f"PASS disk-crash {filename} ({stage}) ({elapsed:.1f}s)"


def _select_ci_rules(plans: list[dict]) -> list[dict]:
    """Keep first and last occurrence of each (tool, op, mode) in a flow for fast CI coverage."""
    grouped: dict[tuple[str, str, str], list[dict]] = {}
    for rule in plans:
        key = (str(rule.get("tool")), str(rule.get("op")), str(rule.get("mode")))
        grouped.setdefault(key, []).append(rule)
    selected: list[dict] = []
    for bucket in grouped.values():
        selected.append(bucket[0])
        if len(bucket) > 1:
            selected.append(bucket[-1])
    return selected


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("c01", "c02", "c03", "c02c03", "all"), default="all")
    parser.add_argument("--profile", choices=("full", "ci"), default="full")
    parser.add_argument("--flow", default=None, help="Flow name or comma-separated list of flows")
    parser.add_argument("--skip-disk", action="store_true", help="Skip the 15 shared disk-crash cases")
    parser.add_argument("--include-pending-route-fix", action="store_true")
    parser.add_argument("--record-only", action="store_true", help="Record baseline command counts only")
    parser.add_argument("--shard", default=None, help="K/N shard selector (1-based)")
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("FAULT_JOBS", "2")))
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()

    if args.flow:
        parts = tuple(f.strip() for f in args.flow.split(",") if f.strip())
        bad = [f for f in parts if f not in ALL_FLOWS]
        if bad:
            parser.error(f"unknown flow(s): {bad}")
        selected_flows: tuple[str, ...] = parts
    elif args.record_only or args.include_pending_route_fix:
        selected_flows = ALL_FLOWS
    else:
        selected_flows = FLOWS
    modes: tuple[str, ...]
    if args.mode == "c01":
        modes = ()
    elif args.mode == "c02":
        modes = ("fail", "hang", "fake_success")
    elif args.mode == "c03":
        modes = ("kill_before", "kill_after")
    else:
        modes = ("fail", "hang", "fake_success", "kill_before", "kill_after")

    # Keep Unix socket paths (`egress.sock`) well below macOS's 104-byte sun_path limit.
    work = Path(tempfile.mkdtemp(dir="/private/tmp", prefix="fi-"))
    try:
        harness = build_harness(work, args.no_build)
        tasks: list[tuple[str, Any]] = []

        if args.record_only:
            total_calls = 0
            for flow in selected_flows:
                trace = record_flow(harness, work, flow)
                counts = Counter(e["tool"] for e in trace)
                total_calls += len(trace)
                tag = " [pending Batch 丁 route fix]" if flow in PENDING_ROUTE_FIX_FLOWS else ""
                print(f"recorded {flow}{tag}: {len(trace)} external command calls {dict(counts)}", flush=True)
            print(f"record-only summary: flows={len(selected_flows)} total_recorded_calls={total_calls}")
            return 0

        if args.mode in ("c01", "all"):
            ci_actions = {"status", "disconnect", "drop-off", "network-change"}
            for phase, tool, op, actions in C01_MATRIX:
                for action in actions:
                    if args.profile == "ci" and action not in ci_actions:
                        continue
                    tasks.append(("c01", (phase, tool, op, action)))

        if modes:
            for flow in selected_flows:
                trace = record_flow(harness, work, flow)
                counts = dict(Counter(rec["tool"] for rec in trace))
                print(f"recorded {flow}: {len(trace)} external command calls {counts}", flush=True)
                plans = driver.generate_per_call_faults(
                    trace,
                    modes=modes,
                    slow_delay_sec=0.35,
                    hang_delay_sec=3.0,
                )
                if args.profile == "ci":
                    plans = _select_ci_rules(plans)
                for rule in plans:
                    tasks.append(("inj", (flow, rule)))

        if args.mode in ("c03", "all") and not args.skip_disk:
            for filename in DISK_CRASH_FILES:
                for stage in ("half_written", "empty_file", "post_write_with_active_route"):
                    tasks.append(("disk", (filename, stage)))

        if args.shard:
            k_str, n_str = args.shard.split("/", 1)
            k, n = int(k_str), int(n_str)
            tasks = [t for idx, t in enumerate(tasks) if (idx % n) + 1 == k]

        print(f"running {len(tasks)} fault-injection cases (mode={args.mode}, profile={args.profile}, jobs={args.jobs})", flush=True)
        passed = 0
        os_boundary = 0
        failed = 0
        t0 = time.monotonic()

        def run_task(item: tuple[str, Any]) -> tuple[bool, str]:
            kind, payload = item
            if kind == "c01":
                phase, tool, op, action = payload
                return execute_c01_cell(harness, work, phase, tool, op, action)
            if kind == "disk":
                filename, stage = payload
                return execute_disk_crash_case(harness, work, filename, stage)
            flow, rule = payload
            return execute_injection(harness, work, flow, rule)

        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futs = [pool.submit(run_task, item) for item in tasks]
            for fut in as_completed(futs):
                ok, msg = fut.result()
                if ok:
                    passed += 1
                    if msg.startswith("OS_BOUNDARY "):
                        os_boundary += 1
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
        elapsed = time.monotonic() - t0
        print(
            f"fault-injection summary: total={passed + failed} passed={passed} "
            f"(os_boundary={os_boundary}) failed={failed} elapsed={elapsed:.1f}s"
        )
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
