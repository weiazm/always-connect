#!/usr/bin/env python3
"""C-02 & C-03 automatic record-then-inject fault harness (spec/test-coverage.md §四.1).

1. Builds Rust core with `--features test-stubs` into an isolated target dir
   (so production release artifacts are never touched) and links FaultInjectionHarness.
2. Runs each flow once with clean stubs to record `stub-trace.jsonl`.
3. Automatically expands every recorded external command call into:
   - C-02: fail, hang (bounded timeout), fake_success
   - C-03: kill_before, kill_after -> fresh `recover-after-crash` restart
4. Checks V2 clean release and zero-deadlock bounds on every injected run.

Usage:
  python3 scripts/fault-injection-test.py [--mode c02|c03|all] [--flow NAME] [--shard K/N] [--jobs J] [--no-build]
"""
from __future__ import annotations

import argparse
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

FLOWS = ("connect-disconnect", "routes-direct-lifecycle", "drop-toggle", "proxy-only-lifecycle")

# C-03 persisted disk-write crash states (before/half-written/after write):
# every helper-owned file in support/ must survive mid-write crash without
# trapping the user or crashing on restart.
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
        cargo_jobs = os.environ.get("FAULT_CARGO_JOBS", "3")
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


def run_harness(harness: Path, run_root: Path, flow: str, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["ALWAYSCONNECT_TEST_ROOT"] = str(run_root)
    env["ALWAYSCONNECT_NO_ROUTES"] = "1"
    env["ALWAYSCONNECT_TEST_GRACE"] = "2"
    env["FAKE_UP_SECONDS"] = "600"
    return subprocess.run(
        [str(harness), flow],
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

    # Clear fault rule before recovery so restart/cleanup runs on clean commands.
    driver.clear_faults(run_root)

    if mode in ("kill_before", "kill_after"):
        # C-03: fresh helper process restarts on the exact same run_root.
        try:
            rec = run_harness(harness, run_root, "recover-after-crash", timeout=15.0)
        except subprocess.TimeoutExpired:
            return False, f"C-03 TIMEOUT on recover-after-crash for {flow} [{rule['id']}]"
        if rec.returncode != 0:
            return False, f"C-03 recover-after-crash failed for {flow} [{rule['id']}]:\n{rec.stdout}\n{rec.stderr}"
    else:
        # C-02: after injected fail/hang/fake_success, run recover-after-crash if any
        # state remained (verifying the user is never trapped and recovery cleans up).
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
        return False, f"V2 failed after {flow} [{rule['id']}] ({elapsed:.1f}s): {errs}"
    return True, f"PASS {flow} [{rule['id']}] ({elapsed:.1f}s)"


def execute_disk_crash_case(harness: Path, work: Path, filename: str, stage: str) -> tuple[bool, str]:
    """C-03 disk-write crash recovery: seed pre/half/post-write disk artifact, restart & recover."""
    run_root = driver.install_stubs(work / f"disk_{filename}_{stage}")
    support = run_root / "support"
    target = support / filename
    t0 = time.monotonic()
    if stage == "half_written":
        # Truncated JSON/text mid-write (simulates SIGKILL during write before rename).
        target.write_text('{"boot_session":"B1","partial":', encoding="utf-8")
        (support / f"{filename}.tmp.99999").write_text('{"truncated":', encoding="utf-8")
    elif stage == "empty_file":
        target.write_text("", encoding="utf-8")
    elif stage == "post_write_with_active_route":
        # Simulate crash right after writing route-ledger / direct-routes while
        # fake-routes.json still holds tunnel default route & split direct route.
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


def execute_c01_slow_overlap(harness: Path, work: Path, tool: str, op: str) -> tuple[bool, str]:
    """C-01 non-pfctl slow wait overlap: slow down tool op and overlap status + disconnect."""
    run_root = driver.install_stubs(work / f"c01_{tool}_{op}")
    driver.set_faults(
        run_root,
        [{"id": f"c01:{tool}:{op}", "tool": tool, "op": op, "mode": "slow", "delay_sec": 0.6, "once": True}],
    )
    t0 = time.monotonic()
    try:
        res = run_harness(harness, run_root, "slow-overlap-check", timeout=20.0)
    except subprocess.TimeoutExpired:
        return False, f"C-01 slow-overlap TIMEOUT on {tool}:{op}"
    driver.clear_faults(run_root)
    if res.returncode != 0:
        return False, f"C-01 slow-overlap failed on {tool}:{op}:\n{res.stdout}\n{res.stderr}"
    ok_v2, errs = driver.verify_v2_clean_release(run_root)
    elapsed = time.monotonic() - t0
    if not ok_v2:
        return False, f"C-01 slow-overlap V2 failed on {tool}:{op} ({elapsed:.1f}s): {errs}"
    return True, f"PASS c01-slow {tool}:{op} ({elapsed:.1f}s)"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("c01", "c02", "c03", "all"), default="all")
    parser.add_argument("--flow", choices=FLOWS, default=None)
    parser.add_argument("--shard", default=None, help="K/N shard selector (1-based)")
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("FAULT_JOBS", "2")))
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()

    selected_flows = (args.flow,) if args.flow else FLOWS
    modes: tuple[str, ...]
    if args.mode == "c01":
        modes = ()
    elif args.mode == "c02":
        modes = ("fail", "hang", "fake_success")
    elif args.mode == "c03":
        modes = ("kill_before", "kill_after")
    else:
        modes = ("fail", "hang", "fake_success", "kill_before", "kill_after")

    work = Path(tempfile.mkdtemp(prefix="ac-fault-inj-"))
    try:
        harness = build_harness(work, args.no_build)
        tasks: list[tuple[str, str, Any]] = []
        if args.mode in ("c01", "all"):
            for tool, op in (("openconnect", "spawn"), ("pfctl", "load"), ("pfctl", "flush_rules"), ("pfctl", "enable")):
                tasks.append(("c01", tool, op))
        if modes:
            for flow in selected_flows:
                trace = record_flow(harness, work, flow)
                print(f"recorded {flow}: {len(trace)} external command calls")
                plans = driver.generate_per_call_faults(
                    trace,
                    modes=modes,
                    slow_delay_sec=0.35,
                    hang_delay_sec=3.0,
                )
                for rule in plans:
                    tasks.append(("inj", flow, rule))
        if args.mode in ("c03", "all"):
            for filename in DISK_CRASH_FILES:
                for stage in ("half_written", "empty_file", "post_write_with_active_route"):
                    tasks.append(("disk", filename, stage))

        if args.shard:
            k_str, n_str = args.shard.split("/", 1)
            k, n = int(k_str), int(n_str)
            tasks = [t for idx, t in enumerate(tasks) if (idx % n) + 1 == k]

        print(f"running {len(tasks)} fault-injection cases (mode={args.mode}, jobs={args.jobs})")
        passed = 0
        failed = 0
        t0 = time.monotonic()

        def run_task(item: tuple[str, str, Any]) -> tuple[bool, str]:
            kind, a, b = item
            if kind == "c01":
                return execute_c01_slow_overlap(harness, work, a, b)
            if kind == "disk":
                return execute_disk_crash_case(harness, work, a, b)
            return execute_injection(harness, work, a, b)

        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futs = [pool.submit(run_task, item) for item in tasks]
            for fut in as_completed(futs):
                ok, msg = fut.result()
                if ok:
                    passed += 1
                else:
                    failed += 1
                    print(f"FAIL: {msg}", flush=True)
        elapsed = time.monotonic() - t0
        print(f"fault-injection summary: total={passed + failed} passed={passed} failed={failed} elapsed={elapsed:.1f}s")
        return 0 if failed == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
