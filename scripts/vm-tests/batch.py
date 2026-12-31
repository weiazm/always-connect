"""Host-only scheduling and evidence for the checked-in VM case catalogue."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager, suppress
from copy import deepcopy
from datetime import datetime, timezone
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from threading import Event, Lock, Thread
import time
import tomllib
import uuid

import host_connectivity
import host_load
import inspect
import traceback
import regression
import host_connectivity
import host_load
import inspect
import traceback
import regression_plan
import host_connectivity
import host_load
import inspect
import traceback
import regression_retention
import usernet


# The App inside a guest; the host's own App is never driven by a batch.
APP_EXECUTABLE = "/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect"
MIN_WORKER_TIMEOUT = 900
# A VM run that changed the host network fails with this code (spec/vm-host-isolation.md 4.2).
HOST_NETWORK_CHANGED = 6
# The worker ran past its time limit.
WORKER_TIMED_OUT = 5
INTERRUPT_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
INTERRUPT_GRACE = 180
WORKER_ACTIONS = ("_batch-worker", "_legacy-worker", "_interrupt-worker")
# Host processes that only run while macOS Internet Sharing serves a VM network.
SHARING_PROCESSES = ("InternetSharing", "bootpd")
BATCH_TIMEOUT = "21600"
MIN_DISK_GIB = 60
DIAGNOSTIC_CASE = "DIAG-01"
REQUIRED_HOST_CHECKS = ("HOST-01", "HOST-02", "HOST-03", "HOST-05", "HOST-08")
LONG_GROUPS = ("ui", "lifecycle", "fallback", "reboot", "network-faults", "protection")
TEST_CLONE = re.compile(r"alwaysconnect-test-[0-9a-f]{10}")
# Clone lifecycle phases that end before group fixtures and cases (host.py _clone_lifecycle).
CLONE_SETUP_PHASES = ("clone the source image", "read clone resources", "give the clone its own MAC address",
                      "start the VM's userspace network", "launch the clone", "guest SSH and identity",
                      "guest graphical login", "signed app and background service")


class StoreBusy(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def write_report(path, report):
    temporary = path.with_suffix(".partial")
    temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    temporary.replace(path)


def catalogue(repo):
    with (repo / "spec/vm-tests/cases.toml").open("rb") as stream:
        return tomllib.load(stream)


@contextmanager
def lock(path, *, wait=False):
    with path.open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError as error:
            raise StoreBusy("The AlwaysConnect VM test store is already in use") from error
        yield


def tart_processes():
    result = subprocess.run(("/usr/bin/pgrep", "-f", r"(^|/)tart run( |$)"), text=True,
                            capture_output=True, timeout=8)
    if result.returncode not in (0, 1):
        result.check_returncode()
    return [int(pid) for pid in result.stdout.split()]


def store_inventory(host):
    return json.loads(host.tart("list", "--format", "json", capture_output=True, timeout=10).stdout)


def test_clone(vm):
    return vm.get("Source") == "local" and TEST_CLONE.fullmatch(vm["Name"]) is not None


def disk_snapshot(host, store=None):
    from candidate_pool import CANDIDATE_NAME

    store = store_inventory(host) if store is None else store
    vms = host.WORK / "store" / "vms"
    clones = [vm for vm in store if test_clone(vm)]
    candidates = [vm["Name"] for vm in store
                  if vm.get("Source") == "local" and CANDIDATE_NAME.fullmatch(vm["Name"])]

    def allocated(name):
        disk = vms / name / "disk.img"
        return disk.stat().st_blocks * 512 if disk.is_file() and not disk.is_symlink() else 0

    volume = os.statvfs(host.WORK)
    return {
        "available_bytes": volume.f_bavail * volume.f_frsize,
        "base_disk_allocated_bytes": allocated(host.BASE),
        "test_disks_allocated_bytes": sum(allocated(vm["Name"]) for vm in clones),
        "candidate_disks_allocated_bytes": sum(allocated(name) for name in candidates),
        "candidate_images": candidates,
        "test_clones": [vm["Name"] for vm in clones],
        "running_test_clones": [vm["Name"] for vm in clones if vm["Running"]],
    }


def reclaim_stopped_clones(host):
    """Delete stopped test clones in this store. Running guests belong to a live batch worker."""
    from candidate_pool import cleanup_stopped_candidates

    removed = []
    failed = []
    for vm in store_inventory(host):
        if test_clone(vm) and not vm["Running"]:
            try:
                host.tart("delete", vm["Name"], capture_output=True, timeout=60)
            except (OSError, subprocess.SubprocessError):
                failed.append(vm["Name"])
            else:
                removed.append(vm["Name"])
    candidate_cleanup = cleanup_stopped_candidates(host)
    return {"removed": removed, "delete_failed": failed, "candidate_cleanup": candidate_cleanup,
            **disk_snapshot(host)}


def running(name):
    result = subprocess.run(("/usr/bin/pgrep", "-x", name), text=True, capture_output=True, timeout=8)
    if result.returncode not in (0, 1):
        result.check_returncode()
    return result.returncode == 0


def host_network_state(host):
    """What a VM network could change on the host, read without root.

    Test VMs use userspace networking (usernet.py) and must leave all of this
    exactly as it was. Routes, DNS and tunnel interfaces are left out: they
    change on their own with Wi-Fi, sleep and the VPN, and a userspace VM
    cannot touch them. Only interfaces a VM network would add are compared.
    """
    def read(*args):
        return host.command(*args, capture_output=True, timeout=15).stdout.strip()

    interfaces = read("/sbin/ifconfig", "-l").split()
    return {
        "forwarding": read("/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"),
        "check_interface": read("/usr/sbin/sysctl", "-n", "net.inet.ip.check_interface"),
        "vm_interfaces": [name for name in interfaces if vm_interface(name)],
        "sharing_processes": [name for name in SHARING_PROCESSES if running(name)],
        "gvproxy": usernet.running_processes(),
    }


def vm_interface(name):
    """Interfaces macOS adds for a shared (NAT) or bridged VM network."""
    bridge = re.fullmatch(r"bridge([0-9]+)", name)
    return bool(bridge and int(bridge[1]) >= 100 or re.fullmatch(r"(vmenet|feth)[0-9]+", name))


def host_network_changes(before, after):
    changes = [f"{key}: {before[key]} -> {after[key]}"
               for key in ("forwarding", "check_interface", "vm_interfaces", "sharing_processes")
               if before.get(key) != after.get(key)]
    if after["gvproxy"]:
        changes.append(f"gvproxy still running: {after['gvproxy']}")
    return changes


def host_snapshot(host):
    """Read the system and dedicated store without consulting the host App."""
    store = store_inventory(host)
    disk = disk_snapshot(host, store)
    return {
        **host_network_state(host),
        "available_gib": disk["available_bytes"] // (1 << 30),
        "running_vms": tart_processes(),
        "store": [{"name": item["Name"], "running": item["Running"]} for item in store],
        "disk": disk,
    }


def preflight(host, report, case_id=None, *, min_free_gib=None):
    baseline = host_snapshot(host)
    report["host_baseline"] = baseline
    if baseline["vm_interfaces"] or baseline["running_vms"] or baseline["gvproxy"] or any(
        vm["running"] for vm in baseline["store"]
    ):
        raise RuntimeError("A VM network interface, a running VM or its userspace network is already present")
    if not any(vm["name"] == host.BASE for vm in baseline["store"]):
        raise RuntimeError("The dedicated VM baseline is missing")
    cleaned = reclaim_stopped_clones(host)
    report["disk_cleanup"] = {"preflight": cleaned}
    if cleaned["test_clones"] or cleaned["candidate_images"]:
        raise RuntimeError("A disposable VM clone or candidate image could not be reclaimed before the batch")
    baseline["removed_clones"] = cleaned["removed"]
    baseline["available_gib"] = cleaned["available_bytes"] // (1 << 30)
    minimum = MIN_DISK_GIB if min_free_gib is None else min_free_gib
    if case_id == DIAGNOSTIC_CASE:
        image = host.WORK / "store" / "vms" / host.BASE / "disk.img"
        allocated = image.stat().st_blocks * 512
        if not allocated:
            raise RuntimeError("The baseline guest disk has no allocated blocks")
        # A single idle check can reserve a private rewrite of the base's
        # allocated blocks.
        minimum = (allocated + (1 << 30) - 1) // (1 << 30)
        baseline["diagnostic_clone_budget_gib"] = minimum
    if baseline["available_gib"] < minimum:
        raise RuntimeError(f"Preflight needs {minimum} GiB free; found {baseline['available_gib']} GiB")
    probe = getattr(host, "host_load_probe", host_load.default_probe)
    if probe is None:
        return
    memory = report["host_memory"] = host_load.HostLoadMonitor(probe=probe).wait_for_memory()
    if memory["timed_out"]:
        last = memory["last"]
        raise RuntimeError(f"宿主机内存吃紧，等了 {memory['waited_seconds']:.0f} 秒没有缓解，没有开跑"
                           f"（内存压力 {last['vm_pressure_level']} 级，换入 {last['swapin_mb_s']} MB/s，"
                           f"交换区已用 {last['swap_used_mb'] / 1024:.1f} GiB）")


def _median(values):
    ordered = sorted(values)
    middle = len(ordered) // 2
    return ordered[middle] if len(ordered) % 2 else round((ordered[middle - 1] + ordered[middle]) / 2, 1)


def _timing_summary(clones):
    phases = {}
    for item in clones:
        for phase, seconds in item["phase_seconds"].items():
            phases.setdefault(phase, []).append(seconds)
    setup = [round(sum(item["phase_seconds"].get(phase, 0) for phase in CLONE_SETUP_PHASES), 1)
             for item in clones if "failure" not in item]
    return {
        "clones": len(clones),
        "failed": sum("failure" in item for item in clones),
        "setup_seconds": {"median": _median(setup), "total": round(sum(setup), 1)} if setup else None,
        "phases": {phase: {"median": _median(values), "total": round(sum(values), 1)}
                   for phase, values in phases.items()},
    }


def clone_timing(work, started_at, ended_at=None):
    """Summarise phase seconds of the clones a batch created (runs/*/environment.json).

    Only one batch holds the store at a time, so the batch's time window
    selects its own clones. Setup is every phase before group fixtures.
    """
    begin = datetime.fromisoformat(started_at)
    end = datetime.fromisoformat(ended_at) if ended_at else None
    clones, candidates = [], []
    for path in sorted((work / "runs").glob("*/environment.json")):
        try:
            info = json.loads(path.read_text())
            started = datetime.fromisoformat(info["started_at"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        timings = info.get("phase_seconds")
        if started < begin or (end is not None and started > end) or not isinstance(timings, dict):
            continue
        if not all(isinstance(value, (int, float)) for value in timings.values()):
            continue
        item = {"phase_seconds": timings, **({"failure": True} if info.get("failure") else {})}
        (candidates if path.parent.name.startswith("alwaysconnect-cand-") else clones).append(item)
    return {**_timing_summary(clones), "candidate_images": _timing_summary(candidates)}


DURATION_HISTORY = "duration-history.json"


def duration_history(work):
    """Last measured seconds per case and the clone setup median, written after each batch."""
    try:
        data = json.loads((work / DURATION_HISTORY).read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("cases"), dict):
        return {}
    history = {"cases": {case_id: float(seconds) for case_id, seconds in data["cases"].items()
                         if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and seconds > 0}}
    setup = data.get("clone_setup_seconds")
    if isinstance(setup, (int, float)) and not isinstance(setup, bool) and setup > 0:
        history["clone_setup_seconds"] = float(setup)
    return history


def attempt_seconds(attempt):
    try:
        seconds = (datetime.fromisoformat(attempt["ended_at"])
                   - datetime.fromisoformat(attempt["started_at"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        return None
    return round(seconds, 1) if seconds > 0 else None


def update_duration_history(work, report):
    """Keep the last pass or fail duration of each case for the next batch's ordering."""
    history = duration_history(work)
    cases = history.setdefault("cases", {})
    for case_id, row in report.get("cases", {}).items():
        for attempt in reversed(row.get("attempts") or []):
            seconds = attempt_seconds(attempt) if attempt.get("status") in ("pass", "fail") else None
            if seconds is not None:
                cases[case_id] = seconds
                break
    setup = (report.get("clone_timing") or {}).get("setup_seconds")
    if setup:
        history["clone_setup_seconds"] = setup["median"]
    history["updated_at"] = now()
    write_report(work / DURATION_HISTORY, history)


def record(report, case_id, status, **evidence):
    report["cases"][case_id].update(status=status, **evidence)


def _signal_group(child, signum):
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(child.pid, signum)


def _exit_code(returncode):
    # A worker that dies from SIGINT reports -2; keep the shell's 128+N form.
    return 128 - returncode if returncode < 0 else returncode


def _stop_worker(child):
    _signal_group(child, signal.SIGINT)
    try:
        return child.wait(timeout=INTERRUPT_GRACE)
    except subprocess.TimeoutExpired:
        _signal_group(child, signal.SIGKILL)
        return child.wait(timeout=30)


def run_worker(host, worker_args, log, *, interrupt_test=False, timeout=BATCH_TIMEOUT):
    """Run the VM worker in its own process group with a hard time limit.

    The worker never talks to the host App: VMs use userspace networking and
    the caller compares host_network_state before and after.
    """
    args = (sys.executable, "-B", host.__file__, *worker_args)
    deadline = time.monotonic() + int(timeout)
    with log.open("w") as stream, subprocess.Popen(args, stdout=stream, stderr=subprocess.STDOUT,
                                                  start_new_session=True) as child:
        previous = {}
        cancelled_at = None

        def interrupt(_signum, _frame):
            nonlocal cancelled_at
            if cancelled_at is None and child.poll() is None:
                cancelled_at = time.monotonic()
                _signal_group(child, signal.SIGINT)

        try:
            for signum in INTERRUPT_SIGNALS:
                previous[signum] = signal.signal(signum, interrupt)
            if not interrupt_test:
                while True:
                    until = deadline if cancelled_at is None else cancelled_at + INTERRUPT_GRACE
                    try:
                        return _exit_code(child.wait(timeout=max(1.0, min(10.0, until - time.monotonic()))))
                    except subprocess.TimeoutExpired:
                        if cancelled_at is not None and time.monotonic() >= cancelled_at + INTERRUPT_GRACE:
                            _signal_group(child, signal.SIGKILL)
                            return _exit_code(child.wait(timeout=30))
                        if cancelled_at is None and time.monotonic() >= deadline:
                            _stop_worker(child)
                            return WORKER_TIMED_OUT
            deadline = time.monotonic() + 150
            while child.poll() is None:
                try:
                    store = json.loads(host.tart("list", "--format", "json", capture_output=True, timeout=10).stdout)
                except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
                    return _exit_code(_stop_worker(child)), False
                live = any(item["Name"].startswith("alwaysconnect-test-") and item["Running"] for item in store)
                if live or time.monotonic() >= deadline:
                    return _exit_code(_stop_worker(child)), live
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    continue
            return _exit_code(child.returncode), False
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


def require_batch_parent():
    """VMs start only from the batch entry, which checks the host network around them."""
    invocation = subprocess.run(("/bin/ps", "-ww", "-p", str(os.getppid()), "-o", "command="),
                                check=True, capture_output=True, text=True, timeout=8).stdout.strip()
    tokens = invocation.split()
    entry = any(re.search(r"(^|/)scripts/vm-tests/host\.py$", token) for token in tokens)
    nested = any(token in WORKER_ACTIONS for token in tokens)
    if not entry or nested or os.getpgrp() != os.getpid():
        raise RuntimeError("Start VMs with the host.py batch entry")


def ordered_groups(data, requested):
    groups = data["groups"]
    vm_groups = [name for name, info in groups.items() if info["method"] == "vm"]
    if not requested:
        requested = vm_groups
    unknown = set(requested) - set(vm_groups)
    if unknown or len(requested) != len(set(requested)):
        raise RuntimeError("Choose distinct guest groups from spec/vm-tests/cases.toml")
    return list(dict.fromkeys(["smoke", *sorted(requested, key=lambda name: (
        groups[name]["order"], LONG_GROUPS.index(name) if name in LONG_GROUPS else len(LONG_GROUPS)
    ))]))


def diagnostic_group(data, case_id):
    for case in data["case"]:
        if case["id"] == case_id and case.get("harness") == "batch":
            group = case["group"]
            if data["groups"][group]["method"] == "vm":
                return group
    raise RuntimeError("Choose a registered guest case with a batch entry")


def regression_groups(data, case_ids):
    selected = set(case_ids)
    members = {case["group"] for case in data["case"] if case["id"] in selected}
    return [group for group in ordered_groups(data, None) if group in members]


def regression_timeout(data, case_ids, slots, group_count):
    work = sum(case.get("timeout_sec", 90) for case in data["case"] if case["id"] in case_ids)
    return min(int(BATCH_TIMEOUT), max(MIN_WORKER_TIMEOUT, (work + slots - 1) // slots + 360 + 120 * group_count))


def launch(host, requested, slots, legacy=None, case_id=None, regression_state=None, *, min_free_gib=None):
    data = catalogue(host.REPO)
    unattended = regression_state is not None
    case_ids = set(regression_state["case_ids"]) if unattended else None
    if unattended:
        groups = regression_groups(data, case_ids)
    else:
        groups = [diagnostic_group(data, case_id)] if case_id else ordered_groups(data, requested)
    selected = {"host-batch", *groups}
    report = {
        "sha": host.source_sha(), "guest_macos": None, "started_at": now(),
        "groups": groups, "slots": slots, "diagnostic_case": case_id,
        "cases": {case["id"]: {"group": case["group"], "status": "not-run",
                                "priority": case["priority"], "attempts": []}
                  for case in data["case"] if case["group"] in selected
                  and (case["group"] == "host-batch" or
                       ((case_id is None or case["id"] == case_id) and
                        (case_ids is None or case["id"] in case_ids)))},
    }
    if unattended:
        report["candidate"] = regression_state["candidate"]
    record(report, "HOST-04", "not-run", notes="Requires access to the host App; VM batches do not inspect it")
    kind = "diagnostic" if case_id else "acceptance"
    report_path = host.WORK / f"{kind}-{uuid.uuid4().hex[:10]}.json"
    log = report_path.with_suffix(".log")
    worker_report = report_path.with_suffix(".worker.json")
    result = 1
    try:
        if min_free_gib is None:
            preflight(host, report, case_id)
        else:
            preflight(host, report, case_id, min_free_gib=min_free_gib)
        minimum = MIN_DISK_GIB if min_free_gib is None else min_free_gib
        if report["host_baseline"]["available_gib"] < minimum:
            record(report, "HOST-01", "blocked", evidence=["host_baseline"],
                   notes="Space is sufficient for one idle check; full acceptance needs 60 GiB")
        else:
            record(report, "HOST-01", "pass", evidence=["host_baseline"])
        before = report["host_baseline"]
        guest_guard = subprocess.run(("/usr/bin/ruby", host.REPO / "scripts/vm-tests/guest.rb", "identity"),
                                     text=True, capture_output=True, timeout=8)
        refused = guest_guard.returncode == 2 and "dedicated virtual machine" in guest_guard.stderr
        record(report, "HOST-05", "pass" if refused else "fail",
               observed={"exit": guest_guard.returncode, "guest_only_rejection": refused})
        if not refused:
            raise RuntimeError("The guest entry did not reject the host")
        if legacy:
            args = ("_legacy-worker", "--legacy", legacy)
        else:
            args = ("_batch-worker", "--slots", str(slots), "--report", str(worker_report), "--groups", *groups)
            if case_id:
                args += ("--case", case_id)
            if unattended:
                args += ("--regression-worker",)
        timeout = regression_timeout(data, case_ids, slots, len(groups)) if unattended else BATCH_TIMEOUT
        result = run_worker(host, args, log, timeout=timeout)
        worker_completed = False
        if worker_report.exists():
            worker = json.loads(worker_report.read_text())
            worker_completed = worker.get("run_completed") is True
            report["cases"].update(worker["cases"])
            for field in ("guest_macos", "vm_counts", "sample_error", "queued", "run_completed", "candidate_image", "host_connectivity"):
                if field in worker:
                    report[field] = worker[field]
        ran_normally = result == 0 or (unattended and worker_completed and result in (1, 3))
        worker_status = "pass" if ran_normally else "not-run" if result == 130 else "fail"
        record(report, "HOST-02", worker_status, evidence=[log.name],
               notes="The worker was interrupted before normal completion" if result == 130 else None,
               observed={"exit": result})
        reclaimed = reclaim_stopped_clones(host)
        report["disk_cleanup"]["after_batch"] = reclaimed
        after = host_snapshot(host)
        report["host_after"] = after
        changes = host_network_changes(before, after)
        report["host_network"] = {"unchanged": not changes, "changes": changes}
        network_ok = (not changes and not after["running_vms"]
                      and not reclaimed["test_clones"] and not reclaimed["candidate_images"])
        record(report, "HOST-03", "pass" if network_ok else "fail",
               evidence=["host_after", "host_network", "disk_cleanup"],
               notes="; ".join(changes) or None)
        if changes:
            result = HOST_NETWORK_CHANGED
            return result
        counts = [sample["count"] for sample in report.get("vm_counts", [])]
        if counts:
            peak = max(counts)
            if peak > 2 or (peak == 2 and report.get("queued") and not report.get("sample_error")):
                record(report, "HOST-06", "pass" if peak == 2 else "fail",
                       observed={"peak_vms": peak, "queued_groups": report.get("queued", [])},
                       evidence=["vm_counts"])
        if not legacy and not unattended and result == 0 and len(groups) > 1 and network_ok:
            # HOST-07 has its own worker run because its expected result is
            # an interrupted outer run, while HOST-02 requires a normal exit.
            interrupt_log = report_path.with_suffix(".interrupt.log")
            code, live = run_worker(host, ("_interrupt-worker",), interrupt_log, interrupt_test=True)
            interrupt_cleanup = reclaim_stopped_clones(host)
            report["disk_cleanup"]["after_interrupt"] = interrupt_cleanup
            interrupt_after = host_snapshot(host)
            report["host_after_interrupt"] = interrupt_after
            interrupt_changes = host_network_changes(before, interrupt_after)
            report["host_network"]["changes"] += interrupt_changes
            report["host_network"]["unchanged"] = not report["host_network"]["changes"]
            left = interrupt_cleanup["test_clones"]
            interrupted = (live and code == 130 and not interrupt_changes and not interrupt_after["running_vms"]
                           and not left and not interrupt_cleanup["candidate_images"])
            record(report, "HOST-07", "pass" if interrupted else "fail", evidence=[interrupt_log.name, "host_after_interrupt"],
                   observed={"exit": code, "interrupted_live_vm": live, "leftover_clones": left},
                   notes="; ".join(interrupt_changes) or None)
            if interrupt_changes:
                result = HOST_NETWORK_CHANGED
                return result
        clean = not host.command("git", "status", "--porcelain", cwd=host.REPO, capture_output=True,
                                 timeout=8).stdout.strip()
        local_only = getpass.getuser() not in json.dumps(report, ensure_ascii=False)
        record(report, "HOST-08", "pass" if clean and local_only else "fail",
               observed={"git_clean": clean, "report_has_no_host_username": local_only})
        if unattended:
            result = result or int(not worker_completed or
                                   any(report["cases"][key]["status"] != "pass" for key in REQUIRED_HOST_CHECKS))
            return result
        if case_id:
            checks = (case_id, *REQUIRED_HOST_CHECKS[1:])
            result = result or int(any(report["cases"][key]["status"] != "pass" for key in checks))
            return result
        if not legacy and any(case["status"] != "pass" for key, case in report["cases"].items()
                              if key != "HOST-04" and (case["priority"] == "P0" or case["group"] == "host-batch")):
            result = result or 1
        return result
    except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as error:
        report["error"] = str(error).replace(str(Path.home()), "~").replace(getpass.getuser(), "[host user]")
        if "host_network" not in report and report["cases"]["HOST-01"]["status"] == "not-run":
            record(report, "HOST-01", "blocked", notes=report["error"])
            if unattended:
                result = 3
        result = result or 1
        return result
    finally:
        # Even a failed preflight or a worker error may leave stopped
        # metadata. Reclaim it without stopping a live VM of another batch.
        try:
            cleanup = reclaim_stopped_clones(host)
            report.setdefault("disk_cleanup", {})["final"] = cleanup
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            report.setdefault("disk_cleanup", {})["final"] = {"error": type(error).__name__}
        report["ended_at"] = now()
        try:
            report["clone_timing"] = clone_timing(host.WORK, report["started_at"], report["ended_at"])
        except (OSError, ValueError) as error:
            report["clone_timing"] = {"error": type(error).__name__}
        with suppress(OSError, ValueError, TypeError, AttributeError):
            update_duration_history(host.WORK, report)
        if unattended:
            boot_report = worker_report.with_suffix(".boots.json")
            if boot_report.is_file():
                report["guest_boots"] = json.loads(boot_report.read_text())
        write_report(report_path, report)
        if unattended:
            report["batch_report"] = report_path.name
            regression.finish(host.WORK, regression_state, report, result)
            final = report["disk_cleanup"]["final"]
            if (result in (0, 1) and report.get("host_network", {}).get("unchanged") is True
                    and final.get("test_clones") == [] and final.get("candidate_images") == []):
                cleanup = regression_retention.prune(host.WORK)
                volume = os.statvfs(host.WORK)
                final["available_bytes"] = volume.f_bavail * volume.f_frsize
                report["artifact_cleanup"] = cleanup._asdict()
                write_report(report_path, report)
                regression.record_artifact_cleanup(host.WORK, regression_state, report["artifact_cleanup"], final)
        print(f"VM batch report: {report_path.name}", flush=True)


def worker(host, requested, slots, path, run_group, case_id=None, unattended=False, *, cancelled=None):
    require_batch_parent()
    data = catalogue(host.REPO)
    groups = [diagnostic_group(data, case_id)] if case_id else ordered_groups(data, requested)
    regression_state = regression.load(host.WORK) if unattended else None
    case_ids = set(regression_state["case_ids"]) if unattended else None
    if unattended:
        staged = (host.WORK / "current-candidate").read_text().strip()
        if (regression_state["sha"], regression_state["candidate"]) != (host.source_sha(), staged):
            raise RuntimeError("The batch worker does not match the selected regression candidate")
        groups = regression_groups(data, case_ids)
    rows = {name: [case for case in data["case"] if case["group"] == name
                   and (case_id is None or case["id"] == case_id)
                   and (case_ids is None or case["id"] in case_ids)] for name in groups}
    report = {"guest_macos": None, "vm_counts": [], "cases": {}, "queued": []}
    if unattended:
        report.update(sha=regression_state["sha"], candidate=regression_state["candidate"])
    stop = Event()
    batch_cancelled = cancelled or (lambda: False)
    boot_report = path.with_suffix(".boots.json")
    boot_lock = Lock()
    report_lock = Lock()
    boots = {}

    def record_boot(name, ssh_ready_seconds):
        # Persist at launch and again after SSH is ready, so cancellation
        # during boot leaves an attempt with no measured duration.
        with boot_lock:
            boots[name] = ssh_ready_seconds
            write_report(boot_report, boots)

    def sample():
        while not stop.is_set():
            try:
                report["vm_counts"].append({"at": now(), "count": len(tart_processes())})
            except (OSError, subprocess.SubprocessError):
                report["sample_error"] = "Could not sample running VMs"
            stop.wait(10)

    use_pool = unattended and data.get("schema") == 2
    # Longest work first, by measured durations where a past batch has them.
    history = duration_history(host.WORK)
    if use_pool:
        # Hand-picked cases are few; run each isolated one as its own unit so both slots stay busy.
        opts = regression_state.get("options", {})
        picked = opts.get("per_case", False)
        order_seed = opts.get("order_seed")
        tier = opts.get("tier")
        if tier in ("release", "long") and not os.environ.get("ALWAYSCONNECT_CHAOS_TIER"):
            os.environ["ALWAYSCONNECT_CHAOS_TIER"] = tier
        smoke, parallel, tail = regression_plan.waves([row for row in data["case"] if row["id"] in case_ids], history,
                                                      per_case=picked, order_seed=order_seed)
    else:
        smoke = [group for group in groups if group == "smoke"]
        parallel = sorted((group for group in groups if group not in ("smoke", "service-security")),
                          key=lambda group: -regression_plan.estimated_seconds(rows[group], history))
        tail = [group for group in groups if group == "service-security"]
    candidate = None
    # An attended batch clones the groups after smoke from one prepared
    # candidate image (candidate_pool, as regress does). Smoke and fresh-base
    # cases keep a full install on a clone of the base image, because they
    # test that install (DESIGN §108.7). The parent's cleanup deletes the image.
    image_groups = [] if use_pool or unattended or case_id else [
        group for group in (*parallel, *tail)
        if any(row.get("harness") == "batch" and row.get("isolation", "shared") != "fresh-base" for row in rows[group])
    ]
    image = {"ready": Event(), "name": None}

    def prepare_image(beside_smoke):
        from candidate_pool import prepare_candidate

        try:
            name = prepare_candidate(host, beside_smoke=beside_smoke)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            # Fall back to installing the App on every clone, as before.
            # Notes carry the failed phase and any pending image cleanup.
            outcome = {"status": "failed", "error": type(error).__name__,
                       "notes": list(getattr(error, "__notes__", [])),
                       "fallback": "Clones install the App from the base image"}
        else:
            image["name"] = name
            outcome = {"status": "ready", "name": name}
        finally:
            image["ready"].set()
        with report_lock:
            report["candidate_image"] = {**outcome, "groups": image_groups}

    def task_rows(task):
        return task.rows if use_pool else rows[task]

    deferred_busy = []
    deferred_lock = Lock()

    def defer_busy(row, attempts):
        with deferred_lock:
            deferred_busy.append((row, deepcopy(attempts)))

    def _unit_error_report(task, error):
        traceback.print_exc()
        detail = f"{type(error).__name__}: {error}"[:180]
        return {"guest_macos": None, "cases": {
            row["id"]: {"group": row["group"], "priority": row["priority"], "status": "fail",
                        "notes": f"Unexpected unit error ({detail})", "attempts": []}
            for row in task_rows(task)
            if report["cases"].get(row["id"], {}).get("status") not in ("pass", "fail", "flaky", "blocked", "inject-failed")
        }}

    def _accepts_kwarg(fn, name):
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return False
        return (
            name in sig.parameters
            or any(param.kind == inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values())
        )

    def with_slot(slot, task, *, sink=None, cancelled=None, allow_defer=True, prior_attempts=None):
        can_stop = cancelled or batch_cancelled
        extra = {"cancelled": can_stop}
        target_fn = host.run_regression_unit if use_pool else run_group
        if allow_defer and _accepts_kwarg(target_fn, "defer_busy"):
            extra["defer_busy"] = defer_busy
        if prior_attempts is not None and _accepts_kwarg(target_fn, "prior_attempts"):
            extra["prior_attempts"] = prior_attempts
        if task in image_groups:
            image["ready"].wait()
            if image["name"] is not None:
                extra["candidate"] = image["name"]
        try:
            with lock(host.WORK / f"automation.slot-{slot}.lock", wait=True):
                if can_stop():
                    return {"cases": {}}
                if use_pool:
                    return host.run_regression_unit(task, candidate=candidate, record_boot=record_boot,
                                                    checkpoint=sink or collect, **extra)
                if unattended:
                    return run_group(task, rows[task], record_boot=record_boot, **extra)
                return run_group(task, rows[task], **extra)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            if not unattended:
                raise
            return {"guest_macos": None, "cases": {
                row["id"]: {"group": row["group"], "priority": row["priority"], "status": "blocked",
                            "notes": f"Guest group could not finish ({type(error).__name__})", "attempts": []}
                for row in task_rows(task)
            }}
        except Exception as error:
            if not unattended:
                raise
            return _unit_error_report(task, error)

    def collect(group_report):
        with report_lock:
            if batch_cancelled():
                return
            report["guest_macos"] = group_report.get("guest_macos") or report["guest_macos"]
            report["cases"].update(deepcopy(group_report["cases"]))
            if conn_monitor is not None:
                report["host_connectivity"] = conn_monitor.snapshot()
            if load_monitor is not None:
                report["host_load"] = load_monitor.snapshot()
            if unattended:
                with boot_lock:
                    report["guest_boots"] = dict(boots)
            write_report(path, report)
            if unattended:
                regression.checkpoint(host.WORK, regression_state, report)

    conn_probe = getattr(host, "host_connectivity_probe", None)
    conn_monitor = (
        host_connectivity.HostConnectivityMonitor(
            probe=conn_probe,
            probe_url=getattr(host, "HOST_CONNECTIVITY_PROBE_URL", host_connectivity.DEFAULT_PROBE_URL),
            interval_seconds=getattr(host, "HOST_CONNECTIVITY_INTERVAL_SECONDS", host_connectivity.DEFAULT_INTERVAL_SECONDS),
        )
        if conn_probe is not None else None
    )
    if conn_monitor is not None:
        conn_monitor.start()
    conn_cm = host_connectivity.use(conn_monitor) if conn_monitor is not None else None
    if conn_cm is not None:
        conn_cm.__enter__()
    load_probe = getattr(host, "host_load_probe", host_load.default_probe)
    load_monitor = (
        host_load.HostLoadMonitor(
            probe=load_probe,
            max_wait_seconds=float(os.environ.get("ALWAYSCONNECT_VM_MAX_LOAD_WAIT_SEC",
                                                  str(host_load.DEFAULT_MAX_WAIT_SECONDS))),
        )
        if load_probe is not None else None
    )
    if load_monitor is not None:
        load_monitor.start()
    load_cm = host_load.use(load_monitor) if load_monitor is not None else None
    if load_cm is not None:
        load_cm.__enter__()
    monitor = Thread(target=sample, daemon=True)
    monitor.start()
    try:
        if batch_cancelled():
            return 130
        if case_id:
            collect(with_slot(1, groups[0]))
            return 130 if batch_cancelled() else int(report["cases"].get(case_id, {}).get("status") != "pass")
        if use_pool and any(task.isolation != "fresh-base" for task in (*smoke, *parallel, *tail)):
            try:
                from candidate_pool import prepare_candidate

                candidate = prepare_candidate(host, record_boot=record_boot)
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
                if batch_cancelled():
                    return 130
                collect({"cases": {
                    row["id"]: {"group": row["group"], "priority": row["priority"], "status": "blocked",
                                "notes": f"Could not prepare the signed guest image ({type(error).__name__})",
                                "attempts": []}
                    for row in data["case"] if row["id"] in case_ids
                }})
                report["run_completed"] = True
                return 3
        queued = list(parallel)
        report["queued"] = [task.name for task in queued[slots:]] if use_pool else queued[slots:]
        # Beside smoke, slot 2 bakes the image first, then starts its group.
        bake_beside = bool(image_groups and smoke and slots > 1 and queued)
        if image_groups and not bake_beside:
            prepare_image(beside_smoke=False)
        smoke_ids = {row["id"] for task in smoke for row in task_rows(task)}
        # While smoke runs on slot 1, slot 2 starts the longest group. Its
        # results are held until smoke passes; if smoke fails, the group stops
        # before its next case or clone and its cases stay not-run.
        verdict = {"smoke_passed": None}
        held = []
        verdict_lock = Lock()

        def early_sink(group_report):
            with verdict_lock:
                if verdict["smoke_passed"] is None:
                    held.append(group_report)
                elif verdict["smoke_passed"]:
                    collect(group_report)

        def settle(passed):
            with verdict_lock:
                verdict["smoke_passed"] = passed
                if passed:
                    for group_report in held:
                        collect(group_report)
                held.clear()

        def smoke_failed():
            return batch_cancelled() or verdict["smoke_passed"] is False

        def early_start(task):
            if bake_beside:
                prepare_image(beside_smoke=True)
            return with_slot(2, task, sink=early_sink, cancelled=smoke_failed)

        with ThreadPoolExecutor(max_workers=slots) as pool:
            pending = {}
            early = None
            if smoke and slots > 1 and queued:
                early = queued.pop(0)
                pending[pool.submit(early_start, early)] = (2, early)
            try:
                for task in smoke:
                    collect(with_slot(1, task))
            except BaseException:
                settle(False)
                raise
            if batch_cancelled():
                settle(False)
                return 130
            smoke_cases = [case for case_id, case in report["cases"].items() if case_id in smoke_ids]
            if unattended:
                gate = bool(regression_state.get("options", {}).get("continue_on_smoke_fail")) or not any(
                    case["priority"] == "P0" and case["status"] != "pass" for case in smoke_cases)
            else:
                gate = all(case["status"] == "pass" for case in smoke_cases)
            settle(gate)
            if not gate:
                for task in pending:
                    with suppress(Exception):
                        task.result()
                if early is not None:
                    collect({"cases": {
                        row["id"]: {"group": row["group"], "priority": row["priority"], "status": "not-run",
                                    "notes": "Started beside smoke; discarded because smoke failed", "attempts": []}
                        for row in task_rows(early)
                    }})
                if unattended:
                    report["run_completed"] = True
                return 1
            busy_slots = {s for s, _ in pending.values()}
            for slot in range(1, slots + 1):
                if queued and slot not in busy_slots:
                    next_task = queued.pop(0)
                    pending[pool.submit(with_slot, slot, next_task)] = (slot, next_task)
            while pending:
                completed, _ = wait(pending, return_when=FIRST_COMPLETED)
                for task in completed:
                    slot, unit_task = pending.pop(task)
                    try:
                        collect(task.result())
                    except Exception as error:
                        if not unattended:
                            raise
                        collect(_unit_error_report(unit_task, error))
                    if queued and not batch_cancelled():
                        next_task = queued.pop(0)
                        pending[pool.submit(with_slot, slot, next_task)] = (slot, next_task)
        for task in tail:
            if batch_cancelled():
                return 130
            try:
                collect(with_slot(1, task))
            except Exception as error:
                if not unattended:
                    raise
                collect(_unit_error_report(task, error))
        # Drain cases deferred due to host load/swap spikes during execution.
        # Each runs at the end in a fresh clone after waiting for host load to calm,
        # preserving its original host-busy attempt record.
        while not batch_cancelled():
            with deferred_lock:
                if not deferred_busy:
                    break
                row, prior = deferred_busy.pop(0)
            if load_monitor is not None:
                load_monitor.wait_until_calm(case_id=row["id"], cancelled=batch_cancelled)
            if batch_cancelled():
                return 130
            iso = "fresh-base" if row.get("isolation") == "fresh-base" else "fresh-clone"
            if use_pool:
                rerun_task = regression_plan.Unit(
                    name=f"host-busy-rerun-{row['id']}",
                    isolation=iso,
                    reusable=False,
                    rows=(row,),
                )
            else:
                rerun_task = row["group"]
            try:
                collect(with_slot(1, rerun_task, allow_defer=False, prior_attempts={row["id"]: prior}))
            except Exception as error:
                if not unattended:
                    raise
                collect(_unit_error_report(rerun_task, error))
        if batch_cancelled():
            return 130
        if unattended:
            report["run_completed"] = True
            return int(any(case["status"] != "pass" for case in report["cases"].values()))
        return int(any(case["status"] != "pass" for case in report["cases"].values() if case["priority"] == "P0"))
    finally:
        stop.set()
        monitor.join()
        if load_cm is not None:
            load_cm.__exit__(None, None, None)
        if load_monitor is not None:
            load_monitor.stop()
            report["host_load"] = load_monitor.snapshot()
        if conn_cm is not None:
            conn_cm.__exit__(None, None, None)
        if conn_monitor is not None:
            conn_monitor.stop()
            report["host_connectivity"] = conn_monitor.snapshot()
        write_report(path, report)
