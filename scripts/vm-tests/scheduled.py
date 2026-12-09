"""Plan and record guarded VM regression runs for this checkout."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime, timezone
import json
import plistlib
import re
import shlex
import shutil
import subprocess
import sys

import batch
import regression
import regression_cli
import regression_scope


PROFILES = ("changed", "nightly", "full")
NIGHTLY = ("smoke", "protection", "network-faults", "own-tunnel", "fallback", "lifecycle",
           "service-security", "reboot")
GIB = 1 << 30
LABEL = "com.alwaysconnect.vm-regression"
HISTORY = re.compile(r"(\d{8}T\d{12}Z-(?:changed|nightly|full))\.(json|md|log|partial|md\.partial)")


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def options(argv):
    parser = argparse.ArgumentParser(prog="host.py schedule", description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="nightly")
    parser.add_argument("--changed-from", metavar="GIT_REF")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan-only", action="store_true", help="show the selection and disk space without running it")
    mode.add_argument("--print-launchd", action="store_true", help="print a template with manual setup instructions")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--keep-reports", type=positive, default=30)
    parser.add_argument("--min-free-gib", type=positive, default=35)
    parser.add_argument("--hour", type=int, choices=range(24))
    parser.add_argument("--minute", type=int, choices=range(60))
    args = parser.parse_args(argv)
    if args.changed_from is not None and args.profile != "changed":
        parser.error("--changed-from requires --profile changed")
    if args.print_launchd and (args.json or args.profile != "nightly"):
        parser.error("--print-launchd prints the nightly plist")
    if not args.print_launchd and (args.hour is not None or args.minute is not None):
        parser.error("--hour and --minute require --print-launchd")
    return args


def latest_release(repo):
    tags = subprocess.run(("git", "tag", "--merged", "HEAD", "--sort=-version:refname", "--list", "v*"),
                          cwd=repo, capture_output=True, text=True, check=True, timeout=10).stdout.splitlines()
    tag = next((tag for tag in tags if re.fullmatch(r"v\d+\.\d+\.\d+", tag)), None)
    if tag is None:
        raise ValueError("No reachable formal release tag. Specify --changed-from.")
    return tag


def make_plan(host, data, args):
    base = None
    tier = "full"
    groups = None
    extra_groups = ()
    scope = args.profile
    if args.profile == "changed":
        base = args.changed_from if args.changed_from is not None else latest_release(host.REPO)
        files = regression_scope.changed_files(host.REPO, base)
        if files is None:
            raise ValueError("Unable to read Git changes for --changed-from")
        selection = regression_scope.select_for_files(files, data, broaden=False)
        scope = selection.mode
        if scope == "p0":
            tier = "p0"
            extra_groups = selection.groups
        else:
            groups = list(selection.groups) or ["smoke"]
    elif args.profile == "nightly":
        groups = [group for group in NIGHTLY if group in data["groups"] and data["groups"][group]["method"] == "vm"]
        if "smoke" not in groups:
            raise ValueError("The VM catalogue must register the smoke group")

    selected = regression_cli._selected_rows(data, argparse.Namespace(features=None, case=None), tier, groups)
    if extra_groups:
        ids = {row["id"] for row in selected}
        selected = [row for row in data["case"] if row["id"] in ids or row["group"] in extra_groups]
    runnable = [row["id"] for row in selected if row.get("harness") == "batch"]
    if not runnable:
        raise ValueError("No runnable guest cases in this profile")
    available = shutil.disk_usage(host.WORK if host.WORK.exists() else host.REPO).free
    command = ["python3", "scripts/vm-tests/host.py", "schedule", "--profile", args.profile,
               "--min-free-gib", str(args.min_free_gib), "--keep-reports", str(args.keep_reports)]
    if base is not None:
        command += ["--changed-from", base]
    return {"profile": args.profile, "scope": scope, "base_ref": base, "tier": tier,
            "groups": batch.regression_groups(data, runnable), "case_ids": runnable,
            "disk": {"available_bytes": available, "minimum_gib": args.min_free_gib,
                     "sufficient": available >= args.min_free_gib * GIB},
            "command": command,
            "network_guard": ["scripts/alwaysconnect", "run", batch.RUN_OPTION]}, selected


def history_paths(directory):
    return sorted((path for path in directory.glob("*.json")
                   if HISTORY.fullmatch(path.name) and not path.is_symlink() and path.is_file()), reverse=True)


def comparison(previous, current):
    failures = regression.FAILURES
    old = previous["cases"]
    new = current["cases"]
    return {"previous": previous["run"],
            "new_failures": sorted(case for case, status in new.items()
                                   if status in failures and old.get(case) not in failures),
            "fixed": sorted(case for case, status in new.items()
                            if status == "pass" and old.get(case) in failures),
            "count_changes": {status: current["counts"][status] - previous["counts"][status]
                              for status in current["counts"]}}


def save_report(directory, report, keep):
    paths = history_paths(directory)
    report["comparison"] = None
    for path in paths:
        if not path.stem.endswith(f'-{report["profile"]}'):
            continue
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
            report["comparison"] = comparison(previous, report)
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            continue
        break
    stem = directory / report["run"]
    markdown = stem.with_suffix(".md.partial")
    markdown.write_text(render(report), encoding="utf-8")
    markdown.replace(stem.with_suffix(".md"))
    batch.write_report(stem.with_suffix(".json"), report)
    artifacts = [(match[1], path) for path in directory.iterdir() if not path.is_symlink() and path.is_file()
                 if (match := HISTORY.fullmatch(path.name))]
    retained = set(sorted({name for name, _ in artifacts}, reverse=True)[:keep])
    for name, path in artifacts:
        if name not in retained:
            path.unlink(missing_ok=True)


def render(report):
    counts = ", ".join(f"{key} {count}" for key, count in report["counts"].items())
    disk = report["disk_after"]
    lines = [f'# VM patrol {report["run"]}', "", f'- Exit code `{report["exit_code"]}`',
             f'- Groups {", ".join(report["groups"])}', f"- Results {counts}",
             f'- Host network {report["host_network"]}']
    if disk:
        lines += [f'- Disk available {disk["available_bytes"] / GIB:.1f} GiB',
                  f'- Baseline {disk["base_disk_allocated_bytes"] / GIB:.1f} GiB',
                  f'- Test disks {disk["test_disks_allocated_bytes"] / GIB:.1f} GiB',
                  f'- Leftover test clones {disk["leftover_clones"]}']
    if report.get("error"):
        lines.append(f'- {report["error"]}')
    if delta := report.get("comparison"):
        changes = ", ".join(f"{status} {change:+d}" for status, change in delta["count_changes"].items())
        lines += [f'- Compared with `{delta["previous"]}` ({changes})',
                  f'- New failures {", ".join(delta["new_failures"]) or "none"}',
                  f'- Fixed {", ".join(delta["fixed"]) or "none"}']
    return "\n".join(lines) + "\n"


def disk_totals(snapshot):
    if "available_bytes" not in snapshot:
        return None
    return {key: snapshot[key] for key in ("available_bytes", "base_disk_allocated_bytes",
                                           "test_disks_allocated_bytes", "candidate_disks_allocated_bytes")} | {
        "leftover_clones": len(snapshot["test_clones"]), "leftover_candidates": len(snapshot["candidate_images"])}


def run(host, data, plan, selected, args):
    directory = host.WORK / "history"
    directory.mkdir(mode=0o700, exist_ok=True)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + f'-{plan["profile"]}'
    report = {"schema": 1, "run": name, "profile": plan["profile"], "base_ref": plan["base_ref"],
              "groups": plan["groups"], "case_ids": plan["case_ids"], "host_receipts": {},
              "host_network": "not run", "disk_after": None, "batch_report": None, "disk_preflight": plan["disk"]}
    cases = {}
    with (directory / f"{name}.log").open("x", encoding="utf-8") as log, redirect_stdout(log):
        try:
            if batch.tart_processes():
                raise batch.StoreBusy("A VM batch is already running")
            snapshot = batch.reclaim_stopped_clones(host)
            report["disk_after"] = disk_totals(snapshot)
            free = snapshot["available_bytes"]
            sufficient = free >= args.min_free_gib * GIB
            report["disk_preflight"] = {"available_bytes": free, "minimum_gib": args.min_free_gib,
                                        "sufficient": sufficient}
            if snapshot["test_clones"] or snapshot["candidate_images"]:
                raise RuntimeError("Disposable VM clones or candidates remain after preflight cleanup")
            if not sufficient:
                raise RuntimeError(f"VM preflight needs {args.min_free_gib} GiB free after cleanup, found {free / GIB:.1f} GiB")

            before = regression.load(host.WORK)
            runner_args = argparse.Namespace(regression_command="run", slots=2, skip_mock=True,
                                             continue_on_smoke_fail=False)
            report["sha"] = host.source_sha()
            report["disk_after"] = None
            code = regression_cli.run_supervised(host, runner_args, data, selected, plan["tier"],
                                                  min_free_gib=args.min_free_gib, output=log)
            after = regression.load(host.WORK)
            if after and (before or {}).get("last_request") != after["last_request"]:
                cases = {case: after["cases"][case]["status"] for case in after["completed_case_ids"]}
                last_batch = after.get("last_batch") or {}
                if last_batch.get("finished_at", "") >= after["last_request"]["started_at"]:
                    evidence = last_batch.get("host_receipts", {})
                    final_disk = disk_totals(last_batch.get("disk_cleanup", {}).get("final", {}))
                    report.update(host_receipts=evidence, host_network="verified" if batch.valid_receipts(evidence) else "unverified",
                                  batch_report=last_batch.get("batch_report"), disk_after=final_disk)
            if code in (6, 7):
                report.update(error="Host network residue remains" if code == 6 else "Host network receipts do not match",
                              host_network="unverified")
            elif code == 0 and (report["host_network"] != "verified" or not report["disk_after"]
                                or report["disk_after"]["leftover_clones"] or report["disk_after"]["leftover_candidates"]):
                code = 7 if report["host_network"] != "verified" else 3
                report["error"] = "Unable to confirm host cleanup"
            elif code == 0 and (len(cases) != len(plan["case_ids"]) or set(cases.values()) != {"pass"}):
                code = 1
                report["error"] = "The guest matrix did not pass in full"
        except batch.StoreBusy as error:
            code = 4
            report["error"] = str(error)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            code = 3
            print(error, file=log)
            report["error"] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    counts = Counter(cases.values())
    report.update(exit_code=code, cases=cases, counts={status: counts[status] for status in
                  ("pass", "fail", "flaky", "blocked", "inject-failed")} |
                  {"not-run": len(plan["case_ids"]) - len(cases)})
    save_report(directory, report, args.keep_reports)
    return report


def launchd(args):
    plist = plistlib.dumps({"Label": LABEL, "ProgramArguments": ["__PYTHON3__", "-B",
                            "__REPO_DIR__/scripts/vm-tests/host.py", "schedule", "--profile", "nightly",
                            "--keep-reports", str(args.keep_reports), "--min-free-gib", str(args.min_free_gib)],
                            "WorkingDirectory": "__REPO_DIR__",
                            "EnvironmentVariables": {"PATH": "__TOOL_PATH__"},
                            "StartCalendarInterval": {"Hour": 3 if args.hour is None else args.hour,
                                                      "Minute": 30 if args.minute is None else args.minute}}).decode()
    instructions = f'''<!--
Replace __REPO_DIR__ with the absolute checkout path and __PYTHON3__ with the absolute path to Python 3.11 or newer.
Replace __TOOL_PATH__ with the PATH used for manual tests, including the directories for cargo, openconnect and uv.
Save this file as ~/Library/LaunchAgents/{LABEL}.plist.
Start: launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/{LABEL}.plist"
Stop: launchctl bootout "gui/$(id -u)/{LABEL}"
Remove after stopping: rm "$HOME/Library/LaunchAgents/{LABEL}.plist"
-->
'''
    return plist.replace("<plist version=", instructions + "<plist version=", 1)


def main(host, argv):
    args = options(argv)
    if args.print_launchd:
        print(launchd(args), end="")
        return 0
    try:
        data = batch.catalogue(host.REPO)
        plan, selected = make_plan(host, data, args)
        if args.plan_only:
            if args.json:
                print(json.dumps(plan))
            else:
                disk = plan["disk"]
                print(f'VM profile {args.profile} will run {", ".join(plan["groups"])} ({len(plan["case_ids"])} cases).')
                print(f'Free now: {disk["available_bytes"] / GIB:.1f} GiB. Required after cleanup: {args.min_free_gib} GiB.')
                print(f'Command: {shlex.join(plan["command"])}')
                print(f'Worker guard: {shlex.join(plan["network_guard"])}')
            return 0
        host.WORK.mkdir(parents=True, exist_ok=True)
        with batch.lock(host.WORK / "scheduled.lock"), batch.lock(host.WORK / "automation.lock"):
            report = run(host, data, plan, selected, args)
        print(json.dumps(report) if args.json else render(report).rstrip())
        return report["exit_code"]
    except (batch.StoreBusy, OSError, ValueError, subprocess.SubprocessError) as error:
        code = 4 if isinstance(error, batch.StoreBusy) else 2
        if args.json:
            print(json.dumps({"exit_code": code, "error": str(error)}))
        else:
            print(error, file=sys.stderr)
        return code
