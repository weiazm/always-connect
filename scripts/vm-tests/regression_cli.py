"""On-demand regression commands shared by the host runner and automation."""

import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
from time import monotonic

import batch
import regression
import regression_retention


COMMANDS = ("run", "resume", "rerun-failed", "status", "stop", "cleanup")
DELEGATED_MOCKS = {
    "scripts/proxy-redirect-test.sh": "ci",
    "scripts/socks5-interop-test.sh": "ci",
    "scripts/split-test.sh": "real-mac",
}


def options(parser):
    parser.add_argument("regression_command", nargs="?", choices=COMMANDS, metavar="regress-command")
    parser.add_argument("--tier", choices=("smoke", "p0", "full"), help="regress run: choose the acceptance tier")
    parser.add_argument("--features", nargs="+", help="regress run: select registered feature IDs")
    parser.add_argument("--skip-mock", action="store_true", help="regress run: skip host-mock checks")
    parser.add_argument("--continue-on-smoke-fail", action="store_true",
                        help="regress run: continue independent groups after a smoke failure")
    parser.add_argument("--json", action="store_true", help="regress status: print the compact JSON report")


def validate(parser, args):
    supplied = (args.regression_command, args.tier, args.features, args.skip_mock,
                args.continue_on_smoke_fail, args.json, args.regress_mode, args.background)
    if args.action != "regress":
        if any(supplied):
            parser.error("Regression options only apply to regress")
        return
    if args.regression_command and args.regress_mode:
        parser.error("Choose a regression command or a legacy mode flag")
    action = args.regression_command or {"all": "run"}.get(args.regress_mode, args.regress_mode) or "run"
    if action != "run" and any((args.tier, args.groups, args.features, args.case, args.skip_mock)):
        parser.error("Case selection and mock options only apply to regress run")
    if args.continue_on_smoke_fail and action in ("status", "stop", "cleanup"):
        parser.error("The smoke option requires a command that starts a regression")
    if sum(bool(choice) for choice in (args.groups, args.features, args.case)) > 1:
        parser.error("Choose one of --groups, --features, or --case")
    if args.json and action != "status":
        parser.error("--json only applies to regress status")
    if args.background and action in ("status", "stop", "cleanup"):
        parser.error("--background requires a command that starts a regression")
    args.regression_command = action


def _selected_rows(data, args):
    rows = data["case"]
    smoke = [row for row in rows if row["group"] == "smoke"]
    for requested, key in ((args.groups, "group"), (args.features, "feature")):
        if requested:
            unknown = set(requested) - {row[key] for row in rows}
            if unknown:
                raise ValueError(f"Unknown {key} values: {', '.join(sorted(unknown))}")
            rows = [row for row in rows if row[key] in requested]
    if args.case:
        try:
            batch.diagnostic_group(data, args.case)
        except RuntimeError as error:
            raise ValueError(str(error)) from error
        return [row for row in rows if row["id"] == args.case]
    if args.tier == "smoke":
        return [row for row in rows if row["group"] == "smoke"]
    regular = [row for row in rows if args.tier != "p0" or row["priority"] == "P0"]
    if args.groups or args.features:
        return smoke + [row for row in regular if row["group"] != "smoke"]
    return regular


def _mock_arguments(repo, entry):
    args = shlex.split(entry)
    if args[:4] == ["cd", "core", "&&", "cargo"] and args[4:5] == ["test"]:
        return repo / "core", ["cargo", "test", "--locked", *args[5:]]
    if len(args) == 1 and args[0].startswith("scripts/") and ".." not in Path(args[0]).parts:
        return repo, [str(repo / args[0])]
    if len(args) == 2 and args[0] == "python3" and args[1].startswith("core/scripts/") and ".." not in Path(args[1]).parts:
        return repo, args
    raise ValueError("Unsupported command in the checked-in host-mock catalogue")


def _run_mock(host, rows):
    results, commands = {}, {}
    log = host.WORK / "regression-host-mock.log"
    with log.open("a") as stream:
        for row in rows:
            if row["method"] != "mock":
                continue
            observed = []
            for entry in row["run"]:
                if entry not in commands:
                    venue = DELEGATED_MOCKS.get(entry)
                    if entry == "scripts/hysteria-interop-test.sh" and sys.platform != "darwin":
                        venue = "ci"
                    if venue:
                        skipped = {"deferred_to": venue, "entry": entry}
                        commands[entry] = skipped
                        observed.append(skipped)
                        continue
                    cwd, args = _mock_arguments(host.REPO, entry)
                    started = monotonic()
                    stream.write(f"\n[{row['id']}] {entry}\n")
                    stream.flush()
                    try:
                        code = subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stream,
                                              stderr=subprocess.STDOUT, timeout=300, check=False).returncode
                        commands[entry] = {"exit": code, "seconds": round(monotonic() - started, 2)}
                    except (OSError, subprocess.TimeoutExpired) as error:
                        commands[entry] = {"error": type(error).__name__, "seconds": round(monotonic() - started, 2)}
                observed.append(commands[entry])
            ran = [item for item in observed if "deferred_to" not in item]
            if any(item.get("exit") != 0 for item in ran):
                status = "fail"
            elif len(ran) == len(observed):
                status = "pass"
            else:
                status = "partial" if ran else "deferred"
            results[row["id"]] = {"status": status, "commands": observed, "evidence": [log.name]}
    return results


def _identity(pid):
    result = subprocess.run(("/bin/ps", "-p", str(pid), "-o", "lstart="), capture_output=True, text=True,
                            check=False, timeout=5)
    return result.stdout.strip() if result.returncode == 0 else ""


def _stop(host):
    path = host.WORK / ".regression-supervisor.json"
    try:
        supervisor = json.loads(path.read_text())
    except FileNotFoundError:
        print("No active regression supervisor")
        return 0
    pid = supervisor["pid"]
    if type(pid) is not int or pid <= 1 or not supervisor["started"] or _identity(pid) != supervisor["started"]:
        print("No active regression supervisor")
        return 0
    os.kill(pid, signal.SIGTERM)
    print(f"Requested guarded shutdown for regression supervisor {pid}")
    return 0


def _start(host, args, data):
    if host.command("git", "status", "--porcelain", cwd=host.REPO, capture_output=True, timeout=8).stdout.strip():
        raise ValueError("Commit the candidate before starting an unattended regression")
    mode = "all" if args.regression_command == "run" else args.regression_command
    sha = host.source_sha()
    marker = host.WORK / "current-candidate"
    candidate = marker.read_text().strip() if marker.is_file() else ""
    if mode == "resume":
        saved = regression.load(host.WORK)
        if saved is None or (saved["sha"], saved["candidate"]) != (sha, candidate):
            raise ValueError("Resume requires the saved source SHA and signed candidate")
    elif not candidate.startswith(f"{sha}-"):
        with batch.lock(host.WORK / "automation.slot-1.lock"), batch.lock(host.WORK / "automation.slot-2.lock"):
            host.stage_inputs(reuse_app=True)
        candidate = marker.read_text().strip()
    selected = _selected_rows(data, args) if mode == "all" else data["case"]
    settings = None if mode == "resume" else {
        "tier": args.tier or "full",
        "continue_on_smoke_fail": args.continue_on_smoke_fail,
    }
    if mode == "resume" and args.continue_on_smoke_fail:
        settings = {"continue_on_smoke_fail": True}
    state = regression.begin(host.WORK, sha, candidate, data, args.slots, mode,
                             selected_ids=[row["id"] for row in selected], options=settings)
    if mode == "all" and not args.skip_mock:
        results = _run_mock(host, selected)
        failed = any(row["status"] not in ("pass", "partial", "deferred") for row in results.values())
        regression.record_host_mock(host.WORK, state, results, stop=failed)
        if failed:
            print("Host mock checks failed before guest startup. See regression-host-mock.log")
            return 1
    if not state["case_ids"]:
        print("No matching runnable guest cases")
        return 0
    return batch.launch(host, None, args.slots, regression_state=state)


def dispatch(host, args):
    action = args.regression_command
    if action == "status":
        state = regression.load(host.WORK)
        if state is None:
            print(json.dumps({"phase": "idle"}) if args.json else "No saved regression")
        elif args.json:
            print(json.dumps(regression.machine_summary(state), ensure_ascii=False))
        else:
            print((host.WORK / "regression.md").read_text(), end="")
        return 0
    if action == "stop":
        return _stop(host)

    lock_path = host.WORK / "automation.lock"
    if args.background:
        with batch.lock(lock_path):
            pass
        invocation = [arg for arg in sys.argv[1:] if arg != "--background"]
        log = host.WORK / "regression-supervisor.log"
        with log.open("a") as stream:
            process = subprocess.Popen((sys.executable, "-B", host.__file__, *invocation),
                                       stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                                       start_new_session=True)
        print(f"Regression supervisor PID {process.pid}. See summary.json and regression.md")
        return 0
    with batch.lock(lock_path):
        if action == "cleanup":
            details = batch.reclaim_stopped_clones(host)
            if not details["test_clones"] and not details["candidate_images"]:
                details["artifact_cleanup"] = regression_retention.prune(host.WORK)._asdict()
            print(json.dumps(details, ensure_ascii=False, indent=2))
            return int(bool(details["test_clones"] or details["candidate_images"]))
        # Claim the supervisor before preparation so status/stop still work
        # while a signed archive is being built.
        marker = host.WORK / ".regression-supervisor.json"
        batch.write_report(marker, {"pid": os.getpid(), "started": _identity(os.getpid())})
        try:
            return _start(host, args, batch.catalogue(host.REPO))
        finally:
            marker.unlink(missing_ok=True)
