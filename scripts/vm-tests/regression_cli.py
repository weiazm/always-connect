"""On-demand regression commands shared by the host runner and automation."""

import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import sys
from time import monotonic

import batch
import regression
import regression_plan
import regression_retention
import regression_scope


COMMANDS = ("run", "resume", "rerun-failed", "status", "stop", "cleanup")
TIERS = ("smoke", "p0", "fast", "release", "long", "full")
DELEGATED_MOCKS = {
    "scripts/proxy-redirect-test.sh": "ci",
    "scripts/socks5-interop-test.sh": "ci",
    "scripts/ci-macos-e2e-runner.sh": "ci",
    "scripts/split-test.sh": "real-mac",
}


def options(parser):
    parser.add_argument("regression_command", nargs="?", choices=COMMANDS, metavar="regress-command")
    parser.add_argument("--tier", choices=TIERS, help="regress run: choose the acceptance tier")
    parser.add_argument("--order-seed", type=int, default=None,
                        help="regress run: deterministic intra-unit case shuffle seed (auto-random on release tier)")
    parser.add_argument("--features", nargs="+", help="regress run: select registered feature IDs")
    parser.add_argument("--exclude", nargs="+", metavar="CASE_ID",
                        help="regress run: exclude specific registered case IDs from selection")
    parser.add_argument("--changed-from", metavar="GIT_REF", help="regress run: select groups changed since a Git ref")
    parser.add_argument("--plan-only", action="store_true", help="regress run: preview selection without starting work")
    parser.add_argument("--skip-mock", action="store_true", help="regress run: skip host-mock checks")
    parser.add_argument("--continue-on-smoke-fail", action="store_true",
                        help="regress run: continue independent groups after a smoke failure")
    parser.add_argument("--json", action="store_true", help="regress status or run --plan-only: print JSON")


def validate(parser, args):
    supplied = (args.regression_command, args.tier, getattr(args, "order_seed", None) is not None,
                args.features, getattr(args, "exclude", None), args.skip_mock,
                args.continue_on_smoke_fail, args.json, args.regress_mode, args.background,
                args.changed_from is not None, args.plan_only)
    if args.action != "regress":
        if any(supplied):
            parser.error("Regression options only apply to regress")
        return
    if args.regression_command and args.regress_mode:
        parser.error("Choose a regression command or a legacy mode flag")
    action = args.regression_command or {"all": "run"}.get(args.regress_mode, args.regress_mode) or "run"
    if action != "run" and any((args.tier, getattr(args, "order_seed", None) is not None,
                                args.groups, args.features, getattr(args, "exclude", None),
                                args.case, args.skip_mock,
                                args.changed_from is not None, args.plan_only)):
        parser.error("Case selection and mock options only apply to regress run")
    if args.continue_on_smoke_fail and action in ("status", "stop", "cleanup"):
        parser.error("The smoke option requires a command that starts a regression")
    if sum(bool(choice) for choice in (args.groups, args.features, args.case, args.changed_from is not None)) > 1:
        parser.error("Choose one of --groups, --features, --case, or --changed-from")
    if args.json and action != "status" and not args.plan_only:
        parser.error("--json only applies to regress status or regress run --plan-only")
    if args.background and action in ("status", "stop", "cleanup"):
        parser.error("--background requires a command that starts a regression")
    args.regression_command = action


def _selected_rows(data, args, tier, groups):
    rows = data["case"]
    excluded = set(getattr(args, "exclude", None) or ())
    if excluded:
        known_ids = {row["id"] for row in rows}
        unknown = excluded - known_ids
        if unknown:
            raise ValueError(f"Unknown exclude case IDs: {', '.join(sorted(unknown))}")
    smoke = [row for row in rows if row["group"] == "smoke"]
    for requested, key, known in ((groups, "group", data["groups"]),
                                 (args.features, "feature", {row["feature"] for row in rows})):
        if requested:
            unknown = set(requested) - set(known)
            if unknown:
                raise ValueError(f"Unknown {key} values: {', '.join(sorted(unknown))}")
            rows = [row for row in rows if row[key] in requested]
    if args.case:
        try:
            for case_id in args.case:
                batch.diagnostic_group(data, case_id)
        except RuntimeError as error:
            raise ValueError(str(error)) from error
        selected = [row for row in rows if row["id"] in args.case]
    elif tier == "smoke":
        selected = [row for row in rows if row["group"] == "smoke"]
    else:
        if tier == "fast":
            regular = [row for row in rows if row.get("tier") == "fast"]
        elif tier == "release":
            regular = [row for row in rows if row.get("tier", "release") in ("fast", "release")]
        elif tier == "long":
            regular = [row for row in rows if row.get("tier") == "long" or row["id"] == "CHAOS-01"]
        else:
            regular = [row for row in rows if tier != "p0" or row["priority"] == "P0"]
        selected = (smoke + [row for row in regular if row["group"] != "smoke"]) if (groups or args.features) else regular
    return [row for row in selected if row["id"] not in excluded] if excluded else selected


def _run_selection(repo, data, args):
    tier = args.tier or "full"
    groups = args.groups
    mode = next((selector for selector in ("groups", "features", "case") if getattr(args, selector)), tier)
    order_seed = getattr(args, "order_seed", None)
    if order_seed is None and tier == "release" and not args.case:
        order_seed = secrets.randbelow(2**31 - 1) + 1
    details = {"mode": mode, "tier": tier}
    if order_seed is not None:
        details["order_seed"] = order_seed
    if getattr(args, "exclude", None):
        details["excluded"] = list(args.exclude)
    if args.changed_from is not None:
        files = regression_scope.changed_files(repo, args.changed_from)
        scope = regression_scope.select_for_files(files, data)
        if scope.mode == "p0" and tier == "full":
            tier = "p0"
        details.update(mode=scope.mode, tier=tier, base_ref=args.changed_from, doc_only=scope.doc_only,
                       changed_file_count=None if files is None else len(files), changed_files=(files or [])[:20])
        if scope.mode == "none":
            return [], details
        if scope.mode == "selected":
            groups = scope.groups
    return _selected_rows(data, args, tier, groups), details


def _print_plan(data, args, rows, details):
    selected = {row["id"] for row in rows}
    guests = [row for row in data["case"] if row["id"] in selected and
              row["method"] in ("vm", "vm-approx") and row.get("harness") == "batch"]
    groups = batch.regression_groups(data, (row["id"] for row in guests))
    planned_waves = regression_plan.waves(guests, per_case=bool(args.case),
                                          order_seed=details.get("order_seed"))
    clones = regression_plan.planned_clone_count(*planned_waves)
    waves = {name: [{"name": unit.name, "case_ids": [row["id"] for row in unit.rows]} for unit in units]
             for name, units in zip(("smoke", "guest", "service"), planned_waves) if units}
    if args.json:
        print(json.dumps({**details, "groups": groups, "waves": waves, "guest_cases": len(guests),
                          "planned_clones": clones, "slots": args.slots}, ensure_ascii=True))
        return
    print(f"Selection: {details['mode']} (tier {details['tier']})")
    if details.get("order_seed") is not None:
        print(f"Order seed: {details['order_seed']}")
    if "base_ref" in details:
        count = details["changed_file_count"]
        if count is None:
            print("Git changes unavailable. Using the P0 fallback.")
        else:
            print(f"Changed files: {count}")
            for path in details["changed_files"]:
                print(f"  {path!r}")
            if remaining := count - len(details["changed_files"]):
                print(f"  ... {remaining} more")
    print(f"Guest groups: {', '.join(groups) or 'none'}")
    print(f"Guest cases: {len(guests)} (planned clones: {clones}, up to {args.slots} slots)")
    for name, units in waves.items():
        print(f"  {name}: cases={sum(len(unit['case_ids']) for unit in units)}, units={len(units)}")


def _resolve_repo_file(repo, relative, allowed_prefix, *, filename_prefix="", filename_suffix="", suffix="", direct_child=False):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or not relative.startswith(allowed_prefix):
        return None
    if direct_child and path.parent != Path(allowed_prefix.rstrip("/")):
        return None
    if filename_prefix and not path.name.startswith(filename_prefix):
        return None
    if filename_suffix and not path.name.endswith(filename_suffix):
        return None
    if suffix and path.suffix != suffix:
        return None
    allowed_root = (repo / allowed_prefix.rstrip("/")).resolve()
    candidate = (repo / path).resolve()
    if not candidate.is_relative_to(allowed_root) or not candidate.is_file():
        return None
    return candidate


def _mock_arguments(repo, entry):
    args = shlex.split(entry)
    if args[:4] == ["cd", "core", "&&", "cargo"] and args[4:5] == ["test"] and len(args) <= 6:
        if len(args) == 5 or re.fullmatch(r"[A-Za-z0-9_:]+", args[5]):
            return repo / "core", ["cargo", "test", "--locked", *args[5:]]
    if len(args) == 1:
        script = _resolve_repo_file(repo, args[0], "scripts/")
        if script is not None:
            return repo, [str(script)]
    if (len(args) == 2 and args[0] == "scripts/session-test.sh"
            and re.fullmatch(r"[a-z][a-z0-9-]*", args[1])):
        script = _resolve_repo_file(repo, args[0], "scripts/")
        if script is not None:
            return repo, [str(script), args[1]]
    if len(args) == 2 and args[0] == "python3":
        script = (
            _resolve_repo_file(repo, args[1], "core/scripts/", suffix=".py")
            or _resolve_repo_file(repo, args[1], "scripts/vm-tests/",
                                  filename_prefix="test_", suffix=".py", direct_child=True)
            or _resolve_repo_file(repo, args[1], "scripts/",
                                  filename_suffix="-test.py", direct_child=True)
            or _resolve_repo_file(repo, args[1], "scripts/",
                                  filename_suffix="-guard.py", direct_child=True)
        )
        if script is not None:
            return repo, ["python3", str(script)]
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
                    if (entry in ("scripts/proxy-engine-interop-test.sh",
                                  "python3 scripts/vm-tests/test_proxy_server_staging.py")
                            and sys.platform != "darwin"):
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


def _start(host, args, data, selected, tier, *, min_free_gib=None, output=None, order_seed=None):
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
            if output is None:
                host.stage_inputs(reuse_app=True)
            else:
                host.stage_inputs(reuse_app=True, output=output)
        candidate = marker.read_text().strip()
    settings = None if mode == "resume" else {
        "tier": tier,
        "continue_on_smoke_fail": args.continue_on_smoke_fail,
        "per_case": bool(getattr(args, "case", None)),
        **({"order_seed": order_seed} if order_seed is not None else {}),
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
    extra = {} if min_free_gib is None else {"min_free_gib": min_free_gib}
    return batch.launch(host, None, args.slots, regression_state=state, **extra)


def run_supervised(host, args, data, selected, tier, **kwargs):
    """Run a regression while the caller owns the shared automation lock."""
    marker = host.WORK / ".regression-supervisor.json"
    batch.write_report(marker, {"pid": os.getpid(), "started": _identity(os.getpid())})
    try:
        return _start(host, args, data, selected, tier, **kwargs)
    finally:
        marker.unlink(missing_ok=True)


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

    if action != "cleanup":
        data = batch.catalogue(host.REPO)
        selected, details = (_run_selection(host.REPO, data, args) if action == "run"
                             else (data["case"], {"tier": "full"}))
        if args.plan_only:
            _print_plan(data, args, selected, details)
            return 0
        if details.get("mode") == "none":
            print("No guest regression scheduled for documentation-only or empty changes")
            return 0
        if args.changed_from is not None:
            print(f"Change selection: {details['mode']} (tier {details['tier']})")
            if details["changed_file_count"] is None:
                print("Git changes unavailable. Using the P0 fallback.")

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
        return run_supervised(host, args, data, selected, details["tier"],
                              order_seed=details.get("order_seed"))
