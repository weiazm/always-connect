"""Roll host-local VM regression artifacts under the caller's automation lock."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
from typing import NamedTuple


HISTORY_INPUTS = 3
DETAILED_ROUNDS = 10
REPORT_ROUNDS = 30
MAX_METADATA_BYTES = 16 * 1024 * 1024
CANDIDATE = re.compile(r"([0-9a-f]{40})-[0-9a-f]{10}")
RUN = re.compile(r"alwaysconnect-(?:test-(?:[12]-)?|cand-[0-9a-f]{8}-)[0-9a-f]{10}")
REPORT = re.compile(r"((?:acceptance|diagnostic)-[0-9a-f]{10})"
                    r"(\.json|\.md|\.log|\.interrupt\.log|\.worker\.json|\.worker\.boots\.json)")
STAGED_FILES = {
    "AlwaysConnect.zip", "AlwaysConnect.sha256", "app-version", "app-signer", "install.sh", "source-sha", "system-check",
    "uninstall-script", "uninstall-dry-run", "fixture-tls.cnf", "fixture-key.pem", "fixture-cert.pem",
    "sing-box-test-server",
}
OPTIONAL_HOST_CASES = {"HOST-06", "HOST-07"}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class PruneResult(NamedTuple):
    removed_count: int
    allocated_bytes: int


@dataclass
class _Removal:
    count: int = 0
    blocks: int = 0


@dataclass
class _Report:
    files: dict[str, os.stat_result]
    references: set[tuple[str, ...]]
    sha: str | None
    finished_at: float
    regression: bool
    passed: bool


class _UnknownArtifact(ValueError):
    pass


@contextmanager
def _directory(name, parent=None):
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _work_directory(work):
    path = Path(work).absolute()
    if ".." in path.parts:
        raise _UnknownArtifact("Work directory must be a literal path")
    with ExitStack() as stack:
        fd = stack.enter_context(_directory(path.anchor))
        for name in path.parts[1:]:
            fd = stack.enter_context(_directory(name, fd))
        yield fd


def _stat(parent, name):
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _same_file(first, second):
    return (first.st_dev, first.st_ino, first.st_mode) == (second.st_dev, second.st_ino, second.st_mode)


def _read(parent, name):
    info = _stat(parent, name)
    if not stat.S_ISREG(info.st_mode):
        raise _UnknownArtifact("Metadata is not a regular file")
    with os.fdopen(os.open(name, FILE_FLAGS, dir_fd=parent), "rb") as stream:
        if not _same_file(info, os.fstat(stream.fileno())):
            raise _UnknownArtifact("Metadata changed while opening")
        data = stream.read(MAX_METADATA_BYTES + 1)
    if len(data) > MAX_METADATA_BYTES:
        raise _UnknownArtifact("Metadata is too large")
    return data.decode("utf-8")


def _object(parent, name):
    data = json.loads(_read(parent, name))
    if not isinstance(data, dict):
        raise _UnknownArtifact("Expected a JSON object")
    return data


def _optional_object(parent, name):
    try:
        return _object(parent, name)
    except FileNotFoundError:
        return None


def _references(data):
    """Collect evidence paths and implicit run links from case attempts."""
    paths = set()

    def add(value):
        if not isinstance(value, str):
            raise _UnknownArtifact("Unrecognized evidence reference")
        parts = tuple(value.split("/"))
        if any(part in ("", ".", "..") or "\\" in part or "\0" in part for part in parts):
            raise _UnknownArtifact("Evidence path is not relative to the work directory")
        paths.add(parts)

    pending = [data]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if "evidence" in item:
                values = item["evidence"]
                for value in values if isinstance(values, list) else [values]:
                    add(value)
            if item.get("batch_report") is not None:
                add(item["batch_report"])
            clone = item.get("clone")
            if isinstance(clone, str) and RUN.fullmatch(clone):
                paths.add(("runs", clone))
            boots = item.get("guest_boots", {})
            if not isinstance(boots, dict):
                raise _UnknownArtifact("Unrecognized guest boot records")
            paths.update(("runs", name) for name in boots if RUN.fullmatch(name))
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return paths


def _cases(report):
    rows = report.get("cases")
    if not isinstance(rows, dict) or any(not isinstance(row, dict) for row in rows.values()):
        raise _UnknownArtifact("Unknown case table")
    return rows


def _historical_reports(work):
    families = {}
    for name in os.listdir(work):
        match = REPORT.fullmatch(name)
        if match:
            stem, suffix = match.groups()
            families.setdefault(stem, {})[suffix] = _stat(work, name)

    reports = {}
    for stem, files in families.items():
        final = _object(work, stem + ".json") if ".json" in files else {}
        worker = _object(work, stem + ".worker.json") if ".worker.json" in files else {}
        boots = _object(work, stem + ".worker.boots.json") if ".worker.boots.json" in files else {}
        for data in (final, worker):
            if "schema" in data and (type(data["schema"]) is not int or data["schema"] != 1):
                raise _UnknownArtifact("Unknown batch report schema")
        final_rows = _cases(final) if ".json" in files else {}
        worker_rows = _cases(worker) if ".worker.json" in files else {}
        references = _references([final, worker, {"guest_boots": boots}])
        candidate = final.get("candidate")
        staged = CANDIDATE.fullmatch(candidate) if isinstance(candidate, str) else None
        sha = final.get("sha")
        finished = final.get("ended_at")
        # A missing end time keeps an in-progress or pre-v2 report intact.
        ended = datetime.fromisoformat(finished) if isinstance(finished, str) else None
        completed = ended is not None and ended.utcoffset() is not None
        regression = bool(stem.startswith("acceptance-") and staged and staged[1] == sha
                          and "diagnostic_case" in final and final["diagnostic_case"] is None and completed)
        passed = bool(regression and _completed_successfully(final, final_rows)
                      and _passed(final_rows) and (not worker_rows or _passed(worker_rows)))
        reports[stem] = _Report(files, references, sha, ended.timestamp() if completed else 0, regression, passed)
    return reports


def _completed_successfully(report, rows):
    # Existing batch summaries put the guarded process exit in HOST-02.
    host = rows.get("HOST-02", {}).get("observed", {})
    return (report.get("run_completed") is True and not report.get("error") and not report.get("sample_error")
            and isinstance(host, dict)
            and all(type(code) is int and code == 0 for code in (report.get("exit_code", 0), host.get("exit", 0))))


def _passed(rows):
    if not any(row.get("status") == "pass" and not name.startswith("HOST-") for name, row in rows.items()):
        return False
    for name, row in rows.items():
        if name in OPTIONAL_HOST_CASES and row.get("status") == "not-run" and not row.get("attempts"):
            continue
        attempts = row.get("attempts", [])
        if (row.get("status") != "pass" or not isinstance(attempts, list)
                or any(not isinstance(attempt, dict) or attempt.get("status") != "pass" for attempt in attempts)):
            return False
    return True


def _safe_entry(info, root):
    return (info.st_dev == root.st_dev and info.st_uid == root.st_uid
            and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)))


def _entries(parent, root, allowed, path=()):
    """Preflight the entire tree before touching any of its files."""
    entries = {}
    for name in os.listdir(parent):
        relative = (*path, name)
        info = _stat(parent, name)
        is_dir = stat.S_ISDIR(info.st_mode)
        if (not _safe_entry(info, root) or not allowed(relative, is_dir)
                or (not is_dir and info.st_nlink != 1 and relative != ("AlwaysConnect.zip",))):
            raise _UnknownArtifact("Tree contains an unexpected artifact")
        children = None
        if is_dir:
            with _directory(name, parent) as child:
                if not _same_file(info, os.fstat(child)):
                    raise _UnknownArtifact("Artifact directory changed")
                children = _entries(child, root, allowed, relative)
        entries[name] = (info, children)
    return entries


def _staged_layout(path, is_dir):
    if len(path) == 1:
        return path[0] in ({"scripts", "docs", "service-update-fixture"} if is_dir else STAGED_FILES)
    if is_dir:
        return path == ("scripts", "vm-tests")
    return (path in {("scripts", "alwaysconnect"), ("docs", "cli-actions.txt"), ("service-update-fixture", "AlwaysConnect.zip")}
            or (len(path) == 3 and path[:2] == ("scripts", "vm-tests") and path[-1].endswith(".rb")))


def _run_layout(path, is_dir):
    if len(path) == 1:
        return path[0] in ({"output"} if is_dir else {"console.log", "environment.json"})
    return path[0] == "output"


def _remove(parent, name, entry, removed):
    expected, children = entry
    actual = _stat(parent, name)
    if not _same_file(expected, actual):
        raise _UnknownArtifact("Artifact changed before removal")
    if children is None:
        os.unlink(name, dir_fd=parent)
        if actual.st_nlink == 1:
            removed.blocks += actual.st_blocks
    else:
        with _directory(name, parent) as child:
            if not _same_file(expected, os.fstat(child)) or set(os.listdir(child)) != children.keys():
                raise _UnknownArtifact("Artifact directory changed before removal")
            for entry_name, entry in children.items():
                _remove(child, entry_name, entry, removed)
            if not _same_file(expected, _stat(parent, name)):
                raise _UnknownArtifact("Artifact directory moved before removal")
            os.rmdir(name, dir_fd=parent)
            removed.blocks += actual.st_blocks


def _remove_one(parent, name, entry, removed):
    try:
        _remove(parent, name, entry, removed)
    except (OSError, _UnknownArtifact):
        return False
    removed.count += 1
    return True


def _owned_tree(parent, name, root, allowed, validate):
    info = _stat(parent, name)
    if not stat.S_ISDIR(info.st_mode) or not _safe_entry(info, root):
        raise _UnknownArtifact("Expected a host-local artifact directory")
    with _directory(name, parent) as child:
        if not _same_file(info, os.fstat(child)):
            raise _UnknownArtifact("Artifact directory changed before inspection")
        entries = _entries(child, root, allowed)
        validate(child, entries)
    return info, entries


def _report_membership(paths):
    names = set()
    for path in paths:
        match = REPORT.fullmatch(path[0]) if len(path) == 1 else None
        if match:
            names.add(match[1])
    return names


def _protect_reports(reports, retained, protected):
    # References can span rounds after resume or a focused rerun.
    pending = list(retained)
    while pending:
        report = reports[pending.pop()]
        protected.update(report.references)
        for name in (_report_membership(report.references) & reports.keys()) - retained:
            retained.add(name)
            pending.append(name)


def _prune_reports(work, root, reports, current, removed):
    ordered = sorted(
        (name for name, report in reports.items() if report.regression),
        key=lambda name: (reports[name].finished_at, name), reverse=True,
    )
    # The evidence window is a floor. References from the 30 rolling
    # summaries, current state or unsuccessful runs can pin older evidence.
    detailed = set(ordered[:DETAILED_ROUNDS]) | _report_membership(current)
    retained = set(ordered[:REPORT_ROUNDS]) | detailed | {
        name for name, report in reports.items() if not report.passed
    }
    for name, report in reports.items():
        # Preserve other reports until their referrers are gone. This also
        # covers a failed unlink of an old referrer, regardless of sort order.
        retained.update(_report_membership(report.references) - {name})
        if any(not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
               or not _safe_entry(info, root) for info in report.files.values()):
            detailed.add(name)
            retained.add(name)
    protected = set(current)
    retained.intersection_update(reports)
    _protect_reports(reports, retained, protected)

    removable_runs = {}
    for name in reversed(ordered):
        report = reports[name]
        if not report.passed or name in detailed:
            continue
        if name not in retained:
            # Remove the summary first. A failed unlink keeps the referenced
            # case evidence, even if a companion Markdown was already removed.
            for suffix in (".md", ".json"):
                if (suffix in report.files
                        and not _remove_one(work, name + suffix, (report.files[suffix], None), removed)):
                    retained.add(name)
                    _protect_reports(reports, retained, protected)
                    break
            if name in retained:
                continue
            for path in report.references:
                if len(path) >= 2 and path[0] == "runs" and RUN.fullmatch(path[1]):
                    removable_runs.setdefault(path[1], set()).add(report.sha)
        for suffix in (".log", ".interrupt.log", ".worker.json", ".worker.boots.json"):
            file = name + suffix
            if suffix in report.files and (file,) not in protected:
                _remove_one(work, file, (report.files[suffix], None), removed)
    return protected, removable_runs


def _prune_runs(work, root, known, protected, removed):
    if ("runs",) in protected:
        return
    pinned = {path[1] for path in protected if len(path) >= 2 and path[0] == "runs"}
    try:
        with _directory("runs", work) as runs:
            if not _safe_entry(os.fstat(runs), root):
                return
            for name in sorted(known.keys() - pinned):
                def validate(fd, entries):
                    info = _object(fd, "environment.json")
                    if (known[name] != {info.get("sha")} or not isinstance(info.get("started_at"), str)
                            or info.get("failure") or "output" not in entries):
                        raise _UnknownArtifact("Run ownership or successful completion is unconfirmed")

                try:
                    plan = _owned_tree(runs, name, root, _run_layout, validate)
                except (OSError, ValueError, TypeError, RecursionError):
                    continue
                _remove_one(runs, name, plan, removed)
    except OSError:
        return


def _prune_inputs(work, root, protected, removed):
    try:
        current = _read(work, "current-candidate").strip()
        if not CANDIDATE.fullmatch(current):
            return
        with _directory("input", work) as inputs:
            if not _safe_entry(os.fstat(inputs), root):
                return
            current_info = _stat(inputs, current)
            if not stat.S_ISDIR(current_info.st_mode) or not _safe_entry(current_info, root):
                return

            archives = []
            for name in os.listdir(inputs):
                staged = CANDIDATE.fullmatch(name)
                if not staged or name == current:
                    continue

                def validate(fd, entries):
                    if (not {"AlwaysConnect.zip", "AlwaysConnect.sha256", "source-sha"} <= entries.keys()
                            or _read(fd, "source-sha").strip() != staged[1]):
                        raise _UnknownArtifact("Incomplete staged input")

                try:
                    info, entries = _owned_tree(inputs, name, root, _staged_layout, validate)
                except (OSError, ValueError, RecursionError):
                    continue
                archives.append((info.st_mtime_ns, name, (info, entries)))

            for _, name, plan in sorted(archives, reverse=True)[HISTORY_INPUTS:]:
                if name not in protected:
                    _remove_one(inputs, name, plan, removed)
    except (OSError, ValueError):
        return


def prune(work: Path) -> PruneResult:
    """Prune finished artifacts in WORK while the caller holds the automation lock.

    Count each removed staged/run directory and historical report file once.
    Allocated bytes count unlinked blocks (512 bytes each, counted only on the
    final hard link); filesystem snapshots and CoW can change the space freed.
    Unknown or unreadable report formats prevent pruning.
    """
    removed = _Removal()
    try:
        with _work_directory(work) as work_fd:
            root = os.fstat(work_fd)
            if root.st_uid != os.getuid():
                return PruneResult(0, 0)
            current = _optional_object(work_fd, "regression.json")
            references = set()
            candidates = set()
            if current is not None:
                if type(current.get("schema")) is not int or current["schema"] != 1:
                    raise _UnknownArtifact("Unknown current regression schema")
                _cases(current)
                if current.get("phase") not in ("running", "finished", "incomplete", "no-op"):
                    raise _UnknownArtifact("Unknown current regression phase")
                if current.get("phase") == "running":
                    return PruneResult(0, 0)
                references = _references(current)
                for row in (current, current.get("last_request"), current.get("last_batch")):
                    if isinstance(row, dict) and isinstance(row.get("candidate"), str):
                        candidates.add(row["candidate"])
            reports = _historical_reports(work_fd)
            protected, runs = _prune_reports(work_fd, root, reports, references, removed)
            _prune_runs(work_fd, root, runs, protected, removed)
            candidates.update(path[1] for path in protected if len(path) >= 2 and path[0] == "input")
            if ("input",) not in protected:
                _prune_inputs(work_fd, root, candidates, removed)
    except (OSError, ValueError, OverflowError, RecursionError):
        pass
    return PruneResult(removed.count, removed.blocks * 512)
