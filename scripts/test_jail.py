#!/usr/bin/env python3
"""The one sandbox for tests that run install/uninstall/recovery scripts or write
user settings (DESIGN §168). On 2026-12-30 and 12-31 a fault-injection test ran
uninstall.sh against the maintainer's real Mac and reported "all passed".

Three layers, each enough on its own:
  1. sandbox-exec: the kernel refuses every write outside the scratch directories,
     named preference domains, and the tools that act through a daemon.
  2. an `rm` shim first in PATH: refuses targets outside, logs every deletion.
  3. the real App, support files, logs and settings are compared before and after.

Shell tests:  . "$ROOT/scripts/test-jail.sh"   (re-runs the script in here)
Python tests: import test_jail                 (see emergency-fault-test.py)
CLI:          test_jail.py [--allow DIR]... [--allow-tool PATH]... -- COMMAND...
              test_jail.py --snapshot FILE | --compare FILE   (around a whole test run)
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# From the account record: a test may have changed $HOME.
HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
SUPPORT = "Library/Application Support/AlwaysConnect"

# Nothing but an install, an uninstall or the user changes these.
STABLE = [
    Path("/Applications/AlwaysConnect.app"),
    Path("/Applications/AlwaysConnect.app/Contents/Info.plist"),
    Path("/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist"),
    Path("/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper"),
    Path("/Library/PrivilegedHelperTools/AlwaysConnect-openconnect"),
    Path("/Library/Application Support/AlwaysConnect"),
    Path("/Library/Logs/AlwaysConnect"),
    HOME / "Desktop/AlwaysConnect 恢复网络.command",
]
# A running App writes these itself: then only a loss or a new directory counts.
LIVE = [
    HOME / SUPPORT, HOME / SUPPORT / "control", HOME / SUPPORT / "GeoData",
    HOME / SUPPORT / "settings-backup.json", HOME / SUPPORT / "profile-backup.json",
    HOME / "Library/Logs/AlwaysConnect",
    HOME / "Library/Caches/com.alwaysconnect.app",
    HOME / "Library/Preferences/com.alwaysconnect.app.plist",
    HOME / "Library/Preferences/group.com.alwaysconnect.app.plist",
]
# These change the system or the keychain through a daemon, which no file rule can stop.
SYSTEM_TOOLS = [
    "/bin/launchctl", "/usr/bin/osascript", "/usr/bin/tccutil", "/usr/bin/sudo", "/usr/bin/killall",
    "/usr/bin/pkill", "/usr/bin/open", "/usr/bin/security", "/usr/bin/defaults",
    "/sbin/pfctl", "/sbin/route", "/sbin/ifconfig", "/usr/sbin/networksetup", "/usr/sbin/scutil", "/usr/sbin/ipconfig",
]


def fingerprint(paths: list[Path]) -> dict[str, tuple[int, int, bool] | None]:
    out: dict[str, tuple[int, int, bool] | None] = {}
    for path in paths:
        try:
            st = path.lstat()
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            out[str(path)] = None
        else:
            out[str(path)] = (st.st_ino, st.st_mtime_ns, path.is_dir() and not path.is_symlink())
    return out


class RealPaths:
    """Before/after comparison of the real installation."""

    def __init__(self, stable: list[Path] | None = None, live: list[Path] | None = None,
                 app_running: bool | None = None) -> None:
        self.stable = STABLE if stable is None else stable
        self.live = LIVE if live is None else live
        if app_running is None:
            app_running = subprocess.run(["/usr/bin/pgrep", "-x", "AlwaysConnect"], capture_output=True).returncode == 0
        self.app_running = app_running
        self.before = fingerprint([*self.stable, *self.live])

    def changes(self) -> list[str]:
        after = fingerprint([*self.stable, *self.live])
        relaxed = {str(p) for p in self.live} if self.app_running else set()
        # root's directory is written by the running background service too.
        relaxed_mtime = {"/Library/Application Support/AlwaysConnect", "/Library/Logs/AlwaysConnect"}
        found = []
        for path, old in self.before.items():
            new = after[path]
            if old == new:
                continue
            if old and not new:
                found.append(f"deleted: {path}")
            elif path in relaxed:
                if old and new and old[2] and old[0] != new[0]:
                    found.append(f"replaced: {path}")
            elif not old:
                found.append(f"created: {path}")
            elif old[0] != new[0] or path not in relaxed_mtime:
                found.append(f"changed: {path}")
        return found


def snapshot(target: Path) -> int:
    real = RealPaths()
    target.write_text(json.dumps({"app_running": real.app_running, "before": real.before}), encoding="utf-8")
    return 0


def compare(source: Path) -> int:
    saved = json.loads(source.read_text(encoding="utf-8"))
    real = RealPaths(app_running=saved["app_running"])
    real.before = {path: tuple(value) if value else None for path, value in saved["before"].items()}
    changes = real.changes()
    for change in changes:
        print(f"the real installation changed during the tests: {change}")
    return 1 if changes else 0


def _quoted(path: Path | str) -> str:
    text = str(path)
    if '"' in text or "\\" in text:
        raise RuntimeError(f"unsupported path in sandbox profile: {text!r}")
    return f'"{text}"'


def jailed(command: list[str], writable: list[Path], deny_tools: list[str]) -> list[str]:
    """`command` under a kernel sandbox that can write only below `writable`."""
    roots = " ".join(f"(subpath {_quoted(p.resolve())})" for p in writable)
    tools = " ".join(f"(literal {_quoted(t)})" for t in deny_tools)
    profile = (
        "(version 1)(allow default)"
        # setuid, so it cannot start in a sandbox; it only reads.
        '(allow process-exec (with no-sandbox) (literal "/bin/ps"))'
        f'(deny file-write* (require-not (require-any {roots} (subpath "/dev"))))'
        # Preferences are written by cfprefsd; only domains given as a file path stay inside.
        '(deny user-preference-write (require-not (preference-domain-prefix "/")))'
        # "tell application ... to quit" must not reach the App in use.
        "(deny appleevent-send)"
        # Processes started in here only: never the App or the background service in use.
        "(deny signal (require-not (target same-sandbox)))"
        + (f"(deny process-exec {tools})" if tools else "")
    )
    return ["/usr/bin/sandbox-exec", "-p", profile, *command]


RM_SHIM = r'''#!/bin/bash
# test_jail.py: delete only inside the sandbox and log every target.
roots=(@ROOTS@)
log=@LOG@
bad=0 options=1
for arg in "$@"; do
    if [ "$options" = 1 ]; then case "$arg" in --) options=0; continue;; -?*) continue;; esac; fi
    dir=$(cd -P -- "$(dirname -- "$arg")" 2>/dev/null && pwd -P) || continue
    full="${dir%/}/$(basename -- "$arg")"
    [ -e "$full" ] || [ -L "$full" ] || continue
    inside=0
    for root in "${roots[@]}"; do case "$full" in "$root"/*) inside=1;; esac; done
    if [ "$inside" = 1 ]; then printf 'deleted\t%s\n' "$full" >> "$log"
    else printf 'REFUSED\t%s\n' "$full" >> "$log"; echo "test jail: refused to delete $full" >&2; bad=1; fi
done
[ "$bad" = 0 ] || exit 1
exec @RM@ "$@"
'''


def install_rm_shim(directory: Path, writable: list[Path], log: Path) -> Path:
    """Put `rm` into `directory`; the real one is a copy, so /bin/rm itself can be denied."""
    import shlex
    directory.mkdir(parents=True, exist_ok=True)
    real = directory / ".real-rm"
    shutil.copyfile("/bin/rm", real)
    real.chmod(0o755)
    log.touch()
    shim = directory / "rm"
    shim.write_text(
        RM_SHIM.replace("@ROOTS@", " ".join(shlex.quote(str(p.resolve())) for p in writable))
        .replace("@LOG@", shlex.quote(str(log))).replace("@RM@", shlex.quote(str(real))),
        encoding="utf-8",
    )
    shim.chmod(0o755)
    return shim


def deletions(log: Path) -> tuple[list[str], list[str]]:
    """(deleted inside, refused outside)"""
    inside: list[str] = []
    refused: list[str] = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        kind, _, path = line.partition("\t")
        (inside if kind == "deleted" else refused).append(path)
    return inside, refused


def self_check(jail_root: Path) -> None:
    """Prove the jail on a throwaway file before trusting it with a real script."""
    inside, outside = jail_root / "probe-in", jail_root / "probe-out"
    inside.mkdir()
    outside.write_text("keep\n", encoding="utf-8")
    script = ('echo ok > "$1/in"; echo gone > "$2"; /bin/rm -f "$2"; /bin/ps -axo pid= > "$1/ps"; '
              'kill -KILL "$3"; /bin/sleep 20 & kill -KILL $! && echo ok > "$1/own-child"')
    bystander = subprocess.Popen(["/bin/sleep", "60"])
    try:
        subprocess.run(jailed(["/bin/bash", "-c", script, "probe", str(inside), str(outside), str(bystander.pid)], [inside], []),
                       capture_output=True, timeout=20)
        spared = bystander.poll() is None
    finally:
        bystander.kill()
        bystander.wait()
    if not spared:
        raise RuntimeError("a jailed script can signal processes outside; refusing to run the test")
    if not (inside / "own-child").exists():
        raise RuntimeError("a jailed script cannot end its own children")
    if not (inside / "in").exists() or not outside.exists() or outside.read_text(encoding="utf-8") != "keep\n":
        raise RuntimeError("the write jail is not effective here; refusing to run the test")
    if len((inside / "ps").read_text(encoding="utf-8").splitlines()) < 2:
        raise RuntimeError("/bin/ps does not work inside the write jail")


def default_writable() -> list[Path]:
    # Cargo locks its package cache there even when nothing is downloaded.
    roots = [Path("/private/tmp"), Path("/private/var/tmp"), ROOT, HOME / ".cargo"]
    for name in ("DARWIN_USER_TEMP_DIR", "DARWIN_USER_CACHE_DIR"):
        roots.append(Path(subprocess.check_output(["/usr/bin/getconf", name], text=True).strip()))
    return roots


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] in ("--snapshot", "--compare"):
        return (snapshot if argv[0] == "--snapshot" else compare)(Path(argv[1]))
    allow: list[Path] = []
    allow_tools: list[str] = []
    while argv and argv[0] != "--":
        flag = argv.pop(0)
        if flag == "--allow" and argv:
            allow.append(Path(argv.pop(0)))
        elif flag == "--allow-tool" and argv:
            allow_tools.append(argv.pop(0))
        else:
            print(f"test_jail: unknown argument {flag}", file=sys.stderr)
            return 2
    command = argv[1:]
    if not command:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="ac-test-jail-") as tmp:
        work = Path(tmp).resolve()
        self_check(work)
        writable = [*default_writable(), *allow]
        for root in writable:
            if any(p == root or root in p.parents or p in root.parents for p in (*STABLE, *LIVE)):
                raise RuntimeError(f"refusing to make a real path writable: {root}")
        log = work / "deletions.log"
        install_rm_shim(work / "bin", writable, log)
        env = {**os.environ, "AC_TEST_JAIL": "1", "PATH": f"{work / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
        real = RealPaths()
        rc = subprocess.run(
            jailed(command, writable, [t for t in SYSTEM_TOOLS if t not in allow_tools]), env=env,
        ).returncode
        inside, refused = deletions(log)
        changes = real.changes()
        print(f"test jail: {len(inside)} deletions, all inside the sandbox" if not refused
              else f"test jail: {len(refused)} deletions refused", flush=True)
        for path in refused:
            print(f"FAIL test jail refused to delete: {path}", file=sys.stderr)
        for change in changes:
            print(f"FAIL the real installation changed during the test: {change}", file=sys.stderr)
        return rc if rc else (1 if refused or changes else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
