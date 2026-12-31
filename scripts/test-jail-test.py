#!/usr/bin/env python3
"""Counterexamples for the test sandbox (DESIGN §168): a pretend real Mac is put
outside the sandbox, the 2026-12-31 accident is replayed against it, and each layer
must stop or report it on its own. Never points anything at real paths."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import test_jail  # noqa: E402

_spec = importlib.util.spec_from_file_location("emergency", ROOT / "scripts/emergency-fault-test.py")
assert _spec and _spec.loader
emergency = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(emergency)


@unittest.skipUnless(sys.platform == "darwin", "sandbox-exec is macOS only")
class JailTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ac-jail-test-")
        self.addCleanup(self._tmp.cleanup)
        self.work = Path(self._tmp.name).resolve()
        self.box = self.work / "box"
        self.box.mkdir()
        # The pretend real Mac.
        self.mac = self.work / "mac"
        self.app = self.mac / "Applications/AlwaysConnect.app"
        (self.app / "Contents").mkdir(parents=True)
        (self.app / "Contents/Info.plist").write_text(
            '<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.alwaysconnect.app</string></dict></plist>'
        )
        self.home = self.mac / "Users/me"
        self.support = self.home / "Library/Application Support/AlwaysConnect"
        self.logs = self.home / "Library/Logs/AlwaysConnect"
        self.shortcut = self.home / "Desktop/AlwaysConnect 恢复网络.command"
        for d in (self.support / "control", self.logs, self.shortcut.parent):
            d.mkdir(parents=True)
        self.shortcut.write_text("#!/bin/bash\n# AlwaysConnect emergency network reset\n")
        self.victims = [self.app, self.support, self.support / "control", self.logs, self.shortcut]
        self.real = test_jail.RealPaths(stable=self.victims, live=[], app_running=False)

    def misdirected_uninstall(self) -> dict[str, Path]:
        """The accident: uninstall.sh looks at the Mac instead of the sandbox."""
        sb = emergency._install_emergency_sandbox(self.box)
        script = sb["scripts_dir"] / "uninstall.sh"
        text = script.read_text()
        for old, new in ((f'R="{sb["fake_root"]}"', f'R="{self.mac}"'), (f'USER_HOME="{sb["home"]}"', f'USER_HOME="{self.home}"')):
            self.assertIn(old, text)
            text = text.replace(old, new)
        script.write_text(text)
        return sb

    def test_replayed_accident_is_stopped_and_reported(self) -> None:
        sb = self.misdirected_uninstall()
        emergency._run_emergency("uninstall-no-reset", sb, timeout=30)
        self.assertEqual(self.real.changes(), [])
        errors = "\n".join(emergency._deletion_errors(sb))
        self.assertIn(str(self.app), errors)
        self.assertIn(str(self.support), errors)

    def test_the_replay_really_deletes_when_allowed(self) -> None:
        """Keeps the replay honest: with the pretend Mac inside the sandbox it is wiped."""
        sb = self.misdirected_uninstall()
        test_jail.install_rm_shim(sb["stub_root"], [self.work], sb["rm_log"])
        sb["base"] = self.work
        emergency._run_emergency("uninstall-no-reset", sb, timeout=30)
        self.assertCountEqual(self.real.changes(), [f"deleted: {p}" for p in self.victims])

    def test_kernel_alone_stops_it(self) -> None:
        """Without the shim: the real rm, run by absolute path."""
        cmd = ["/bin/rm", "-rf", *map(str, self.victims)]
        res = subprocess.run(test_jail.jailed(cmd, [self.box], []), capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.real.changes(), [])

    def test_shim_alone_stops_it(self) -> None:
        """Without the kernel sandbox: relative paths and links are resolved first."""
        log = self.box / "log"
        shim = test_jail.install_rm_shim(self.box / "bin", [self.box], log)
        (self.box / "out").symlink_to(self.home / "Library")
        for target in (str(self.app), "../mac/Applications/AlwaysConnect.app", "out/Logs/AlwaysConnect"):
            res = subprocess.run([str(shim), "-rf", target], cwd=self.box, capture_output=True)
            self.assertEqual(res.returncode, 1, target)
        (self.box / "mine").write_text("x")
        self.assertEqual(subprocess.run([str(shim), "-rf", "mine", "missing"], cwd=self.box).returncode, 0)
        # The link itself is inside and may go; what it points at stays.
        self.assertEqual(subprocess.run([str(shim), "-f", "out"], cwd=self.box).returncode, 0)
        inside, refused = test_jail.deletions(log)
        self.assertEqual(inside, [str(self.box / "mine"), str(self.box / "out")])
        self.assertEqual(refused, [str(self.app), str(self.app), str(self.logs)])
        self.assertEqual(self.real.changes(), [])

    def test_comparison_alone_reports_it(self) -> None:
        """Without either: the loss is reported, also when it was put back."""
        subprocess.run(["/bin/rm", "-rf", str(self.app), str(self.logs)], check=True)
        self.assertCountEqual(self.real.changes(), [f"deleted: {self.app}", f"deleted: {self.logs}", ])
        self.logs.mkdir()
        self.assertIn(f"replaced: {self.logs}", self.with_app_running(self.logs))

    def with_app_running(self, path: Path) -> list[str]:
        """What a run sees when the App recreated a deleted directory meanwhile."""
        seen = test_jail.RealPaths(stable=[], live=[path], app_running=True)
        path.rename(path.with_name("old"))
        path.mkdir()
        return seen.changes()

    def test_a_running_app_may_write_its_own_files(self) -> None:
        seen = test_jail.RealPaths(stable=[self.app], live=[self.logs], app_running=True)
        (self.logs / "app.log").write_text("line\n")
        self.assertEqual(seen.changes(), [])
        strict = test_jail.RealPaths(stable=[], live=[self.logs], app_running=False)
        (self.logs / "more.log").write_text("line\n")
        self.assertEqual(strict.changes(), [f"changed: {self.logs}"])

    def test_reworded_script_is_refused(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "refusing to run"):
            emergency._swap('R=${SOMETHING_NEW:-}\n', 'R=""\nTESTING=0\n', 'R="/sandbox"\n')

    def test_system_tools_and_settings_are_out_of_reach(self) -> None:
        domain = f"com.example.ac-jail-probe-{os.getpid()}"
        plist = test_jail.HOME / f"Library/Preferences/{domain}.plist"
        script = f"/bin/launchctl version; echo launchctl=$?; /usr/bin/osascript -e 1; echo osascript=$?; /usr/bin/defaults write {domain} k v; /usr/bin/defaults write '{self.box}/own' k v"
        res = subprocess.run(test_jail.jailed(["/bin/bash", "-c", script], [self.box],
                                              [t for t in test_jail.SYSTEM_TOOLS if t != "/usr/bin/defaults"]),
                             capture_output=True, text=True)
        subprocess.run(["/bin/sleep", "0.5"])
        leaked = plist.exists()
        if leaked:
            subprocess.run(["/usr/bin/defaults", "delete", domain], capture_output=True)
            plist.unlink(missing_ok=True)
        self.assertFalse(leaked, "a named settings domain reached the user's Preferences")
        self.assertIn("launchctl=126", res.stdout)
        self.assertIn("osascript=126", res.stdout)
        self.assertTrue((self.box / "own.plist").exists(), res.stderr)

    def test_outside_processes_cannot_be_signalled(self) -> None:
        bystander = subprocess.Popen(["/bin/sleep", "60"])
        self.addCleanup(lambda: (bystander.kill(), bystander.wait()))
        script = 'for s in 0 TERM KILL; do kill -$s "$1" 2>/dev/null && echo "sent $s"; done; echo done'
        res = subprocess.run(test_jail.jailed(["/bin/bash", "-c", script, "t", str(bystander.pid)], [self.box], []),
                             capture_output=True, text=True)
        self.assertEqual(res.stdout, "done\n")
        self.assertIsNone(bystander.poll())
        # Not vacuous: the same signal works from out here.
        os.kill(bystander.pid, 0)

    def test_the_keychain_and_settings_tools_cannot_start(self) -> None:
        for tool in ("/usr/bin/security", "/usr/bin/defaults", "/usr/sbin/scutil", "/usr/sbin/networksetup", "/sbin/ifconfig", "/usr/sbin/ipconfig"):
            res = subprocess.run(test_jail.jailed(["/bin/bash", "-c", f"{tool} help"], [self.box], test_jail.SYSTEM_TOOLS), capture_output=True, text=True)
            self.assertEqual(res.returncode, 126, f"{tool}: {res.stdout}{res.stderr}")

    def test_apple_events_are_out_of_reach(self) -> None:
        """A script may run osascript for JavaScript, but cannot talk to a running App."""
        run = lambda *a: subprocess.run(test_jail.jailed(["/usr/bin/osascript", *a], [self.box], []), capture_output=True, text=True, timeout=20)
        self.assertEqual(run("-l", "JavaScript", "-e", "1+1").stdout.strip(), "2")
        self.assertNotEqual(run("-e", 'tell application "Finder" to get name of startup disk').returncode, 0)

    def test_shell_entry_cannot_be_switched_off_by_a_variable(self) -> None:
        script = self.box / "t.sh"
        script.write_text(f'set -u\nROOT="{ROOT}"\n. "$ROOT/scripts/test-jail.sh"\n[ -w "$1" ] && echo OPEN || echo CLOSED\n')
        home = str(test_jail.HOME)
        env = {k: v for k, v in os.environ.items() if k != "AC_TEST_JAIL"}
        res = subprocess.run(["/bin/bash", str(script), home], capture_output=True, text=True, env=env)
        self.assertEqual((res.returncode, "CLOSED" in res.stdout, "OPEN" in res.stdout), (0, True, False), res.stderr)
        res = subprocess.run(["/bin/bash", str(script), home], capture_output=True, text=True, env={**env, "AC_TEST_JAIL": "1"})
        self.assertEqual((res.returncode, res.stdout), (1, ""))

    def test_real_paths_cannot_be_made_writable(self) -> None:
        for bad in ("/", str(test_jail.HOME), "/Applications"):
            res = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/test_jail.py"), "--allow", bad, "--", "/usr/bin/true"],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, bad)
            self.assertIn("refusing to make a real path writable", res.stderr)


if __name__ == "__main__":
    unittest.main()
