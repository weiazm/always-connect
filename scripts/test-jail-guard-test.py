#!/usr/bin/env python3
"""Positive and negative cases for test-jail-guard.py."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location("guard", Path(__file__).with_name("test-jail-guard.py"))
assert _spec and _spec.loader
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)
HEAD = '#!/bin/bash\nset -u\nROOT=$(cd "$(dirname "$0")/.." && pwd)\n'


class GuardTest(unittest.TestCase):
    def errors(self, name: str, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.parent.mkdir(parents=True)
            path.write_text(text, encoding="utf-8")
            return [e for e in guard.check(Path(tmp)) if e.startswith(name)]

    def test_repository_passes(self) -> None:
        self.assertEqual(guard.check(), [])

    def test_shell_test_without_the_sandbox(self) -> None:
        for risky in ('bash "$ROOT/scripts/uninstall.sh"', '/bin/bash "$ROOT/install.sh" --app x', 'defaults delete com.example.x',
                      'rm -f "$HOME/Library/Preferences/x.plist"', "sed 's/group\\.com\\.alwaysconnect\\.app/com.example.x/'"):
            self.assertEqual(len(self.errors("scripts/new-test.sh", HEAD + risky + "\n")), 1, risky)
            self.assertEqual(self.errors("scripts/new-test.sh", HEAD + guard.ENTRY + "\n" + risky + "\n"), [], risky)

    def test_entry_must_come_first_and_be_code(self) -> None:
        body = 'bash "$ROOT/scripts/reset-network.sh"\n'
        self.assertEqual(len(self.errors("scripts/new-test.sh", HEAD + body + guard.ENTRY + "\n")), 1)
        self.assertEqual(len(self.errors("scripts/new-test.sh", HEAD + "# " + guard.ENTRY + "\n" + body)), 1)

    def test_harmless_tests_are_left_alone(self) -> None:
        self.assertEqual(self.errors("scripts/new-test.sh", HEAD + "# like uninstall.sh\necho ok\n"), [])
        self.assertEqual(self.errors("scripts/new-test.sh", HEAD + "bash scripts/make-install.sh.txt.sh\n"), [])

    def test_python_test_without_the_sandbox(self) -> None:
        run = 'subprocess.run(["bash", "scripts/uninstall.sh"])\n'
        self.assertEqual(len(self.errors("scripts/new-test.py", run)), 1)
        safe = "import test_jail\nreal = test_jail.RealPaths()\ntest_jail.jailed([], [], [])\n"
        self.assertEqual(self.errors("scripts/new-test.py", safe + run), [])

    def test_named_settings_domain_in_swift(self) -> None:
        for bad in ('UserDefaults(suiteName: "com.example.x")', 'let suite = "x-\\(getpid())"'):
            self.assertEqual(len(self.errors("core/scripts/NewTest.swift", bad + "\n")), 1, bad)
        self.assertEqual(self.errors("core/scripts/NewTest.swift", 'let suite = ProcessInfo.processInfo.environment["AC_TEST_SUITE"]!\n'), [])


if __name__ == "__main__":
    unittest.main()
