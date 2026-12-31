#!/usr/bin/env python3
"""Tests that run install/uninstall/recovery scripts or write user settings must go
through the test sandbox (DESIGN §168). A test that skips it can delete the real App."""
from __future__ import annotations

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ENTRY = '. "$ROOT/scripts/test-jail.sh"'
# These can delete, replace or reconfigure the installed App.
RISKY = re.compile(
    r"(?<![\w-])(?:uninstall|reset-network|dev-helper|install|install-app|refresh-recovery-shortcut)\.sh\b"
    r"|\bdefaults\s+(?:write|delete)\b|Library/Preferences"
    r"|group\\?\.com\\?\.alwaysconnect\\?\.app|\b(?:rm|mv|ditto|cp)\b[^\n|;&]*\s[\"']?/Applications/"
)
# Swift test programs: a settings domain by name lands in the user's Preferences.
NAMED_SUITE = re.compile(r'UserDefaults\(suiteName:\s*"(?!/)|let suite\w*\s*=\s*"(?!/)')
# Reviewed exceptions, each with the reason it cannot use the sandbox.
EXEMPT = {
    "scripts/own-drop-test.sh": "manual, on the real Mac with the maintainer present; not in CI or local checks",
    "scripts/split-test.sh": "manual, on the real Mac with the maintainer present; not in CI or local checks",
    "scripts/ci-scope-test.py": "only names files, runs no script",
    "scripts/arch-guard-check-test.py": "only names files, runs no script",
    "scripts/ci-shell-guard-test.py": "only names files, runs no script",
    "scripts/test-matrix-check-test.py": "only names files, runs no script",
    "scripts/test-jail-test.py": "tests the sandbox itself against a pretend Mac",
}


def is_test(path: Path) -> bool:
    return re.search(r"(?:^|[-_])(?:test|matrix|harness)$", path.stem) is not None


def code_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def check(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    seen: set[str] = set()
    files = [p for d in ("scripts", "core/scripts") for p in (root / d).rglob("*") if p.is_file()]
    for path in sorted(files):
        rel = path.relative_to(root).as_posix()
        # vm-tests run inside a guest; host.py keeps them off this Mac (DESIGN §108).
        if rel.startswith("scripts/vm-tests/") or path.suffix not in (".sh", ".py", ".rb", ".swift"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix == ".swift":
            if NAMED_SUITE.search(text):
                errors.append(f"{rel}: settings domain given by name reaches the user's Preferences; use a file path in the test directory")
            continue
        if not is_test(path) or not RISKY.search("\n".join(code_lines(text))):
            continue
        seen.add(rel)
        if rel in EXEMPT:
            continue
        if path.suffix == ".sh":
            lines = code_lines(text)
            entry = next((i for i, line in enumerate(lines) if line.strip() == ENTRY), None)
            if entry is None:
                errors.append(f"{rel}: runs install/uninstall/recovery scripts or writes user settings outside the sandbox; add {ENTRY}")
            elif any(re.search(r"mktemp|\brm\b|\.sh\b", line) for line in lines[:entry]):
                errors.append(f"{rel}: enter the sandbox before doing anything else")
        elif path.suffix == ".py":
            if "import test_jail" not in text or "test_jail.jailed(" not in text or "test_jail.RealPaths(" not in text:
                errors.append(f"{rel}: run the scripts through test_jail.jailed() and compare test_jail.RealPaths()")
        else:
            errors.append(f"{rel}: no sandbox support for this language; wrap it with scripts/test_jail.py")
    for rel in sorted(EXEMPT):
        if (root / "scripts").is_dir() and not (root / rel).exists():
            errors.append(f"scripts/test-jail-guard.py: exemption for missing file {rel}")
    return errors


def main() -> int:
    errors = check()
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("test-jail-guard: tests that run install/uninstall/recovery scripts or write settings are sandboxed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
