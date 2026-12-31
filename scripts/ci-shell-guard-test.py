#!/usr/bin/env python3
"""Offline positive & negative fixtures for ci-shell-guard.py and ci-job-verify.py."""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load("ci_shell_guard", "ci-shell-guard.py")
verifier = _load("ci_job_verify", "ci-job-verify.py")


CLEAN_CI = """\
name: CI
on: [pull_request]
jobs:
  reuse:
    runs-on: ubuntu-latest
    steps:
      - run: echo skip=false
  changes:
    runs-on: ubuntu-latest
    steps:
      - run: python3 -I scripts/ci-scope.py
  checks:
    runs-on: ubuntu-latest
    env:
      CI_JOB_MARKERS: ${{ runner.temp }}/ci-job-markers.txt
    steps:
      - uses: actions/checkout@v7
      - name: Run unit check
        run: |
          scripts/sample-test.sh
          echo sample >> "$CI_JOB_MARKERS"
      - name: Verify job completion markers and counts
        run: python3 -I scripts/ci-job-verify.py --job checks --markers "$CI_JOB_MARKERS" --expected sample
"""

CLEAN_SCRIPT = """\
#!/bin/bash
set -euo pipefail
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
ARGS=()
printf '%s\\n' ${ARGS[@]+"${ARGS[@]}"} >/dev/null
DONE=1
"""

CLEAN_LOCAL = """\
#!/bin/bash
set -u
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
grep -q "^PASS " "$WORK/a.log" || true
echo "LOCAL_CHECKS_COMPLETE expected=1 passed=1 failed=0"
DONE=1
"""


class CiShellGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ci-shell-guard-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.put(".github/workflows/ci.yml", CLEAN_CI)
        self.put("scripts/sample-test.sh", CLEAN_SCRIPT)
        self.put("scripts/local-checks.sh", CLEAN_LOCAL)

    def put(self, rel: str, content: str):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_clean_fixture_passes(self):
        self.assertEqual(guard.check(self.root), [])

    def test_negative_unguarded_empty_array_under_set_u(self):
        self.put(
            "scripts/bad-array-test.sh",
            '#!/bin/bash\nset -euo pipefail\nEXTRA=()\necho "${EXTRA[@]}"\n',
        )
        errs = guard.check(self.root)
        self.assertTrue(any("bad-array-test.sh:4" in e and "unguarded array" in e for e in errs), errs)

    def test_negative_inline_exit_trap_without_sentinel(self):
        self.put(
            "scripts/bad-inline-trap-test.sh",
            '#!/bin/bash\nset -euo pipefail\nWORK=$(mktemp -d)\ntrap \'rm -rf "$WORK"\' EXIT\necho ok\n',
        )
        errs = guard.check(self.root)
        self.assertTrue(any("bad-inline-trap-test.sh:4" in e and "sentinel" in e for e in errs), errs)

    def test_negative_function_trap_without_rc_or_sentinel(self):
        self.put(
            "scripts/bad-fn-trap-test.sh",
            '#!/bin/bash\nset -euo pipefail\ncleanup() {\n  set +e\n  rm -rf /tmp/x\n}\ntrap cleanup EXIT\n',
        )
        errs = guard.check(self.root)
        self.assertTrue(any("bad-fn-trap-test.sh:7" in e and "capture $?" in e for e in errs), errs)
        self.assertTrue(any("bad-fn-trap-test.sh:7" in e and "sentinel" in e for e in errs), errs)

    def test_negative_function_trap_with_rc_only_still_vulnerable_on_bash32(self):
        self.put(
            "scripts/bad-rc-only-test.sh",
            '#!/bin/bash\nset -euo pipefail\ncleanup() {\n  local rc=$?\n  set +e\n  exit "$rc"\n}\ntrap cleanup EXIT\n',
        )
        errs = guard.check(self.root)
        self.assertTrue(any("bad-rc-only-test.sh:8" in e and "sentinel" in e for e in errs), errs)

    def test_negative_sentinel_checked_but_never_set(self):
        self.put(
            "scripts/bad-unset-sentinel-test.sh",
            '#!/bin/bash\nset -euo pipefail\nDONE=0\ntrap \'rc=$?; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"\' EXIT\necho hi\n',
        )
        errs = guard.check(self.root)
        self.assertTrue(any("never sets completion sentinel" in e for e in errs), errs)

    def test_negative_ci_job_missing_verify_step(self):
        self.put(
            ".github/workflows/ci.yml",
            """\
name: CI
on: [pull_request]
jobs:
  macos:
    runs-on: macos-15
    steps:
      - name: Run harness
        run: scripts/sample-test.sh
""",
        )
        errs = guard.check(self.root)
        self.assertTrue(any("missing a final scripts/ci-job-verify.py" in e for e in errs), errs)

    def test_negative_ci_job_expected_count_mismatch(self):
        self.put(
            ".github/workflows/ci.yml",
            """\
name: CI
on: [pull_request]
jobs:
  macos:
    runs-on: macos-15
    env:
      CI_JOB_MARKERS: ${{ runner.temp }}/ci-job-markers.txt
    steps:
      - name: Step one
        run: |
          scripts/sample-test.sh
          echo one >> "$CI_JOB_MARKERS"
      - name: Verify job completion markers and counts
        run: python3 -I scripts/ci-job-verify.py --job macos --markers "$CI_JOB_MARKERS" --expected one,two
""",
        )
        errs = guard.check(self.root)
        self.assertTrue(any("do not match ci-job-verify.py --expected" in e for e in errs), errs)

    def test_negative_ci_test_step_forgot_marker(self):
        self.put(
            ".github/workflows/ci.yml",
            """\
name: CI
on: [pull_request]
jobs:
  macos:
    runs-on: macos-15
    env:
      CI_JOB_MARKERS: ${{ runner.temp }}/ci-job-markers.txt
    steps:
      - name: Step one
        run: |
          scripts/sample-test.sh
          echo one >> "$CI_JOB_MARKERS"
      - name: Forgot marker
        run: scripts/other-test.sh
      - name: Verify job completion markers and counts
        run: python3 -I scripts/ci-job-verify.py --job macos --markers "$CI_JOB_MARKERS" --expected one
""",
        )
        errs = guard.check(self.root)
        self.assertTrue(any("Forgot marker" in e and "does not record a completion marker" in e for e in errs), errs)

    def test_negative_e2e_step_missing_pass_7_of_7_check(self):
        self.put(
            ".github/workflows/ci.yml",
            """\
name: CI
on: [pull_request]
jobs:
  macos-15-e2e:
    runs-on: macos-15
    env:
      CI_JOB_MARKERS: ${{ runner.temp }}/ci-job-markers.txt
    steps:
      - name: Run E2E
        run: |
          scripts/ci-macos-e2e-runner.sh
          echo e2e >> "$CI_JOB_MARKERS"
      - name: Verify job completion markers and counts
        run: python3 -I scripts/ci-job-verify.py --job macos-15-e2e --markers "$CI_JOB_MARKERS" --expected e2e
""",
        )
        errs = guard.check(self.root)
        self.assertTrue(any("PASS [7/7]" in e for e in errs), errs)

    def test_verifier_runtime_positive_and_negative(self):
        m = self.root / "markers.txt"
        log = self.root / "e2e.log"
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            # Missing file fails
            self.assertNotEqual(verifier.main(["--job", "j", "--markers", str(m), "--expected", "a,b"]), 0)
            # Missing one step fails
            m.write_text("a\n", encoding="utf-8")
            self.assertNotEqual(verifier.main(["--job", "j", "--markers", str(m), "--expected", "a,b"]), 0)
            # Duplicate marker fails count check
            m.write_text("a\nb\nb\n", encoding="utf-8")
            self.assertNotEqual(verifier.main(["--job", "j", "--markers", str(m), "--expected", "a,b"]), 0)
            # Missing required log line fails
            m.write_text("a\nb\n", encoding="utf-8")
            log.write_text("PASS [1/7]\n", encoding="utf-8")
            self.assertNotEqual(
                verifier.main(["--job", "j", "--markers", str(m), "--expected", "a,b", "--require-line", f"{log}:PASS [7/7]"]),
                0,
            )
            # Exact match + required log line passes
            log.write_text("PASS [1/7]\nPASS [7/7] done\n", encoding="utf-8")
            self.assertEqual(
                verifier.main(["--job", "j", "--markers", str(m), "--expected", "a,b", "--require-line", f"{log}:PASS [7/7]"]),
                0,
            )
        self.assertIn("CI_JOB_COMPLETE job=j steps=2/2", buf_out.getvalue())
        self.assertIn("markers file missing", buf_err.getvalue())

    def test_real_bash_guarded_exit_trap_catches_unbound_variable(self):
        script = self.root / "real-trap.sh"
        # Case 1: hits unbound variable -> MUST exit non-zero (proves Bash 3.2 false-green defeated)
        script.write_text(
            '#!/bin/bash\nset -euo pipefail\nDONE=0\n'
            'trap \'rc=$?; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"\' EXIT\n'
            'echo "$NEVER_DEFINED_VAR"\nDONE=1\n',
            encoding="utf-8",
        )
        r = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, f"expected non-zero on unbound variable, got 0: {r.stderr}")

        # Case 2: explicit exit 7 -> MUST preserve exit 7
        script.write_text(
            '#!/bin/bash\nset -euo pipefail\nDONE=0\n'
            'trap \'rc=$?; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"\' EXIT\n'
            'exit 7\nDONE=1\n',
            encoding="utf-8",
        )
        r2 = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 7)

        # Case 3: completes normally with empty array safely expanded -> MUST exit 0
        script.write_text(CLEAN_SCRIPT, encoding="utf-8")
        r3 = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True)
        self.assertEqual(r3.returncode, 0, r3.stderr)

    def test_conflict_markers_detected_all_four_forms(self):
        # Clean markdown/code with 6 equals or non-marker headers passes.
        self.put("DESIGN.md", "title\n======\nnormal line\n")
        self.assertEqual(guard.check(self.root), [])
        for name, marker in (
            ("ours", "<" * 7 + " HEAD"),
            ("base", "|" * 7 + " parent of abcdef0"),
            ("sep", "=" * 7),
            ("theirs", ">" * 7 + " branch"),
        ):
            self.put("DESIGN.md", f"before\n{marker}\nafter\n")
            errs = guard.check(self.root)
            self.assertTrue(
                any("unresolved merge conflict marker" in e and "DESIGN.md:2" in e for e in errs),
                f"{name}: expected conflict marker failure, got {errs}",
            )

    def test_repository_passes_guard(self):
        self.assertEqual(guard.check(ROOT), [])


if __name__ == "__main__":
    unittest.main()
