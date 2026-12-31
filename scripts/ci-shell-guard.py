#!/usr/bin/env python3
"""Static anti-false-green guard for shell scripts and GitHub Actions CI.

Prevents the macOS Bash 3.2 false-green failure class (2026-12-31):
  1. Unguarded "${ARR[@]}" under `set -u` aborts with "unbound variable" on empty arrays.
  2. In macOS /bin/bash 3.2, `set -u` + `trap ... EXIT` passes `$?=0` into the EXIT trap
     on an unbound-variable abort, silently turning a script crash into exit code 0 unless
     the trap enforces an explicit completion sentinel (e.g. DONE=1 / E2E_COMPLETE=1) and
     preserves `$?` with `exit "$rc"`.
  3. Every verification job in .github/workflows/ci.yml must record per-step completion
     markers and end with scripts/ci-job-verify.py verifying exact step coverage & count.
"""

from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]

# Bundled/user-installed product scripts frozen during release candidate stage.
# Audited separately; do not silently edit while product code is frozen.
FROZEN_PRODUCT_SCRIPTS = {
    "scripts/dev-helper.sh",
    "scripts/refresh-recovery-shortcut.sh",
    "scripts/reset-network.sh",
}

METADATA_CI_JOBS = {"reuse", "changes"}

SET_U_RE = re.compile(r'(?:^|[;&])\s*set\s+(?:-[a-zA-Z]*u[a-zA-Z]*\b|-o\s+nounset\b)')
SET_E_RE = re.compile(r'(?:^|[;&])\s*set\s+(?:-[a-zA-Z]*e[a-zA-Z]*\b|-o\s+errexit\b)')
TRAP_EXIT_RE = re.compile(r'\btrap\s+(?P<handler>.+?)\s+(?:[A-Z0-9]+\s+)*EXIT\b')
TRAP_CLEAR_EXIT_RE = re.compile(r'\btrap\s+-\s+(?:[A-Z0-9]+\s+)*EXIT\b')
GUARDED_AT_RE = re.compile(r'\$\{(?:#[A-Za-z0-9_]+\[@\]|[A-Za-z0-9_]+\[@\][\+:-][^}]*)\}')
UNGUARDED_AT_RE = re.compile(r'\$\{[A-Za-z0-9_]+\[@\]\}')
HEREDOC_START_RE = re.compile(r'(?<!<)<<-?\s*[\'"]?([A-Za-z_][A-Za-z0-9_]*)[\'"]?')

SENTINEL_NAMES = ("DONE", "E2E_COMPLETE", "TEST_OK", "AC_SCRIPT_DONE")
SENTINEL_CHECK_RE = re.compile(
    r'\b(?:' + "|".join(SENTINEL_NAMES) + r')\b'
)
SENTINEL_SET_RE = re.compile(
    r'(?:^|[;&{\s])(?:' + "|".join(SENTINEL_NAMES) + r')=1\b'
)
RC_CAPTURE_RE = re.compile(r'\b(?:rc|status|code|exit_code)=\$\?')
EXIT_RC_RE = re.compile(r'\bexit\s+"?\$(?:rc|status|code|exit_code)"?')


def strip_heredocs_and_comments(text: str) -> list[tuple[int, str]]:
    """Return (1-based line_no, line) excluding comment lines and heredoc bodies."""
    out: list[tuple[int, str]] = []
    heredoc_end: str | None = None
    for idx, raw in enumerate(text.splitlines(), 1):
        if heredoc_end is not None:
            if raw.strip() == heredoc_end:
                heredoc_end = None
            continue
        stripped = raw.lstrip()
        if stripped.startswith("#"):
            continue
        out.append((idx, raw))
        # Detect heredoc started on this line (ignore here-strings <<<).
        m = HEREDOC_START_RE.search(raw)
        if m and "<<<" not in raw:
            heredoc_end = m.group(1)
    return out


def list_shell_scripts(root: Path) -> list[Path]:
    found: list[Path] = []
    inst = root / "install.sh"
    if inst.is_file():
        found.append(inst)
    for base in ("scripts", "core/scripts"):
        d = root / base
        if d.is_dir():
            found.extend(sorted(d.rglob("*.sh")))
    return found


def extract_function_body(text: str, fn_name: str) -> str | None:
    pattern = re.compile(rf'(?m)^{re.escape(fn_name)}\s*\(\)\s*\{{(.*?)^\}}', re.S)
    m = pattern.search(text)
    return m.group(1) if m else None


def check_shell_scripts(root: Path) -> list[str]:
    errors: list[str] = []
    for path in list_shell_scripts(root):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        active_lines = strip_heredocs_and_comments(text)
        has_u = any(SET_U_RE.search(line) for _, line in active_lines)
        if not has_u:
            continue

        # 1. Unguarded "${ARR[@]}" under set -u.
        if rel not in FROZEN_PRODUCT_SCRIPTS:
            for lineno, line in active_lines:
                # Ignore comment suffixes after unquoted #
                code_part = line
                cleaned = GUARDED_AT_RE.sub("", code_part)
                if UNGUARDED_AT_RE.search(cleaned):
                    errors.append(
                        f"{rel}:{lineno}: unguarded array expansion under set -u; "
                        f"use ${{ARR[@]+\"${{ARR[@]}}\"}} for Bash 3.2 safety"
                    )

        # 2. Active EXIT trap under set -u must guard Bash 3.2 premature exit & preserve $?.
        if rel in FROZEN_PRODUCT_SCRIPTS:
            continue

        traps: list[tuple[int, str]] = []
        for lineno, line in active_lines:
            if TRAP_CLEAR_EXIT_RE.search(line):
                continue
            m = TRAP_EXIT_RE.search(line)
            if m:
                traps.append((lineno, m.group("handler").strip()))

        if not traps:
            continue

        has_sentinel_set = any(SENTINEL_SET_RE.search(line) for _, line in active_lines)
        for lineno, handler in traps:
            if (handler.startswith("'") and handler.endswith("'")) or (
                handler.startswith('"') and handler.endswith('"')
            ):
                body = handler[1:-1]
            else:
                fn_name = handler.strip("'\"")
                body = extract_function_body(text, fn_name)
                if body is None:
                    errors.append(f"{rel}:{lineno}: EXIT trap function {fn_name!r} body not found")
                    continue

            if not RC_CAPTURE_RE.search(body):
                errors.append(
                    f"{rel}:{lineno}: EXIT trap under set -u must capture $? first (e.g. rc=$?)"
                )
            if not EXIT_RC_RE.search(body):
                errors.append(
                    f"{rel}:{lineno}: EXIT trap under set -u must end with exit \"$rc\""
                )
            if not SENTINEL_CHECK_RE.search(body):
                errors.append(
                    f"{rel}:{lineno}: EXIT trap under set -u must guard Bash 3.2 premature exit "
                    f"with a completion sentinel (e.g. DONE=0 -> DONE=1)"
                )
            if not has_sentinel_set:
                errors.append(
                    f"{rel}:{lineno}: script installs guarded EXIT trap but never sets completion "
                    f"sentinel (DONE=1 / E2E_COMPLETE=1 / TEST_OK=1)"
                )

    return errors


def parse_ci_jobs(workflow_text: str) -> dict[str, list[dict]]:
    """Minimal indentation parser for .github/workflows/ci.yml jobs and steps."""
    lines = workflow_text.splitlines()
    jobs: dict[str, list[dict]] = {}
    in_jobs = False
    cur_job: str | None = None
    cur_step: dict | None = None
    in_run_block = False
    run_indent = 0

    for idx, line in enumerate(lines, 1):
        if re.match(r'^jobs:\s*$', line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if line and not line.startswith(" ") and not line.startswith("#"):
            break

        if in_run_block:
            if line.strip() == "":
                cur_step["run"] += "\n"
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent >= run_indent:
                cur_step["run"] += line[run_indent:] + "\n"
                continue
            in_run_block = False

        m_job = re.match(r'^  ([A-Za-z0-9_-]+):\s*$', line)
        if m_job:
            cur_job = m_job.group(1)
            jobs[cur_job] = []
            cur_step = None
            continue

        if cur_job is None:
            continue

        m_step = re.match(r'^      - (.*)$', line)
        if m_step:
            cur_step = {"line": idx, "name": "", "uses": "", "run": ""}
            jobs[cur_job].append(cur_step)
            rest = m_step.group(1).strip()
            if rest.startswith("name:"):
                cur_step["name"] = rest[5:].strip().strip("'\"")
            elif rest.startswith("uses:"):
                cur_step["uses"] = rest[5:].strip()
            elif rest.startswith("run:"):
                val = rest[4:].strip()
                if val in ("|", "|-", ">", ">-"):
                    in_run_block = True
                    run_indent = 10
                else:
                    cur_step["run"] = val + "\n"
            continue

        if cur_step is not None:
            m_name = re.match(r'^        name:\s*(.+)$', line)
            if m_name:
                cur_step["name"] = m_name.group(1).strip().strip("'\"")
                continue
            m_uses = re.match(r'^        uses:\s*(.+)$', line)
            if m_uses:
                cur_step["uses"] = m_uses.group(1).strip()
                continue
            m_run = re.match(r'^        run:\s*(.*)$', line)
            if m_run:
                val = m_run.group(1).strip()
                if val in ("|", "|-", ">", ">-"):
                    in_run_block = True
                    run_indent = 10
                else:
                    cur_step["run"] = val + "\n"
                continue

    return jobs


MARKER_APPEND_RE = re.compile(
    r'''(?:echo|printf)\s+['"]?([A-Za-z0-9_.-]+)(?:\\n)?['"]?\s*>>\s*"?(?:\$CI_JOB_MARKERS|\$RUNNER_TEMP/ci-job-markers\.txt)"?'''
)
VERIFY_CALL_RE = re.compile(
    r'scripts/ci-job-verify\.py\b[^\n]*--job\s+([A-Za-z0-9_-]+)[^\n]*--expected\s+([A-Za-z0-9_,.-]+)'
)
TEST_STEP_RE = re.compile(
    r'(?:scripts/[A-Za-z0-9_.-]+-test\.(?:sh|py|rb)'
    r'|scripts/ci-macos-e2e-runner\.sh'
    r'|scripts/build-local\.sh\s+--tests'
    r'|scripts/check-app-bundle\.sh'
    r'|scripts/make-rust-notices\.sh'
    r'|scripts/arch-guard-check\.py'
    r'|scripts/ci-shell-guard\.py'
    r'|scripts/ffi-abi-check\.py'
    r'|scripts/state-matrix-check\.py'
    r'|scripts/test-matrix-check\.py'
    r'|core/scripts/[A-Za-z0-9_./-]+(?:-test\.sh|-harness\.sh|-test\.py|test_fault_stubs\.py)'
    r'|\bcargo\s+test\b'
    r'|\bxcodebuild\b'
    r'|\bunittest\s+discover\b)'
)


def check_ci_workflow(root: Path) -> list[str]:
    workflow_path = root / ".github/workflows/ci.yml"
    if not workflow_path.is_file():
        return []
    text = workflow_path.read_text(encoding="utf-8")
    jobs = parse_ci_jobs(text)
    errors: list[str] = []

    for job_name, steps in jobs.items():
        if job_name in METADATA_CI_JOBS:
            continue

        recorded_markers: list[str] = []
        verify_step_indices: list[int] = []
        expected_from_verify: list[str] = []
        verify_job_arg: str | None = None
        last_test_step_idx = -1

        for idx, step in enumerate(steps):
            run_text = step["run"]
            if not run_text:
                continue
            vm = VERIFY_CALL_RE.search(run_text)
            if vm:
                verify_step_indices.append(idx)
                verify_job_arg = vm.group(1)
                expected_from_verify = [x.strip() for x in vm.group(2).split(",") if x.strip()]
                continue

            step_markers = MARKER_APPEND_RE.findall(run_text)
            recorded_markers.extend(step_markers)

            if TEST_STEP_RE.search(run_text) and "ocserv-test.sh " not in run_text:
                last_test_step_idx = idx
                if not step_markers:
                    errors.append(
                        f".github/workflows/ci.yml:{step['line']}: job {job_name!r} test step "
                        f"{step['name']!r} does not record a completion marker to $RUNNER_TEMP/ci-job-markers.txt"
                    )
                if "scripts/ci-macos-e2e-runner.sh" in run_text:
                    if "PASS [7/7]" not in run_text and "PASS \\[7/7\\]" not in run_text:
                        errors.append(
                            f".github/workflows/ci.yml:{step['line']}: job {job_name!r} runs "
                            f"ci-macos-e2e-runner.sh without verifying 'PASS [7/7]'"
                        )
                if "scripts/build-local.sh --tests" in run_text:
                    if "LOCAL_CHECKS_COMPLETE" not in run_text:
                        errors.append(
                            f".github/workflows/ci.yml:{step['line']}: job {job_name!r} runs "
                            f"build-local.sh --tests without verifying 'LOCAL_CHECKS_COMPLETE'"
                        )

        if not verify_step_indices:
            errors.append(
                f".github/workflows/ci.yml: job {job_name!r} is missing a final "
                f"scripts/ci-job-verify.py completion-marker & count verification step"
            )
            continue

        if len(verify_step_indices) > 1:
            errors.append(
                f".github/workflows/ci.yml: job {job_name!r} has multiple ci-job-verify.py steps"
            )
        verify_idx = verify_step_indices[-1]
        if verify_idx < last_test_step_idx:
            errors.append(
                f".github/workflows/ci.yml: job {job_name!r} ci-job-verify.py must run after all test steps"
            )
        if verify_job_arg != job_name:
            errors.append(
                f".github/workflows/ci.yml: job {job_name!r} ci-job-verify.py --job={verify_job_arg!r} mismatch"
            )
        if len(recorded_markers) != len(set(recorded_markers)):
            errors.append(
                f".github/workflows/ci.yml: job {job_name!r} has duplicate step markers in $CI_JOB_MARKERS"
            )
        if set(recorded_markers) != set(expected_from_verify) or len(recorded_markers) != len(expected_from_verify):
            errors.append(
                f".github/workflows/ci.yml: job {job_name!r} recorded markers ({len(recorded_markers)}: "
                f"{recorded_markers}) do not match ci-job-verify.py --expected ({len(expected_from_verify)}: "
                f"{expected_from_verify})"
            )

    return errors


CONFLICT_MARKER_RE = re.compile(
    r"^(?:(?:<{7}|\|{7}|>{7})(?: |$)|={7}$)"
)


def check_conflict_markers(root: Path) -> list[str]:
    """Fail if any tracked (or synthetic test tree) text file contains Git conflict markers."""
    errors: list[str] = []
    if (root / ".git").exists():
        res = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "grep",
                "-I",
                "-nE",
                r"^(<{7}|\|{7}|>{7})( |$)|^={7}$",
                "--",
                ".",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            for line in res.stdout.strip().splitlines():
                errors.append(f"{line}: unresolved merge conflict marker")
        elif res.returncode not in (0, 1):
            errors.append(f"git grep conflict check failed (rc={res.returncode}): {res.stderr.strip()}")
        return errors

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = path.relative_to(root).as_posix()
        for lineno, line in enumerate(content.splitlines(), 1):
            if CONFLICT_MARKER_RE.match(line):
                errors.append(f"{rel}:{lineno}: unresolved merge conflict marker ({line})")
    return errors


def check_local_checks_completeness(root: Path) -> list[str]:
    p = root / "scripts/local-checks.sh"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    errors: list[str] = []
    if "LOCAL_CHECKS_COMPLETE" not in text:
        errors.append("scripts/local-checks.sh: missing LOCAL_CHECKS_COMPLETE completion marker")
    if "grep -q '^PASS '" not in text and 'grep -q "^PASS "' not in text:
        errors.append("scripts/local-checks.sh: must verify every scheduled check emitted at least one '^PASS ' line")
    return errors


def check(root: Path = ROOT) -> list[str]:
    return (
        check_shell_scripts(root)
        + check_ci_workflow(root)
        + check_local_checks_completeness(root)
        + check_conflict_markers(root)
    )


def main() -> int:
    errors = check(ROOT)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("ci-shell-guard: Bash 3.2 arrays, EXIT trap sentinels, conflict markers, and CI job markers passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
