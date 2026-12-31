#!/usr/bin/env python3
"""Verify that a CI job executed every expected step and completion marker.

Exit 0 only when:
  - the markers file exists,
  - every expected step ID is present (no silent early exit / Bash 3.2 set -u skip),
  - the recorded step count matches the expected step count exactly (no missing or duplicate runs),
  - every --require-line <file>:<substring> check matches its log file.
"""

import argparse
from pathlib import Path
import sys


def verify(job: str, markers_path: Path, expected: list[str], require_lines: list[str]) -> list[str]:
    errors: list[str] = []
    if not expected:
        errors.append(f"job {job}: expected marker list must not be empty")
        return errors
    if len(set(expected)) != len(expected):
        errors.append(f"job {job}: duplicate step IDs in --expected")
    if not markers_path.is_file():
        errors.append(f"job {job}: markers file missing: {markers_path}")
        return errors

    recorded = [
        line.strip()
        for line in markers_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    expected_set = set(expected)
    recorded_set = set(recorded)

    missing = [step for step in expected if step not in recorded_set]
    unexpected = [step for step in recorded if step not in expected_set]
    if missing:
        errors.append(f"job {job}: missing completion markers ({len(missing)}/{len(expected)}): {', '.join(missing)}")
    if unexpected:
        errors.append(f"job {job}: unexpected completion markers: {', '.join(unexpected)}")
    if len(recorded) != len(expected):
        errors.append(f"job {job}: recorded {len(recorded)} marker(s), expected {len(expected)}")

    for spec in require_lines:
        if ":" not in spec:
            errors.append(f"job {job}: invalid --require-line spec {spec!r} (want path:substring)")
            continue
        file_str, needle = spec.split(":", 1)
        log_path = Path(file_str)
        if not log_path.is_file():
            errors.append(f"job {job}: required log file missing: {log_path}")
            continue
        content = log_path.read_text(encoding="utf-8", errors="replace")
        if needle not in content:
            errors.append(f"job {job}: required marker {needle!r} not found in {log_path}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", required=True, help="CI job name")
    parser.add_argument("--markers", required=True, help="Path to newline-delimited step markers file")
    parser.add_argument("--expected", required=True, help="Comma-separated expected step IDs")
    parser.add_argument(
        "--require-line",
        action="append",
        default=[],
        help="Optional path:substring requirement checked against a captured step log (repeatable)",
    )
    args = parser.parse_args(argv)
    expected = [item.strip() for item in args.expected.split(",") if item.strip()]
    errors = verify(args.job, Path(args.markers), expected, args.require_line)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"CI_JOB_COMPLETE job={args.job} steps={len(expected)}/{len(expected)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
