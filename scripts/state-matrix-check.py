#!/usr/bin/env python3
"""Validate the C-04 state x event coverage matrix (spec/test-matrix-c04.toml).

Aligned with spec/test-matrix.toml (scripts/test-matrix-check.py) format:
  1. All 12 connection states from spec/test-coverage.md are present.
  2. Every production variant of core/src/oc_engine.rs `enum Event` is listed.
  3. Every (entry, state) cell is non-empty and one of:
     - comma-separated valid case/test refs (CASE-ID, rust:<fn>, swift:<scenario>, script:<name>)
     - "不适用：<concrete reason>" (>= 8 meaningful chars, no generic/lazy excuse)
     - "待补：<batch 甲/乙/丙/丁>（<detail>）" (rejected with --strict)
  4. Referenced cases.toml IDs, Rust #[test] functions, Swift harness scenarios,
     and scripts actually exist in the repository.

Usage:
  python3 scripts/state-matrix-check.py [--stats] [--strict]
"""

import argparse
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "spec/test-matrix-c04.toml"
CASES = ROOT / "spec/vm-tests/cases.toml"
OC_ENGINE = ROOT / "core/src/oc_engine.rs"

REQUIRED_STATES = [
    "disconnected",
    "login_preparing",
    "logging_in",
    "awaiting_phone",
    "awaiting_code",
    "connected",
    "reconnecting_held",
    "paused_no_network",
    "stopped_rejected",
    "stopped_kicked",
    "proxy_only",
    "updating_helper",
]

GENERIC_REASONS = {
    "不需要", "不用测", "不用测试", "不适用", "无法测试", "测不了", "没法测",
    "内部实现", "内部细节", "内部机制", "内部使用", "仅内部使用", "略", "暂无",
    "无关", "不涉及", "无", "忽略", "跳过", "太难", "太难测", "暂不测", "不测",
    "其他测试覆盖", "已间接覆盖", "间接覆盖", "已覆盖", "正常逻辑", "工具函数",
    "n/a", "na", "none", "skip", "skipped", "internal", "notapplicable",
    "toohard", "untestable", "unused", "trivial", "other", "misc", "todo", "tbd",
}

FORBIDDEN_EXCUSES = ("很少见", "不常见", "罕见", "几乎不会", "一般不会", "概率很低", "不太可能")
BATCH_RE = re.compile(r"[甲乙丙丁]")
MEANINGFUL_CHAR_RE = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")
CASE_ID_RE = re.compile(r"^(?:[A-Z]+-)+[0-9]{2}$")
RUST_TEST_RE = re.compile(r"#\[test\]\s*(?:#\[[^\]]+\]\s*)*(?:pub(?:\([^)]*\))?\s+)?fn\s+([a-zA-Z0-9_]+)\s*\(")
SWIFT_CASE_RE = re.compile(r'case\s+"([a-zA-Z0-9_.-]+)"\s*:')
ENUM_EVENT_RE = re.compile(r"enum\s+Event\s*\{(.*?)\n\}", re.S)


def extract_oc_engine_events():
    src = OC_ENGINE.read_text(encoding="utf-8")
    m = ENUM_EVENT_RE.search(src)
    if not m:
        raise ValueError("could not find `enum Event` in core/src/oc_engine.rs")
    body = m.group(1)
    variants = []
    skip_next_cfg_test = False
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("#[cfg(test)]"):
            skip_next_cfg_test = True
            continue
        if line.startswith("#["):
            continue
        vm = re.match(r"^([A-Z][A-Za-z0-9_]*)\b", line)
        if vm:
            if skip_next_cfg_test:
                skip_next_cfg_test = False
                continue
            variants.append(vm.group(1))
    return variants


def collect_inventory():
    cases_data = tomllib.loads(CASES.read_text(encoding="utf-8"))
    case_ids = {c["id"] for c in cases_data.get("case", [])}

    rust_tests = set()
    for p in (ROOT / "core/src").rglob("*.rs"):
        text = p.read_text(encoding="utf-8")
        rust_tests.update(RUST_TEST_RE.findall(text))

    swift_scenarios = set()
    for p in (ROOT / "core/scripts").glob("*.swift"):
        text = p.read_text(encoding="utf-8")
        swift_scenarios.update(SWIFT_CASE_RE.findall(text))

    scripts = {p.name for p in (ROOT / "scripts").glob("*-test.sh")}
    scripts.update(p.name for p in (ROOT / "scripts").glob("*-test.py"))
    return case_ids, rust_tests, swift_scenarios, scripts


def validate_cell(entry_id, state, value, inventory, strict, errors):
    case_ids, rust_tests, swift_scenarios, scripts = inventory
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{entry_id} × {state}: empty cell")
        return "empty"
    val = value.strip()
    if val.startswith(("不适用：", "不适用:")):
        reason = val[4:].strip()
        meaningful = MEANINGFUL_CHAR_RE.findall(reason)
        norm = re.sub(r"[\s。，、；：！？.,;:!?()（）「」『』]", "", reason).lower()
        if len(meaningful) < 8:
            errors.append(f"{entry_id} × {state}: 不适用 reason too short ({reason!r})")
        if norm in GENERIC_REASONS:
            errors.append(f"{entry_id} × {state}: generic 不适用 reason ({reason!r})")
        for bad in FORBIDDEN_EXCUSES:
            if bad in reason:
                errors.append(f"{entry_id} × {state}: forbidden lazy excuse {bad!r} in {reason!r}")
        return "na"

    if val.startswith(("待补：", "待补:")):
        detail = val[3:].strip()
        if strict:
            errors.append(f"{entry_id} × {state}: pending entry not allowed in --strict mode ({val!r})")
        elif not detail or not BATCH_RE.search(detail):
            errors.append(f"{entry_id} × {state}: '待补' must specify batch (甲/乙/丙/丁): {val!r}")
        return "todo"

    refs = [r.strip() for r in val.split(",") if r.strip()]
    if not refs:
        errors.append(f"{entry_id} × {state}: no references")
        return "empty"

    has_new = False
    for ref in refs:
        if ref.startswith("STA-"):
            has_new = True
        if ref.startswith("rust:"):
            fn = ref.split(":", 1)[1]
            if fn.startswith("state_matrix_"):
                has_new = True
            if fn not in rust_tests:
                errors.append(f"{entry_id} × {state}: unknown Rust test {fn!r}")
        elif ref.startswith("swift:"):
            sc = ref.split(":", 1)[1]
            if sc.endswith("-matrix") or sc == "updating-helper-adopt":
                has_new = True
            if sc not in swift_scenarios:
                errors.append(f"{entry_id} × {state}: unknown Swift scenario {sc!r}")
        elif ref.startswith("script:"):
            sc = ref.split(":", 1)[1]
            if sc not in scripts:
                errors.append(f"{entry_id} × {state}: unknown test script {sc!r}")
        elif CASE_ID_RE.fullmatch(ref):
            if ref not in case_ids:
                errors.append(f"{entry_id} × {state}: unknown case ID {ref!r} in cases.toml")
        else:
            errors.append(f"{entry_id} × {state}: unrecognized reference syntax {ref!r}")
    return "new" if has_new else "existing"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--strict", action="store_true", help="fail if any cell is still '待补'")
    args = parser.parse_args()

    data = tomllib.loads(MATRIX.read_text(encoding="utf-8"))
    errors = []

    if data.get("schema") != 1:
        errors.append(f"schema must be 1, got {data.get('schema')!r}")

    states = data.get("states", [])
    if states != REQUIRED_STATES:
        errors.append(f"states mismatch: expected {REQUIRED_STATES}, got {states}")

    entries = data.get("entry", [])
    entry_ids = [e.get("id", "") for e in entries]
    if len(entry_ids) != len(set(entry_ids)):
        errors.append("duplicate entry IDs in matrix")

    # Verify every production oc_engine::Event variant is represented.
    engine_variants = extract_oc_engine_events()
    for v in engine_variants:
        expected_id = f"eng.{v}"
        if expected_id not in entry_ids:
            errors.append(f"missing oc_engine::Event variant in matrix: {expected_id}")

    inventory = collect_inventory()
    counts = {"total": 0, "existing": 0, "new": 0, "todo": 0, "na": 0, "empty": 0}
    by_state = {s: {"existing": 0, "new": 0, "todo": 0, "na": 0} for s in REQUIRED_STATES}

    for entry in entries:
        eid = entry.get("id", "?")
        cells = entry.get("cells", {})
        extra = set(cells.keys()) - set(REQUIRED_STATES)
        if extra:
            errors.append(f"{eid}: unknown state columns {sorted(extra)}")
        for s in REQUIRED_STATES:
            counts["total"] += 1
            kind = validate_cell(eid, s, cells.get(s), inventory, args.strict, errors)
            counts[kind] += 1
            if kind in by_state[s]:
                by_state[s][kind] += 1

    if errors:
        print(f"state-matrix-check FAILED ({len(errors)} errors):", file=sys.stderr)
        for err in errors[:50]:
            print(f"  - {err}", file=sys.stderr)
        if len(errors) > 50:
            print(f"  ... and {len(errors) - 50} more", file=sys.stderr)
        return 1

    print(
        f"state-matrix-check: OK ({len(entries)} entries x {len(REQUIRED_STATES)} states = "
        f"{counts['total']} cells: {counts['existing']} existing, {counts['new']} new, "
        f"{counts['todo']} todo, {counts['na']} N/A, 0 empty)"
    )
    if args.stats:
        for s in REQUIRED_STATES:
            b = by_state[s]
            print(
                f"  {s:20s}: existing={b['existing']:2d}, new={b['new']:2d}, "
                f"todo={b['todo']:2d}, na={b['na']:2d}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
