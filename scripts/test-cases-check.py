#!/usr/bin/env python3
"""Check the virtual-machine test case registry (spec/vm-tests/cases.toml).

    test-cases-check.py [--root DIR]          check, print a one-line summary
    test-cases-check.py --matrix              feature x coverage type counts
    test-cases-check.py --group NAME          the cases of one group, in order
    test-cases-check.py --todo                cases with no automated entry yet

Every feature in docs/features.toml and every action in docs/cli-actions.txt
must have a case; the method decides which fields a case needs (README).
"""

import argparse
import os
import pathlib
import re
import sys
import tomllib

REGISTRY = "spec/vm-tests/cases.toml"
HOST_ENTRY = "scripts/vm-tests/host.py"
PRIORITIES = ("P0", "P1", "P2")
# The group method each case method runs under.
GROUP_METHOD = {"vm": "vm", "vm-approx": "vm", "mock": "mock", "real": "real", "host": "host"}
COMMON = {"id", "feature", "type", "priority", "method", "group", "title", "refs", "notes", "actions"}
ALLOWED = {
    "vm": COMMON | {"harness", "steps", "expect"},
    "vm-approx": COMMON | {"harness", "steps", "expect"},
    "host": COMMON | {"harness", "steps", "expect"},
    "mock": COMMON | {"run", "expect"},
    "real": COMMON | {"steps", "expect"},
}
CHECKLIST_ID = re.compile(r"^[A-Z][0-9]+$")


def strings(value):
    return isinstance(value, list) and value and all(isinstance(item, str) and item.strip() for item in value)


class Registry:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.errors = []
        self.data = tomllib.loads(self.read(REGISTRY))
        features = tomllib.loads(self.read("docs/features.toml"))["feature"]
        self.features = {item["id"]: item["title"] for item in features}
        self.features.update(self.data.get("extra_features", {}))
        self.actions = [line.split("\t")[0] for line in self.read("docs/cli-actions.txt").splitlines() if line.strip()]
        self.checklist = set(re.findall(r"(?m)^- \[[ x]\] ([A-Z][0-9]+)", self.read("docs/mac-proof-checklist.md")))
        self.modules = [str(path.relative_to(self.root / "core/src").with_suffix("")).replace(os.sep, "::")
                        for path in (self.root / "core/src").rglob("*.rs")]
        self.cases = self.data.get("case", [])

    def read(self, name):
        return (self.root / name).read_text(encoding="utf-8")

    def error(self, case, message):
        self.errors.append(f"{case.get('id', '?')}: {message}")

    def check(self):
        if self.data.get("schema") != 1:
            self.errors.append("registry: schema must be 1")
        for table in ("types", "methods", "groups", "harness"):
            if not isinstance(self.data.get(table), dict) or not self.data[table]:
                self.errors.append(f"registry: missing [{table}]")
        if self.errors:
            return self.errors
        types, methods, groups, harness = (self.data[name] for name in ("types", "methods", "groups", "harness"))
        host = self.root / HOST_ENTRY
        if host.is_file():
            source = host.read_text(encoding="utf-8")
            for entry in harness:
                if f'"{entry}"' not in source:
                    self.errors.append(f"harness {entry}: not an entry of {HOST_ENTRY}")
        seen = set()
        for case in self.cases:
            self.check_case(case, seen, types, methods, groups, harness)
        self.check_coverage(groups)
        return self.errors

    def check_case(self, case, seen, types, methods, groups, harness):
        ident = case.get("id")
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Z]+-[0-9]{2}", ident):
            self.error(case, "id must look like ABC-01")
        elif ident in seen:
            self.error(case, "duplicate id")
        seen.add(ident)
        method = case.get("method")
        if method not in methods or method not in ALLOWED:
            self.error(case, f"unknown method {method!r}")
            return
        for key in sorted(set(case) - ALLOWED[method]):
            self.error(case, f"field {key!r} does not belong to a {method} case")
        for key in ("feature", "type", "priority", "group", "title", "refs"):
            if key not in case:
                self.error(case, f"missing {key}")
        if case.get("feature") not in self.features:
            self.error(case, f"unknown feature {case.get('feature')!r}")
        if case.get("type") not in types:
            self.error(case, f"unknown type {case.get('type')!r}")
        if case.get("priority") not in PRIORITIES:
            self.error(case, "priority must be P0, P1 or P2")
        group = groups.get(case.get("group"))
        if group is None:
            self.error(case, f"unknown group {case.get('group')!r}")
        elif group.get("method") != GROUP_METHOD[method]:
            self.error(case, f"a {method} case cannot run in group {case['group']!r}")
        if case.get("type") == "smoke" and method == "vm" and case.get("group") != "smoke":
            self.error(case, "virtual machine smoke cases belong to the smoke group")
        if not strings(case.get("refs")):
            self.error(case, "refs must name the design section or checklist item")
        for ref in case.get("refs", []):
            if CHECKLIST_ID.match(ref) and ref not in self.checklist:
                self.error(case, f"checklist item {ref} does not exist")
        for action in case.get("actions", []):
            if action not in self.actions:
                self.error(case, f"unknown CLI action {action!r}")
        if method in ("vm", "vm-approx", "host"):
            for key in ("steps", "expect"):
                if not strings(case.get(key)):
                    self.error(case, f"{key} must be a non-empty list")
            entry = case.get("harness")
            if entry != "todo" and entry not in harness:
                self.error(case, "harness must be todo or an entry of [harness]")
        if method == "vm-approx" and not str(case.get("notes", "")).strip():
            self.error(case, "an approximation must say in notes what it cannot prove")
        if method == "mock":
            if not strings(case.get("run")) or not strings(case.get("expect")):
                self.error(case, "a mock case needs run and expect")
            for command in case.get("run", []):
                self.check_command(case, command)
        if method == "real":
            if not any(CHECKLIST_ID.match(ref) for ref in case.get("refs", [])):
                self.error(case, "a real-Mac case must name its checklist items")
            for key in ("steps", "expect"):
                if key in case and not strings(case[key]):
                    self.error(case, f"real-Mac {key} must be a nonempty list of strings")

    def check_command(self, case, command):
        cargo = re.fullmatch(r"cd core && cargo test ([a-z_:]+)", command)
        if cargo:
            if not any(cargo.group(1) in module for module in self.modules):
                self.error(case, f"cargo filter {cargo.group(1)!r} matches no module under core/src")
            return
        words = command.split()
        path = words[1] if words[0] == "python3" and len(words) > 1 else words[0]
        if not (self.root / path).is_file():
            self.error(case, f"{path} does not exist")

    def check_coverage(self, groups):
        covered = {case.get("feature") for case in self.cases}
        main_path = {case.get("feature") for case in self.cases if case.get("type") in ("smoke", "functional")}
        for feature in self.features:
            if feature not in covered:
                self.errors.append(f"feature {feature}: no case")
            elif feature not in main_path:
                self.errors.append(f"feature {feature}: no smoke or functional case")
        used = {action for case in self.cases for action in case.get("actions", [])}
        for action in self.actions:
            if action not in used:
                self.errors.append(f"CLI action {action}: no case lists it in actions")
        for name in groups:
            if not any(case.get("group") == name for case in self.cases):
                self.errors.append(f"group {name}: no case")

    def matrix(self):
        types = list(self.data["types"])
        lines = ["| 功能 | " + " | ".join(types) + " | 合计 |", "|---" * (len(types) + 2) + "|"]
        for feature, title in self.features.items():
            mine = [case for case in self.cases if case.get("feature") == feature]
            counts = [sum(case.get("type") == kind for case in mine) for kind in types]
            lines.append(f"| {title}（{feature}） | " + " | ".join(str(n) if n else "·" for n in counts)
                         + f" | {len(mine)} |")
        return "\n".join(lines)

    def group(self, name):
        if name not in self.data["groups"]:
            raise SystemExit(f"unknown group {name!r}")
        out = [f"# {name}：{self.data['groups'][name]['title']}"]
        for case in self.cases:
            if case.get("group") != name:
                continue
            out.append(f"\n## {case['id']} [{case['type']} {case['priority']}] {case['title']}")
            for key, label in (("steps", "步骤"), ("run", "命令"), ("expect", "判定")):
                for index, line in enumerate(case.get(key, []), 1):
                    out.append(f"{label} {index}. {line}")
            if case.get("notes"):
                out.append(f"说明：{case['notes']}")
        return "\n".join(out)

    def todo(self):
        out = []
        for name in self.data["groups"]:
            pending = [case["id"] for case in self.cases if case.get("group") == name and case.get("harness") == "todo"]
            if pending:
                out.append(f"{name}: {' '.join(pending)}")
        return "\n".join(out)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=pathlib.Path(__file__).resolve().parents[1])
    view = parser.add_mutually_exclusive_group()
    view.add_argument("--matrix", action="store_true")
    view.add_argument("--group")
    view.add_argument("--todo", action="store_true")
    args = parser.parse_args(argv)
    registry = Registry(args.root)
    errors = registry.check()
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if args.matrix:
        print(registry.matrix())
    elif args.group:
        print(registry.group(args.group))
    elif args.todo:
        print(registry.todo())
    else:
        print(f"test cases: {len(registry.cases)} cases, {len(registry.features)} features, "
              f"{len(registry.actions)} CLI actions covered")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
