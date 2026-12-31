#!/usr/bin/env python3
"""Check the virtual-machine test case registry (spec/vm-tests/cases.toml).

    test-cases-check.py [--root DIR]          check, print a one-line summary
    test-cases-check.py --matrix              feature x coverage type counts
    test-cases-check.py --group NAME          the cases of one group, in order
    test-cases-check.py --todo                cases with no automated entry yet
    test-cases-check.py --base REF            check the allowlist and coverage against a local Git base

Every feature in docs/features.toml and every action in docs/cli-actions.txt
must have a case; the method decides which fields a case needs (README).
"""

import argparse
import ast
from collections import defaultdict
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

REGISTRY = "spec/vm-tests/cases.toml"
ALLOWLIST = "spec/vm-tests/todo-allowlist.txt"
FEATURES = "docs/features.toml"
ACTIONS = "docs/cli-actions.txt"
CHECKLIST = "docs/mac-proof-checklist.md"
RUNNER = "scripts/vm-tests"
CASE_ID = re.compile(r"(?:[A-Z]+-)+[0-9]{2}")
VM_METHODS = {"vm", "vm-approx"}
ISOLATIONS = ("shared", "relaunch", "fresh-clone", "fresh-base")
FRESH_BASE = {"SVC-01", "SVC-02", "SVC-07", "UNI-02", "UNI-05", "UPD-05", "MIG-05", "MIG-06", "MIG-07", "SEC-02", "SEC-03", "WIZ-03", "PERF-01"}
FIXTURE_DEPENDENCIES = {
    "product_probe": {"dns"}, "dns_control": {"dns"}, "dns_switch": {"dns", "fault_worker"},
    "hysteria_rejections": {"hysteria_vault"}, "direct_origin_udp": {"direct_origin"},
    "local_net_perm": {"console"}, "proxy_startup": {"console"}, "graphical": {"console"},
}
# Parse definitions without requiring or evaluating the guest files.
RUBY_ENTRIES = r"""
require 'json'
require 'ripper'
entries = ARGV.to_h do |file|
  parsed = Ripper.sexp(File.read(file, encoding: 'UTF-8'))
  abort "Ruby syntax error: #{file}" unless parsed
  names = parsed.fetch(1).map do |node|
    next unless node.is_a?(Array)
    if node[0] == :command && node.dig(1, 1) == 'public'
      node = node.dig(2, 1, 0)
    end
    node.dig(1, 1) if node && node[0] == :def
  end
  [file, names.compact.grep(/^case_/)]
end
puts JSON.generate(entries)
"""
PRIORITIES = ("P0", "P1", "P2")
TIERS = ("fast", "release", "long")
# The group method each case method runs under.
GROUP_METHOD = {"vm": "vm", "vm-approx": "vm", "mock": "mock", "real": "real", "host": "host"}
COMMON = {"id", "feature", "type", "priority", "method", "group", "title", "refs", "notes", "actions",
          "entry", "isolation", "requires", "cuts_network", "timeout_sec", "tags", "tier"}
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


def action_ids(text):
    return [line.split("\t")[0] for line in text.splitlines() if line.strip()]


def checklist_ids(text):
    return set(re.findall(r"(?m)^- \[[ x]\] ([A-Z][0-9]+)", text))


def allowlist_ids(text):
    ids = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if len(ids) != len(set(ids)) or any(not CASE_ID.fullmatch(ident) for ident in ids):
        raise ValueError("todo allowlist must contain distinct case IDs, one per line")
    return set(ids)


def todo_ids(data):
    return {case["id"] for case in data["case"] if case.get("harness") == "todo"}


def case_symbol(ident):
    return "case_" + ident.lower().replace("-", "_")


def entry_inventory(root):
    runner = root / RUNNER
    ruby_files = sorted(runner.glob("cases_*.rb"))
    ruby_files += [runner / name for name in ("guest.rb", "faults.rb") if (runner / name).is_file()]
    ruby = {}
    if ruby_files:
        result = subprocess.run(["ruby", "-e", RUBY_ENTRIES, *ruby_files], check=True,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ruby = json.loads(result.stdout)
    bindings = defaultdict(list)
    for file, names in ruby.items():
        stem = pathlib.Path(file).stem
        for name in names:
            bindings[name].append(f"ruby:{stem}:{name}")
    python_files = sorted(path for path in runner.glob("*.py") if not path.name.startswith("test_"))
    python_files += sorted((runner / "runner/host_cases").glob("*.py"))
    phases = set()
    for path in python_files:
        module = path.relative_to(runner).with_suffix("").as_posix()
        for node in ast.parse(path.read_text(encoding="utf-8"), filename=str(path)).body:
            if not isinstance(node, ast.FunctionDef):
                continue
            if node.name.startswith("case_"):
                bindings[node.name].append(f"py:{module}:{node.name}")
            if module == "batch" and node.name == "launch":
                phases.update(call.args[1].value for call in ast.walk(node)
                              if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                              and call.func.id == "record" and len(call.args) >= 2
                              and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str))
    return bindings, phases


class Registry:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.errors = []
        self.data = tomllib.loads(self.read(REGISTRY))
        items = tomllib.loads(self.read(FEATURES))["feature"]
        self.feature_rows = {item["id"]: item for item in items}
        self.features = {item["id"]: item["title"] for item in items}
        self.features.update(self.data.get("extra_features", {}))
        self.actions = action_ids(self.read(ACTIONS))
        self.checklist = checklist_ids(self.read(CHECKLIST))
        self.modules = [str(path.relative_to(self.root / "core/src").with_suffix("")).replace(os.sep, "::")
                        for path in (self.root / "core/src").rglob("*.rs")]
        self.cases = self.data.get("case", [])

    def read(self, name):
        return (self.root / name).read_text(encoding="utf-8")

    def error(self, case, message):
        self.errors.append(f"{case.get('id', '?')}: {message}")

    def check(self, base=None):
        if self.data.get("schema") != 2:
            self.errors.append("registry: schema must be 2")
        for table in ("types", "methods", "groups", "harness", "fixtures"):
            if not isinstance(self.data.get(table), dict) or not self.data[table]:
                self.errors.append(f"registry: missing [{table}]")
        if self.errors:
            return self.errors
        types, methods, groups, harness = (self.data[name] for name in ("types", "methods", "groups", "harness"))
        if set(harness) != {"batch"}:
            self.errors.append("registry: legacy [harness] must declare only batch")
        self.bindings, self.host_phases = entry_inventory(self.root)
        seen = set()
        for case in self.cases:
            self.check_case(case, seen, types, methods, groups, harness)
        by_symbol = {case_symbol(ident): case for case in self.cases
                     if isinstance(ident := case.get("id"), str) and CASE_ID.fullmatch(ident)}
        for name, bindings in sorted(self.bindings.items()):
            case = by_symbol.get(name)
            if case is None:
                self.errors.append(f"{name}: unregistered case implementation ({', '.join(bindings)})")
            elif case.get("method") not in VM_METHODS:
                self.error(case, "case implementation requires a vm or vm-approx row")
            elif case.get("entry") == "todo":
                self.error(case, "case is todo but already has an implementation")
            languages = [entry.split(":", 1)[0] for entry in bindings]
            if len(set(languages)) != len(languages):
                self.errors.append(f"{name}: multiple implementations in one language ({', '.join(bindings)})")
        self.check_coverage(groups)
        self.check_ratchet(base)
        return self.errors

    def check_metadata(self, case):
        method = case.get("method")
        ident = case.get("id")
        isolation = case.get("isolation")
        if isolation not in ISOLATIONS:
            self.error(case, "invalid isolation")
        if method not in VM_METHODS and isolation != "shared":
            self.error(case, "only VM cases may select a guest isolation")
        if method in VM_METHODS and ident in FRESH_BASE and isolation != "fresh-base":
            self.error(case, "this case requires fresh-base")
        if case.get("group") == "service-security" and isolation not in ("fresh-base", "fresh-clone"):
            self.error(case, "service-security requires fresh VM isolation")
        cuts = case.get("cuts_network")
        if type(cuts) is not bool or (cuts and method not in VM_METHODS):
            self.error(case, "cuts_network must be boolean and true only for a VM case")
        timeout = case.get("timeout_sec")
        minimum = 60 if cuts is True else 1
        valid_timeout = type(timeout) is int and (timeout == 0 if method == "real" else timeout >= minimum)
        if not valid_timeout:
            self.error(case, "timeout_sec must be 0 for manual cases, positive for automation and at least 60 when cutting network")
        requires = case.get("requires")
        if (not isinstance(requires, list) or any(not isinstance(item, str) or not item.strip() for item in requires)
                or len(set(requires)) != len(requires)):
            self.error(case, "requires must be a list of distinct fixture names")
        else:
            required = set(requires)
            if method not in VM_METHODS and required:
                self.error(case, "only VM cases may require guest fixtures")
            for name in sorted(required - self.data["fixtures"].keys()):
                self.error(case, f"unknown fixture {name!r}")
            for name, dependencies in FIXTURE_DEPENDENCIES.items():
                if name in required and not dependencies <= required:
                    self.error(case, f"fixture {name!r} requires {', '.join(sorted(dependencies - required))}")
        if "tags" in case and not strings(case["tags"]):
            self.error(case, "tags must be a non-empty list of strings")
        if "tier" in case and case["tier"] not in TIERS:
            self.error(case, f"tier must be one of {', '.join(TIERS)}")

        entry = case.get("entry")
        if method in VM_METHODS:
            if entry == "todo":
                if case.get("priority") == "P0":
                    self.error(case, "P0 cases cannot be todo")
            elif isinstance(ident, str):
                bindings = self.bindings.get(case_symbol(ident), [])
                # The existing dispatcher selects a Python host entry
                # before falling back to a Ruby guest implementation.
                primary = next((binding for binding in bindings if binding.startswith("py:")), None)
                if not bindings or entry != (primary or bindings[0]):
                    self.error(case, f"entry must bind the live case symbol (found {', '.join(bindings) or 'none'})")
            if case.get("harness") != ("todo" if entry == "todo" else "batch"):
                self.error(case, "legacy harness must agree with entry")
        elif method == "host":
            if entry != "py:batch:launch" or ident not in self.host_phases:
                self.error(case, "host case must be recorded by py:batch:launch")
            if case.get("harness") != "batch":
                self.error(case, "host cases require legacy harness batch")
        elif method == "mock":
            if strings(case.get("run")) and entry != f"mock:{case['run'][0]}":
                self.error(case, "mock entry must bind the first command in run")
        elif entry != "manual":
            self.error(case, "real-Mac entry must be manual")

    def check_ratchet(self, base):
        allowlist = allowlist_ids(self.read(ALLOWLIST))
        pending = todo_ids(self.data)
        for ident in sorted(pending - allowlist):
            self.errors.append(f"{ident}: new todo entry is not allowlisted")
        for ident in sorted(allowlist - pending):
            self.errors.append(f"{ident}: remove stale todo allowlist entry")
        if not base:
            return
        revision = self.git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()

        def prior(path):
            return self.git("show", f"{revision}:{path}")

        if self.git("ls-tree", "--name-only", revision, "--", ALLOWLIST).strip():
            previous = allowlist_ids(prior(ALLOWLIST))
        else:
            old_registry = tomllib.loads(prior(REGISTRY))
            if old_registry.get("schema") != 1:
                raise ValueError("base registry has no todo allowlist")
            # The first migration is bounded by the actual schema 1 todos.
            previous = todo_ids(old_registry)
        for ident in sorted(allowlist - previous):
            self.errors.append(f"{ident}: todo allowlist grew against the base")

        old_features = {item["id"]: item for item in tomllib.loads(prior(FEATURES))["feature"]}
        old_actions = set(action_ids(prior(ACTIONS)))
        old_checklist = checklist_ids(prior(CHECKLIST))
        executable = [case for case in self.cases
                      if (case.get("method") in VM_METHODS | {"mock"} and case.get("entry") != "todo"
                          or case.get("method") == "real" and set(case.get("refs", [])) & (self.checklist - old_checklist))]
        for name in sorted(self.feature_rows.keys() - old_features.keys()):
            if not any(case.get("feature") == name and case.get("type") in {"smoke", "functional"} for case in executable):
                self.errors.append(f"feature {name}: new feature needs an executable smoke or functional case")
        for action in sorted(set(self.actions) - old_actions):
            if not any(action in case.get("actions", []) for case in executable):
                self.errors.append(f"CLI action {action}: new action needs an executable case")
        for name, feature in self.feature_rows.items():
            if feature.get("affects_routing") is True and feature != old_features.get(name):
                if not any(case.get("feature") == name and
                           (case.get("group") == "reroute" or "reroute" in case.get("tags", []))
                           for case in executable):
                    self.errors.append(f"feature {name}: routing change needs an executable reroute case")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.root, *args], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def check_case(self, case, seen, types, methods, groups, harness):
        ident = case.get("id")
        if not isinstance(ident, str) or not CASE_ID.fullmatch(ident):
            self.error(case, "id must look like ABC-01 or ABC-DEF-01")
        elif ident in seen:
            self.error(case, "duplicate id")
        else:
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
        self.check_metadata(case)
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
        in_guest = {case.get("feature") for case in self.cases if case.get("method") in VM_METHODS}
        for feature in self.features:
            if feature not in covered:
                self.errors.append(f"feature {feature}: no case")
            elif feature not in main_path:
                self.errors.append(f"feature {feature}: no smoke or functional case")
            # Mocks and manual checks alone let a whole feature go unseen on a real macOS.
            if feature in self.feature_rows and feature in covered and feature not in in_guest:
                self.errors.append(f"feature {feature}: no case runs in a guest")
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
    parser.add_argument("--base", default=os.environ.get("VM_TEST_CASES_BASE"))
    view = parser.add_mutually_exclusive_group()
    view.add_argument("--matrix", action="store_true")
    view.add_argument("--group")
    view.add_argument("--todo", action="store_true")
    args = parser.parse_args(argv)
    try:
        registry = Registry(args.root)
        errors = registry.check(base=args.base)
    except (OSError, ValueError, SyntaxError, subprocess.CalledProcessError) as error:
        detail = (error.stderr or "").strip() if isinstance(error, subprocess.CalledProcessError) else str(error)
        print(f"test case registry: {detail or error}", file=sys.stderr)
        return 1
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
