#!/usr/bin/env python3
"""Cases for test-cases-check.py: a complete registry passes, each gap fails."""

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location(
    "test_cases_check", pathlib.Path(__file__).with_name("test-cases-check.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

FEATURES = '[[feature]]\nid = "alpha"\ntitle = "Alpha"\n'
ACTIONS = "status\tread\tnone\talpha\tstatus\n"
CHECKLIST = "- [ ] L1 something\n"
HEAD = """schema = 2
[types]
smoke = "s"
functional = "f"
edge = "e"
[methods]
vm = "v"
vm-approx = "a"
host = "h"
mock = "m"
real = "r"
[harness]
batch = "x"
[fixtures]
dns = "deterministic DNS"
product_probe = "fixed product probe"
[groups.smoke]
method = "vm"
title = "s"
[groups.host-mock]
method = "mock"
title = "m"
[groups.real-mac]
method = "real"
title = "r"
"""
VM = """[[case]]
id = "ALP-01"
feature = "alpha"
type = "smoke"
priority = "P0"
method = "vm"
group = "smoke"
harness = "batch"
entry = "ruby:cases_alpha:case_alp_01"
isolation = "shared"
cuts_network = false
requires = ["dns"]
timeout_sec = 90
title = "t"
actions = ["status"]
steps = ["do"]
expect = ["see"]
refs = ["DESIGN §1"]
"""
MOCK = """[[case]]
id = "ALP-02"
feature = "alpha"
type = "functional"
priority = "P1"
method = "mock"
group = "host-mock"
entry = "mock:scripts/x-test.sh"
isolation = "shared"
cuts_network = false
requires = []
timeout_sec = 300
title = "t"
run = ["scripts/x-test.sh", "cd core && cargo test widget"]
expect = ["green"]
refs = ["DESIGN §1"]
"""
REAL = """[[case]]
id = "ALP-03"
feature = "alpha"
type = "functional"
priority = "P1"
method = "real"
group = "real-mac"
entry = "manual"
isolation = "shared"
cuts_network = false
requires = []
timeout_sec = 0
title = "t"
refs = ["L1"]
"""
GOOD = HEAD + VM + MOCK + REAL

CASES = [
    # (label, registry text, extra features, expected error fragment or None)
    ("complete registry", GOOD, "", None),
    ("duplicate id", GOOD + VM.replace("ALP-01", "ALP-01"), "", "duplicate id"),
    ("unknown feature", GOOD.replace('feature = "alpha"\ntype = "smoke"', 'feature = "beta"\ntype = "smoke"'),
     "", "unknown feature"),
    ("feature without a case", GOOD, '[[feature]]\nid = "gamma"\ntitle = "G"\n', "feature gamma: no case"),
    ("action without a case", GOOD.replace('actions = ["status"]\n', ""), "", "CLI action status"),
    ("unknown action", GOOD.replace('["status"]', '["status", "nope"]'), "", "unknown CLI action"),
    ("missing script", GOOD.replace("scripts/x-test.sh", "scripts/gone.sh"), "", "does not exist"),
    ("cargo filter matches nothing", GOOD.replace("cargo test widget", "cargo test nothing_here"), "",
     "matches no module"),
    ("real case without checklist item", GOOD.replace('refs = ["L1"]', 'refs = ["DESIGN §1"]'), "",
     "must name its checklist items"),
    ("real case retains its acceptance criteria", GOOD + 'steps = ["connect"]\nexpect = ["reachable"]\n', "", None),
    ("real case rejects empty criteria", GOOD + 'expect = []\n', "", "real-Mac expect must be"),
    ("unknown checklist item", GOOD.replace('refs = ["L1"]', 'refs = ["L99"]'), "", "L99 does not exist"),
    ("smoke outside the smoke group", HEAD + "[groups.other]\nmethod = \"vm\"\ntitle = \"o\"\n"
     + VM.replace('group = "smoke"', 'group = "other"') + MOCK + REAL, "", "belong to the smoke group"),
    ("approximation without notes", GOOD.replace('method = "vm"\ngroup = "smoke"', 'method = "vm-approx"\ngroup = "smoke"'),
     "", "must say in notes"),
    ("mock case in a vm group", GOOD.replace('group = "host-mock"', 'group = "smoke"'), "", "cannot run in group"),
    ("field from another method", GOOD.replace('refs = ["L1"]', 'refs = ["L1"]\nrun = ["x"]'), "",
     "does not belong to a real case"),
    ("unknown harness", GOOD.replace('harness = "batch"', 'harness = "clone-other"'), "", "legacy harness must agree"),
    ("unused group", GOOD + "[groups.empty]\nmethod = \"vm\"\ntitle = \"e\"\n", "", "group empty: no case"),
    ("fixture must be registered", GOOD.replace('requires = ["dns"]', 'requires = ["unknown"]'),
     "", "unknown fixture"),
    ("fixture dependency required", GOOD.replace('requires = ["dns"]', 'requires = ["product_probe"]'),
     "", "requires dns"),
    ("fixture names must be distinct", GOOD.replace('requires = ["dns"]', 'requires = ["dns", "dns"]'),
     "", "distinct fixture names"),
    ("cut network minimum timeout", GOOD.replace('cuts_network = false\nrequires = ["dns"]\ntimeout_sec = 90',
                                                 'cuts_network = true\nrequires = ["dns"]\ntimeout_sec = 59'),
     "", "at least 60"),
    ("timeout cannot be a boolean", GOOD.replace('timeout_sec = 90', 'timeout_sec = true'),
     "", "timeout_sec must be"),
    ("non-VM cannot cut network", GOOD.replace('cuts_network = false\nrequires = []\ntimeout_sec = 300',
                                              'cuts_network = true\nrequires = []\ntimeout_sec = 300'),
     "", "true only for a VM case"),
    ("service-security requires isolation", HEAD + '[groups.service-security]\nmethod = "vm"\ntitle = "s"\n'
     + VM + VM.replace('id = "ALP-01"', 'id = "ALP-04"').replace('type = "smoke"', 'type = "edge"')
     .replace('group = "smoke"', 'group = "service-security"') + MOCK + REAL,
     "", "service-security requires fresh"),
    ("unbound Ruby entry", GOOD.replace("ruby:cases_alpha:", "ruby:cases_missing:"), "", "entry must bind"),
    ("wrong Ruby case symbol", GOOD.replace("ruby:cases_alpha:case_alp_01", "ruby:cases_alpha:case_alp_09"),
     "", "entry must bind"),
    ("unbound Python entry", GOOD.replace("ruby:cases_alpha:", "py:host:"), "", "entry must bind"),
    ("mock entry must match its command", GOOD.replace("mock:scripts/x-test.sh", "mock:scripts/gone.sh"),
     "", "mock entry must bind"),
    ("real requires manual entry", GOOD.replace('entry = "manual"', 'entry = "todo"'),
     "", "real-Mac entry must be manual"),
    ("Ruby method mentioned in a string", GOOD, "", "entry must bind",
     {"scripts/vm-tests/cases_alpha.rb": 'text = <<~RUBY\ndef case_alp_01(_scratch); end\nRUBY\n'}),
    ("orphan Ruby implementation", GOOD, "", "unregistered case implementation",
     {"scripts/vm-tests/cases_orphan.rb": "def case_new_01(_scratch); end\n"}),
    ("orphan Python implementation", GOOD, "", "unregistered case implementation",
     {"scripts/vm-tests/host.py": "def case_new_01(guest, output): pass\n"}),
    ("Python top level beats its Ruby delegate", GOOD, "", "entry must bind",
     {"scripts/vm-tests/host.py": "def case_alp_01(guest, output): pass\n"}),
    ("valid Python with Ruby delegate", GOOD.replace("ruby:cases_alpha:", "py:host:"), "", None,
     {"scripts/vm-tests/host.py": "def case_alp_01(guest, output): pass\n"}),
    ("Python nested definition is not an entry", GOOD.replace("ruby:cases_alpha:", "py:host:"),
     "", "entry must bind", {"scripts/vm-tests/host.py": "def helper():\n    def case_alp_01(): pass\n"}),
    ("duplicate live Ruby definitions", GOOD, "", "multiple implementations",
     {"scripts/vm-tests/cases_other.rb": "def case_alp_01(_scratch); end\n"}),
]

VM_TODO = VM.replace("ALP-01", "ALP-04").replace('type = "smoke"', 'type = "edge"').replace(
    'priority = "P0"', 'priority = "P1"').replace('harness = "batch"\nentry = "ruby:cases_alpha:case_alp_01"',
                                                'harness = "todo"\nentry = "todo"')
ALLOWED = {"spec/vm-tests/todo-allowlist.txt": "ALP-04\n"}
CASES += [
    ("existing P1 todo allowed", GOOD + VM_TODO, "", None, ALLOWED),
    ("P0 todo fails even when allowlisted", GOOD + VM_TODO.replace('priority = "P1"', 'priority = "P0"'),
     "", "P0 cases cannot be todo", ALLOWED),
    ("new unallowlisted todo fails", GOOD + VM_TODO, "", "new todo"),
    ("stale allowlist entry fails", GOOD, "", "remove stale todo", ALLOWED),
    ("todo with a Ruby implementation fails", GOOD + VM_TODO, "", "todo but already has",
     ALLOWED | {"scripts/vm-tests/cases_other.rb": "def case_alp_04(_scratch); end\n"}),
    ("todo with a Python implementation fails", GOOD + VM_TODO, "", "todo but already has",
     ALLOWED | {"scripts/vm-tests/host.py": "def case_alp_04(guest, output): pass\n"}),
    ("duplicate allowlist ID fails", GOOD + VM_TODO, "", "must contain distinct case IDs",
     {"spec/vm-tests/todo-allowlist.txt": "ALP-04\nALP-04\n"}),
]

HOST = """[[case]]
id = "HOST-01"
feature = "alpha"
type = "edge"
priority = "P0"
method = "host"
group = "host-batch"
harness = "batch"
entry = "py:batch:launch"
isolation = "shared"
cuts_network = false
requires = []
timeout_sec = 120
title = "host case"
steps = ["observe"]
expect = ["pass"]
refs = ["DESIGN §1"]
"""
host_registry = HEAD + '[groups.host-batch]\nmethod = "host"\ntitle = "h"\n' + VM + MOCK + REAL + HOST
CASES += [
    ("registered host batch phase", host_registry, "", None,
     {"scripts/vm-tests/batch.py": 'def launch(report):\n    record(report, "HOST-01", "pass")\n'}),
    ("host phase cannot be a string mention", host_registry, "", "must be recorded",
     {"scripts/vm-tests/batch.py": 'def launch(report):\n    return "HOST-01"\n'}),
]


def write(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def populate(root, text, extra_features="", overrides=None):
    files = {
        module.FEATURES: FEATURES + extra_features,
        module.ACTIONS: ACTIONS,
        module.CHECKLIST: CHECKLIST,
        module.REGISTRY: text,
        module.ALLOWLIST: "",
        "scripts/x-test.sh": "#!/bin/sh\n",
        "core/src/widget.rs": "",
        "scripts/vm-tests/cases_alpha.rb": "public def case_alp_01(_scratch); end\n",
    }
    for name, content in (files | (overrides or {})).items():
        write(root, name, content)


def check(root, base=None):
    try:
        return module.Registry(root).check(base=base)
    except ValueError as error:
        return [str(error)]


def run(text, extra, overrides=None):
    with tempfile.TemporaryDirectory() as scratch:
        root = pathlib.Path(scratch)
        populate(root, text, extra, overrides)
        return check(root)


def git(root, *args):
    subprocess.run(["git", "-C", root, *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def against_base(base_text, base_allowlist, updated, overrides=None):
    with tempfile.TemporaryDirectory() as scratch:
        root = pathlib.Path(scratch)
        populate(root, base_text)
        if base_allowlist is None:
            (root / module.ALLOWLIST).unlink()
        else:
            write(root, module.ALLOWLIST, base_allowlist)
        git(root, "init", "-q")
        git(root, "add", ".")
        git(root, "-c", "user.name=Test", "-c", "user.email=test@example.test",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "Base fixture")
        populate(root, updated, overrides=overrides)
        return check(root, base="HEAD")


def record(label, errors, expected):
    ok = not errors if expected is None else any(expected in error for error in errors)
    print(("PASS " if ok else "FAIL ") + label + ("" if ok else f": {errors}"))
    return int(not ok)


failed = sum(record(label, run(text, extra, *files), expected)
             for label, text, extra, expected, *files in CASES)
old = GOOD.replace("schema = 2", "schema = 1", 1)
failed += record("first migration freezes schema 1 todos",
                 against_base(old + VM_TODO, None, GOOD + VM_TODO, ALLOWED), None)
failed += record("first migration rejects newly introduced debt",
                 against_base(old, None, GOOD + VM_TODO, ALLOWED), "todo allowlist grew")
failed += record("base allowlist rejects additions even when synchronized with cases",
                 against_base(GOOD, "", GOOD + VM_TODO, ALLOWED), "todo allowlist grew")
failed += record("base allowlist may shrink", against_base(GOOD + VM_TODO, "ALP-04\n", GOOD), None)
new_action = ACTIONS + "fresh\tread\tnone\talpha\tfresh\n"
todo_action = VM_TODO.replace('actions = ["status"]', 'actions = ["fresh"]')
failed += record("new action cannot use only a todo",
                 against_base(old + VM_TODO, None, GOOD + todo_action, ALLOWED | {module.ACTIONS: new_action}),
                 "new action needs an executable case")
failed += record("new action can use executable guest coverage",
                 against_base(old, None, GOOD.replace('actions = ["status"]', 'actions = ["status", "fresh"]'),
                              {module.ACTIONS: new_action}), None)
manual_action = GOOD + 'actions = ["fresh"]\n'
failed += record("new manual coverage requires a new checklist ID",
                 against_base(old, None, manual_action, {module.ACTIONS: new_action}),
                 "new action needs an executable case")
failed += record("new manual coverage with a new checklist ID",
                 against_base(old, None, manual_action.replace('refs = ["L1"]', 'refs = ["L2"]'),
                              {module.ACTIONS: new_action, module.CHECKLIST: CHECKLIST + "- [ ] L2 new\n"}), None)
new_feature = FEATURES + '[[feature]]\nid = "beta"\ntitle = "Beta"\n'
todo_feature = VM_TODO.replace('feature = "alpha"', 'feature = "beta"').replace('type = "edge"', 'type = "functional"')
failed += record("new feature cannot use only a todo",
                 against_base(old + VM_TODO, None, GOOD + todo_feature, ALLOWED | {module.FEATURES: new_feature}),
                 "new feature needs an executable")
routing = {module.FEATURES: FEATURES + "affects_routing = true\n"}
failed += record("routing feature changes require a runnable reroute case",
                 against_base(old, None, GOOD, routing), "routing change needs an executable reroute")
failed += record("routing coverage can use a reroute tag",
                 against_base(old, None, GOOD.replace('actions = ["status"]', 'actions = ["status"]\ntags = ["reroute"]'),
                              routing), None)

repository = check(pathlib.Path(__file__).resolve().parents[1], os.environ.get("VM_TEST_CASES_BASE"))
failed += record("repository registry", repository, None)
cleanup = pathlib.Path(__file__).with_name("vm-tests") / "test_cleanup.py"
failed += subprocess.run([sys.executable, "-B", str(cleanup)], check=False).returncode != 0
sys.exit(1 if failed else 0)
