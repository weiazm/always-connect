#!/usr/bin/env python3
"""Cases for test-cases-check.py: a complete registry passes, each gap fails."""

import importlib.util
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
HEAD = """schema = 1
[types]
smoke = "s"
functional = "f"
edge = "e"
[methods]
vm = "v"
vm-approx = "a"
mock = "m"
real = "r"
[harness]
clone-smoke = "x"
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
harness = "clone-smoke"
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
    ("unknown harness", GOOD.replace('harness = "clone-smoke"', 'harness = "clone-other"'), "", "harness must be"),
    ("unused group", GOOD + "[groups.empty]\nmethod = \"vm\"\ntitle = \"e\"\n", "", "group empty: no case"),
    ("harness entry missing from host.py", GOOD, "", "not an entry of", 'choices=("clone-other",)'),
    ("harness entry present in host.py", GOOD, "", None, 'choices=("clone-smoke",)'),
]


def run(text, extra_features, host=None):
    with tempfile.TemporaryDirectory() as scratch:
        root = pathlib.Path(scratch)
        files = {
            "docs/features.toml": FEATURES + extra_features,
            "docs/cli-actions.txt": ACTIONS,
            "docs/mac-proof-checklist.md": CHECKLIST,
            "spec/vm-tests/cases.toml": text,
            "scripts/x-test.sh": "#!/bin/sh\n",
            "core/src/widget.rs": "",
        }
        if host is not None:
            files["scripts/vm-tests/host.py"] = host
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return module.Registry(root).check()


failed = 0
for label, text, extra, expected, *host in CASES:
    errors = run(text, extra, *host)
    if expected is None:
        ok = not errors
    else:
        ok = any(expected in error for error in errors)
    print(("PASS " if ok else "FAIL ") + label + ("" if ok else f": {errors}"))
    failed += not ok

repository = module.Registry(pathlib.Path(__file__).resolve().parents[1]).check()
print("PASS repository registry" if not repository else "FAIL repository registry: " + "; ".join(repository))
failed += bool(repository)
cleanup = pathlib.Path(__file__).with_name("vm-tests") / "test_cleanup.py"
failed += subprocess.run([sys.executable, "-B", str(cleanup)], check=False).returncode != 0
sys.exit(1 if failed else 0)
