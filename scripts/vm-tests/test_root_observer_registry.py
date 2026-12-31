"""Static guard: every VM case that invokes root_observer() must be registered in protection_cases._OBSERVER."""

import ast
from pathlib import Path
import re
import subprocess
import unittest

import connected_cases
import env_time_soak_cases
import protection_cases


VM_TESTS_DIR = Path(__file__).resolve().parent


def _extract_observer_checker():
    """Return a callable(case_ids) -> list[str] using the exact Ruby whitelist + CONNECTED regex in _OBSERVER."""
    src = protection_cases._OBSERVER
    conn_match = re.search(r"CONNECTED\s*=\s*/([^/]+)/", src)
    assert conn_match, "Could not locate CONNECTED regex in protection_cases._OBSERVER"
    wl_match = re.search(r"unless\s+%w\[([^\]]+)\]\.include\?\(case_id\)", src, re.S)
    assert wl_match, "Could not locate %w[...] whitelist in protection_cases._OBSERVER"
    whitelist = set(wl_match.group(1).split())
    connected_re = conn_match.group(1)

    def check_all(case_ids):
        ruby = (
            f"wl = %w[{' '.join(sorted(whitelist))}]\n"
            f"conn = /{connected_re}/\n"
            "ARGV.each { |id| puts id unless wl.include?(id) || conn.match?(id) }\n"
        )
        res = subprocess.run(["ruby", "-e", ruby, *sorted(case_ids)], capture_output=True, text=True, check=True)
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]

    return check_all


def _discover_root_observer_cases():
    """AST-scan every non-test Python module in scripts/vm-tests for cases invoking root_observer()."""
    found = set()
    indirect_modules = set()
    wrapper_targets = {
        ("protection_cases", "_run"),
        ("connected_cases", "_run"),
        ("env_time_soak_cases", "_run"),
    }

    for path in sorted(VM_TESTS_DIR.glob("*.py")):
        if path.name.startswith("test_"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_direct = (
                (isinstance(func, ast.Name) and func.id == "root_observer")
                or (isinstance(func, ast.Attribute) and func.attr == "root_observer")
            )
            is_wrapper = (
                (isinstance(func, ast.Name) and func.id == "_run" and path.stem in {"protection_cases", "connected_cases", "env_time_soak_cases"})
                or (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and (func.value.id, func.attr) in wrapper_targets)
            )
            if not (is_direct or is_wrapper) or len(node.args) < 3:
                continue
            arg = node.args[2]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found.add(arg.value)
            elif is_direct or is_wrapper:
                indirect_modules.add(path.stem)

    # Also discover every guest Ruby `connected_case(..., 'CASE-ID')` so helper wrappers
    # (like no_real_mac_cases._run_account_save_while_waiting) never hide new cases.
    for path in sorted(VM_TESTS_DIR.glob("cases_*.rb")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"\bconnected_case\([^,\n]+,\s*'([A-Z0-9-]+)'", text):
            found.add(match.group(1))
        for match in re.finditer(r"\bprotection_case\([^,\n]+,\s*'([A-Z0-9-]+)'", text):
            found.add(match.group(1))

    expected_indirect = {"connected_cases", "env_time_soak_cases", "no_real_mac_cases", "protection_cases"}
    unexpected = indirect_modules - expected_indirect
    assert not unexpected, (
        f"New module(s) pass a dynamic case_id to root_observer(): {sorted(unexpected)}. "
        "Add their case enumeration to test_root_observer_registry.py!"
    )
    found.update(connected_cases.CASES)
    found.update(env_time_soak_cases.CASES)
    return found


class RootObserverRegistryTests(unittest.TestCase):
    def test_every_root_observer_case_is_registered(self):
        cases = _discover_root_observer_cases()
        for expected in ("MIG-05", "MIG-06", "MIG-07", "UI-07", "DROP-01", "DROP-02", "OWN-TUN-03", "OWN-TUN-35", "OWN-TUN-36", "OWN-TUN-37", "EGR-19", "SLP-03", "ADD-02", "ENV-11"):
            self.assertIn(expected, cases)
        check_all = _extract_observer_checker()
        missing = check_all(cases)
        self.assertEqual(
            missing,
            [],
            f"Cases invoking root_observer() are missing from protection_cases._OBSERVER whitelist/CONNECTED: {missing}",
        )

    def test_unregistered_case_is_caught(self):
        check_all = _extract_observer_checker()
        self.assertEqual(check_all({"MIG-99", "MIG-05"}), ["MIG-99"])

    def test_every_literal_protection_request_name_is_handled(self):
        src = protection_cases._OBSERVER
        case_block = src.split("case name\n", 1)[1].split("\n    rescue StandardError", 1)[0]
        whens = re.findall(r"^      when\s+(.+)$", case_block, re.M)
        self.assertTrue(whens, "Could not locate when branches in protection_cases._OBSERVER")
        literals = []
        for path in sorted(VM_TESTS_DIR.glob("cases_*.rb")):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"protection_request\(\s*[^,]+,\s*'([^']+)'", text):
                literals.append((path.name, match.group(1)))
        self.assertTrue(literals)
        ruby_lines = ["ARGV.each do |name|", "  handled = case name"]
        for clause in whens:
            ruby_lines.append(f"  when {clause} then true")
        ruby_lines.extend(["  else false", "  end", "  puts name unless handled", "end"])
        unique_names = sorted({name for _, name in literals})
        res = subprocess.run(["ruby", "-e", "\n".join(ruby_lines), *unique_names],
                             capture_output=True, text=True, check=True)
        unhandled = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        self.assertEqual(unhandled, [], f"Unhandled protection_request literal names: {unhandled}")
        # Negative check: released-after-panel-reset (the OWN-TUN-31 bug) must be caught.
        neg = subprocess.run(["ruby", "-e", "\n".join(ruby_lines), "released-after-panel-reset"],
                             capture_output=True, text=True, check=True)
        self.assertEqual(neg.stdout.strip(), "released-after-panel-reset")


if __name__ == "__main__":
    unittest.main()
