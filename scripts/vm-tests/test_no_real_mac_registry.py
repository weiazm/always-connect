"""Guardrail test enforcing spec/no-real-mac.md: zero real and vm-approx cases in cases.toml."""

from pathlib import Path
import tomllib
import unittest

REPO = Path(__file__).resolve().parents[2]
REGISTRY = REPO / "spec/vm-tests/cases.toml"


class NoRealMacRegistryTest(unittest.TestCase):
    def setUp(self):
        self.data = tomllib.loads(REGISTRY.read_text(encoding="utf-8"))
        self.cases = {case["id"]: case for case in self.data["case"]}

    def test_zero_real_and_vm_approx_cases(self):
        real_ids = [cid for cid, case in self.cases.items() if case.get("method") == "real"]
        approx_ids = [cid for cid, case in self.cases.items() if case.get("method") == "vm-approx"]
        self.assertEqual(real_ids, [], f"Found disallowed method='real' cases: {real_ids}")
        self.assertEqual(approx_ids, [], f"Found disallowed method='vm-approx' cases: {approx_ids}")
        self.assertNotIn("real-mac", self.data.get("groups", {}))

    def test_required_replacement_cases_registered(self):
        required = {
            "SIM-01", "SIM-02", "SIM-03", "SIM-04", "SIM-05", "SIM-06",
            "HWR-01", "HWR-02", "HWR-03",
            "SYS-01", "SYS-02", "PERF-01",
            "HY-05", "EGR-14", "SLP-03", "TRJ-03", "UPD-05",
            "DROP-01", "OWN-03", "OWN-05", "SGP-01", "EGR-19", "OWN-TUN-02",
            "RCV-05", "KEY-02", "NTF-03",
        }
        missing = sorted(required - set(self.cases))
        self.assertEqual(missing, [], f"Missing replacement cases: {missing}")
        for cid in ("HY-05", "EGR-14", "SLP-03", "TRJ-03", "SYS-01", "SYS-02", "PERF-01", "EGR-19", "UPD-05"):
            self.assertEqual(self.cases[cid]["method"], "vm", f"{cid} must run in VM")


if __name__ == "__main__":
    unittest.main()
