"""Verify on-demand selection and mocked launch without touching a VM."""

from argparse import Namespace
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import regression_cli


class RegressionCliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.host = SimpleNamespace(REPO=self.work, WORK=self.work, source_sha=lambda: "sha",
                                    command=lambda *args, **kwargs: SimpleNamespace(stdout=""))
        (self.work / "current-candidate").write_text("sha-archive\n")
        self.data = {
            "groups": {"smoke": {"method": "vm"}, "proxy": {"method": "vm"}, "real-mac": {"method": "real"}},
            "case": [
                {"id": "CLI-01", "group": "smoke", "feature": "cli", "priority": "P0", "harness": "batch", "method": "vm"},
                {"id": "PRX-01", "group": "proxy", "feature": "proxy", "priority": "P0", "harness": "batch", "method": "vm"},
                {"id": "PRX-02", "group": "proxy", "feature": "proxy", "priority": "P1", "harness": "batch", "method": "vm"},
                {"id": "REAL-01", "group": "real-mac", "feature": "proxy", "priority": "P0", "method": "real"},
            ],
        }

    @staticmethod
    def args():
        return Namespace(regression_command="run", tier="p0", groups=None, features=None, case=None,
                         skip_mock=True, slots=2, continue_on_smoke_fail=False)

    def test_selects_p0_and_preserves_real_mac_boundary(self):
        args = self.args()
        args.features = ["proxy"]
        with patch.object(regression_cli.batch, "launch", return_value=0) as launch:
            self.assertEqual(regression_cli._start(self.host, args, self.data), 0)
        state = launch.call_args.kwargs["regression_state"]
        self.assertEqual(state["case_ids"], ["CLI-01", "PRX-01"])
        compact = json.loads((self.work / "summary.json").read_text())
        self.assertEqual(compact["tier"], "p0")
        self.assertEqual(compact["real_mac_pending"], 1)

    def test_mock_failure_does_not_launch_guest(self):
        args = self.args()
        args.skip_mock = False
        with (
            patch.object(regression_cli, "_run_mock", return_value={"MCK-01": {"status": "fail"}}),
            patch.object(regression_cli.batch, "launch") as launch,
        ):
            self.assertEqual(regression_cli._start(self.host, args, self.data), 1)
            launch.assert_not_called()
        compact = json.loads((self.work / "summary.json").read_text())
        self.assertEqual(compact["host_mock"], {"fail": 1})
        self.assertEqual(compact["gate_verdict"], "fail")

    def test_delegated_integration_checks_do_not_block_guest_startup(self):
        args = self.args()
        args.skip_mock = False
        results = {"MCK-01": {"status": "partial"}, "MCK-02": {"status": "deferred"}}
        with (
            patch.object(regression_cli, "_run_mock", return_value=results),
            patch.object(regression_cli.batch, "launch", return_value=0) as launch,
        ):
            self.assertEqual(regression_cli._start(self.host, args, self.data), 0)
            launch.assert_called_once()
        compact = json.loads((self.work / "summary.json").read_text())
        self.assertEqual(compact["host_mock"], {"partial": 1, "deferred": 1})

    def test_stop_rejects_a_reused_pid(self):
        marker = self.work / ".regression-supervisor.json"
        marker.write_text(json.dumps({"pid": 500, "started": "old"}))
        with patch.object(regression_cli, "_identity", return_value="new"), patch.object(regression_cli.os, "kill") as kill:
            self.assertEqual(regression_cli._stop(self.host), 0)
            kill.assert_not_called()

    def test_privileged_and_manual_checks_are_never_launched_by_host_mock(self):
        rows = [{"id": "PRX-17", "method": "mock", "run": [
            "scripts/proxy-redirect-test.sh", "scripts/socks5-interop-test.sh", "scripts/split-test.sh",
            "cd core && cargo test split_proxy",
        ]}, {"id": "TDNS-02", "method": "mock", "run": ["scripts/split-test.sh"]}]
        with patch.object(regression_cli.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            result = regression_cli._run_mock(self.host, rows)
        self.assertEqual(result["PRX-17"]["status"], "partial")
        self.assertEqual(result["TDNS-02"]["status"], "deferred")
        self.assertEqual([row["deferred_to"] for row in result["PRX-17"]["commands"][:3]],
                         ["ci", "ci", "real-mac"])
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["cargo", "test", "--locked", "split_proxy"])


if __name__ == "__main__":
    unittest.main()
