"""Verify on-demand selection and mocked launch without touching a VM."""

from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import host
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
                         changed_from=None, skip_mock=True, slots=2, continue_on_smoke_fail=False)

    def start(self, args):
        selected, details = regression_cli._run_selection(self.host.REPO, self.data, args)
        return regression_cli._start(self.host, args, self.data, selected, details["tier"])

    def test_selects_p0_and_preserves_real_mac_boundary(self):
        args = self.args()
        args.features = ["proxy"]
        with patch.object(regression_cli.batch, "launch", return_value=0) as launch:
            self.assertEqual(self.start(args), 0)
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
            self.assertEqual(self.start(args), 1)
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
            self.assertEqual(self.start(args), 0)
            launch.assert_called_once()
        compact = json.loads((self.work / "summary.json").read_text())
        self.assertEqual(compact["host_mock"], {"partial": 1, "deferred": 1})

    def invoke_host(self, *args):
        stdout, stderr = StringIO(), StringIO()
        with (patch.object(sys, "argv", ["host.py", *args]), patch.object(host, "WORK", self.work / "vm"),
              patch.object(host.os, "umask"), redirect_stdout(stdout), redirect_stderr(stderr)):
            try:
                result = host.main()
            except SystemExit as error:
                result = error.code
        return result, stdout.getvalue(), stderr.getvalue()

    def test_changed_from_rejects_manual_selectors(self):
        for option in ("--groups", "--features", "--case"):
            with self.subTest(option=option):
                code, _, error = self.invoke_host("regress", "run", "--changed-from", "HEAD", option, "example")
                self.assertEqual(code, 2)
                self.assertIn("Choose one of", error)

    def test_changed_from_and_plan_only_require_regress_run(self):
        for command in (("regress", "resume"), ("regress", "status"), ("batch",)):
            for option in (("--plan-only",), ("--changed-from", "HEAD")):
                with self.subTest(command=command, option=option):
                    code, _, error = self.invoke_host(*command, *option)
                    self.assertEqual(code, 2)
                    self.assertIn("only apply", error)

    def test_regress_rejects_unknown_group_before_staging(self):
        with patch.object(host, "stage_inputs") as stage:
            code, _, error = self.invoke_host("regress", "run", "--groups", "typo", "--background")
        self.assertEqual(code, 2)
        self.assertIn("Unknown group values: typo", error)
        stage.assert_not_called()
        self.assertFalse((self.work / "vm" / "regression.json").exists())

    def test_plan_uses_guest_scheduler_without_staging_or_launching(self):
        with (
            patch.object(regression_cli.regression_scope, "changed_files", return_value=["core/src/rule_dns.rs"]),
            patch.object(host, "stage_inputs") as stage,
            patch.object(regression_cli, "_run_mock") as mock,
            patch.object(regression_cli.batch, "launch") as launch,
            patch.object(regression_cli.batch, "lock") as lock,
            patch.object(regression_cli.subprocess, "Popen") as popen,
        ):
            code, output, error = self.invoke_host("regress", "run", "--changed-from", "HEAD", "--plan-only",
                                                  "--json", "--background", "--slots", "1")
        self.assertEqual((code, error), (0, ""))
        for operation in (stage, mock, launch, lock, popen):
            operation.assert_not_called()
        self.assertFalse((self.work / "vm").exists())
        plan = json.loads(output)
        self.assertEqual(plan["mode"], "selected")
        self.assertEqual(plan["groups"], ["smoke", "proxy", "dns"])
        self.assertEqual(plan["slots"], 1)
        self.assertEqual(list(plan["waves"]), ["smoke", "guest"])
        planned = [case for wave in plan["waves"].values() for unit in wave for case in unit["case_ids"]]
        self.assertEqual(len(set(planned)), plan["guest_cases"])
        self.assertGreater(plan["guest_cases"], 0)

    def test_docs_only_plan_and_run_do_not_replace_saved_state(self):
        work = self.work / "vm"
        work.mkdir()
        report = work / "regression.json"
        report.write_text("saved regression")
        with patch.object(regression_cli.regression_scope, "changed_files", return_value=["README.md"]):
            code, output, _ = self.invoke_host("regress", "run", "--changed-from", "HEAD", "--plan-only", "--json")
            self.assertEqual(code, 0)
            plan = json.loads(output)
            self.assertTrue(plan["doc_only"])
            self.assertEqual((plan["groups"], plan["waves"], plan["guest_cases"]), ([], {}, 0))
            code, _, _ = self.invoke_host("regress", "run", "--changed-from", "HEAD")
            self.assertEqual(code, 0)
        self.assertEqual(report.read_text(), "saved regression")

    def test_unknown_diff_uses_p0_cases_in_plan(self):
        with patch.object(regression_cli.regression_scope, "changed_files", return_value=None):
            code, output, _ = self.invoke_host("regress", "run", "--changed-from", "absent", "--plan-only", "--json")
        self.assertEqual(code, 0)
        plan = json.loads(output)
        self.assertEqual((plan["mode"], plan["tier"], plan["changed_file_count"]), ("p0", "p0", None))
        catalogue = regression_cli.batch.catalogue(host.REPO)
        guest_count = sum(row["priority"] == "P0" and row["method"] in ("vm", "vm-approx")
                          and row.get("harness") == "batch" for row in catalogue["case"])
        self.assertEqual(plan["guest_cases"], guest_count)

    def test_changed_selection_uses_same_ids_for_launch_and_plan(self):
        args = self.args()
        args.changed_from = "HEAD"
        args.tier = None
        args.json = True
        data = regression_cli.batch.catalogue(host.REPO)
        output = StringIO()
        with (
            patch.object(regression_cli.regression_scope, "changed_files", return_value=["core/src/rule_dns.rs"]),
            patch.object(regression_cli.batch, "launch", return_value=0) as launch,
            redirect_stdout(output),
        ):
            rows, details = regression_cli._run_selection(self.work, data, args)
            regression_cli._print_plan(data, args, rows, details)
            self.assertEqual(regression_cli._start(self.host, args, data, rows, details["tier"]), 0)
        plan = json.loads(output.getvalue())
        planned = {case for wave in plan["waves"].values() for unit in wave for case in unit["case_ids"]}
        self.assertEqual(planned, set(launch.call_args.kwargs["regression_state"]["case_ids"]))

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

    def test_every_non_delegated_mock_command_in_catalogue_is_accepted_and_unsafe_ones_rejected(self):
        catalogue = regression_cli.batch.catalogue(host.REPO)
        checked = 0
        for row in catalogue["case"]:
            if row["method"] != "mock":
                continue
            for entry in row["run"]:
                if entry in regression_cli.DELEGATED_MOCKS:
                    continue
                cwd, argv = regression_cli._mock_arguments(host.REPO, entry)
                self.assertTrue(cwd.resolve().is_relative_to(host.REPO.resolve()), f"{row['id']}: {entry}")
                self.assertTrue(argv, f"{row['id']}: {entry}")
                checked += 1
        self.assertGreater(checked, 0)

        # Reject arbitrary python, non-test vm-tests helpers, shell chaining, and path escapes.
        for bad in (
            "python3 -c 'print(1)'",
            "python3 -m unittest scripts/vm-tests/test_proxy_server_staging.py",
            "python3 scripts/vm-tests/host.py",
            "python3 scripts/ci-scope.py",
            "python3 ../outside.py",
            "python3 /tmp/evil.py",
            "scripts/vm-tests/../../etc/passwd",
            "scripts/service-swap-test.sh && echo hi",
            "scripts/service-swap-test.sh extra-arg",
            "scripts/session-test.sh ../escape",
            "scripts/session-test.sh --flag",
            "cd core && cargo test split_proxy && id",
            "sh -c true",
        ):
            with self.assertRaises(ValueError, msg=f"must reject {bad!r}"):
                regression_cli._mock_arguments(host.REPO, bad)

        # Reject symlink escape out of scripts/vm-tests.
        with tempfile.TemporaryDirectory(prefix="ac-mock-esc-") as td:
            fake_repo = Path(td) / "repo"
            outside = Path(td) / "outside.py"
            outside.write_text("print('nope')\n")
            (fake_repo / "scripts/vm-tests").mkdir(parents=True)
            (fake_repo / "scripts/vm-tests/test_escape.py").symlink_to(outside)
            with self.assertRaises(ValueError):
                regression_cli._mock_arguments(fake_repo, "python3 scripts/vm-tests/test_escape.py")

    def test_sgp05_executes_via_real_mock_runner_and_never_passes_on_skip(self):
        catalogue = regression_cli.batch.catalogue(host.REPO)
        sgp05 = [row for row in catalogue["case"] if row["id"] == "SGP-05"]
        self.assertEqual(len(sgp05), 1)
        isolated = SimpleNamespace(REPO=host.REPO, WORK=self.work)

        # Non-darwin platform must defer SGP-05 to CI rather than reporting pass via skipped unittest.
        with patch.object(regression_cli.sys, "platform", "linux"):
            deferred = regression_cli._run_mock(isolated, sgp05)
        self.assertEqual(deferred["SGP-05"]["status"], "deferred")
        self.assertEqual(deferred["SGP-05"]["commands"][0]["deferred_to"], "ci")

        # Direct execution of test_proxy_server_staging.py must exit non-zero if any test is skipped.
        skip_probe = regression_cli.subprocess.run(
            ["python3", "-B", "-c",
             "import runpy, sys; sys.platform = 'linux'; sys.argv = ['scripts/vm-tests/test_proxy_server_staging.py']; "
             "runpy.run_path('scripts/vm-tests/test_proxy_server_staging.py', run_name='__main__')"],
            cwd=host.REPO, capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(skip_probe.returncode, 0, "skipped test must fail direct execution")
        self.assertIn("must not skip", skip_probe.stderr)

        # On macOS, run SGP-05 end-to-end through the real _run_mock executor with zero VM startup.
        if sys.platform == "darwin":
            result = regression_cli._run_mock(isolated, sgp05)
            self.assertEqual(result["SGP-05"]["status"], "pass")
            self.assertEqual(result["SGP-05"]["commands"][0]["exit"], 0)
            log_text = (self.work / "regression-host-mock.log").read_text(encoding="utf-8")
            self.assertIn("[SGP-05] python3 scripts/vm-tests/test_proxy_server_staging.py", log_text)
            self.assertIn("Ran 2 tests", log_text)
            self.assertNotIn("skipped", log_text.lower())


    def test_tiers_fast_release_long_and_order_seed(self):
        import chaos_cases

        data = {
            "groups": {
                "smoke": {"method": "vm", "order": 1},
                "proxy": {"method": "vm", "order": 2},
                "soak": {"method": "vm", "order": 2},
            },
            "case": [
                {"id": "CLI-01", "group": "smoke", "feature": "cli", "priority": "P0",
                 "harness": "batch", "method": "vm", "tier": "fast", "isolation": "shared", "requires": [], "timeout_sec": 60},
                {"id": "PRX-01", "group": "proxy", "feature": "proxy", "priority": "P0",
                 "harness": "batch", "method": "vm", "tier": "release", "isolation": "shared", "requires": [], "timeout_sec": 60},
                {"id": "CHAOS-01", "group": "proxy", "feature": "proxy", "priority": "P0",
                 "harness": "batch", "method": "vm", "tier": "release", "isolation": "fresh-clone", "requires": ["own_cstp"], "timeout_sec": 480},
                {"id": "SOAK-01", "group": "soak", "feature": "proxy", "priority": "P1",
                 "harness": "batch", "method": "vm", "tier": "long", "isolation": "fresh-clone", "requires": [], "timeout_sec": 600},
            ],
        }
        for tier, expected in (
            ("fast", ["CLI-01"]),
            ("release", ["CLI-01", "PRX-01", "CHAOS-01"]),
            ("long", ["CHAOS-01", "SOAK-01"]),
            ("full", ["CLI-01", "PRX-01", "CHAOS-01", "SOAK-01"]),
        ):
            args = self.args()
            args.tier = tier
            args.order_seed = None
            rows, details = regression_cli._run_selection(self.work, data, args)
            self.assertEqual([r["id"] for r in rows], expected, f"tier={tier}")
            if tier == "release":
                self.assertIsInstance(details.get("order_seed"), int)

        self.assertEqual(len(chaos_cases.chaos_seed_plan({"ALWAYSCONNECT_CHAOS_TIER": "release"})), 6)
        long_plan = chaos_cases.chaos_seed_plan({"ALWAYSCONNECT_CHAOS_TIER": "long"})
        self.assertEqual(len(long_plan), 20)
        self.assertTrue(all(item["overlap"] for item in long_plan))
        self.assertEqual(len(chaos_cases.chaos_seed_plan({})), 1)

        # --exclude filters specified case IDs and rejects unknown IDs.
        args = self.args()
        args.tier = "release"
        args.exclude = ["PRX-01"]
        rows, details = regression_cli._run_selection(self.work, data, args)
        self.assertEqual([r["id"] for r in rows], ["CLI-01", "CHAOS-01"])
        self.assertEqual(details.get("excluded"), ["PRX-01"])
        args_bad = self.args()
        args_bad.tier = "release"
        args_bad.exclude = ["NOPE-99"]
        with self.assertRaises(ValueError):
            regression_cli._run_selection(self.work, data, args_bad)


if __name__ == "__main__":
    unittest.main()
