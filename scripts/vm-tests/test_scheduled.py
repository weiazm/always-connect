"""Exercise schedule end to end with a temporary store and a stubbed regression."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import batch
import scheduled


REPO = Path(__file__).resolve().parents[2]
GIB = scheduled.GIB


class ScheduledTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        repo = Path(temporary.name)
        self.host = SimpleNamespace(REPO=repo, WORK=repo / "store", source_sha=lambda: "candidate-sha")
        self.catalogue = batch.catalogue(REPO)
        self.snapshot = {"available_bytes": 50 * GIB, "base_disk_allocated_bytes": 27 * GIB,
                         "test_disks_allocated_bytes": 0, "candidate_disks_allocated_bytes": 0,
                         "test_clones": [], "candidate_images": []}
        for name, patcher in {
            "catalogue": patch.object(batch, "catalogue", return_value=self.catalogue),
            "processes": patch.object(batch, "tart_processes", return_value=[]),
            "cleanup": patch.object(batch, "reclaim_stopped_clones", return_value=self.snapshot),
            "executor": patch.object(scheduled.regression_cli, "run_supervised"),
        }.items():
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)

    def json_call(self, *args):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = scheduled.main(self.host, [*args, "--json"])
        return code, json.loads(buffer.getvalue())

    def test_profiles_and_plan_are_read_only(self):
        with patch.object(scheduled.shutil, "disk_usage", return_value=SimpleNamespace(free=34 * GIB)):
            code, nightly = self.json_call("--profile", "nightly", "--plan-only")
            _, full = self.json_call("--profile", "full", "--plan-only")
        self.assertEqual(code, 0)
        self.assertEqual(set(nightly["groups"]), set(scheduled.NIGHTLY) & set(full["groups"]))
        self.assertGreater(len(full["case_ids"]), len(nightly["case_ids"]))
        self.assertFalse(nightly["disk"]["sufficient"])
        self.assertIn("--require-host-network-restore", nightly["network_guard"])
        with patch.object(scheduled, "latest_release", return_value="v1.2.3") as tag, patch.object(
                scheduled.regression_scope, "changed_files", side_effect=[["core/src/rule_dns.rs"], ["README.md"], None]):
            _, changed = self.json_call("--profile", "changed", "--plan-only")
            tag.assert_called_once_with(self.host.REPO)
            self.assertEqual(changed["base_ref"], "v1.2.3")
            self.assertEqual(set(changed["groups"]), {"smoke", "dns", "proxy"})
            _, docs = self.json_call("--profile", "changed", "--changed-from", "HEAD", "--plan-only")
            self.assertEqual(docs["groups"], ["smoke"])
            self.assertEqual(self.json_call("--profile", "changed", "--changed-from", "invalid", "--plan-only")[0], 2)
        self.assertFalse(self.host.WORK.exists())
        self.cleanup.assert_not_called()
        self.executor.assert_not_called()

    def test_latest_formal_release_ignores_prereleases_and_unreachable_tags(self):
        def git(*args):
            subprocess.run(("git", *args), cwd=self.host.REPO, check=True, capture_output=True)

        git("init", "-q")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "base")
        for tag in ("v0.9.0", "v0.10.0", "v0.11.0-rc1"):
            git("tag", tag)
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "other line")
        git("tag", "v0.12.0")
        git("switch", "--detach", "v0.10.0")
        self.assertEqual(scheduled.latest_release(self.host.REPO), "v0.10.0")

    def test_p0_fallback_keeps_explicitly_matched_own_tunnel_cases(self):
        with patch.object(scheduled.regression_scope, "changed_files", return_value=["core/src/oc_engine.rs", "project.yml"]):
            code, plan = self.json_call("--profile", "changed", "--changed-from", "HEAD", "--plan-only")
        self.assertEqual((code, plan["scope"]), (0, "p0"))
        self.assertTrue({"OWN-TUN-01", "OWN-TUN-02"} <= set(plan["case_ids"]))

    def test_lock_collisions_never_clean_or_run_the_store(self):
        self.host.WORK.mkdir()
        for lock in ("scheduled.lock", "automation.lock"):
            with batch.lock(self.host.WORK / lock):
                code, report = self.json_call()
            self.assertEqual(code, 4)
            self.assertIn("already in use", report["error"])
        self.cleanup.assert_not_called()
        self.executor.assert_not_called()

    def test_active_vm_is_refused_before_cleanup(self):
        self.processes.return_value = [1234]
        self.assertEqual(self.json_call()[0], 4)
        self.cleanup.assert_not_called()
        self.executor.assert_not_called()

    def test_disk_threshold_is_checked_after_cleanup_before_regression(self):
        self.snapshot["available_bytes"] = 35 * GIB - 1
        code, report = self.json_call()
        self.assertEqual(code, 3)
        self.assertFalse(report["disk_preflight"]["sufficient"])
        self.cleanup.assert_called_once_with(self.host)
        self.executor.assert_not_called()
        self.assertTrue((self.host.WORK / "history" / (report["run"] + ".json")).is_file())

    def test_required_network_failures_are_never_retried(self):
        for exit_code in (6, 7):
            with self.subTest(exit_code=exit_code):
                self.executor.reset_mock()
                self.executor.return_value = exit_code
                code, report = self.json_call("--min-free-gib", "45")
                self.assertEqual((code, report["host_network"]), (exit_code, "unverified"))
                self.assertTrue(report["error"])
                self.executor.assert_called_once()
                self.assertEqual(self.executor.call_args.kwargs["min_free_gib"], 45)

    def test_success_requires_new_receipts_cleanup_and_current_case_results(self):
        plan = self.json_call("--plan-only")[1]
        cases = {case: {"status": "pass"} for case in plan["case_ids"]}
        stamp = "2026-12-09T03:00:00+00:00"
        fingerprint = "0123456789abcdef"
        state = {"last_request": {"started_at": stamp}, "completed_case_ids": list(cases), "cases": cases,
                 "last_batch": {"finished_at": stamp, "disk_cleanup": {"final": self.snapshot},
                                "host_receipts": {"armed": {"captured": True, "fingerprint": fingerprint},
                                                  "verified": {"verified": True, "fingerprint": fingerprint,
                                                               "remaining": []}},
                                "batch_report": "acceptance-fixture.json"}}
        self.executor.return_value = 0
        for before, expected in ((None, 0), (state, 7)):
            with self.subTest(previous=before is not None), patch.object(
                    scheduled.regression, "load", side_effect=[before, state]):
                code, report = self.json_call()
                self.assertEqual(code, expected)
                if expected == 0:
                    self.assertEqual(report["host_network"], "verified")
                    self.assertEqual(report["cases"], {case: "pass" for case in cases})
                    self.assertEqual(report["disk_after"]["leftover_clones"], 0)
                else:
                    self.assertFalse(report["cases"])

    def test_history_diffs_same_profile_only_and_keeps_a_bounded_set_of_logs(self):
        directory = self.host.REPO / "history"
        directory.mkdir()
        orphan = directory / "20261130T030000000000Z-nightly.log"
        orphan.touch()
        other = directory / "manual.log"
        other.touch()

        def save(day, profile, cases):
            name = f"202612{day:02d}T030000000000Z-{profile}"
            report = {"run": name, "profile": profile, "cases": cases, "groups": ["smoke"], "exit_code": 1,
                      "counts": {status: list(cases.values()).count(status) for status in ("pass", "fail", "blocked")},
                      "host_network": "verified", "disk_after": scheduled.disk_totals(self.snapshot)}
            (directory / f"{name}.log").touch()
            scheduled.save_report(directory, report, keep=2)
            return report

        first = save(1, "nightly", {"A": "fail", "B": "pass", "D": "fail"})
        save(2, "full", {"A": "pass", "B": "fail"})
        latest = save(3, "nightly", {"A": "pass", "B": "fail", "C": "blocked"})
        self.assertEqual(latest["comparison"]["previous"], first["run"])
        self.assertEqual(latest["comparison"]["new_failures"], ["B", "C"])
        self.assertEqual(latest["comparison"]["fixed"], ["A"])
        self.assertFalse(list(directory.glob(first["run"] + ".*")))
        self.assertFalse(orphan.exists())
        self.assertTrue(other.exists())
        self.assertEqual(len(list(directory.iterdir())), 7)

    def test_launchd_template_is_a_plist_without_machine_paths(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(scheduled.main(self.host, ["--print-launchd", "--hour", "4", "--minute", "15"]), 0)
        template = buffer.getvalue()
        parsed = plistlib.loads(template.encode())
        self.assertEqual(parsed["StartCalendarInterval"], {"Hour": 4, "Minute": 15})
        self.assertEqual(parsed["WorkingDirectory"], "__REPO_DIR__")
        self.assertEqual(parsed["EnvironmentVariables"], {"PATH": "__TOOL_PATH__"})
        self.assertEqual(parsed["ProgramArguments"][:6], ["__PYTHON3__", "-B", "__REPO_DIR__/scripts/vm-tests/host.py",
                                                          "schedule", "--profile", "nightly"])
        for token in (str(self.host.REPO), "/Users/", "https://", "@", "credential"):
            self.assertNotIn(token, template)
        for command in ("launchctl bootstrap", "launchctl bootout", "Remove after stopping"):
            self.assertIn(command, template)
        self.assertFalse(self.host.WORK.exists())


if __name__ == "__main__":
    unittest.main()
