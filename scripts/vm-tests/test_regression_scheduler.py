"""Regression scheduling assertions without starting guests."""

from pathlib import Path
import tempfile
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import batch


class RegressionSchedulerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.host = SimpleNamespace(REPO=self.work, WORK=self.work, source_sha=lambda: "sha")
        (self.work / "current-candidate").write_text("sha-archive\n")
        self.data = {
            "groups": {
                "smoke": {"method": "vm", "order": 1},
                "proxy": {"method": "vm", "order": 2},
                "dns": {"method": "vm", "order": 2},
                "service-security": {"method": "vm", "order": 2},
            },
            "case": [
                {"id": case_id, "group": group, "harness": "batch", "priority": "P1"}
                for case_id, group in (("SMOKE", "smoke"), ("PROXY", "proxy"), ("DNS", "dns"),
                                       ("UNINSTALL", "service-security"))
            ],
        }

    def run_worker(self, case_ids, runner, *, keep_going=False):
        checkpoints = []
        with (
            patch.object(batch, "require_guard_parent"),
            patch.object(batch, "tart_processes", return_value=[]),
            patch.object(batch, "catalogue", return_value=self.data),
            patch.object(batch.regression, "load",
                         return_value={"case_ids": case_ids, "sha": "sha", "candidate": "sha-archive",
                                       "options": {"continue_on_smoke_fail": keep_going}}),
            patch.object(batch.regression, "checkpoint",
                         side_effect=lambda _work, _state, report: checkpoints.append(set(report["cases"]))),
        ):
            code = batch.worker(self.host, None, 2, self.work / "worker.json", runner, unattended=True)
        return code, checkpoints

    def test_smoke_failure_leaves_two_slots_available_and_uninstall_waits(self):
        group_ends = set()
        two_slots = Barrier(2, timeout=8)

        def runner(group, rows, *, record_boot):
            record_boot(group, None)
            if group != "smoke":
                record_boot(group, 11.0)
            if group in ("proxy", "dns"):
                self.assertIn("smoke", group_ends)
                two_slots.wait()
            if group == "service-security":
                self.assertTrue({"proxy", "dns"} <= group_ends)
            group_ends.add(group)
            return {"guest_macos": None, "cases": {
                row["id"]: {"priority": "P0", "status": "fail" if group == "smoke" else "pass"}
                for row in rows
            }}

        selected = ["SMOKE", "PROXY", "DNS", "UNINSTALL"]
        code, checkpoints = self.run_worker(selected, runner, keep_going=True)
        self.assertEqual(code, 1)
        self.assertEqual(checkpoints[0], {"SMOKE"})
        self.assertEqual(checkpoints[-1], set(selected))
        self.assertIn('"smoke": null', (self.work / "worker.boots.json").read_text())
        self.assertIn('"proxy": 11.0', (self.work / "worker.boots.json").read_text())

    def test_resume_queues_only_unfinished_case_ids(self):
        def runner(group, rows, *, record_boot):
            self.assertEqual(group, "dns")
            self.assertEqual([row["id"] for row in rows], ["DNS"])
            return {"guest_macos": None, "cases": {"DNS": {"priority": "P1", "status": "pass"}}}

        self.assertEqual(self.run_worker(["DNS"], runner), (0, [{"DNS"}]))

    def test_default_stops_after_a_failed_p0_smoke(self):
        def runner(group, rows, *, record_boot):
            self.assertEqual(group, "smoke")
            return {"guest_macos": None, "cases": {"SMOKE": {"priority": "P0", "status": "fail"}}}

        self.assertEqual(self.run_worker(["SMOKE", "DNS"], runner), (1, [{"SMOKE"}]))

    def test_peer_dns_uses_both_slots_once_before_other_guest_work(self):
        self.data["groups"]["protection"] = {"method": "vm", "order": 2}
        self.data["case"] += [
            {"id": "DROP-01", "group": "protection", "harness": "batch",
             "priority": "P0", "requires": ["peer_dns"]},
            {"id": "DROP-02", "group": "protection", "harness": "batch",
             "priority": "P0", "requires": []},
        ]
        peer_finished = False
        executions = []

        def runner(group, rows, *, record_boot, peer_dns=False, checkpoint=None):
            nonlocal peer_finished
            ids = [row["id"] for row in rows]
            executions.extend(ids)
            if peer_dns:
                self.assertEqual(ids, ["DROP-01"])
                self.assertEqual(executions, ["SMOKE", "DROP-01"])
                for slot in (1, 2):
                    with self.assertRaises(batch.StoreBusy):
                        with batch.lock(self.work / f"automation.slot-{slot}.lock"):
                            pass
                peer_finished = True
            elif group != "smoke":
                self.assertTrue(peer_finished)
                self.assertNotIn("DROP-01", ids)
            return {"cases": {row["id"]: {"priority": row["priority"], "status": "pass"} for row in rows}}

        selected = ["SMOKE", "DROP-01", "DROP-02", "PROXY"]
        self.assertEqual(self.run_worker(selected, runner)[0], 0)
        self.assertCountEqual(executions, selected)

    def test_guard_accepts_only_signed_runner_with_supported_timeout_and_process_group(self):
        prefix = f"{batch.APP_EXECUTABLE} ctl run {batch.RUN_OPTION} --timeout "
        worker = " -- python3 -B scripts/vm-tests/host.py _guarded-batch"
        for timeout in ("900", "1234", batch.BATCH_TIMEOUT, "899", "21601", "900 --max-offline 900"):
            with (
                self.subTest(timeout=timeout),
                patch.object(batch.subprocess, "run", return_value=SimpleNamespace(stdout=prefix + timeout + worker)),
                patch.object(batch.os, "getpgrp", return_value=42),
                patch.object(batch.os, "getpid", return_value=42),
            ):
                if timeout in ("900", "1234", batch.BATCH_TIMEOUT):
                    batch.require_guard_parent()
                else:
                    with self.assertRaises(RuntimeError):
                        batch.require_guard_parent()

        for command, group in ((prefix + "900" + worker, 41), ("/tmp/AlwaysConnect ctl run" + worker, 42)):
            with (
                patch.object(batch.subprocess, "run", return_value=SimpleNamespace(stdout=command)),
                patch.object(batch.os, "getpgrp", return_value=group),
                patch.object(batch.os, "getpid", return_value=42),
                self.assertRaises(RuntimeError),
            ):
                batch.require_guard_parent()


if __name__ == "__main__":
    unittest.main()
