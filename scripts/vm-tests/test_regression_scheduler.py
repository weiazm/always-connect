"""Regression scheduling assertions without starting guests."""

import json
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
            patch.object(batch, "require_batch_parent"),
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

    def test_vms_start_only_under_the_batch_entry_in_their_own_process_group(self):
        entry = "python3 -B scripts/vm-tests/host.py regress run --tier full"
        absolute = "/usr/bin/python3 /work/repo/scripts/vm-tests/host.py batch --groups smoke"
        for command, group, allowed in (
            (entry, 42, True),
            (absolute, 42, True),
            (entry, 41, False),
            ("python3 -B scripts/vm-tests/host.py _batch-worker --slots 2", 42, False),
            ("/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect ctl run -- python3 worker.py", 42, False),
            ("python3 other/host.py batch", 42, False),
        ):
            with (
                self.subTest(command=command, group=group),
                patch.object(batch.subprocess, "run", return_value=SimpleNamespace(stdout=command)),
                patch.object(batch.os, "getpgrp", return_value=group),
                patch.object(batch.os, "getpid", return_value=42),
            ):
                if allowed:
                    batch.require_batch_parent()
                else:
                    with self.assertRaises(RuntimeError):
                        batch.require_batch_parent()

    def test_host_network_changes_name_what_a_vm_network_would_alter(self):
        interfaces = ["lo0", "en0", "bridge0", "utun3", "bridge100", "vmenet0", "feth2"]
        self.assertEqual([name for name in interfaces if batch.vm_interface(name)],
                         ["bridge100", "vmenet0", "feth2"])
        before = {"forwarding": "0", "check_interface": "1", "vm_interfaces": [],
                  "sharing_processes": [], "gvproxy": []}
        self.assertEqual(batch.host_network_changes(before, dict(before)), [])
        after = dict(before, forwarding="1", vm_interfaces=["bridge100", "vmenet0"],
                     sharing_processes=["InternetSharing"], gvproxy=["123"])
        changes = batch.host_network_changes(before, after)
        self.assertEqual(len(changes), 4)
        self.assertTrue(any("forwarding" in item for item in changes))
        self.assertTrue(any("bridge100" in item for item in changes))
        self.assertTrue(any("gvproxy" in item for item in changes))
        # Routes and DNS are not compared: Wi-Fi, sleep and the VPN change them.
        self.assertNotIn("route", " ".join(changes))

    def test_clone_timing_summarises_only_this_batch(self):
        def clone(name, started_at, **timings):
            directory = self.work / "runs" / name
            directory.mkdir(parents=True)
            info = {"sha": "sha", "started_at": started_at, "phase_seconds": timings}
            if timings.pop("failed", False):
                info["failure"] = {"phase": "guest graphical login", "detail": "RuntimeError"}
                info["phase_seconds"] = timings
            (directory / "environment.json").write_text(json.dumps(info))

        setup = {"clone the source image": 2.0, "guest SSH and identity": 11.0,
                 "guest graphical login": 9.0, "signed app and background service": 14.0}
        clone("alwaysconnect-test-0000000001", "2026-12-12T09:00:00+00:00",
              **setup, **{"group fixtures": 12.0, "cases": 30.0, "stop and delete the clone": 1.5})
        clone("alwaysconnect-test-0000000002", "2026-12-12T09:05:00+00:00",
              **dict(setup, **{"guest graphical login": 19.0}),
              **{"group fixtures": 4.0, "cases": 20.0, "stop and delete the clone": 2.5})
        clone("alwaysconnect-test-0000000003", "2026-12-12T09:06:00+00:00",
              **{"guest graphical login": 35.0, "stop and delete the clone": 1.0, "failed": True})
        clone("alwaysconnect-cand-00000000-0000000004", "2026-12-12T08:59:00+00:00",
              **setup, **{"bake the candidate image": 25.0})
        # An earlier batch and a run without timings stay out of the summary.
        clone("alwaysconnect-test-0000000005", "2026-12-12T07:00:00+00:00", cases=99.0)
        (self.work / "runs" / "alwaysconnect-test-0000000006").mkdir()
        (self.work / "runs" / "alwaysconnect-test-0000000006" / "environment.json").write_text(
            json.dumps({"started_at": "2026-12-12T09:07:00+00:00"}))

        summary = batch.clone_timing(self.work, "2026-12-12T08:58:00+00:00", "2026-12-12T10:00:00+00:00")
        self.assertEqual((summary["clones"], summary["failed"]), (3, 1))
        self.assertEqual(summary["setup_seconds"], {"median": 41.0, "total": 82.0})
        self.assertEqual(summary["phases"]["guest graphical login"], {"median": 19.0, "total": 63.0})
        self.assertEqual(summary["phases"]["cases"], {"median": 25.0, "total": 50.0})
        self.assertNotIn("bake the candidate image", summary["phases"])
        candidate = summary["candidate_images"]
        self.assertEqual((candidate["clones"], candidate["setup_seconds"]["total"]), (1, 36.0))
        self.assertEqual(candidate["phases"]["bake the candidate image"]["total"], 25.0)
        empty = batch.clone_timing(self.work, "2026-12-12T11:00:00+00:00")
        self.assertEqual((empty["clones"], empty["setup_seconds"], empty["phases"]), (0, None, {}))


if __name__ == "__main__":
    unittest.main()
