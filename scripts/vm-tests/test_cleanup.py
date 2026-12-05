"""Check the host cleanup plan without starting Tart or touching the host store."""

import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import batch


class Store:
    BASE = "alwaysconnect-base"

    def __init__(self, work, guests, fail_delete=()):
        self.WORK = Path(work)
        self.guests = {name: {"Name": name, "Running": running, "Source": source}
                       for name, running, source in guests}
        self.fail_delete = set(fail_delete)
        self.commands = []
        for name in self.guests:
            disk = self.WORK / "store" / "vms" / name / "disk.img"
            disk.parent.mkdir(parents=True)
            disk.write_bytes(b"test disk")

    def tart(self, action, *args, **options):
        self.commands.append((action, *args))
        if action == "list":
            return SimpleNamespace(stdout=json.dumps(list(self.guests.values())))
        if action != "delete":
            raise AssertionError(f"Unexpected store action: {action}")
        name, = args
        if name in self.fail_delete:
            raise subprocess.CalledProcessError(1, ["tart", "delete", name])
        del self.guests[name]


class CleanupTests(unittest.TestCase):
    def test_only_stopped_local_test_clones_are_removed(self):
        stopped = "alwaysconnect-test-123456abcd"
        active = "alwaysconnect-test-234567abcd"
        cached = "alwaysconnect-test-345678abcd"
        similarly_named = "alwaysconnect-test-manual"
        with TemporaryDirectory() as work:
            host = Store(work, [
                (Store.BASE, False, "local"),
                (stopped, False, "local"),
                (active, True, "local"),
                (cached, False, "OCI"),
                (similarly_named, False, "local"),
            ])
            result = batch.reclaim_stopped_clones(host)
            self.assertEqual(result["removed"], [stopped])
            self.assertEqual(result["delete_failed"], [])
            self.assertEqual(result["test_clones"], [active])
            self.assertEqual(result["running_test_clones"], [active])
            self.assertGreater(result["available_bytes"], 0)
            self.assertEqual([command for command in host.commands if command[0] == "delete"],
                             [("delete", stopped)])

    def test_delete_failure_remains_in_report_and_can_be_retried(self):
        stopped = "alwaysconnect-test-123456abcd"
        with TemporaryDirectory() as work:
            host = Store(work, [(stopped, False, "local")], fail_delete=[stopped])
            first = batch.reclaim_stopped_clones(host)
            self.assertEqual(first["delete_failed"], [stopped])
            self.assertEqual(first["test_clones"], [stopped])
            host.fail_delete.clear()
            second = batch.reclaim_stopped_clones(host)
            self.assertEqual(second["removed"], [stopped])
            self.assertEqual(second["test_disks_allocated_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
