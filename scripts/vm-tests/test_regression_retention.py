"""Exercise retention in disposable directories, without the VM runner."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import regression_retention as retention


SHA = "a" * 40
START = datetime(2026, 12, 5, tzinfo=timezone.utc)


class RetentionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.outside = Path(temp.name).resolve()
        self.work = self.outside / ".local-build" / "virtualization"
        self.work.mkdir(parents=True)

    def write(self, relative, data):
        path = self.work / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data) + "\n")
        return path

    def stage(self, index, *, linked_archive=None):
        name = f"{SHA}-{index:010x}"
        path = self.work / "input" / name
        path.mkdir(parents=True)
        (path / "source-sha").write_text(SHA + "\n")
        (path / "AlwaysConnect.sha256").write_text("b" * 64 + "  AlwaysConnect.zip\n")
        archive = path / "AlwaysConnect.zip"
        if linked_archive is None:
            archive.write_bytes(b"archive " * 4096)
        else:
            os.link(linked_archive, archive)
        os.utime(path, (index + 1, index + 1))
        return path

    def point(self, current):
        (self.work / "current-candidate").write_text(current.name + "\n")

    def run_dir(self, index, *, failure=False, prefix="alwaysconnect-test"):
        name = f"{prefix}-{index:010x}"
        relative = f"runs/{name}"
        self.write(f"{relative}/environment.json", {
            "sha": SHA, "started_at": START.isoformat(), **({"failure": {"phase": "boot"}} if failure else {}),
        })
        self.write(f"{relative}/output/CASE-01/result.json", {"status": "pass"})
        (self.work / relative / "console.log").write_text("guest log\n")
        return self.work / relative

    def report(self, index, *, run=None, status="pass", prefix="acceptance", extra=None,
               attempt_status=None, completed=True):
        stem = f"{prefix}-{index:010x}"
        row = {"status": status, "attempts": []}
        if run is not None:
            row["attempts"] = [{
                "clone": run.name, "status": attempt_status or status,
                "evidence": [str((run / "output/CASE-01/result.json").relative_to(self.work))],
            }]
        finished = START + timedelta(minutes=index)
        data = {
            "sha": SHA, "candidate": f"{SHA}-0000000001", "run_completed": completed,
            "diagnostic_case": "CASE-01" if prefix == "diagnostic" else None,
            "started_at": START.isoformat(), "ended_at": finished.isoformat(),
            "cases": {"CASE-01": row, "HOST-07": {"status": "not-run"}},
            **(extra or {}),
        }
        return self.write(f"{stem}.json", data)

    def current(self, **data):
        return self.write("regression.json", {"schema": 1, "phase": "finished", "cases": {}, **data})

    def fill_recent(self):
        for index in range(100, 130):
            self.report(index)

    def test_keeps_current_and_three_latest_complete_inputs(self):
        archives = [self.stage(index) for index in range(6)]
        self.point(archives[0])  # Current is older than the rolling window.
        future = self.work / "input" / "future-format"
        future.mkdir()
        incomplete = self.work / "input" / f"{SHA}-0000000009"
        incomplete.mkdir()
        store = self.write("store/vms/example/image.json", {})
        settings = self.write("notes.json", {})
        result = retention.prune(self.work)
        self.assertEqual(result.removed_count, 2)
        self.assertGreater(result.allocated_bytes, 0)
        self.assertEqual([path.exists() for path in archives], [True, False, False, True, True, True])
        for path in (future, incomplete, store, settings):
            self.assertTrue(path.exists(), path)
        self.assertEqual(retention.prune(self.work), (0, 0))

    def test_accounts_only_for_the_last_link_to_shared_archive(self):
        first = self.stage(0)
        second = self.stage(1, linked_archive=first / "AlwaysConnect.zip")
        for index in range(2, 6):
            current = self.stage(index)
        self.point(current)
        paths = [first, second, *first.iterdir(), *second.iterdir()]
        expected = sum(info.st_blocks for info in
                       {(info.st_dev, info.st_ino): info for info in (p.stat() for p in paths)}.values())
        self.assertEqual(retention.prune(self.work), (2, expected * 512))

    def test_keeps_thirty_summaries_ten_detailed_rounds_and_current_files(self):
        current = self.current()
        summary = self.write("summary.json", {"phase": "finished"})
        markdown = self.write("regression.md", "# current")
        reports = []
        for index in range(33):
            report = self.report(index, run=self.run_dir(index))
            reports.append(report)
            report.with_suffix(".md").write_text("# Archive\n")
            report.with_suffix(".log").write_text("unreferenced detail\n")
        # Protected indirectly by a saved host case.
        current.write_text(json.dumps({"schema": 1, "phase": "finished", "cases": {},
                                       "last_batch": {"host_cases": {"HOST-02": {
                                           "evidence": [reports[3].with_suffix(".log").name],
                                       }}}}))
        result = retention.prune(self.work)
        self.assertEqual(result.removed_count, 31)  # 3 * (JSON, MD, log, run) + 19 old logs
        for index, report in enumerate(reports):
            with self.subTest(index=index):
                self.assertEqual(report.exists(), index >= 3)
                self.assertEqual(report.with_suffix(".md").exists(), index >= 3)
                self.assertEqual(report.with_suffix(".log").exists(), index >= 23 or index == 3)
                self.assertEqual((self.work / "runs" / f"alwaysconnect-test-{index:010x}").exists(), index >= 3)
        for path in (current, summary, markdown):
            self.assertTrue(path.is_file())
        self.assertEqual(retention.prune(self.work), (0, 0))

    def test_protects_linked_current_newest_failed_and_diagnostic_evidence(self):
        runs = {index: self.run_dir(index) for index in range(1, 10)}
        reports = {index: self.report(index, run=run) for index, run in runs.items()}
        old_input = self.stage(0)
        for index in range(1, 7):
            active = self.stage(index)
        self.point(active)
        self.current(
            candidate=old_input.name,
            cases={"CASE-01": {"attempts": [{"clone": runs[1].name}]}},
            retired_cases={"CASE-02": {"evidence": [str(runs[2].relative_to(self.work))]}},
            last_batch={"batch_report": reports[3].name},
        )
        self.report(10, status="blocked", run=runs[4])
        diagnostic = self.report(11, prefix="diagnostic", run=runs[5])
        diagnostic.with_suffix(".log").write_text("standalone diagnostic\n")
        self.report(12, run=runs[6], extra={"candidate": None})
        self.fill_recent()
        self.report(129, run=runs[7])
        self.write("acceptance-00000000ff.worker.json", {"cases": {
            "CASE-01": {"attempts": [{"clone": runs[8].name, "status": "pass"}]},
        }})
        orphan = self.run_dir(42)
        retention.prune(self.work)
        for path in [*list(runs.values())[:8], reports[3], diagnostic, diagnostic.with_suffix(".log"),
                     old_input, orphan]:
            self.assertTrue(path.exists(), path)
        self.assertFalse(runs[9].exists())
        self.assertFalse(reports[9].exists())

    def test_never_prunes_incomplete_failure_or_conflicting_worker_evidence(self):
        self.fill_recent()
        histories = [
            self.report(1, status="flaky", run=self.run_dir(1)),
            self.report(2, status="fail", run=self.run_dir(2)),
            self.report(3, status="inject-failed", run=self.run_dir(3)),
            self.report(4, completed=False, run=self.run_dir(4)),
            self.report(5, extra={"exit_code": 6}, run=self.run_dir(5)),
            self.report(6, extra={"error": "host failure"}, run=self.run_dir(6)),
            self.report(7, run=self.run_dir(7), attempt_status="fail"),
            self.report(8, run=self.run_dir(8)),
        ]
        self.write(histories[-1].with_suffix(".worker.json").name, {
            "cases": {"CASE-01": {"status": "blocked"}},
        })
        histories.append(self.report(9, extra={"cases": {
            "CASE-01": {"status": "pass"},
            "HOST-02": {"status": "pass", "observed": {"exit": 7}},
        }}))
        self.assertEqual(retention.prune(self.work), (0, 0))
        self.assertTrue(all(report.exists() for report in histories))

    def test_unknown_metadata_and_untrusted_reference_leave_history_untouched(self):
        old = self.report(1, run=self.run_dir(1))
        self.fill_recent()
        unknown = self.current(schema=100)
        self.assertEqual(retention.prune(self.work), (0, 0))
        unknown.unlink()
        self.current(cases={"CASE-01": {"evidence": ["../runs/elsewhere"]}})
        self.assertEqual(retention.prune(self.work), (0, 0))
        self.current()
        malformed = self.work / "diagnostic-00000000ff.json"
        malformed.write_text("{partial")
        self.assertEqual(retention.prune(self.work), (0, 0))
        self.assertTrue(old.exists())

    def test_symlinks_in_work_roots_or_artifact_trees_are_never_followed(self):
        outside_file = self.outside / "user-file"
        outside_file.write_text("untouched")
        link_work = self.outside / "link"
        link_work.symlink_to(self.work)
        self.assertEqual(retention.prune(link_work), (0, 0))
        link_parent = self.outside / "build-link"
        link_parent.symlink_to(self.work.parent)
        self.assertEqual(retention.prune(link_parent / "virtualization"), (0, 0))
        archives = [self.stage(index) for index in range(6)]
        self.point(archives[-1])
        (archives[0] / "fixture-cert.pem").symlink_to(outside_file)
        (archives[1] / "unrecognized.txt").write_text("keep")
        self.current()
        run = self.run_dir(1)
        (run / "output/outside").symlink_to(self.outside)
        self.report(1, run=run)
        self.fill_recent()
        retention.prune(self.work)
        self.assertTrue((run / "output/CASE-01/result.json").exists())
        self.assertTrue((archives[0] / "fixture-cert.pem").is_symlink())
        self.assertTrue((archives[1] / "unrecognized.txt").exists())
        self.assertEqual(outside_file.read_text(), "untouched")

    def test_unsafe_stage_pointer_and_symlinked_input_namespace_are_kept(self):
        original = [self.stage(index) for index in range(6)]
        target = self.outside / "pointer"
        target.write_text(original[-1].name)
        root = self.work / "input"
        (self.work / "current-candidate").symlink_to(target)
        self.assertEqual(retention.prune(self.work), (0, 0))
        (self.work / "current-candidate").unlink()
        self.point(original[-1])
        moved = self.outside / "moved-input"
        root.rename(moved)
        root.symlink_to(moved)
        self.assertEqual(retention.prune(self.work), (0, 0))
        self.assertEqual(len(list(moved.iterdir())), 6)

    def test_failed_summary_unlink_keeps_its_evidence_and_can_be_retried(self):
        run = self.run_dir(1)
        report = self.report(1, run=run)
        log = report.with_suffix(".log")
        log.write_text("old detail")
        self.fill_recent()
        unlink = os.unlink

        def fail_summary(name, **kwargs):
            if name == report.name:
                raise PermissionError("test fixture")
            return unlink(name, **kwargs)

        with patch.object(retention.os, "unlink", side_effect=fail_summary):
            self.assertEqual(retention.prune(self.work), (0, 0))
        self.assertTrue(report.exists())
        self.assertTrue(run.exists())
        self.assertTrue(log.exists())
        self.assertEqual(retention.prune(self.work).removed_count, 3)

    def test_report_reference_keeps_older_batch_until_referrer_is_gone(self):
        run = self.run_dir(1)
        older = self.report(1, run=run)
        newer = self.report(2, extra={"batch_report": older.name})
        self.fill_recent()
        self.assertEqual(retention.prune(self.work).removed_count, 1)
        self.assertFalse(newer.exists())
        self.assertTrue(older.exists())
        self.assertTrue(run.exists())
        self.assertEqual(retention.prune(self.work).removed_count, 2)

    def test_prunes_old_prewarm_evidence_without_touching_the_matching_vm_store_entry(self):
        run = self.run_dir(1, prefix=f"alwaysconnect-cand-{SHA[:8]}")
        disk = self.write(f"store/vms/{run.name}/disk.img", {"mock": True})
        report = self.report(1, extra={"guest_boots": {run.name: 6.3}})
        self.write(report.with_suffix(".worker.boots.json").name, {run.name: 6.3})
        self.fill_recent()
        self.assertEqual(retention.prune(self.work).removed_count, 3)
        self.assertFalse(run.exists())
        self.assertEqual(json.loads(disk.read_text()), {"mock": True})

    def test_failed_environment_is_not_deleted_based_on_a_passed_case(self):
        run = self.run_dir(1, failure=True)
        self.report(1, run=run)
        self.fill_recent()
        retention.prune(self.work)
        self.assertTrue(run.exists())

    def test_replaced_directory_does_not_invalidate_the_safety_check(self):
        run = self.run_dir(1)
        self.report(1, run=run)
        self.fill_recent()
        outside = self.outside / "unrelated"
        outside.mkdir()
        sentinel = outside / "environment.json"
        sentinel.write_text("keep this file")
        moved = self.outside / "original"
        remove = retention._remove

        def replace_run(parent, name, entry, removed):
            if name == run.name:
                run.rename(moved)
                run.symlink_to(outside)
            return remove(parent, name, entry, removed)

        with patch.object(retention, "_remove", side_effect=replace_run):
            retention.prune(self.work)
        self.assertTrue(run.is_symlink())
        self.assertTrue((moved / "output/CASE-01/result.json").exists())
        self.assertEqual(sentinel.read_text(), "keep this file")


if __name__ == "__main__":
    unittest.main()
