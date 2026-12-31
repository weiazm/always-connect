"""Exercise the regression state without a VM, subprocess, or network."""

import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import regression


SHA = "a" * 40
CANDIDATE = f"{SHA}-1111111111"
NEW_SHA = "b" * 40
NEW_CANDIDATE = f"{NEW_SHA}-2222222222"


def entry(case_id, method="vm", harness="batch", **extra):
    return {"id": case_id, "group": "smoke", "method": method, "priority": "P0", "harness": harness, **extra}


DATA = {"case": [
    entry("SMK-01"), entry("SMK-02", "vm-approx", notes="Guest reproduces only the network transition"),
    entry("SMK-03", harness="todo", notes="Needs a fixture"), entry("DIAG-11", harness="clone-ui"),
    entry("HOST-01", "host"), entry("MOCK-01", "mock"), entry("REAL-01", "real"),
]}


class RegressionTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name) / "regression"

    def begin(self, mode="all", *, sha=SHA, candidate=CANDIDATE, data=DATA, slots=2):
        return regression.begin(self.work, sha, candidate, data, slots, mode)

    def test_all_queues_batch_guest_cases_and_reports_missing_entries(self):
        self.assertIsNone(regression.load(self.work))
        state = self.begin()
        self.assertEqual(state["case_ids"], ["SMK-01", "SMK-02"])
        self.assertEqual(list(state["cases"]), ["SMK-01", "SMK-02", "SMK-03", "DIAG-11"])
        self.assertEqual(state["cases"]["SMK-02"]["method"], "vm-approx")
        self.assertEqual(state["cases"]["SMK-03"]["catalogue_notes"], "Needs a fixture")
        self.assertIn("harness=clone-ui", state["cases"]["DIAG-11"]["missing_entrance_reason"])
        self.assertEqual(state["summary"]["missing_entrance_ids"], ["SMK-03", "DIAG-11"])
        self.assertEqual(regression.load(self.work), state)
        self.assertIn("缺逐条入口", (self.work / "regression.md").read_text())

    def test_checkpoint_resumes_only_unfinished_and_ignores_final_placeholders(self):
        state = self.begin()
        result = {"status": "pass", "attempts": [{"status": "pass", "evidence": ["SMK-01/result.json"]}]}
        worker = {"cases": {"SMK-01": result}, "vm_counts": [{"at": "now", "count": 2}],
                  "guest_boots": {"ready": 12.0, "interrupted": None}, "queued": ["later"]}
        self.assertIs(regression.checkpoint(self.work, state, worker), state)
        self.assertEqual(state["summary"]["slots"], {"capacity": 2, "last_vm_count": 2,
                                                     "peak_vm_count": 2, "queued_groups": ["later"]})
        restarted = self.begin("resume", slots=1)
        self.assertEqual(restarted["case_ids"], ["SMK-02"])
        self.assertEqual(restarted["selected_case_ids"], ["SMK-01", "SMK-02"])
        self.assertEqual(restarted["completed_case_ids"], ["SMK-01"])
        batch = {"cases": {"SMK-01": {"status": "not-run", "attempts": []},
                           "SMK-02": {"status": "flaky", "attempts": [{"status": "fail"}, {"status": "pass"}]},
                           "SMK-03": {"status": "not-run"},
                           "HOST-03": {"group": "host-batch", "status": "pass"}},
                 "host_network": {"unchanged": True, "changes": []},
                 "disk_cleanup": {"final": {"test_clones": [], "available_bytes": 100}},
                 "guest_boots": {"after-resume": 20.0}}
        self.assertIs(regression.finish(self.work, restarted, batch, 1), restarted)
        self.assertEqual(restarted["phase"], "finished")
        self.assertEqual(restarted["exit_code"], 1)
        self.assertEqual(restarted["cases"]["SMK-01"]["attempts"], result["attempts"])
        self.assertEqual(restarted["summary"]["same_candidate_counts"]["pass"], 1)
        self.assertEqual(restarted["summary"]["same_candidate_counts"]["flaky"], 1)
        self.assertEqual(restarted["summary"]["boots"], {
            "started": 3, "ssh_ready": 2, "average_ssh_ready_seconds": 16.0,
        })
        self.assertEqual(restarted["last_batch"]["host_network"], batch["host_network"])
        self.assertEqual(restarted["last_batch"]["disk_cleanup"], batch["disk_cleanup"])
        self.assertEqual(restarted["last_batch"]["host_cases"], {"HOST-03": batch["cases"]["HOST-03"]})
        markdown = (self.work / "regression.md").read_text()
        self.assertIn("最近收尾", markdown)
        self.assertIn("已出结果 **2/2**", markdown)
        self.assertIn("Tart 共启动 3 次", markdown)
        self.assertIn("SSH 就绪平均 16.00 秒", markdown)

    def test_rerun_failed_uses_previous_results_without_crediting_old_passes(self):
        failures = {"F-01": "fail", "F-02": "flaky", "F-03": "inject-failed", "F-04": "blocked"}
        catalogue = {"case": [entry("SMK-01"), entry("SMK-02"), *(entry(case_id) for case_id in failures)]}
        state = self.begin(data=catalogue)
        regression.finish(self.work, state, {"cases": {
            "SMK-01": {"status": "pass"}, **{case_id: {"status": status} for case_id, status in failures.items()},
        }}, 1)
        rerun = self.begin("rerun-failed", sha=NEW_SHA, candidate=NEW_CANDIDATE, data=catalogue)
        self.assertEqual(rerun["case_ids"], list(failures))
        self.assertEqual(rerun["summary"]["same_candidate_counts"]["pass"], 0)
        self.assertEqual(rerun["cases"]["SMK-01"]["sha"], SHA)
        self.assertEqual(rerun["last_batch"]["sha"], SHA)
        regression.checkpoint(self.work, rerun, {"cases": {"F-01": {"status": "pass"}}})
        self.assertEqual(rerun["cases"]["F-01"]["sha"], NEW_SHA)
        self.assertEqual(rerun["cases"]["F-01"]["candidate"], NEW_CANDIDATE)
        self.assertEqual(rerun["summary"]["same_candidate_counts"]["pass"], 1)
        self.assertEqual(self.begin("resume", sha=NEW_SHA, candidate=NEW_CANDIDATE, data=catalogue)["case_ids"],
                         ["F-02", "F-03", "F-04"])

    def test_resume_requires_both_candidate_and_sha_and_mismatched_reports_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Resume requires"):
            self.begin("resume")
        state = self.begin()
        for wrong in ({"sha": NEW_SHA}, {"candidate": f"{SHA}-changed"}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "Resume requires"):
                self.begin("resume", **wrong)
            with self.assertRaisesRegex(ValueError, "does not match"):
                regression.checkpoint(self.work, state, {**wrong, "cases": {"SMK-01": {"status": "pass"}}})
        self.assertEqual(regression.load(self.work), state)

    def test_no_op_records_the_request_and_preserves_resume_point_and_host_evidence(self):
        state = self.begin()
        regression.finish(self.work, state, {"cases": {"SMK-01": {"status": "pass"}},
                                             "disk_cleanup": {"final": {"test_clones": []}}}, 130)
        self.assertEqual(state["phase"], "incomplete")
        noop = self.begin("rerun-failed", sha=NEW_SHA, candidate=NEW_CANDIDATE)
        self.assertEqual(noop["case_ids"], [])
        self.assertEqual(noop["last_request"]["candidate"], NEW_CANDIDATE)
        self.assertTrue(noop["last_request"]["no_op_reason"])
        self.assertEqual(noop["summary"]["same_candidate_counts"]["pass"], 0)
        self.assertEqual(noop["last_batch"], state["last_batch"])
        self.assertEqual(regression.finish(self.work, noop, {}, 0), noop)
        self.assertEqual(self.begin("resume")["case_ids"], ["SMK-02"])

    def test_parent_finish_recovers_worker_checkpoint_without_worker_rows(self):
        parent_state = self.begin()
        worker_state = regression.load(self.work)
        regression.checkpoint(self.work, worker_state, {"cases": {"SMK-01": {"status": "pass"}},
                                                         "vm_counts": [{"at": "now", "count": 1}]})
        self.assertEqual(parent_state["cases"]["SMK-01"]["status"], "not-run")
        regression.finish(self.work, parent_state, {"cases": {"SMK-01": {"status": "not-run"}},
                                                      "host_network": {"unchanged": True, "changes": []}}, 130)
        self.assertEqual(parent_state["cases"]["SMK-01"]["status"], "pass")
        self.assertEqual(parent_state["summary"]["slots"]["peak_vm_count"], 1)
        self.assertEqual(parent_state["summary"]["pending_case_ids"], ["SMK-02"])
        self.assertEqual(parent_state["last_batch"]["exit_code"], 130)
        regression.finish(self.work, parent_state, {}, 0)
        self.assertEqual(parent_state["last_batch"]["exit_code"], 130)
        self.begin("resume")
        with self.assertRaisesRegex(ValueError, "different invocation"):
            regression.checkpoint(self.work, worker_state, {"cases": {"SMK-02": {"status": "pass"}}})

    def test_empty_catalogue_keeps_old_observations_for_reintroduced_cases(self):
        state = self.begin()
        regression.checkpoint(self.work, state, {"cases": {"SMK-01": {"status": "pass"}}})
        empty = self.begin(sha=NEW_SHA, candidate=NEW_CANDIDATE, data={"case": []})
        self.assertEqual(empty["case_ids"], [])
        self.assertEqual(empty["cases"], {})
        self.assertEqual(empty["retired_cases"]["SMK-01"]["sha"], SHA)
        resumed = self.begin("resume")
        self.assertEqual(resumed["case_ids"], ["SMK-02"])
        self.assertEqual(resumed["cases"]["SMK-01"]["status"], "pass")

    def test_empty_all_and_completed_resume_do_not_queue_anything(self):
        empty = self.begin(data={"case": [entry("SMK-03", harness="todo")]})
        self.assertEqual(empty["case_ids"], [])
        self.assertEqual(empty["summary"]["missing_entrance_ids"], ["SMK-03"])
        state = self.begin()
        regression.finish(self.work, state, {"cases": {case_id: {"status": "pass"}
                                                       for case_id in state["case_ids"]}}, 0)
        complete = self.begin("resume")
        self.assertEqual(complete["case_ids"], [])
        self.assertEqual(complete["completed_case_ids"], ["SMK-01", "SMK-02"])

    def test_placeholder_in_current_queue_preserves_checkpoint_and_pending_reason(self):
        state = self.begin()
        regression.checkpoint(self.work, state, {"cases": {"SMK-01": {"status": "blocked", "notes": "Preflight failed"},
                                                         "SMK-02": {"status": "not-run", "notes": "No exact automation entry"}}})
        regression.finish(self.work, state, {"cases": {"SMK-01": {"status": "not-run"},
                                                     "SMK-02": {"status": "not-run"}}}, 130)
        self.assertEqual(state["cases"]["SMK-01"]["status"], "blocked")
        self.assertEqual(state["cases"]["SMK-01"]["notes"], "Preflight failed")
        self.assertEqual(state["cases"]["SMK-02"]["pending_reason"], "No exact automation entry")
        self.assertEqual(state["summary"]["pending_case_ids"], ["SMK-02"])

    def test_private_atomic_json_survives_interruption_updating_markdown(self):
        state = self.begin()
        for path in self.work.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        original_replace = regression.os.replace

        def interrupt_markdown(source, target):
            if target.name == "regression.md":
                raise InterruptedError("stopped after JSON rename")
            original_replace(source, target)

        with patch.object(regression.os, "replace", side_effect=interrupt_markdown):
            with self.assertRaises(InterruptedError):
                regression.checkpoint(self.work, state, {"cases": {"SMK-01": {"status": "pass"}}})
        self.assertEqual(regression.load(self.work)["cases"]["SMK-01"]["status"], "pass")
        recovered = self.begin("resume")
        self.assertEqual(recovered["case_ids"], ["SMK-02"])
        self.assertIn("已出结果 **1/2**", (self.work / "regression.md").read_text())
        self.assertEqual({path.name for path in self.work.iterdir()}, {"regression.json", "regression.md", "summary.json"})

    def test_a_case_rerun_because_the_machine_was_slow_is_listed_apart(self):
        state = self.begin()
        spike = {"peak_load1": 25.5, "peak_vm_pressure_level": 2, "swap_used_mb": 14124.0, "swapin_mb_s": 80.0,
                 "guest_slow": {"slow": True, "baseline_ms": 6.0, "median_ms": 420.0}}
        regression.checkpoint(self.work, state, {"cases": {
            "SMK-01": {"status": "pass", "attempts": [
                {"status": "fail", "host_busy": True, "host_load_spike": spike, "notes": "Disconnect took 13.424s"},
                {"status": "pass"}]},
            "SMK-02": {"status": "pass", "attempts": [{"status": "pass"}]}}})
        text = (self.work / "regression.md").read_text()
        self.assertIn("其中 1 条是环境慢、重跑后才通过的，不算一次通过", text)
        self.assertIn("## 环境慢而重跑（1）", text)
        line = next(row for row in text.splitlines() if row.startswith("- `SMK-01`"))
        for part in ("重跑结果 pass", "慢了 70.0 倍", "负载 25.5", "内存压力 2 级", "13.8 GiB", "80.0 MB/s", "13.424s"):
            self.assertIn(part, line)
        listed = json.loads((self.work / "summary.json").read_text())["slow_reruns"]
        self.assertEqual([(item["id"], item["times_slower"]) for item in listed], [("SMK-01", 70.0)])

    def test_unknown_schema_is_not_replaced(self):
        self.work.mkdir()
        path = self.work / "regression.json"
        old = {"schema": 99, "cases": {}}
        path.write_text(json.dumps(old))
        with self.assertRaisesRegex(ValueError, "schema"):
            self.begin()
        self.assertEqual(json.loads(path.read_text()), old)


if __name__ == "__main__":
    unittest.main()
