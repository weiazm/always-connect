"""Attended batch clone sources and clone sharing, without starting guests."""

import json
from pathlib import Path
import tempfile
from threading import Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import batch
import host


def case(case_id, group, isolation="shared", *, seconds=90, requires=()):
    return {"id": case_id, "group": group, "harness": "batch", "priority": "P0", "isolation": isolation,
            "timeout_sec": seconds, "requires": list(requires)}


class AttendedCandidateImageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.host = SimpleNamespace(REPO=self.work, WORK=self.work, source_sha=lambda: "sha")
        self.data = {
            "schema": 2,
            "groups": {
                "smoke": {"method": "vm", "order": 1},
                "protection": {"method": "vm", "order": 2},
                "update-geo": {"method": "vm", "order": 2},
                "service-security": {"method": "vm", "order": 3},
            },
            "case": [
                case("SMOKE", "smoke"), case("SVC-01", "smoke", "fresh-base"),
                case("DROP-01", "protection", "fresh-clone", seconds=600),
                case("DROP-02", "protection", "fresh-clone", seconds=600),
                case("UPD-03", "update-geo", "fresh-base"),
                case("UNI-01", "service-security", "fresh-base"),
            ],
        }
        self.events = []
        self.lock = Lock()

    def note(self, event):
        with self.lock:
            self.events.append(event)

    def run_worker(self, slots=2, groups=None, prepare=None):
        def runner(group, rows, *, cancelled=None, candidate=None):
            self.note(("group", group, candidate))
            return {"guest_macos": None, "cases": {row["id"]: {"priority": "P0", "status": "pass"} for row in rows}}

        def baked(_host, *, beside_smoke):
            self.note(("bake", beside_smoke))
            return "alwaysconnect-cand-00000000-0000000001"

        with (
            patch.object(batch, "require_batch_parent"),
            patch.object(batch, "tart_processes", return_value=[]),
            patch.object(batch, "catalogue", return_value=self.data),
            patch("candidate_pool.prepare_candidate", side_effect=prepare or baked) as prepare_mock,
        ):
            code = batch.worker(self.host, groups, slots, self.work / "worker.json", runner)
        report = json.loads((self.work / "worker.json").read_text())
        return code, report, prepare_mock

    def candidates(self):
        return {event[1]: event[2] for event in self.events if event[0] == "group"}

    def test_image_bakes_beside_smoke_and_only_later_groups_use_it(self):
        code, report, prepare = self.run_worker()
        self.assertEqual(code, 0)
        prepare.assert_called_once()
        self.assertIn(("bake", True), self.events)
        # Slot 2 bakes before it starts the longest group on the image.
        self.assertLess(self.events.index(("bake", True)),
                        self.events.index(("group", "protection", "alwaysconnect-cand-00000000-0000000001")))
        # Smoke proves the install, and groups of only fresh-base cases keep it.
        self.assertEqual(self.candidates(), {"smoke": None, "protection": "alwaysconnect-cand-00000000-0000000001",
                                             "update-geo": None, "service-security": None})
        self.assertEqual(report["candidate_image"], {"status": "ready", "name": "alwaysconnect-cand-00000000-0000000001",
                                                     "groups": ["protection"]})

    def test_failed_bake_falls_back_to_installing_on_every_clone(self):
        def broken(_host, *, beside_smoke):
            self.note(("bake", beside_smoke))
            error = RuntimeError("detail that stays out of the report")
            error.add_note("Candidate cleanup is still pending for alwaysconnect-cand-00000000-0000000001")
            raise error

        code, report, _ = self.run_worker(prepare=broken)
        self.assertEqual(code, 0)
        self.assertTrue(all(candidate is None for candidate in self.candidates().values()))
        self.assertEqual(set(self.candidates()), {"smoke", "protection", "update-geo", "service-security"})
        image = report["candidate_image"]
        self.assertEqual((image["status"], image["error"], image["groups"]), ("failed", "RuntimeError", ["protection"]))
        self.assertIn("base image", image["fallback"])
        self.assertEqual(image["notes"], ["Candidate cleanup is still pending for alwaysconnect-cand-00000000-0000000001"])
        self.assertNotIn("stays out", json.dumps(report))

    def test_one_slot_bakes_before_smoke(self):
        code, _, _ = self.run_worker(slots=1)
        self.assertEqual(code, 0)
        self.assertEqual(self.events[0], ("bake", False))
        self.assertEqual(self.events[1], ("group", "smoke", None))

    def test_no_image_without_a_group_that_can_use_it(self):
        code, report, prepare = self.run_worker(groups=["update-geo", "service-security"])
        self.assertEqual(code, 0)
        prepare.assert_not_called()
        self.assertNotIn("candidate_image", report)
        self.assertTrue(all(candidate is None for candidate in self.candidates().values()))


class CloneSourceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.clones = []

    def run_group(self, group, rows, *, candidate=None, statuses=None):
        statuses = statuses or {}

        def clone(test, *, candidate=None, fresh_base=False, record_boot=None, install_app=True):
            name = f"guest-{len(self.clones) + 1}"
            ran = []
            self.clones.append({"candidate": candidate, "fresh_base": fresh_base, "cases": ran})
            output = Path(tempfile.mkdtemp(dir=self.work))
            guest = SimpleNamespace(name=name, mark_phase=lambda _phase: None,
                                    call=lambda *args, **kwargs: SimpleNamespace(stdout="26.6"))
            test(guest, output)

        def run_case(guest, _output, case_id, _dns):
            self.clones[-1]["cases"].append(case_id)
            return {"status": next(statuses[case_id]) if case_id in statuses else "pass"}

        with (
            patch.object(host, "clone_test", side_effect=clone),
            patch.object(host, "run_case", side_effect=run_case),
            patch.object(host, "probe_guest_https"),
        ):
            return host.run_group(group, rows, candidate=candidate)

    def test_fresh_base_cases_get_their_own_base_clone_only_when_the_image_is_used(self):
        rows = [case("LC-A", "lifecycle"), case("SEC-05", "lifecycle", "fresh-base"), case("LC-B", "lifecycle")]
        self.run_group("lifecycle", rows, candidate="image")
        self.assertEqual(self.clones, [
            {"candidate": "image", "fresh_base": False, "cases": ["LC-A"]},
            {"candidate": "image", "fresh_base": True, "cases": ["SEC-05"]},
            {"candidate": "image", "fresh_base": False, "cases": ["LC-B"]},
        ])
        self.clones.clear()
        # Without an image every clone installs from the base; a fresh-base
        # case outside smoke still gets its own clone (DESIGN §108.5).
        self.run_group("lifecycle", rows)
        self.assertEqual([(item["candidate"], item["cases"]) for item in self.clones],
                         [(None, ["LC-A"]), (None, ["SEC-05"]), (None, ["LC-B"])])

    def test_consecutive_fresh_base_cases_still_share_their_base_clone(self):
        rows = {row["id"]: row for row in (case("SVC-03", "service-security", "fresh-base"),
                                            case("SVC-04", "service-security", "fresh-base"),
                                            case("X", "service-security"))}
        self.assertEqual(host.next_clone_cases(list(rows), rows, set(), split_base=True), ["SVC-03", "SVC-04"])
        self.assertEqual(host.next_clone_cases(["X", "SVC-03"], rows, set(), split_base=True), ["X"])
        self.assertEqual(host.next_clone_cases(list(rows), rows, {"SVC-04"}, split_base=True), ["SVC-03"])
        self.assertEqual(host.next_clone_cases(list(rows), rows, {"SVC-03"}, split_base=True), ["SVC-03"])


if __name__ == "__main__":
    unittest.main()
