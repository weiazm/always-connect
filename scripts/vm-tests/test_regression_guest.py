"""Offline assertions for guest sharing and the per-case worker protocol."""

from contextlib import nullcontext
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import host_load
import regression_guest
import regression_plan
from regression_plan import Unit, waves


def row(case_id, *, group="proxy", isolation="shared", required=(), seconds=90):
    return {"id": case_id, "group": group, "isolation": isolation, "entry": "ruby:fixture:case",
            "requires": list(required), "cuts_network": False, "priority": "P1", "timeout_sec": seconds}


class RegressionGuestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.boots = []
        self.checkpoints = []

    def _shared_run(self, gates, results, cancelled=None):
        def clone(run, *, candidate, record_boot):
            self.assertEqual(candidate, "prepared")
            name = f"guest-{len(self.boots) + 1}"
            self.boots.append(name)
            output = self.work / name
            output.mkdir()
            guest = SimpleNamespace(name=name, reuse_ssh=nullcontext, mark_phase=lambda _phase: None,
                                    call=lambda *args, **kwargs: SimpleNamespace(stdout="26.6"))
            run(guest, output)

        import host as real_host
        run_case = getattr(self, "run_case", None) or (lambda _g, _o, row_id, _dns: {"status": next(results[row_id])})
        host = SimpleNamespace(clone_test=clone, run_case=run_case, failure_report=real_host.failure_report,
                               _format_error_detail=real_host._format_error_detail)
        unit = Unit("mixed", (row("PRX-01"), row("DNS-01", group="dns")), "shared")
        with (
            patch.object(regression_guest, "prepare_fixtures", return_value=nullcontext()),
            patch.object(regression_guest, "_batch_capabilities", return_value=set()),
            patch.object(regression_guest.reuse_gate, "snapshot", return_value=object()),
            patch.object(regression_guest.reuse_gate, "verify", side_effect=gates),
        ):
            return regression_guest.run(host, unit, candidate="prepared", record_boot=lambda *_: None,
                                        checkpoint=lambda report: self.checkpoints.append(tuple(report["cases"])),
                                        cancelled=cancelled)

    def test_different_feature_groups_share_one_guest(self):
        report = self._shared_run([{"ok": True}, {"ok": True}],
                                  {"PRX-01": iter(["pass"]), "DNS-01": iter(["pass"])})
        self.assertEqual(self.boots, ["guest-1"])
        self.assertEqual(self.checkpoints, [("PRX-01",), ("DNS-01",)])
        self.assertTrue(all(item["status"] == "pass" for item in report["cases"].values()))

    def test_a_case_stopped_by_a_command_keeps_the_command_and_its_output(self):
        # DNS-23, 2026-12-31: the batch report said only "CalledProcessError" and
        # the clone's files were gone, so the failing command was never known.
        import host as real_host

        def stopped(_guest, _output, _case, _dns):
            raise subprocess.CalledProcessError(
                36, ("ssh", "guest", "/usr/bin/security", "import", "-P", real_host.CSTP_KEYCHAIN_PASSWORD),
                output="1 key read\n", stderr="first line\nSecKeychainItemImport: not permitted\n")

        self.run_case = stopped
        report = self._shared_run([], {})
        attempt = report["cases"]["PRX-01"]["attempts"][0]
        self.assertEqual(attempt["status"], "blocked")
        self.assertIn("exit 36: SecKeychainItemImport: not permitted", attempt["notes"])
        failure = attempt["failure"]
        self.assertEqual(failure["exit"], 36)
        self.assertIn("/usr/bin/security import -P ***", failure["command"])
        self.assertEqual(failure["stdout"], "1 key read")
        self.assertIn("first line", failure["stderr"])
        self.assertTrue(failure["at"][-1].endswith(" stopped"), failure["at"])
        self.assertNotIn(real_host.CSTP_KEYCHAIN_PASSWORD, json.dumps(failure))

    def test_failed_gate_retires_guest_and_product_failure_retries_fresh(self):
        report = self._shared_run([{"ok": False, "errors": ["changed"]}, {"ok": True}, {"ok": True}],
                                  {"PRX-01": iter(["fail", "pass"]), "DNS-01": iter(["pass"])})
        self.assertEqual(self.boots, ["guest-1", "guest-2", "guest-3"])
        self.assertEqual(self.checkpoints, [("DNS-01",), ("PRX-01",)])
        self.assertEqual(report["cases"]["PRX-01"]["status"], "flaky")

    def test_dirty_cleanup_after_pass_fails_offending_case_and_rotates_clone(self):
        report = self._shared_run(
            [{"ok": False, "errors": ["Project PF rules remain"]}, {"ok": True}],
            {"PRX-01": iter(["pass"]), "DNS-01": iter(["pass"])},
        )
        self.assertEqual(self.boots, ["guest-1", "guest-2"])
        self.assertEqual(report["cases"]["PRX-01"]["status"], "fail")
        self.assertIs(report["cases"]["PRX-01"]["dirty_cleanup"], True)
        self.assertEqual(report["cases"]["PRX-01"]["dirty_errors"], ["Project PF rules remain"])
        self.assertIn("Project PF rules remain", report["cases"]["PRX-01"]["notes"])
        self.assertEqual(report["cases"]["DNS-01"]["status"], "pass")

    def test_product_failure_always_taints_clone_for_following_cases(self):
        report = self._shared_run(
            [{"ok": True}, {"ok": True}, {"ok": True}],
            {"PRX-01": iter(["fail", "pass"]), "DNS-01": iter(["pass"])},
        )
        self.assertEqual(self.boots, ["guest-1", "guest-2", "guest-3"])
        self.assertEqual(report["cases"]["DNS-01"]["status"], "pass")
        self.assertEqual(report["cases"]["PRX-01"]["status"], "flaky")

    def test_plan_order_seed_shuffles_reusable_units_deterministically(self):
        rows = [row(f"PRX-{i:02d}", required=["tls_cert"]) for i in range(1, 9)]
        _, a1, _ = waves(rows, order_seed=42)
        _, a2, _ = waves(rows, order_seed=42)
        _, b1, _ = waves(rows, order_seed=99)
        order_a1 = [item["id"] for unit in a1 for item in unit.rows]
        order_a2 = [item["id"] for unit in a2 for item in unit.rows]
        order_b1 = [item["id"] for unit in b1 for item in unit.rows]
        self.assertEqual(order_a1, order_a2)
        self.assertEqual(set(order_a1), {f"PRX-{i:02d}" for i in range(1, 9)})
        self.assertNotEqual(order_a1, order_b1)

    def test_plan_separates_own_cstp_and_public_net_from_outer_dns(self):
        rows = [
            row("OWN-TUN-01", group="own-tunnel", required=["own_cstp"]),
            row("OWN-TUN-02", group="own-tunnel", required=["own_cstp"]),
            row("PUB-01", group="public-net", required=["public_net"]),
            row("PRX-01", group="proxy", required=["dns"]),
        ]
        _, parallel, _ = waves(rows)
        by_bucket = {unit.name: [r["id"] for r in unit.rows] for unit in parallel}
        self.assertIn("guest-own-cstp-shared", by_bucket)
        self.assertIn("guest-public-net-shared", by_bucket)
        self.assertIn("guest-control-dns-shared", by_bucket)
        self.assertTrue(regression_plan.self_managed_dns(rows[:2]))
        self.assertTrue(regression_plan.self_managed_dns([rows[2]]))
        self.assertFalse(regression_plan.self_managed_dns([rows[3]]))

    def test_cancelled_unit_stops_before_the_next_case_and_clone(self):
        ran = []

        def first(status):
            ran.append(status)
            yield status

        # A product failure would normally retry on a fresh clone.
        report = self._shared_run([{"ok": True}], {"PRX-01": first("fail"), "DNS-01": iter(["pass"])},
                                  cancelled=lambda: bool(ran))
        self.assertEqual(self.boots, ["guest-1"])
        self.assertEqual(len(report["cases"]["PRX-01"]["attempts"]), 1)
        self.assertEqual(report["cases"]["DNS-01"]["status"], "not-run")

    def test_batch_events_are_acknowledged_and_preserve_evidence(self):
        def launch(_guest, action, plan, output):
            self.assertEqual(action, "batch-worker")
            self.assertTrue(output.endswith(plan.split("/")[0]))
            folder = self.work / plan.split("/")[0]
            case_dir = folder / "DNS-01"
            case_dir.mkdir()
            (case_dir / "result.json").write_text(json.dumps({"status": "pass", "observed": {"ran": True}}))
            events = [
                {"type": "worker-started"},
                {"type": "case-started", "case_id": "DNS-01", "at": "start"},
                {"type": "case-finished", "case_id": "DNS-01", "result": "DNS-01/result.json",
                 "at": "end", "status": "pass", "reset_required": True, "reset_token": "token"},
                {"type": "reset-accepted", "case_id": "DNS-01"},
                {"type": "worker-finished", "status": "complete"},
            ]
            (folder / "events.jsonl").write_text("".join(
                json.dumps({"seq": index, **event}) + "\n" for index, event in enumerate(events, 1)
            ))

        def await_condition(_seconds, _message, probe):
            for _ in range(8):
                value = probe()
                if value is not None:
                    return value
            raise AssertionError("Expected a terminal event")

        host = SimpleNamespace(OUTPUT="/guest/output", WORK=self.work, launch_detached=launch,
                               await_condition=await_condition)
        received = []

        def finished(case, evidence, should_reset):
            received.append((case["id"], evidence["observed"], should_reset))
            return "continue"

        self.assertTrue(regression_guest._guest_batch(host, object(), self.work, [row("DNS-01")], None, finished))
        self.assertEqual(received, [("DNS-01", {"ran": True}, True)])
        reset, = self.work.glob("batch-*/DNS-01/reset.json")
        self.assertEqual(json.loads(reset.read_text()), {
            "case_id": "DNS-01", "reset_token": "token", "decision": "continue",
        })

    def test_plan_splits_fresh_installs_and_sorts_parallel_work(self):
        smoke, parallel, tail = waves([
            row("CLI-01", group="smoke"), row("PRX-01", required=["tls_cert"]),
            row("DNS-01", group="dns", required=["tls_cert"]),
            row("DROP-05", group="network-faults", isolation="fresh-clone", seconds=240),
            row("UNI-02", group="service-security", isolation="fresh-base"),
            row("SVC-02", group="service-security", isolation="fresh-base"),
        ])
        self.assertEqual([item["id"] for item in smoke[0].rows], ["CLI-01"])
        self.assertEqual([item["id"] for item in parallel[0].rows], ["DROP-05"])
        self.assertEqual([item["id"] for item in parallel[1].rows], ["PRX-01", "DNS-01"])
        self.assertEqual([item.isolation for item in tail], ["fresh-base", "fresh-base"])


    def test_measured_durations_and_clone_setup_order_parallel_work(self):
        rows = [row("PRX-01", required=["tls_cert"]), row("PRX-02", required=["tls_cert"]),
                row("DROP-05", group="network-faults", isolation="fresh-clone", seconds=240)]
        # Declared timeouts: one fresh clone of 240 s outweighs the shared 180 s.
        self.assertEqual(regression_plan.estimated_seconds(rows[:2]), 180 + 48)
        self.assertEqual(regression_plan.estimated_seconds(rows[2:]), 240 + 48)
        _, parallel, _ = waves(rows)
        self.assertEqual([item["id"] for item in parallel[0].rows], ["DROP-05"])
        # Measured: the fresh-clone case is short and the proxy cases are long.
        history = {"cases": {"DROP-05": 30.0, "PRX-01": 70.0}, "clone_setup_seconds": 20.0}
        self.assertEqual(regression_plan.estimated_seconds(rows[:2], history), 70 + 90 + 20)
        _, parallel, _ = waves(rows, history)
        self.assertEqual([item["id"] for item in parallel[0].rows], ["PRX-01", "PRX-02"])

    def test_unexpected_exception_in_case_does_not_abort_remaining_cases(self):
        def clone(run, *, candidate, record_boot):
            name = f"guest-{len(self.boots) + 1}"
            self.boots.append(name)
            output = self.work / name
            output.mkdir()
            guest = SimpleNamespace(name=name, reuse_ssh=nullcontext, mark_phase=lambda _phase: None,
                                    call=lambda *args, **kwargs: SimpleNamespace(stdout="26.6"))
            run(guest, output)

        def run_case(_g, _o, row_id, _dns):
            if row_id == "UI-01":
                raise NameError("name '_missing_helper' is not defined")
            return {"status": "pass", "observed": {"ok": True}}

        host = SimpleNamespace(clone_test=clone, run_case=run_case)
        unit = Unit("mixed", (row("UI-01"), row("UI-02")), "shared")
        with (
            patch.object(regression_guest, "prepare_fixtures", return_value=nullcontext()),
            patch.object(regression_guest, "_batch_capabilities", return_value=set()),
            patch.object(regression_guest.reuse_gate, "snapshot", return_value=object()),
            patch.object(regression_guest.reuse_gate, "verify", return_value={"ok": True, "errors": []}),
        ):
            report = regression_guest.run(host, unit, candidate="prepared", record_boot=lambda *_: None,
                                          checkpoint=lambda _: None)

        self.assertEqual(report["cases"]["UI-01"]["status"], "fail")
        self.assertIn("Unexpected harness error", report["cases"]["UI-01"]["notes"])
        self.assertIn("NameError", report["cases"]["UI-01"]["notes"])
        self.assertEqual(report["cases"]["UI-02"]["status"], "pass")
        self.assertEqual(len(self.boots), 3)

    def test_host_busy_timeout_defers_and_preserves_first_attempt(self):
        def clone(run, *, candidate, record_boot):
            name = f"guest-{len(self.boots) + 1}"
            self.boots.append(name)
            output = self.work / name
            output.mkdir()
            guest = SimpleNamespace(name=name, reuse_ssh=nullcontext, mark_phase=lambda _phase: None,
                                    call=lambda *args, **kwargs: SimpleNamespace(stdout="26.6"))
            run(guest, output)

        state = {"load1": 80.0, "swap_total_mb": 9216.0, "swap_used_mb": 8600.0, "swap_free_mb": 616.0, "swap_used_pct": 93.3}
        monitor = host_load.HostLoadMonitor(probe=lambda: dict(state), max_wait_seconds=0.0)
        calls = {"ENV-07": 0}

        def run_case(_g, _o, row_id, _dns):
            if row_id == "ENV-07":
                calls["ENV-07"] += 1
                if calls["ENV-07"] == 1:
                    monitor.sample_now()
                    return {"status": "fail", "notes": "Disconnect did not restore direct network within 5.0s"}
                state.update(load1=5.0, swap_used_pct=40.0, swap_free_mb=5000.0)
                return {"status": "pass", "observed": {"recovered": True}}
            return {"status": "pass", "observed": {"ok": True}}

        host = SimpleNamespace(clone_test=clone, run_case=run_case)
        unit = Unit("busy", (row("ENV-07"), row("CLI-02")), "shared")
        with (
            host_load.use(monitor),
            patch.object(regression_guest, "prepare_fixtures", return_value=nullcontext()),
            patch.object(regression_guest, "_batch_capabilities", return_value=set()),
            patch.object(regression_guest.reuse_gate, "snapshot", return_value=object()),
            patch.object(regression_guest.reuse_gate, "verify", return_value={"ok": True, "errors": []}),
        ):
            report = regression_guest.run(host, unit, candidate="prepared", record_boot=lambda *_: None,
                                          checkpoint=lambda _: None)

        env = report["cases"]["ENV-07"]
        self.assertEqual(env["status"], "pass")
        self.assertEqual(len(env["attempts"]), 2)
        self.assertEqual(env["attempts"][0]["env_reason"], host_load.HOST_BUSY_LABEL)
        self.assertTrue(env["attempts"][0]["host_busy"])
        self.assertEqual(env["attempts"][1]["status"], "pass")
        self.assertEqual(report["cases"]["CLI-02"]["status"], "pass")
        self.assertIn("ENV-07", monitor.snapshot()["host_busy_rerun_ids"])


if __name__ == "__main__":
    unittest.main()
