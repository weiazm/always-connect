"""Offline unit tests for read-only host connectivity monitoring and auto-retry."""

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import batch
import host as host_mod
import host_connectivity
import regression
import regression_guest
from regression_plan import Unit


def _case_row(case_id, *, group="proxy", isolation="shared"):
    return {
        "id": case_id,
        "group": group,
        "isolation": isolation,
        "entry": "ruby:fixture:case",
        "requires": [],
        "cuts_network": False,
        "priority": "P1",
        "timeout_sec": 90,
        "harness": "batch",
    }


class HostConnectivityTests(unittest.TestCase):
    def test_outage_recording_and_thirty_second_margin_overlap(self):
        base = datetime(2026, 12, 29, 13, 3, 0, tzinfo=timezone.utc)
        clock = [base]
        probes = iter([True, False, False, True])

        monitor = host_connectivity.HostConnectivityMonitor(
            probe=lambda _url: next(probes),
            interval_seconds=5.0,
            margin_seconds=30.0,
            now_fn=lambda: clock[0],
        )
        self.assertTrue(monitor.check_now())
        clock[0] = base + timedelta(seconds=16)
        self.assertFalse(monitor.check_now())
        clock[0] = base + timedelta(seconds=36)
        self.assertFalse(monitor.check_now())
        clock[0] = base + timedelta(seconds=48)
        self.assertTrue(monitor.check_now())

        snap = monitor.snapshot()
        self.assertEqual(snap["checks"], 4)
        self.assertEqual(snap["failures"], 2)
        self.assertEqual(snap["outage_count"], 1)
        self.assertEqual(snap["total_outage_seconds"], 32.0)

        # Within 30s before outage started -> overlaps.
        hit_before = monitor.overlaps_outage(
            (base - timedelta(seconds=20)).isoformat(),
            (base - timedelta(seconds=10)).isoformat(),
        )
        self.assertIsNotNone(hit_before)

        # Within 30s after outage ended -> overlaps.
        hit_after = monitor.overlaps_outage(
            (base + timedelta(seconds=70)).isoformat(),
            (base + timedelta(seconds=80)).isoformat(),
        )
        self.assertIsNotNone(hit_after)

        # More than 30s away -> does not overlap.
        miss_far = monitor.overlaps_outage(
            (base + timedelta(seconds=90)).isoformat(),
            (base + timedelta(seconds=120)).isoformat(),
        )
        self.assertIsNone(miss_far)

    def test_classify_failure_probes_immediately_for_brand_new_outage(self):
        base = datetime(2026, 12, 29, 13, 30, 0, tzinfo=timezone.utc)
        clock = [base]
        calls = []

        def probe(_url):
            calls.append(clock[0])
            return len(calls) == 1

        monitor = host_connectivity.HostConnectivityMonitor(
            probe=probe, now_fn=lambda: clock[0]
        )
        self.assertTrue(monitor.check_now())
        clock[0] = base + timedelta(seconds=3)
        outage = monitor.classify_failure(
            (base + timedelta(seconds=1)).isoformat(),
            (base + timedelta(seconds=3)).isoformat(),
        )
        self.assertIsNotNone(outage)
        self.assertEqual(len(calls), 2)

    def test_decide_outcome_does_not_mark_host_offline_recovery_as_flaky(self):
        outage = {"started_at": "2026-12-29T13:03:16+00:00", "ended_at": "2026-12-29T13:03:48+00:00"}
        first = host_connectivity.annotate_host_offline(
            {"status": "fail", "notes": "未能确认外网恢复"}, outage
        )
        self.assertEqual(first["env_reason"], host_connectivity.HOST_OFFLINE_LABEL)
        self.assertIn(host_connectivity.HOST_OFFLINE_LABEL, first["notes"])

        # Attempt 1 was host-offline -> retry_host_offline.
        action, status, _, env_reason = host_connectivity.decide_outcome([first])
        self.assertEqual((action, status, env_reason), ("retry_host_offline", None, host_connectivity.HOST_OFFLINE_LABEL))

        # Attempt 2 passed -> final status is pass (NOT flaky!).
        action, status, _, env_reason = host_connectivity.decide_outcome([first, {"status": "pass"}])
        self.assertEqual((action, status, env_reason), ("final", "pass", None))

        # Two consecutive host-offline attempts still retry once more (max 2 retries);
        # third consecutive host-offline exhausts retries and ends as blocked with env_reason.
        action, _, _, _ = host_connectivity.decide_outcome([first, first])
        self.assertEqual(action, "retry_host_offline")
        action, status, _, env_reason = host_connectivity.decide_outcome([first, first, first])
        self.assertEqual((action, status, env_reason), ("final", "blocked", host_connectivity.HOST_OFFLINE_LABEL))

        # Real product failure (host online) + pass -> flaky as before.
        action, status, _, env_reason = host_connectivity.decide_outcome(
            [{"status": "fail", "notes": "real bug"}, {"status": "pass"}]
        )
        self.assertEqual((action, status, env_reason), ("final", "flaky", None))

    def test_regression_guest_auto_retries_host_outage_and_passes_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            boots = []
            checkpoints = []
            results = iter([
                {"status": "fail", "notes": "未能确认外网恢复"},
                {"status": "pass"},
            ])
            # First probe (during attempt 1 failure classification) returns offline;
            # recovery check returns online; afterwards stays online.
            probe_seq = iter([False, True, True, True])
            monitor = host_connectivity.HostConnectivityMonitor(
                probe=lambda _url: next(probe_seq, True),
                recovery_wait_seconds=5.0,
            )

            def clone(run, *, candidate, record_boot):
                name = f"guest-{len(boots) + 1}"
                boots.append(name)
                output = work / name
                output.mkdir()
                guest = SimpleNamespace(
                    name=name,
                    reuse_ssh=nullcontext,
                    mark_phase=lambda _phase: None,
                    call=lambda *args, **kwargs: SimpleNamespace(stdout="26.6"),
                )
                run(guest, output)

            host = SimpleNamespace(
                clone_test=clone,
                run_case=lambda _g, _o, _row_id, _dns: next(results),
            )
            unit = Unit("single", (_case_row("CHAOS-01"),), "shared")
            with (
                host_connectivity.use(monitor),
                patch.object(regression_guest, "prepare_fixtures", return_value=nullcontext()),
                patch.object(regression_guest, "_batch_capabilities", return_value=set()),
                patch.object(regression_guest.reuse_gate, "snapshot", return_value=object()),
                patch.object(regression_guest.reuse_gate, "verify", return_value={"ok": True}),
            ):
                report = regression_guest.run(
                    host,
                    unit,
                    candidate="prepared",
                    record_boot=lambda *_: None,
                    checkpoint=lambda r: checkpoints.append(r["cases"]["CHAOS-01"]["status"]),
                )

            case = report["cases"]["CHAOS-01"]
            self.assertEqual(boots, ["guest-1", "guest-2"])
            self.assertEqual(case["status"], "pass")
            self.assertNotIn("env_reason", case)
            self.assertEqual(len(case["attempts"]), 2)
            self.assertEqual(case["attempts"][0]["env_reason"], host_connectivity.HOST_OFFLINE_LABEL)
            self.assertIn(host_connectivity.HOST_OFFLINE_LABEL, case["attempts"][0]["notes"])
            self.assertEqual(checkpoints, ["pass"])

    def test_batch_worker_records_host_connectivity_in_report_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            probes = iter([True, False, True, True])
            host = SimpleNamespace(
                REPO=work,
                WORK=work,
                source_sha=lambda: "a" * 40,
                host_connectivity_probe=lambda _url: next(probes, True),
                HOST_CONNECTIVITY_INTERVAL_SECONDS=0.05,
            )
            data = {
                "schema": 2,
                "groups": {"smoke": {"method": "vm", "order": 1}},
                "case": [_case_row("SMK-01", group="smoke")],
            }

            def runner(group, rows, *, cancelled=None, candidate=None):
                mon = host_connectivity.active()
                self.assertIsNotNone(mon)
                mon.check_now()
                mon.check_now()
                return {
                    "guest_macos": "26.6",
                    "cases": {"SMK-01": {"group": "smoke", "priority": "P1", "status": "pass", "attempts": [{"status": "pass"}]}},
                }

            worker_report_path = work / "worker.json"
            with (
                patch.object(batch, "require_batch_parent"),
                patch.object(batch, "tart_processes", return_value=[]),
                patch.object(batch, "catalogue", return_value=data),
            ):
                code = batch.worker(host, ["smoke"], 1, worker_report_path, runner)

            self.assertEqual(code, 0)
            worker_report = json.loads(worker_report_path.read_text())
            hc = worker_report["host_connectivity"]
            self.assertEqual(hc["probe_url"], host_connectivity.DEFAULT_PROBE_URL)
            self.assertGreaterEqual(hc["checks"], 2)
            self.assertGreaterEqual(hc["outage_count"], 1)

            # Verify regression.finish carries host_connectivity into summary & markdown.
            reg_data = {"case": [{"id": "SMK-01", "group": "smoke", "method": "vm", "priority": "P0", "harness": "batch"}]}
            state = regression.begin(work / "reg", "a" * 40, "a" * 40 + "-1", reg_data, 1, "all")
            regression.finish(
                work / "reg",
                state,
                {
                    "cases": worker_report["cases"],
                    "host_network": {"unchanged": True, "changes": []},
                    "host_connectivity": hc,
                    "disk_cleanup": {"final": {"test_clones": [], "available_bytes": 100}},
                },
                0,
            )
            md = (work / "reg" / "regression.md").read_text()
            self.assertIn("宿主机连通检查", md)
            self.assertIn("宿主机断网", md)

    def test_run_group_auto_retries_host_offline_without_flaky_penalty(self):
        boots = []
        results = iter([
            {"status": "fail", "notes": "未能确认外网恢复"},
            {"status": "pass"},
        ])
        probe_seq = iter([False, True, True])
        monitor = host_connectivity.HostConnectivityMonitor(
            probe=lambda _url: next(probe_seq, True),
            recovery_wait_seconds=5.0,
        )

        def fake_clone(run, **_kwargs):
            name = f"clone-{len(boots) + 1}"
            boots.append(name)
            guest = SimpleNamespace(
                name=name,
                mark_phase=lambda _phase: None,
                call=lambda *args, **kwargs: SimpleNamespace(stdout="26.6"),
            )
            run(guest, Path("/tmp"))

        rows = [_case_row("OWN-TUN-28", group="protection", isolation="fresh-clone")]
        with (
            host_connectivity.use(monitor),
            patch.object(host_mod, "clone_test", side_effect=fake_clone),
            patch.object(host_mod, "probe_guest_https", return_value="93.184.216.34"),
            patch.object(host_mod, "run_case", side_effect=lambda *args: next(results)),
        ):
            report = host_mod.run_group("protection", rows)

        case = report["cases"]["OWN-TUN-28"]
        self.assertEqual(boots, ["clone-1", "clone-2"])
        self.assertEqual(case["status"], "pass")
        self.assertEqual(len(case["attempts"]), 2)
        self.assertEqual(case["attempts"][0]["env_reason"], host_connectivity.HOST_OFFLINE_LABEL)


if __name__ == "__main__":
    unittest.main()
