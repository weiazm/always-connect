"""Unit tests for scripts/vm-tests/host_load.py."""

from datetime import datetime, timedelta, timezone
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_connectivity  # noqa: E402
import host_load  # noqa: E402


class HostLoadTests(unittest.TestCase):
    def test_parse_swapusage_mib_and_gib(self):
        parsed = host_load.parse_swapusage(
            "total = 9216.00M  used = 8209.50M  free = 1006.50M  (encrypted)"
        )
        self.assertEqual(parsed["swap_total_mb"], 9216.0)
        self.assertEqual(parsed["swap_used_mb"], 8209.5)
        self.assertEqual(parsed["swap_free_mb"], 1006.5)
        self.assertAlmostEqual(parsed["swap_used_pct"], 89.1, places=1)

        parsed_g = host_load.parse_swapusage("total = 8.00G  used = 7.50G  free = 0.50G")
        self.assertEqual(parsed_g["swap_total_mb"], 8192.0)
        self.assertAlmostEqual(parsed_g["swap_used_pct"], 93.8, places=1)

    def test_high_swap_with_pressure_level_2_and_load_10_does_not_wait(self):
        # macOS grows swap lazily on demand: 97% swap with vm_pressure=2 and load1=10 is normal.
        sample = {
            "load1": 10.0,
            "vm_pressure_level": 2,
            "swap_total_mb": 12288.0,
            "swap_used_mb": 11919.0,
            "swap_free_mb": 369.0,
            "swap_used_pct": 97.0,
        }
        sleeps = []
        logs = []
        monitor = host_load.HostLoadMonitor(
            probe=lambda: dict(sample),
            sleep_fn=lambda s: sleeps.append(s),
            log_fn=logs.append,
        )
        self.assertEqual(monitor.max_wait_seconds, 120.0)
        self.assertFalse(monitor.is_busy(sample))
        self.assertFalse(monitor.is_spike(sample))
        waited = monitor.wait_until_calm(case_id="PRX-06")
        self.assertEqual(waited, 0.0)
        self.assertEqual(sleeps, [])
        self.assertEqual(logs, [])
        self.assertEqual(monitor.snapshot()["wait_count"], 0)
        self.assertFalse(monitor.snapshot()["cumulative_wait_warning"])

        # Normal 2-VM + background-compile load (36) must not self-throttle either.
        normal_two_vm = dict(sample, load1=36.0)
        self.assertFalse(monitor.is_busy(normal_two_vm))
        self.assertFalse(monitor.is_spike(normal_two_vm))

        # Only kernel critical pressure (level 4) or real overload (load1 >= 48) triggers busy/spike.
        critical = dict(sample, vm_pressure_level=4)
        self.assertTrue(monitor.is_busy(critical))
        self.assertTrue(monitor.is_spike(critical))
        self.assertTrue(monitor.is_busy(dict(sample, load1=55.0)))
        self.assertEqual(host_load.parse_vm_pressure_level("4\n"), 4)
        self.assertEqual(host_load.parse_vm_pressure_level("2\n"), 2)

    def test_wait_until_calm_caps_at_120s_and_warns_after_10_min_cumulative(self):
        mono = [0.0]
        logs = []

        def fake_sleep(seconds):
            mono[0] += seconds

        monitor = host_load.HostLoadMonitor(
            probe=lambda: {"load1": 10.0, "vm_pressure_level": 4, "swap_used_pct": 95.0},
            mono_fn=lambda: mono[0],
            sleep_fn=fake_sleep,
            log_fn=logs.append,
        )
        # 6 waits x 120s = 720s > 600s threshold -> prominent warning logged & reported.
        for i in range(6):
            waited = monitor.wait_until_calm(case_id=f"CASE-{i}")
            self.assertEqual(waited, 120.0)
        snap = monitor.snapshot()
        self.assertEqual(snap["total_wait_seconds"], 720.0)
        self.assertTrue(snap["cumulative_wait_warning"])
        self.assertIn("720.0s", snap["cumulative_wait_warning_message"])
        self.assertTrue(any("[WARN]" in line for line in logs))

    def test_wait_until_calm_tracks_wait_separately(self):
        samples = iter([
            {"load1": 56.0, "vm_pressure_level": 1},
            {"load1": 51.5, "vm_pressure_level": 2},
            {"load1": 22.0, "vm_pressure_level": 2},
        ])
        sleeps = []
        logs = []
        mono = [0.0]
        monitor = host_load.HostLoadMonitor(
            probe=lambda: next(samples),
            max_wait_seconds=120.0,
            poll_interval=10.0,
            mono_fn=lambda: mono[0],
            sleep_fn=lambda s: (sleeps.append(s), mono.__setitem__(0, mono[0] + s)),
            log_fn=logs.append,
        )
        waited = monitor.wait_until_calm(case_id="ENV-07")
        self.assertEqual(len(sleeps), 2)
        self.assertEqual(waited, 20.0)
        snap = monitor.snapshot()
        self.assertEqual(snap["wait_count"], 1)
        self.assertEqual(snap["waits"][0]["case_id"], "ENV-07")
        self.assertFalse(snap["waits"][0]["timed_out"])
        self.assertEqual(snap["waits"][0]["initial_load1"], 56.0)
        self.assertEqual(snap["waits"][0]["final_load1"], 22.0)
        self.assertFalse(snap["cumulative_wait_warning"])

    def test_is_timeout_failure_distinguishes_timeout_from_leak_and_dirty(self):
        self.assertTrue(host_load.is_timeout_failure({
            "status": "fail",
            "notes": "Disconnect did not restore direct network within 5.0s",
        }))
        self.assertTrue(host_load.is_timeout_failure({
            "status": "blocked",
            "error_type": "TimeoutExpired",
            "notes": "ssh timed out",
        }))
        self.assertFalse(host_load.is_timeout_failure({
            "status": "fail",
            "notes": "Physical interface leaked 3 forbidden packets",
        }))
        self.assertFalse(host_load.is_timeout_failure({
            "status": "fail",
            "dirty_cleanup": True,
            "notes": "Guest state not clean after pass: Guest DNS state changed",
        }))

    def test_a_guest_that_measured_its_own_delay_is_rerun_once(self):
        """DESIGN §179: the host looked calm (load 25, no pressure alarm) while its
        swap was full and one guest ran everything many times slower."""
        t0 = datetime(2026, 12, 31, 8, 57, tzinfo=timezone.utc)
        calm = {"load1": 25.0, "vm_pressure_level": 2, "swap_used_pct": 99.0}
        monitor = host_load.HostLoadMonitor(probe=lambda: calm, now_fn=lambda: t0)
        monitor.sample_now()
        slow = {"slow": True, "baseline_ms": 6.0, "median_ms": 420.0, "max_ms": 1900.0}
        attempt = {"clone": "c1", "status": "fail", "started_at": t0.isoformat(), "ended_at": t0.isoformat(),
                   "notes": "CHAOS-01 broke disconnect_restores_direct at step 3: Disconnect took 13.424s (limit 5.0s)",
                   "observed": {"guest_slow": slow}}
        classify = lambda item: monitor.classify_timeout_failure(item, item["started_at"], item["ended_at"])
        spike = classify(attempt)
        self.assertEqual(spike["guest_slow"], slow)
        first = host_load.annotate_host_busy(attempt, spike)
        self.assertIn("6.0 → 420.0 ms", first["notes"])
        self.assertIn("Disconnect took 13.424s", first["notes"])
        self.assertEqual(host_connectivity.decide_outcome([first])[0], "defer_host_busy")
        # Slow again on the rerun: still a failure, never a pass.
        self.assertEqual(host_connectivity.decide_outcome([first, first])[:2], ("final", "fail"))
        # The same miss in a guest at normal speed stays the App's.
        for observed in ({}, {"guest_slow": None}, {"guest_slow": {"slow": False}}):
            self.assertIsNone(classify({**attempt, "observed": observed}))
        self.assertIsNone(classify({**attempt, "dirty_cleanup": True}))

    def test_classify_timeout_failure_and_decide_outcome_defers_and_preserves_first(self):
        t0 = datetime(2026, 12, 30, 11, 45, 0, tzinfo=timezone.utc)
        now = [t0]
        state = [{"load1": 84.0, "swap_total_mb": 9216.0, "swap_used_mb": 8600.0, "swap_free_mb": 616.0, "swap_used_pct": 93.3}]
        monitor = host_load.HostLoadMonitor(probe=lambda: state[0], now_fn=lambda: now[0])
        monitor.sample_now()
        now[0] = t0 + timedelta(seconds=10)
        attempt = {
            "clone": "c1",
            "status": "fail",
            "notes": "The VPN did not come back within 60 seconds",
            "started_at": t0.isoformat(),
            "ended_at": now[0].isoformat(),
        }
        spike = monitor.classify_timeout_failure(attempt, attempt["started_at"], attempt["ended_at"])
        self.assertIsNotNone(spike)
        self.assertEqual(spike["peak_load1"], 84.0)
        annotated = host_load.annotate_host_busy(attempt, spike)
        self.assertEqual(annotated["env_reason"], host_load.HOST_BUSY_LABEL)
        self.assertTrue(annotated["host_busy"])
        self.assertIn("宿主机繁忙", annotated["notes"])
        self.assertIn("The VPN did not come back within 60 seconds", annotated["notes"])

        # First host-busy attempt triggers tail deferral, not immediate product failure.
        action, final_status, _, env_reason = host_connectivity.decide_outcome([annotated])
        self.assertEqual(action, "defer_host_busy")
        self.assertIsNone(final_status)
        self.assertEqual(env_reason, host_load.HOST_BUSY_LABEL)

        # Passing on deferred rerun yields pass (not flaky) while preserving the first attempt.
        action2, final_status2, _, env_reason2 = host_connectivity.decide_outcome([
            annotated,
            {"clone": "c2", "status": "pass"},
        ])
        self.assertEqual(action2, "final")
        self.assertEqual(final_status2, "pass")
        self.assertIsNone(env_reason2)

    def test_host_sleep_clock_jump_detected_and_deferred_to_tail(self):
        t0 = datetime(2026, 12, 30, 13, 30, 0, tzinfo=timezone.utc)
        wall = [t0]
        mono = [100.0]
        calm = {"load1": 4.0, "swap_total_mb": 4096.0, "swap_used_mb": 1000.0, "swap_free_mb": 3096.0, "swap_used_pct": 24.4}
        monitor = host_load.HostLoadMonitor(
            probe=lambda: dict(calm),
            now_fn=lambda: wall[0],
            mono_fn=lambda: mono[0],
            sleep_jump_seconds=15.0,
        )
        monitor.sample_now()
        # Simulate Mac lid-close sleep: wall clock advances 40 min, monotonic clock advances 5 s.
        wall[0] = t0 + timedelta(minutes=40)
        mono[0] = 105.0
        monitor.sample_now()
        snap = monitor.snapshot()
        self.assertEqual(snap["sleep_event_count"], 1)
        self.assertGreater(snap["sleep_events"][0]["jump_seconds"], 2300.0)

        attempt = {
            "clone": "c1",
            "status": "fail",
            "notes": "SSH connection closed during lid close",
            "started_at": (t0 + timedelta(seconds=10)).isoformat(),
            "ended_at": wall[0].isoformat(),
        }
        ev = monitor.classify_sleep_failure(attempt, attempt["started_at"], attempt["ended_at"])
        self.assertIsNotNone(ev)
        annotated = host_load.annotate_host_sleep(attempt, ev)
        self.assertEqual(annotated["env_reason"], host_load.HOST_SLEEP_LABEL)
        self.assertTrue(annotated["host_sleep"])

        action, final_status, _, env_reason = host_connectivity.decide_outcome([annotated])
        self.assertEqual(action, "defer_host_sleep")
        self.assertIsNone(final_status)
        self.assertEqual(env_reason, host_load.HOST_SLEEP_LABEL)

        action2, final_status2, _, env_reason2 = host_connectivity.decide_outcome([
            annotated,
            {"clone": "c2", "status": "pass"},
        ])
        self.assertEqual(action2, "final")
        self.assertEqual(final_status2, "pass")
        self.assertIsNone(env_reason2)


    def _memory_monitor(self, rows, logs=None):
        """Samples in order: (pressure level, MiB read back since boot); 10 s apart."""
        mono, feed = [0.0], iter(rows)
        last = [None]

        def probe():
            last[0] = next(feed, None) or (last[0][0], last[0][1] + (last[0][1] - last[1] if len(last) > 1 else 0))
            return {"load1": 25.0, "vm_pressure_level": last[0][0], "swapins_mb": last[0][1],
                    "swap_used_mb": 14124.0, "swap_used_pct": 92.0}

        return host_load.HostLoadMonitor(
            probe=probe, mono_fn=lambda: mono[0], poll_interval=10.0,
            sleep_fn=lambda seconds: mono.__setitem__(0, mono[0] + seconds), log_fn=(logs if logs is not None else []).append)

    def test_a_run_waits_for_host_memory_and_does_not_begin_without_it(self):
        # Full swap, or pressure without reading back, is an ordinary day: no wait.
        for rows in ([(1, 0.0), (1, 500.0)], [(2, 0.0), (2, 11.0)], [(2, None), (2, None)]):
            seen = self._memory_monitor(rows).wait_for_memory()
            self.assertEqual((seen["waited_seconds"], seen["timed_out"]), (0.0, False), rows)
        # Short of memory for a while: the run begins once it is over.
        logs = []
        eased = self._memory_monitor([(2, 0.0), (2, 300.0), (2, 1300.0), (2, 1310.0)], logs).wait_for_memory()
        self.assertFalse(eased["timed_out"])
        self.assertEqual(eased["waited_seconds"], 23.0)
        self.assertEqual(eased["first"]["swapin_mb_s"], 100.0)
        self.assertEqual(len(logs), 1)
        # Never over: it says so within the limit.
        stuck = self._memory_monitor([(2, 1000.0 * n) for n in range(100)]).wait_for_memory(max_wait_seconds=60)
        self.assertTrue(stuck["timed_out"])
        self.assertLessEqual(stuck["waited_seconds"], 75)

    def test_a_case_waits_for_host_memory_like_for_load(self):
        monitor = self._memory_monitor([(2, 0.0), (2, 1000.0), (2, 1001.0)])
        monitor.sample_now()
        monitor._sleep(10)
        self.assertEqual(monitor.wait_until_calm(case_id="CHAOS-01"), 10.0)
        self.assertTrue(monitor.snapshot()["waits"][0]["memory_tight"])
        self.assertEqual(monitor.snapshot()["peak_swapin_mb_s"], 100.0)

    def test_parse_swapins(self):
        text = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPageins: 9.\nSwapins:      128.\nSwapouts: 7.\n"
        self.assertEqual(host_load.parse_swapins_mb(text), 2.0)
        self.assertIsNone(host_load.parse_swapins_mb("nothing"))

    def test_preflight_refuses_to_begin_while_memory_is_short(self):
        import batch
        from types import SimpleNamespace
        from unittest.mock import patch
        host = SimpleNamespace(BASE="base", host_load_probe=lambda: {})
        store = {"vm_interfaces": [], "running_vms": [], "gvproxy": [], "store": [{"name": "base", "running": False}]}
        cleaned = {"test_clones": [], "candidate_images": [], "removed": [], "available_bytes": 100 << 30}
        last = {"load1": 25.0, "vm_pressure_level": 2, "swap_used_mb": 14124.0, "swapin_mb_s": 80.0}
        for timed_out in (False, True):
            report = {}
            with patch.object(batch, "host_snapshot", return_value=dict(store)), \
                    patch.object(batch, "reclaim_stopped_clones", return_value=cleaned), \
                    patch.object(host_load.HostLoadMonitor, "wait_for_memory",
                                 return_value={"waited_seconds": 600.0, "timed_out": timed_out, "first": last, "last": last}):
                if timed_out:
                    with self.assertRaisesRegex(RuntimeError, "没有开跑.*2 级.*80.0 MB/s.*13.8 GiB"):
                        batch.preflight(host, report)
                else:
                    batch.preflight(host, report)
            self.assertEqual(report["host_memory"]["timed_out"], timed_out)


if __name__ == "__main__":
    unittest.main()
