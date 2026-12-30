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

    def test_wait_until_calm_tracks_wait_separately(self):
        samples = iter([
            {"load1": 28.0, "swap_total_mb": 9216.0, "swap_used_mb": 5000.0, "swap_free_mb": 4216.0, "swap_used_pct": 54.3},
            {"load1": 26.5, "swap_total_mb": 9216.0, "swap_used_mb": 5000.0, "swap_free_mb": 4216.0, "swap_used_pct": 54.3},
            {"load1": 9.2, "swap_total_mb": 9216.0, "swap_used_mb": 5000.0, "swap_free_mb": 4216.0, "swap_used_pct": 54.3},
        ])
        sleeps = []
        monitor = host_load.HostLoadMonitor(
            probe=lambda: next(samples),
            max_wait_seconds=600.0,
            poll_interval=0.01,
            sleep_fn=lambda s: sleeps.append(s),
        )
        waited = monitor.wait_until_calm(case_id="ENV-07")
        self.assertEqual(len(sleeps), 2)
        self.assertGreaterEqual(waited, 0.0)
        snap = monitor.snapshot()
        self.assertEqual(snap["wait_count"], 1)
        self.assertEqual(snap["waits"][0]["case_id"], "ENV-07")
        self.assertFalse(snap["waits"][0]["timed_out"])
        self.assertEqual(snap["waits"][0]["initial_load1"], 28.0)
        self.assertEqual(snap["waits"][0]["final_load1"], 9.2)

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


if __name__ == "__main__":
    unittest.main()
