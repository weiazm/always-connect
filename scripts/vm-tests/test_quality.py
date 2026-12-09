import copy
import unittest

from quality_system_cases import _assert_perf
from quality_ui_cases import _neighboring_caption, _read_speed


def row(text, x, y):
    return {"text": text, "x": x, "y": y}


class QualityObservations(unittest.TestCase):
    def test_speed_uses_download_from_each_column(self):
        screen = [
            row("分流代理", 0.66, 0.23),
            row("代理", 0.66, 0.34), row("直连", 0.73, 0.34),
            row("↓ 2.1 MB/s", 0.675, 0.35), row("↓ 0 B/s", 0.74, 0.35),
            row("↑ 6 KB/s", 0.675, 0.36), row("↑ 0 B/s", 0.74, 0.36),
        ]
        self.assertEqual(_read_speed(screen), {"代理": 2_100_000, "直连": 0})
        self.assertIsNone(_read_speed([r for r in screen if "2.1" not in r["text"]]))

    def test_proxy_health_is_associated_with_the_named_row(self):
        rows = [row("VM SOCKS5", 0.35, 0.27), row("正常", 0.33, 0.3),
                row("VM second SOCKS5", 0.37, 0.36), row("连不上", 0.34, 0.39)]
        self.assertTrue(_neighboring_caption(rows, "VM second SOCKS5", ["连不上"]))
        self.assertFalse(_neighboring_caption(rows, "VM SOCKS5", ["连不上"]))

    def test_performance_comparison_rejects_median_regression_and_growth(self):
        metrics = {"footprint_bytes": 4 * 1024**2, "cpu_percent": 0.3, "idle_wakeups_per_second": 1}
        idle = {"idle": {name: {"medians": metrics.copy(), "samples": [metrics.copy() for _ in range(4)]}
                         for name in ("app", "background_service")}}
        _assert_perf(idle, idle, "SVC-06")
        regression = copy.deepcopy(idle)
        regression["idle"]["app"]["medians"]["cpu_percent"] = 5
        with self.assertRaisesRegex(RuntimeError, "cpu_percent"):
            _assert_perf(idle, regression, "SVC-06")
        growth = copy.deepcopy(idle)
        growth["idle"]["background_service"]["samples"][-1]["footprint_bytes"] = 13 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "footprint did not settle"):
            _assert_perf(idle, growth, "SVC-06")
