import copy
import unittest
from unittest.mock import Mock, patch

from quality_system_cases import _assert_perf
from quality_ui_cases import GuestUI, _neighboring_caption, _parse_rate, _proxy_menu_health, _speed_regions


def row(text, x, y):
    return {"text": text, "x": x, "y": y}


class QualityObservations(unittest.TestCase):
    def test_speed_uses_the_download_on_each_lane(self):
        width, height = 2048, 1536
        pixels = bytearray([155]) * (width * height * 3)

        def ink(left, right, center, half=0.005):
            for y in range(round((center - half) * height), round((center + half) * height)):
                for x in range(round(left * width), round(right * width)):
                    pixels[(y * width + x) * 3:(y * width + x) * 3 + 3] = b"\x30\x30\x30"

        # "↓ 2.1 MB/s" over "↑ 6 KB/s": an arrow, a space, then the value.
        proxy, direct = 0.55, 0.55 + 35 / 768
        ink(0.713, 0.7203, proxy)
        ink(0.7257, 0.78, proxy)
        ink(0.728, 0.78, proxy + 0.018, 0.004)
        frame = (bytes(pixels), width, height)
        screen = [
            row("分流代理", 0.66, 0.23), row("分流直连", 0.66, 0.4),
            row("代理", 0.651, proxy), row("85 ms", 0.653, proxy + 0.017),
            row("直连", 0.651, direct), row("50 ms", 0.653, direct + 0.017),
            row("↓ 2.1 MB/s", 0.748, proxy), row("↑ 6 KB/s", 0.755, proxy + 0.018),
            row("空闲", 0.77, direct + 0.0085),
        ]
        regions = _speed_regions(screen, frame)
        self.assertEqual(set(regions), {"代理", "直连"})
        self.assertIsNone(regions["直连"])
        x, y, wide, high = regions["代理"]
        self.assertTrue(0.7203 < x < 0.7257 and x + wide > 0.78)
        self.assertTrue(y < proxy - 0.005 and proxy + 0.005 < y + high < proxy + 0.014)
        # Icons read as characters.
        icons = [row({"代理": "Q 代理", "直连": "入 直连"}.get(r["text"], r["text"]), r["x"], r["y"]) for r in screen]
        self.assertEqual(set(_speed_regions(icons, frame)), {"代理", "直连"})
        # A direct way that is down shows no speed at all.
        down = [row("不通", 0.652, direct + 0.018) if r["text"] in ("空闲", "50 ms") else r for r in screen]
        self.assertEqual(_speed_regions(down, frame), regions)
        # A lane without a speed or the word for none has not been read yet.
        unread = [r for r in screen if r["text"] != "空闲"]
        self.assertEqual(set(_speed_regions(unread, frame)), {"代理"})
        self.assertEqual(_speed_regions([r for r in screen if r["text"] != "直连"], frame), {})
        self.assertEqual(_parse_rate("2.1 MB/s"), 2_100_000)
        self.assertEqual(_parse_rate("0 B/S"), 0)
        self.assertIsNone(_parse_rate("↑ 6 KB/s"))
        self.assertIsNone(_parse_rate("• O B/s"))
        self.assertEqual(_parse_rate("O B/s"), 0)

    def test_panel_survives_the_local_network_question(self):
        asked = [row("Allow “AlwaysConnect” to find", 0.5, 0.29), row("devices on local networks?", 0.5, 0.31)]
        panel = [row("网络仍处暂停", 0.7, 0.1)]
        guest = Mock()
        guest.approve_local_network_prompt.return_value = True
        reads = iter([asked, panel])
        with patch("quality_ui_cases._open_panel", return_value=lambda: next(reads)) as opened:
            self.assertEqual(GuestUI(guest).panel()(), panel)
        self.assertEqual(opened.call_count, 2)
        # The question can also come before the panel is up. Without one, a
        # panel that does not open stays a failure.
        with patch("quality_ui_cases._open_panel", side_effect=[RuntimeError("closed"), lambda: panel]):
            self.assertEqual(GuestUI(guest).panel()(), panel)
        guest.approve_local_network_prompt.return_value = False
        with patch("quality_ui_cases._open_panel", side_effect=RuntimeError("closed")), self.assertRaises(RuntimeError):
            GuestUI(guest).panel()

    def test_expect_dismisses_covering_local_network_prompt(self):
        asked = [row("Allow “AlwaysConnect” to find", 0.5, 0.29), row("devices on local networks?", 0.5, 0.31)]
        dialog = [row("以后也允许从加拿大出去？", 0.5, 0.45)]
        guest = Mock()
        guest.approve_local_network_prompt.return_value = True
        ui = GuestUI(guest)
        reads = iter([asked, dialog])
        with patch("quality_ui_cases._host") as host:
            host.return_value.await_condition.side_effect = lambda _seconds, _desc, fn: fn()
            self.assertTrue(ui.text("以后也允许从加拿大出去", read=lambda: next(reads)))
        guest.approve_local_network_prompt.assert_called_once_with()

    def test_panel_survives_covering_keychain_prompt(self):
        asked = [
            row("AlwaysConnect wants to access key", 0.50, 0.24),
            row('"com.alwaysconnect.app" in your keychain.', 0.52, 0.26),
            row('To allow this, enter the "login" keychain password.', 0.51, 0.29),
        ]
        panel = [row("出口保护", 0.67, 0.30), row("正常 · VM SOCKS5", 0.80, 0.30)]

        class FakeGuest:
            def __init__(self):
                self.dismissed = 0

            def dismiss_blocking_prompts(self):
                self.dismissed += 1
                return True

        guest = FakeGuest()
        reads = iter([asked, panel])
        with patch("quality_ui_cases._open_panel", return_value=lambda: next(reads)) as opened:
            self.assertEqual(GuestUI(guest).panel()(), panel)
        self.assertEqual(guest.dismissed, 1)
        self.assertEqual(opened.call_count, 2)

    def test_settings_scrolls_back_to_top_when_heading_was_scrolled_off(self):
        # DNS-23: Settings opened with the Connection tab left scrolled down.
        from contextlib import contextmanager
        guest = Mock()
        ui = GuestUI(guest)
        screen = Mock(width=2048, height=1536)
        scrolls = []
        screen.scroll_down.side_effect = lambda x, y, ticks: scrolls.append((x, y, ticks))

        @contextmanager
        def fake_screen():
            yield screen

        ui.screen = fake_screen
        ui.bounds = Mock(return_value=(0.2, 0.1, 0.5, 0.7))
        ui.labels = Mock(return_value=[row("连接", 0.35, 0.13)])
        ui.point = Mock()
        # First check (before scrolling) and first scroll step miss; second scroll step reveals heading.
        ui.rows = Mock(side_effect=[
            [row("自定义公司域名", 0.4, 0.4)],
            [row("自定义公司域名", 0.4, 0.4)],
            [row("打开 App 时自动连接", 0.4, 0.25)],
        ])
        with patch("quality_ui_cases._host") as host:
            def fake_await(_seconds, desc, fn):
                res = fn()
                if not res:
                    raise RuntimeError(desc)
                return res

            host.return_value.await_condition.side_effect = fake_await
            bounds = ui.settings("连接", reopen=False)
        self.assertEqual(bounds, (0.2, 0.1, 0.5, 0.7))
        self.assertEqual(len(scrolls), 2)
        self.assertTrue(all(ticks < 0 for _, _, ticks in scrolls))

    def test_proxy_health_is_associated_with_the_named_row(self):
        rows = [row("VM SOCKS5", 0.35, 0.27), row("正常", 0.33, 0.3),
                row("VM second SOCKS5", 0.37, 0.36), row("连不上", 0.34, 0.39)]
        self.assertTrue(_neighboring_caption(rows, "VM second SOCKS5", ["连不上"]))
        self.assertFalse(_neighboring_caption(rows, "VM SOCKS5", ["连不上"]))
        menu = [row("VM SOCKS5：正常 · 2 ms", 0.75, 0.2), row("VM second SOCKS5: 1 ms", 0.76, 0.23)]
        self.assertTrue(_proxy_menu_health(menu, "VM SOCKS5", "正常"))
        self.assertTrue(_proxy_menu_health(menu, "VM second SOCKS5", "正常"))
        self.assertFalse(_proxy_menu_health(menu, "VM second SOCKS5", "连不上"))

    def test_performance_comparison_rejects_median_regression_and_growth(self):
        metrics = {"footprint_bytes": 4 * 1024**2, "cpu_percent": 0.0, "idle_wakeups_per_second": 1}
        run = {phase: {name: {"medians": metrics.copy(), "samples": [metrics.copy() for _ in range(4)]}
                       for name in ("app", "background_service")}
               for phase in ("disabled", "protected_idle", "protected_active", "recovered")}
        _assert_perf(run, run)
        for name, value in (("cpu_percent", 2), ("idle_wakeups_per_second", 11)):  # 11: a 10 Hz timer left running
            regression = copy.deepcopy(run)
            regression["disabled"]["app"]["medians"][name] = value
            with self.assertRaisesRegex(RuntimeError, name):
                _assert_perf(run, regression)
        growth = copy.deepcopy(run)
        growth["protected_idle"]["background_service"]["samples"][-1]["footprint_bytes"] = 13 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "footprint did not settle"):
            _assert_perf(run, growth)
        kept = copy.deepcopy(run)
        kept["recovered"]["app"]["medians"]["footprint_bytes"] = 13 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "retained more than 8 MiB"):
            _assert_perf(kept, kept)
