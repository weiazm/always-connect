"""Offline checks for finding the guest menu panel with incomplete OCR."""

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from console import menu_bar_icon
from lifecycle_cases import _open_panel
from protection_cases import _panel_caption


class MenuBarIconTests(unittest.TestCase):
    """Find AlwaysConnect's globe icon regardless of clock shift or macOS item ordering."""

    # 15x11 silhouettes at 2x Retina (drawn as 2x2 pixel blocks from y=14).
    GLOBE = (
        "000257778861000",
        "004752265488300",
        "037301630028720",
        "188877600017460",
        "581147685116173",
        "780063014866055",
        "776360000178236",
        "725840000064856",
        "730785100360296",
        "551714863630094",
        "273700038977891",
    )
    SPOTLIGHT = (
        "000000000000000",
        "000006860000000",
        "000689898600000",
        "006800000860000",
        "068000000086000",
        "068000000086000",
        "068000000086000",
        "006800000860000",
        "000689898660000",
        "000000000088600",
        "000000000008860",
    )
    CONTROL_CENTER = (
        "000000000000000",
        "008888888888000",
        "088888880008800",
        "088888880008800",
        "008888888888000",
        "000000000000000",
        "000000000000000",
        "008888888888000",
        "088888880008800",
        "088888880008800",
        "008888888888000",
    )

    def bar(self, icons, *, bg=230, fg=40, clock=(1746, 1990), badge=False):
        width, height = 2048, 60
        pixels = bytearray([bg]) * (width * height * 3)
        # Left app menu text + right clock text
        for left, right in ((107, 763), clock) if clock else ((107, 763),):
            for y in range(16, 42):
                pixels[(y * width + left) * 3:(y * width + right) * 3] = bytes([fg]) * ((right - left) * 3)
        for sx, pattern in icons:
            for gy, row in enumerate(pattern):
                for gx, ch in enumerate(row):
                    v = int(ch)
                    if v == 0:
                        continue
                    c = max(0, min(255, int(round(bg + (fg - bg) * (v / 9.0)))))
                    for oy in (0, 1):
                        y = 14 + gy * 2 + oy
                        for ox in (0, 1):
                            x = sx + gx * 2 + ox
                            idx = (y * width + x) * 3
                            pixels[idx:idx + 3] = bytes((c, c, c))
            if badge and pattern is self.GLOBE:
                # Colored bottom-right badge extending 4px right, like OTP key or red !
                for y in range(34, 45):
                    for x in range(sx + 22, sx + 34):
                        idx = (y * width + x) * 3
                        pixels[idx:idx + 3] = bytes((220, 60, 40))
        return bytes(pixels), width, height

    def test_the_icon_is_found_wherever_the_clock_puts_it(self):
        for shift in (0, 17, 40):
            x, y = menu_bar_icon(*self.bar([
                (1533 - shift, self.GLOBE),
                (1607 - shift, self.SPOTLIGHT),
                (1681 - shift, self.CONTROL_CENTER),
            ], clock=(1746 - shift, 1990)))
            self.assertAlmostEqual(x * 2048, 1547 - shift, delta=3)
            self.assertLess(y, 1)

    def test_the_icon_is_found_even_when_spotlight_is_to_its_left(self):
        # macOS 27 occasionally places Spotlight left of our status item (OWN-TUN-23).
        for globe_x, icons in (
            (1597, [(1531, self.SPOTLIGHT), (1597, self.GLOBE), (1681, self.CONTROL_CENTER)]),
            (1675, [(1531, self.SPOTLIGHT), (1607, self.CONTROL_CENTER), (1675, self.GLOBE)]),
        ):
            x, y = menu_bar_icon(*self.bar(icons, badge=True))
            self.assertAlmostEqual(x * 2048, globe_x + 17, delta=3)
            self.assertLess(y, 1)

    def test_dark_mode_and_dimmed_globe_still_match(self):
        # Dark menu bar (light icon) and dimmed disconnected globe.
        for bg, fg in ((30, 235), (230, 130)):
            x, _ = menu_bar_icon(*self.bar([
                (1531, self.SPOTLIGHT),
                (1597, self.GLOBE),
                (1681, self.CONTROL_CENTER),
            ], bg=bg, fg=fg))
            self.assertAlmostEqual(x * 2048, 1612, delta=3)

    def test_a_bar_without_the_icon_or_not_drawn_yet_gives_nothing(self):
        self.assertIsNone(menu_bar_icon(*self.bar([
            (1531, self.SPOTLIGHT),
            (1607, self.CONTROL_CENTER),
        ])))
        self.assertIsNone(menu_bar_icon(*self.bar([], clock=(1300, 1990))))
        self.assertIsNone(menu_bar_icon(*self.bar([], clock=None)))


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.screen = Mock(width=1000, height=1000)
        self.frame = ""
        connection = MagicMock()
        self.guest = SimpleNamespace(
            inputs="/guest/fixture",
            graphical_call=Mock(side_effect=lambda _tool, window: SimpleNamespace(
                stdout="0.8 0.02" if window == "menu-button" else self.frame)),
            console=lambda: (connection, "fixture"),
            approve_local_network_prompt=Mock(return_value=False),
        )

        def await_condition(_seconds, message, predicate):
            if not predicate():
                raise RuntimeError(message)

        host = SimpleNamespace(Console=Mock(return_value=self.screen), OCR="ocr", await_condition=await_condition)
        for fixture in (patch("lifecycle_cases._host", return_value=host), patch("lifecycle_cases.time.sleep")):
            fixture.start()
            self.addCleanup(fixture.stop)

    def test_holding_panel_without_toolbar(self):
        rows = [{"text": text} for text in ("网络已拦截", "分流代理", "出口保护", "断线保护")]
        self.screen.text.side_effect = [[], rows, rows, rows]
        read = _open_panel(self.guest)
        self.screen.click.assert_called_once_with(800, 20)
        self.assertEqual(_panel_caption(read(), holding=True), "网络已拦截")

    def test_toolbar_missed_on_the_full_screen_is_read_from_the_panel(self):
        self.frame = "0.6 0.04 0.33 0.5"
        toolbar = [{"text": "诊断包"}, {"text": "恢复网络"}]
        self.screen.text.side_effect = lambda _ocr, region=None, image=None: (
            toolbar if region == (0.6, 0.04, 0.33, 0.5) else [{"text": "分流代理"}])
        self.assertEqual(_open_panel(self.guest)(), toolbar)
        self.screen.click.assert_not_called()

    def test_already_open_panel_with_toolbar(self):
        self.screen.text.return_value = [{"text": "诊断包"}, {"text": "恢复网络"}]
        _open_panel(self.guest)
        self.screen.click.assert_not_called()

    def test_panel_closed_by_the_local_network_prompt_is_opened_again(self):
        prompt = [{"text": "devices on local networks"}]
        panel = [{"text": "诊断包"}, {"text": "恢复网络"}]
        self.screen.text.side_effect = [[], prompt, prompt, [], panel, panel]
        _open_panel(self.guest)
        self.guest.approve_local_network_prompt.assert_called_once_with()
        self.assertEqual(self.screen.click.call_count, 2)

    def test_settings_labels_alone_do_not_confirm_a_panel(self):
        self.screen.text.return_value = [{"text": "分流代理 出口保护 断线保护"}]
        self.screen.screenshot.return_value = b"image"
        with tempfile.TemporaryDirectory() as directory:
            self.guest.evidence_dir = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "panel or its toolbar did not show"):
                _open_panel(self.guest)
            self.assertEqual((Path(directory) / "panel-not-open.png").read_bytes(), b"image")


class OwnTun23PauseOrderTests(unittest.TestCase):
    def test_second_login_pause_checked_before_question_is_answered(self):
        src = (Path(__file__).resolve().parent / "cases_connected.rb").read_text(encoding="utf-8")
        body = src.split("def case_own_tun_23(scratch)", 1)[1].split("\nend\n", 1)[0]
        self.assertIn("before_mark:", body)
        self.assertIn("connected_login_paused('The second login opened the network')", body)
        self.assertLess(body.index("before_mark:"), body.index("connected_login_paused('The second login opened the network')"))
        helper = src.split("def connected_question(", 1)[1].split("\nend\n", 1)[0]
        self.assertLess(helper.index("before_mark&.call"), helper.index('lifecycle_mark(session.id, "question-#{number}")'))
