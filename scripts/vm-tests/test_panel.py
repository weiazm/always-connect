"""Offline checks for finding the guest menu panel with incomplete OCR."""

from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from lifecycle_cases import _open_panel
from protection_cases import _panel_caption


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.screen = Mock(width=1000, height=1000)
        connection = MagicMock()
        self.guest = SimpleNamespace(
            inputs="/guest/fixture",
            graphical_call=Mock(return_value=SimpleNamespace(stdout="0.8 0.02")),
            console=lambda: (connection, "fixture"),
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

    def test_already_open_panel_with_toolbar(self):
        self.screen.text.return_value = [{"text": "诊断包"}, {"text": "恢复网络"}]
        _open_panel(self.guest)
        self.screen.click.assert_not_called()

    def test_settings_labels_alone_do_not_confirm_a_panel(self):
        self.screen.text.return_value = [{"text": "分流代理 出口保护 断线保护"}]
        with self.assertRaisesRegex(RuntimeError, "The guest menu panel did not open"):
            _open_panel(self.guest)
