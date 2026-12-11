import unittest
from unittest.mock import Mock, patch

import host


class GuestUnlockTest(unittest.TestCase):
    def test_recognizes_a_filled_password_field_on_the_guest_lock_screen(self):
        screen = Mock(width=2000, height=1500)
        screen.text.return_value = [
            {"text": "ABC", "x": 0.9, "y": 0.02},
            {"text": "vmtest", "x": 0.5, "y": 0.85},
        ]
        with patch.object(host, "password", return_value="fixture"):
            self.assertTrue(host.Guest.unlock_screen(screen))
        screen.click.assert_called_once_with(1000, 1346)
        screen.macro.assert_called_once_with("<cmd-down>a<cmd-up>fixture<enter><wait3s>")

    def test_uses_the_visible_password_field(self):
        screen = Mock(width=2000, height=1500)
        screen.text.return_value = [
            {"text": "vmtest", "x": 0.5, "y": 0.7},
            {"text": "Enter Password", "x": 0.5, "y": 0.75},
        ]
        with patch.object(host, "password", return_value="fixture"):
            self.assertTrue(host.Guest.unlock_screen(screen))
        screen.click.assert_called_once_with(1000, 1125)

    def test_ignores_desktop_text_without_the_lock_screen(self):
        screen = Mock(width=2000, height=1500)
        screen.text.return_value = [
            {"text": "vmtest", "x": 0.5, "y": 0.85},
            {"text": "Terminal", "x": 0.04, "y": 0.02},
        ]
        self.assertFalse(host.Guest.unlock_screen(screen))
        screen.macro.assert_not_called()
