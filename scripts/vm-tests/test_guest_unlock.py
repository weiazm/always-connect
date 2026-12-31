import subprocess
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import MagicMock, Mock, call, patch

import console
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

    def test_the_local_network_prompt_is_answered_after_the_checkup_is_over(self):
        guest = Mock()
        guest.ssh_args.return_value = ("ssh",)
        guest.approve_local_network_prompt.side_effect = [False, False, True]
        probe = MagicMock()
        probe.__enter__.return_value.poll.return_value = 0
        with patch.object(host.subprocess, "Popen", return_value=probe), patch.object(host.time, "sleep"):
            self.assertTrue(host.prepare_idle_checkup(guest))
        self.assertEqual(guest.approve_local_network_prompt.call_count, 3)

    def approve(self, rows, matches):
        screen = Mock(width=2048, height=1536)
        screen.text.return_value = rows
        guest = Mock()
        guest.console.return_value = (MagicMock(), "secret")
        with (patch.object(host, "Console", return_value=screen), patch.object(host, "password", return_value="fixture"),
              patch.object(host.time, "sleep")):
            return host.Guest.approve_password_prompt(guest, matches), screen

    def test_answers_the_macos_27_administrator_prompt(self):
        # Read by console-ocr from a macOS 27.3.1 guest.
        rows = [{"text": text, "x": x, "y": y} for x, y, text in (
            (0.493, 0.192, "Allow administrator access for"), (0.456, 0.214, '"AlwaysConnect"?'),
            (0.493, 0.391, "Enter your password to continue"), (0.462, 0.413, 'with "AlwaysConnect".'),
            (0.751, 0.345, "安装"), (0.415, 0.471, "vmtest"), (0.422, 0.518, "Password"),
            (0.499, 0.576, "Allow Access"), (0.499, 0.623, "Don't Allow"))]
        approved, screen = self.approve(rows, host.admin_access_prompt)
        self.assertTrue(approved)
        screen.macro.assert_called_once_with("fixture")
        self.assertEqual(screen.click.call_args_list, [call(864, 796), call(1022, 885)])

    def test_leaves_another_apps_administrator_prompt_alone(self):
        rows = [{"text": text, "x": 0.5, "y": 0.5} for text in (
            "Allow administrator access for", '"Terminal"?', "Enter your password to continue", "Password")]
        approved, screen = self.approve(rows, host.admin_access_prompt)
        self.assertFalse(approved)
        screen.macro.assert_not_called()

    def test_opening_the_app_waits_out_a_launch_services_refusal(self):
        guest = Mock()
        refused = subprocess.CalledProcessError(1, "open", stderr="_LSOpenURLsWithCompletionHandler() failed with error -600.")
        guest.graphical_call.side_effect = [refused, None]
        with patch.object(host.time, "sleep"):
            host.Guest.open_app(guest)
        self.assertEqual(guest.graphical_call.call_count, 2)
        guest.graphical_call.side_effect = subprocess.CalledProcessError(1, "open", stderr="no such file")
        with self.assertRaises(subprocess.CalledProcessError):
            host.Guest.open_app(guest)

    def test_a_silent_text_query_is_started_again(self):
        silent = subprocess.TimeoutExpired("console-ocr", 6)
        with (patch.object(console.subprocess, "check_output", side_effect=[silent, b"[]"]) as query,
              redirect_stdout(StringIO())):
            self.assertEqual(console.run_ocr(["console-ocr", "frame.png"]), b"[]")
        self.assertEqual(query.call_count, 2)
        with (patch.object(console.subprocess, "check_output", side_effect=silent), redirect_stdout(StringIO()),
              self.assertRaises(subprocess.TimeoutExpired)):
            console.run_ocr(["console-ocr", "frame.png"])

    def test_dismisses_covering_local_network_prompt_before_password_prompt(self):
        # UI-03 (06:34): macOS Local Network prompt overlaid the upper half of the
        # administrator password dialog, hiding its header while leaving Password /
        # Allow Access / Don't Allow visible below.
        covered_rows = [{"text": text, "x": x, "y": y} for x, y, text in (
            (0.49, 0.30, 'Allow "AlwaysConnect" to find'),
            (0.49, 0.33, "devices on local networks?"),
            (0.44, 0.44, "Don’t Allow"),
            (0.56, 0.44, "Allow"),
            (0.42, 0.52, "Password"),
            (0.50, 0.58, "Allow Access"),
            (0.50, 0.62, "Don't Allow"),
        )]
        approved, screen = self.approve(covered_rows, host.admin_access_prompt)
        self.assertFalse(approved)
        screen.macro.assert_not_called()
        screen.click.assert_called_once_with(round(0.56 * 2048), round(0.44 * 1536))

    def test_dismisses_covering_keychain_prompt_in_unified_handler(self):
        # EGR-16: macOS login-keychain prompt covered the open menu panel.
        keychain_rows = [{"text": text, "x": x, "y": y} for x, y, text in (
            (0.496, 0.239, "AlwaysConnect wants to access key"),
            (0.521, 0.260, '"com.alwaysconnect.app" in your keychain.'),
            (0.511, 0.290, 'To allow this, enter the "login" keychain password.'),
            (0.414, 0.341, "Password:"),
            (0.432, 0.399, "Always Allow"),
            (0.565, 0.399, "Deny"),
            (0.654, 0.398, "Allow"),
        )]
        screen = Mock(width=2048, height=1536)
        with patch.object(host, "password", return_value="fixture"), patch.object(host.time, "sleep"):
            self.assertTrue(host.Guest._dismiss_blocking_prompt(screen, keychain_rows))
        screen.macro.assert_called_once_with("fixture")
        self.assertEqual(screen.click.call_args_list, [
            call(round(0.414 * 2048), round(0.341 * 1536)),
            call(round(0.432 * 2048), round(0.399 * 1536)),
        ])

    def test_ignores_desktop_text_without_the_lock_screen(self):
        screen = Mock(width=2000, height=1500)
        screen.text.return_value = [
            {"text": "vmtest", "x": 0.5, "y": 0.85},
            {"text": "Terminal", "x": 0.04, "y": 0.02},
        ]
        self.assertFalse(host.Guest.unlock_screen(screen))
        screen.macro.assert_not_called()
