"""The guest's screen must not depend on the monitors of the Mac that runs it."""

import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import display
import host


class DisplayTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.tart = self.work / "tool/tart.app/Contents/MacOS/tart"
        self.tart.parent.mkdir(parents=True)
        self.tart.write_bytes(b"original")
        self.commands = []

    def run_command(self, arguments, **_):
        self.commands.append(Path(arguments[0]).name)
        if arguments[0] == "/bin/cp":
            copy = Path(arguments[-1]) / "Contents/MacOS/tart"
            copy.parent.mkdir(parents=True)
            copy.write_bytes(self.tart.read_bytes())

    def test_guests_boot_from_a_copy_made_once(self):
        with patch.object(display.subprocess, "run", self.run_command):
            boot, extra = display.runner(self.tart, self.work)
            self.assertEqual(self.commands, ["xcrun", "cp", "codesign"])
            self.assertEqual(display.runner(self.tart, self.work), (boot, extra))
        self.assertEqual(len(self.commands), 3, "the second guest reuses the copy")
        self.assertTrue(boot.is_file() and boot != self.tart)
        self.assertEqual(boot.name, "tart", "the batch lock looks for this process name")
        self.assertEqual(self.tart.read_bytes(), b"original")
        self.assertEqual(list(extra), ["DYLD_INSERT_LIBRARIES"])
        self.assertFalse(list(self.work.glob(".tart-display.*")), "a build folder was left behind")

    def test_another_tart_or_library_gets_its_own_copy(self):
        with patch.object(display.subprocess, "run", self.run_command):
            first, _ = display.runner(self.tart, self.work)
            self.tart.write_bytes(b"newer")
            self.assertNotEqual(display.runner(self.tart, self.work)[0], first)

    def test_the_clone_is_sized_in_pixels(self):
        host = Path(display.__file__).with_name("host.py").read_text()
        self.assertIn('"--display", f"{display.PIXELS[0]}x{display.PIXELS[1]}px"', host)
        self.assertEqual((display.PIXELS, display.MODE), ((2048, 1536), "1024x768@2048x1536"))

    def test_one_hanging_call_after_the_login_is_not_the_end(self):
        replies = [subprocess.TimeoutExpired("guest-display", 6), SimpleNamespace(stdout=json.dumps({"now": display.MODE}))]
        guest = SimpleNamespace(inputs="/guest", graphical_call=Mock(side_effect=replies))
        with patch.object(host.time, "sleep"):
            host.Guest.sharpen_display(guest)
        self.assertEqual(guest.display["now"], display.MODE)
        self.assertLess(3 * guest.graphical_call.call_args.kwargs["timeout"], 45, "room for more than one try")


if __name__ == "__main__":
    unittest.main()
