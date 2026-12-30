"""UPD-03 and the reinstall of UNI-02 against simulated guests, without starting any."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import host
from lifecycle_cases import GuestCaseFailure
import service_cases


class SimulatedGuest:
    """The App's settings, its keychain item and the installer, with one thing that can go wrong."""

    cli = "alwaysconnect"
    inputs = "/inputs/candidate"

    def __init__(self, candidate, fault=None):
        self.candidate, self.fault = candidate, fault
        self.version = self.secret = None
        self.settings, self.log = {}, []

    def call(self, *args, **_):
        command = [arg for arg in args[1:] if arg != "--json"]
        if command[:2] == ["config", "set"]:
            value = command[3]
            self.settings[command[2]] = json.loads(value) if value.startswith("[") else value == "on"
            return None
        if command[:2] == ["config", "get"]:
            return SimpleNamespace(stdout=json.dumps({"result": {"value": self.settings[command[2]]}}))
        raise AssertionError(f"Unexpected guest command {args}")

    def graphical_call(self, *args, **_):
        if "add-generic-password" in args:
            if self.secret is not None:
                raise AssertionError("The keychain item is already there")
            self.secret = args[args.index("-w") + 1]
            return None
        digest = hashlib.sha256((self.secret or "").encode()).hexdigest()
        return SimpleNamespace(stdout=f"{digest}  -\n")

    def install(self, _guest, _source, version, *, expected=0):
        self.log.append(("install", version, expected))
        if expected:
            if self.fault == "refusal changes settings":
                self.settings["general.approval_card"] = True
            if self.fault == "downgrade replaces the App":
                self.version = version
            return "拒绝降级"
        previous, self.version = self.version, version
        if previous is None:
            self.settings = {"general.approval_card": True, "split.direct.rules": [], "local.direct_paused": False}
            return ""
        if previous in ("0.7.21", "0.7.23") and self.fault != "direct list stays on":
            self.settings["local.direct_paused"] = True
        if previous == "0.7.25" and self.fault == "newer direct list is paused":
            self.settings["local.direct_paused"] = True
        if self.fault == "setting lost":
            self.settings["general.approval_card"] = True
        if self.fault == "direct list lost":
            self.settings["split.direct.rules"] = []
        if self.fault == "keychain item lost":
            self.secret = None
        return ""

    def uninstall(self, _guest, _output):
        self.log.append(("uninstall", self.version))
        self.version = self.secret = None
        self.settings = {}


def published(*tags, **flags):
    return json.dumps([{"tagName": tag, "isDraft": False, "isPrerelease": False, **flags} for tag in tags])


class LowerReleaseTests(unittest.TestCase):
    def lower(self, version, command):
        with patch.object(service_cases, "_host", return_value=SimpleNamespace(command=command)):
            return service_cases._lower_release(version)

    def test_the_newest_published_release_by_number(self):
        rows = (json.loads(published("v0.7.9", "v0.7.24", "v0.7.10", "nightly", "v0.7.12-rc1"))
                + json.loads(published("v0.7.22", isDraft=True)) + json.loads(published("v0.7.23", isPrerelease=True)))
        listed = SimpleNamespace(stdout=json.dumps(rows))
        self.assertEqual(self.lower("0.7.24", lambda *_, **__: listed), "v0.7.10")

    def test_no_list_or_no_older_release_blocks_and_never_asks_git(self):
        def unavailable(*args, **_):
            self.assertEqual(args[0], "gh")
            raise subprocess.CalledProcessError(1, args)

        for command in (unavailable, lambda *_, **__: SimpleNamespace(stdout="not JSON"),
                        lambda *_, **__: SimpleNamespace(stdout=published("v0.7.24"))):
            with self.subTest(command), self.assertRaises(GuestCaseFailure) as raised:
                self.lower("0.7.24", command)
            self.assertEqual(raised.exception.status, "blocked")


class UpgradeTests(unittest.TestCase):
    def upgrade(self, candidate, releases, fault=None):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            staged = work / "input" / "candidate"
            staged.mkdir(parents=True)
            (staged / "app-version").write_text(candidate + "\n")
            guest = SimulatedGuest(candidate, fault)
            host = SimpleNamespace(
                WORK=work, install=lambda *_, **__: guest.version, uninstall_app=guest.uninstall,
                await_condition=lambda _seconds, message, probe: probe() or self.fail(message),
                command=lambda *_, **__: SimpleNamespace(stdout=published(*releases)),
                batch=SimpleNamespace(write_report=lambda *_: None))
            with (patch.multiple(
                    service_cases, _host=lambda: host, _bundle_installer=guest.install,
                    _release=lambda _guest, tag: tag, _open=lambda _: None,
                    _app_control_available=lambda _: True, _job_pid=lambda *_: 7,
                    _automatic_update=lambda *_, **__: {"matching_service": True},
                    _version=lambda _: guest.version, _https=lambda _: 200,
                    _status=lambda _: {"helper": {"matches_bundle": True}})):
                return service_cases._run_upgrade_migration_flow(guest, work), guest

    def test_only_the_pinned_release_while_it_is_the_newest_older_one(self):
        observed, guest = self.upgrade("0.7.24", ["v0.7.24", "v0.7.21"])
        self.assertEqual(guest.log, [("install", "0.7.21", 0), ("install", "0.7.24", 0), ("install", "0.7.21", 1)])
        self.assertTrue(observed["upgrades"]["0.7.21"]["connection_moved"])
        self.assertTrue(observed["downgrade_refused"])

    def test_the_newest_older_release_follows_the_pinned_one(self):
        # The settings of 0.7.23 move too: it still had the retired connection.
        for candidate, newest, moved in (("0.7.26", "0.7.25", False), ("0.7.24", "0.7.23", True)):
            with self.subTest(newest):
                observed, guest = self.upgrade(candidate, [f"v{candidate}", f"v{newest}", "v0.7.21"])
                self.assertEqual(guest.log, [
                    ("install", "0.7.21", 0), ("install", candidate, 0), ("uninstall", candidate),
                    ("install", newest, 0), ("install", candidate, 0), ("install", newest, 1)])
                self.assertEqual({name: row["connection_moved"] for name, row in observed["upgrades"].items()},
                                 {"0.7.21": True, newest: moved})

    def test_each_loss_fails_the_case(self):
        for fault, message in (
            ("setting lost", "0.7.21 did not hand over: general.approval_card$"),
            ("direct list lost", "0.7.21 did not hand over: split.direct.rules$"),
            ("keychain item lost", "0.7.21 did not hand over: keychain item$"),
            ("direct list stays on", "0.7.21 did not hand over: local.direct_paused$"),
            ("newer direct list is paused", "0.7.25 did not hand over: local.direct_paused$"),
            ("downgrade replaces the App", "downgrade refusal"),
            ("refusal changes settings", "refused downgrade changed"),
        ):
            with self.subTest(fault), self.assertRaisesRegex(RuntimeError, message):
                self.upgrade("0.7.26", ["v0.7.26", "v0.7.25", "v0.7.21"], fault)


class ReinstallTests(unittest.TestCase):
    def reinstall(self, service):
        guest = SimpleNamespace()
        with (patch.object(host, "install", return_value="0.7.24"), patch.object(host, "test_dns"),
              patch.object(host, "run_case", return_value=service)):
            return host._reinstall(guest, Path("UNI-02"))

    def test_the_installation_criteria_decide(self):
        self.assertEqual(self.reinstall({"status": "pass", "observed": {"matches_bundle": True}}),
                         {"app_version": "0.7.24", "install": {"matches_bundle": True}})
        for status in ("fail", "blocked"):
            with self.subTest(status), self.assertRaisesRegex(GuestCaseFailure, "failed SVC-01: mismatch") as raised:
                self.reinstall({"status": status, "notes": "mismatch"})
            self.assertEqual(raised.exception.status, status)


if __name__ == "__main__":
    unittest.main()
