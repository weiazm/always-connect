"""Prepared-image checks of a clone, without starting guests."""

from concurrent.futures import Future
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import candidate_pool
import host


FIXTURE_SHA = "ab" * 32
ENTRY = {"name": "alwaysconnect-cand-00000000-0000000001", "staged": "0" * 40 + "-" + "1" * 10,
         "version": "1.0", "archive_sha256": "c" * 64, "ready": True, "app_cdhash": "d" * 40,
         "worker_sha256": "e" * 64, "fixture_cert_sha256": FIXTURE_SHA}


def prepared_guest():
    guest = Mock(inputs=f"/Volumes/My Shared Files/input/{ENTRY['staged']}", fixture_trusted=None)
    guest.runner = ("ruby", "guest.rb")
    return guest


class PreparedCloneTests(unittest.TestCase):
    def verify(self, entry, observed, image_checks=None):
        guest = prepared_guest()
        fake_host = SimpleNamespace(fixture_trusted=Mock(return_value=observed),
                                    await_condition=lambda _seconds, _message, _ready: "1.0")
        with patch.object(candidate_pool, "verify_prepared_image") as inline:
            version = candidate_pool.verify_prepared_guest(fake_host, guest, entry, image_checks)
        return version, guest, inline

    def test_clone_skips_trust_only_when_its_keychain_matches_the_image(self):
        version, guest, _ = self.verify(ENTRY, FIXTURE_SHA)
        self.assertEqual((version, guest.fixture_trusted), ("1.0", FIXTURE_SHA))
        _, guest, _ = self.verify(ENTRY, "12" * 32)
        self.assertIsNone(guest.fixture_trusted)
        _, guest, _ = self.verify(ENTRY, None)
        self.assertIsNone(guest.fixture_trusted)
        # Images baked before this field, or whose trust check failed, keep per-clone trust.
        _, guest, _ = self.verify(dict(ENTRY, fixture_cert_sha256=None), FIXTURE_SHA)
        self.assertIsNone(guest.fixture_trusted)

    def test_checks_started_during_login_are_awaited_not_repeated(self):
        done = Future()
        done.set_result(None)
        _, _, inline = self.verify(ENTRY, FIXTURE_SHA, done)
        inline.assert_not_called()
        _, _, inline = self.verify(ENTRY, FIXTURE_SHA)
        inline.assert_called_once()
        failed = Future()
        failed.set_exception(RuntimeError("The prepared guest has a different signed App"))
        with self.assertRaisesRegex(RuntimeError, "different signed App"):
            self.verify(ENTRY, FIXTURE_SHA, failed)

    def test_image_checks_compare_signature_and_worker_digest(self):
        guest = prepared_guest()
        with (
            patch.object(candidate_pool, "_app_cdhash", return_value=ENTRY["app_cdhash"]),
            patch.object(candidate_pool, "_verify_worker") as worker,
        ):
            candidate_pool.verify_prepared_image(guest, ENTRY)
            worker.assert_called_once_with(guest, ENTRY["worker_sha256"])
        with patch.object(candidate_pool, "_app_cdhash", return_value="f" * 40):
            with self.assertRaisesRegex(RuntimeError, "different signed App"):
                candidate_pool.verify_prepared_image(guest, ENTRY)

    def test_ready_entry_accepts_only_a_hex_certificate_digest_or_none(self):
        stage = {key: ENTRY[key] for key in ("staged", "version", "archive_sha256")}
        fake_host = SimpleNamespace()
        for value, accepted in ((FIXTURE_SHA, True), (None, True), ("not-a-digest", False), ("AB" * 32, False)):
            with (
                self.subTest(value=value),
                patch.object(candidate_pool.batch, "require_batch_parent"),
                patch.object(candidate_pool, "_journal_dir", return_value=Path("/nonexistent")),
                patch.object(candidate_pool, "_manifest", return_value=dict(ENTRY, fixture_cert_sha256=value)),
                patch.object(candidate_pool, "_stage_identity", return_value=stage),
                patch.object(candidate_pool, "_local_images", return_value={ENTRY["name"]: {"Running": False}}),
            ):
                if accepted:
                    self.assertEqual(candidate_pool.candidate_for_clone(fake_host, ENTRY["name"])["fixture_cert_sha256"],
                                     value)
                else:
                    with self.assertRaises(RuntimeError):
                        candidate_pool.candidate_for_clone(fake_host, ENTRY["name"])


class FixtureTrustTests(unittest.TestCase):
    def guest(self, *, listed, verified=True):
        def call(*args, **_kwargs):
            if args[0] == "/usr/bin/openssl":
                return SimpleNamespace(stdout="sha256 Fingerprint=" + ":".join(["AB"] * 32) + "\n")
            if args[1] == "find-certificate":
                return SimpleNamespace(stdout=listed)
            if args[1] == "verify-cert" and not verified:
                raise subprocess.CalledProcessError(1, args)
            return SimpleNamespace(stdout="")

        return Mock(inputs="/inputs", fixture_trusted=None, call=Mock(side_effect=call))

    def test_trusted_needs_the_same_hash_in_the_keychain_and_a_passing_ssl_check(self):
        listed = f"SHA-256 hash: {'AB' * 32}\nSHA-1 hash: {'CD' * 20}\n"
        self.assertEqual(host.fixture_trusted(self.guest(listed=listed)), FIXTURE_SHA)
        self.assertIsNone(host.fixture_trusted(self.guest(listed=f"SHA-256 hash: {'12' * 32}\n")))
        self.assertIsNone(host.fixture_trusted(self.guest(listed="")))
        self.assertIsNone(host.fixture_trusted(self.guest(listed=listed, verified=False)))

    def test_prepared_trust_skips_only_the_staged_certificate(self):
        guest = self.guest(listed="")
        guest.fixture_trusted = FIXTURE_SHA
        host.trust_fixture_certificate(guest)
        guest.call.assert_not_called()
        # Another certificate, such as a CSTP gateway's CA, is still trusted on the clone.
        guest.call.side_effect = RuntimeError("stop before the trust prompt")
        with self.assertRaisesRegex(RuntimeError, "stop before"):
            host.trust_fixture_certificate(guest, "/inputs/ca.pem")


if __name__ == "__main__":
    unittest.main()
