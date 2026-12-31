"""Exercise the reuse gate with guest command stubs only."""

import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import reuse_gate


HOST = SimpleNamespace(
    FALLBACK_FILE="/guest/private/deadline.json",
    FALLBACK_JOB="system/test-fallback",
    GUEST_PROBE_HOST="probe.example",
    PROTECTION_ANCHOR="com.apple/300.AlwaysConnect",
)
BOOT = "8ab1f77c-3328-43e2-88c2-9bd215d4a8cb"
PRIVATE = "sample-private-configuration.example"
ROUTES = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.0.0.1           UGScg                 en0
10                 link#4             UCS                   en0      !
10.0.0.1/32        link#4             UCS                   en0      !
10.0.0.1           0:1:2:3:4:5        UHLWIir               en0   1199
127                127.0.0.1          UCS                   lo0
"""
IPV6_ROUTES = """Internet6:
Destination                        Gateway                        Flags               Netif Expire
::1                                ::1                            UHL                   lo0
"""
LO0 = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
    inet 127.0.0.1 netmask 0xff000000
    inet6 ::1 prefixlen 128
"""
EN0 = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    inet 10.0.0.2 netmask 0xffffff00 broadcast 10.0.0.255
    inet6 fe80::1234%en0 prefixlen 64 secured scopeid 0x4
"""
SCUTIL_DNS = """DNS configuration

resolver #1
  nameserver[0] : 192.168.127.1
  if_index : 4 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  flags    : Request A records

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.127.1
  if_index : 4 (en0)
  flags    : Scoped, Request A records
"""
PS_OUTPUT = """/sbin/launchd
/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect
/Library/PrivilegedHelperTools/AlwaysConnectHelper
"""
KEYCHAIN_SEARCH = '    "/Users/vmtest/Library/Keychains/login.keychain-db"\n'
KEYCHAIN_FILES = "login.keychain-db\n"


def reply(stdout):
    return SimpleNamespace(stdout=stdout)


class Guest:
    name = "alwaysconnect-test-0011223344"
    runner = ("/usr/bin/ruby", "/guest/input/scripts/vm-tests/guest.rb")
    cli = "/guest/input/scripts/alwaysconnect"
    installed_version = "0.7.0"

    def __init__(self):
        self.marker = "alwaysconnect-test-guest"
        self.boot = BOOT
        self.app_version = self.installed_version
        self.signature = "a" * 40
        self.status = {
            "version": self.app_version,
            "connection": {"state": "disconnected", "engine": "own"},
            "waiting": None,
            "helper": {"installed": True, "matches_bundle": True, "updating": False},
            "drop_protection": {"on": True, "holding": False},
            "split": {"direct": True, "proxy": False, "proxy_running": False},
            "egress": {"on": False, "active": False},
        }
        self.deadline = "absent"
        self.job = "\tstate = not running"
        self.rules = ""
        self.routes = ROUTES
        self.lo0 = LO0
        self.en0 = EN0
        self.proxy_dns = "No such key"
        self.scutil_dns = SCUTIL_DNS
        self.ac_services = ""
        self.ps_output = PS_OUTPUT
        self.keychain_search = KEYCHAIN_SEARCH
        self.keychain_files = KEYCHAIN_FILES
        self.keychain_items = ""
        self.keychain_cstp_system = ""
        self.digest = "b" * 64
        self.tls = "200 0 1.1.1.1"
        self.tls_route = "gateway: 10.0.0.1\ninterface: en0\n"
        self.commands = []

    def call(self, *args, **kwargs):
        self.commands.append(("call", *args))
        if args == (*self.runner, "identity"):
            return reply(self.marker)
        if args == ("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"):
            return reply(self.boot)
        if args == (*self.runner, "verify"):
            return reply(self.app_version)
        if args == ("/bin/sh", "-ec", reuse_gate._SIGNATURE, "reuse-gate", reuse_gate.lifecycle.APP):
            return reply(self.signature)
        if args == (self.cli, "--json", "status"):
            if isinstance(self.status, Exception):
                raise self.status
            return reply(json.dumps(self.status))
        if args == ("/bin/sh", "-ec", reuse_gate._NETWORK):
            scutil_dns = self.scutil_dns.pop(0) if isinstance(self.scutil_dns, list) and len(self.scutil_dns) > 1 else (
                self.scutil_dns[0] if isinstance(self.scutil_dns, list) else self.scutil_dns)
            ps_output = self.ps_output.pop(0) if isinstance(self.ps_output, list) and len(self.ps_output) > 1 else (
                self.ps_output[0] if isinstance(self.ps_output, list) else self.ps_output)
            return reply(reuse_gate._SEPARATOR.join((
                self.routes, IPV6_ROUTES, self.lo0, self.en0, self.proxy_dns,
                scutil_dns, self.ac_services, ps_output,
            )))
        if args == ("/bin/sh", "-ec", reuse_gate._KEYCHAIN):
            return reply(reuse_gate._SEPARATOR.join((
                self.keychain_search, self.keychain_files, self.keychain_items, self.keychain_cstp_system,
            )))
        if args == ("/usr/bin/ruby", "-e", reuse_gate._CONFIG_DIGEST, self.cli):
            return reply(self.digest)
        if args[0] == "/usr/bin/curl":
            assert args[1:4] == ("--disable", "--noproxy", "*")
            assert args[-1] == "https://probe.example/"
            assert "--insecure" not in args and "--resolve" not in args
            assert args[args.index("--proto") + 1] == "-all,https"
            if isinstance(self.tls, Exception):
                raise self.tls
            return reply(self.tls)
        if args[:3] == ("/sbin/route", "-n", "get"):
            return reply(self.tls_route)
        raise AssertionError(f"unexpected guest call {args}")

    def root(self, *args, **kwargs):
        self.commands.append(("root", *args))
        if args[:2] == ("/bin/sh", "-c") and args[-1] == HOST.FALLBACK_FILE:
            return reply(self.deadline)
        if args == ("/bin/launchctl", "print", HOST.FALLBACK_JOB):
            job = self.job.pop(0) if isinstance(self.job, list) and len(self.job) > 1 else (
                self.job[0] if isinstance(self.job, list) else self.job)
            return reply(job)
        if args == ("/bin/sh", "-ec", reuse_gate._ANCHORS, "reuse-gate",
                    HOST.PROTECTION_ANCHOR, "com.apple/301.AlwaysConnectProxy"):
            assert "-sr" in args[2] and "-sn" in args[2]
            return reply("present" if self.rules else "absent")
        raise AssertionError(f"unexpected guest root call {args}")


class ReuseGateTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(reuse_gate.lifecycle, "_host", return_value=HOST)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.guest = Guest()
        self.baseline = reuse_gate.snapshot(HOST, self.guest)
        self.guest.commands.clear()

    def verdict(self):
        return reuse_gate.verify(HOST, self.guest, self.baseline)

    def assert_rejected(self, error, *, without_tls=True):
        result = self.verdict()
        self.assertIs(result["ok"], False)
        self.assertIn(error, result["errors"])
        self.assertNotIn(PRIVATE, json.dumps(result))
        if without_tls:
            self.assertFalse(any("/usr/bin/curl" in cmd for cmd in self.guest.commands))
        return result

    def test_clean_boot_and_saved_offline_state(self):
        self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.assertNotIn(self.guest.digest, repr(self.baseline))

    def test_never_runs_privileged_checks_without_guest_identity(self):
        self.guest.marker = PRIVATE
        self.assert_rejected("Guest identity unavailable")
        self.assertEqual(self.guest.commands, [("call", *self.guest.runner, "identity")])

    def test_baseline_is_pinned_to_the_same_boot_before_root_checks(self):
        self.guest.boot = "a4bc4107-2a6b-4360-8e6a-964fcb4aa664"
        self.assert_rejected("Baseline belongs to another guest boot")
        self.assertTrue(all(cmd[0] == "call" for cmd in self.guest.commands))

    def test_status_missing_fields_and_non_boolean_flags_fail_closed(self):
        self.guest.status["split"]["proxy_running"] = 0
        self.assert_rejected("Split proxy is on or running")
        del self.guest.status["split"]["proxy_running"], self.guest.status["split"]["proxy"]
        self.assert_rejected("Incomplete App status")

    def test_missing_baseline_does_not_issue_guest_commands(self):
        self.assertEqual(reuse_gate.verify(HOST, self.guest, None),
                         {"ok": False, "errors": ["Guest baseline unavailable"]})
        self.assertEqual(self.guest.commands, [])

    def test_live_connection_and_mismatched_helper_are_rejected(self):
        self.guest.status["connection"]["state"] = "reconnecting"
        self.guest.status["helper"]["matches_bundle"] = False
        result = self.assert_rejected("Guest is not disconnected")
        self.assertIn("Background service is missing or mismatched", result["errors"])

    def test_guest_command_failures_are_redacted(self):
        self.guest.status = subprocess.CalledProcessError(1, [PRIVATE], output=PRIVATE, stderr=PRIVATE)
        self.assert_rejected("App control status unavailable")

    def test_snapshot_failure_is_also_redacted(self):
        self.guest.rules = PRIVATE
        with self.assertRaisesRegex(reuse_gate.ReuseGateError, "^Project PF rules remain$"):
            reuse_gate.snapshot(HOST, self.guest)

    def test_fallback_deadline_and_active_worker_block_reuse(self):
        # Deadline file still present fails immediately (no settling wait).
        with patch.object(reuse_gate.time, "sleep") as sleep_mock:
            self.guest.deadline = "present"
            self.assert_rejected("Guest network fallback deadline file remains")
            sleep_mock.assert_not_called()

        # Deadline file gone, worker transiently exiting within 3 s -> passes.
        self.guest.deadline = "absent"
        self.guest.job = ["\tstate = running\n\tpid = 124", "\tstate = running\n\tpid = 124", "\tstate = spawn scheduled"]
        with patch.object(reuse_gate, "_POLL_INTERVAL", 0.0):
            self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.guest.commands.clear()

        # Deadline file gone, worker stays running past 3 s -> distinct worker error.
        self.guest.job = "\tstate = running\n\tpid = 124"
        clock = [0.0]

        def fake_monotonic():
            return clock[0]

        def fake_sleep(dt):
            clock[0] += dt

        with patch.object(reuse_gate.time, "monotonic", side_effect=fake_monotonic), \
             patch.object(reuse_gate.time, "sleep", side_effect=fake_sleep):
            self.assert_rejected("Guest network fallback worker is still running")
            self.assertGreaterEqual(clock[0], reuse_gate._FALLBACK_SETTLE_SECONDS)

        self.guest.job = "\tstate = spawn scheduled"
        self.assertEqual(self.verdict(), {"ok": True, "errors": []})

    def test_transient_exiting_process_and_dns_propagation_settle(self):
        # Transient dying process settles within 2 s.
        self.guest.ps_output = [PS_OUTPUT + "/usr/sbin/tcpdump\n", PS_OUTPUT]
        with patch.object(reuse_gate, "_POLL_INTERVAL", 0.0):
            self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.guest.commands.clear()

        # Transient unicast DNS propagation settles within 2 s.
        self.guest.ps_output = PS_OUTPUT
        self.guest.scutil_dns = [
            SCUTIL_DNS + "\nresolver #4\n  domain : transient.example\n  nameserver[0] : 10.99.88.77\n  if_index : 5 (en1)\n",
            SCUTIL_DNS,
        ]
        with patch.object(reuse_gate, "_POLL_INTERVAL", 0.0):
            self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.guest.commands.clear()

        # Residual AlwaysConnect DNS key fails immediately without waiting.
        self.guest.scutil_dns = SCUTIL_DNS
        self.guest.ac_services = "subKey [0] = State:/Network/Service/AlwaysConnect/DNS\n"
        with patch.object(reuse_gate.time, "sleep") as sleep_mock:
            self.assert_rejected("AlwaysConnect DNS registration remains")
            sleep_mock.assert_not_called()
        self.guest.ac_services = ""

    def test_pf_redirect_is_residue_even_with_a_clean_status(self):
        self.guest.rules = f"rdr from {PRIVATE} to any"
        self.assert_rejected("Project PF rules remain")

    def test_rejects_route_or_alias_drift_and_ignores_neighbor_cache(self):
        self.guest.routes += "10.0.0.8 0:1:2:3:4:8 UHLWIi en0 900\n"
        self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.guest.commands.clear()
        self.guest.routes += "203.0.113.0/24 127.0.0.1 UGS lo0\n"
        self.assert_rejected("Guest routes changed")
        self.guest.routes = ROUTES
        self.guest.lo0 += "    inet 203.0.113.31 netmask 0xffffffff\n"
        self.assert_rejected("Guest interface aliases changed")
        self.guest.lo0 = LO0
        self.guest.en0 += "    inet 192.0.2.54 netmask 0xffffffff\n"
        self.assert_rejected("Guest interface aliases changed")

    def test_baseline_cannot_accept_live_proxy_dns_or_synthetic_route(self):
        self.guest.proxy_dns = PRIVATE
        self.assert_rejected("Proxy DNS registration remains")
        self.guest.proxy_dns = "No such key"
        self.guest.routes += "198.19.128/17 127.0.0.1 UGS lo0\n"
        with self.assertRaisesRegex(reuse_gate.ReuseGateError, "Synthetic proxy route remains"):
            reuse_gate.snapshot(HOST, self.guest)

    def test_detects_app_or_private_settings_change(self):
        self.guest.signature = "c" * 40
        self.assert_rejected("Installed App changed")
        self.guest.signature = "a" * 40
        self.guest.digest = "c" * 64
        result = self.assert_rejected("Private config changed")
        self.assertNotIn(self.guest.digest, json.dumps(result))

    def test_requires_validated_tls_on_the_physical_route(self):
        self.guest.tls = "200 60 1.1.1.1"
        self.assert_rejected("Direct TLS probe failed", without_tls=False)
        self.guest.tls = "200 0 198.19.128.1"
        self.assert_rejected("Direct TLS probe reached a non-public IPv4 address", without_tls=False)
        self.guest.tls = "200 0 1.1.1.1"
        self.guest.tls_route = "gateway: 10.0.0.1\ninterface: utun0\n"
        self.assert_rejected("TLS probe route differs from the physical default", without_tls=False)

    def test_curl_failure_preserves_exit_code_without_private_details(self):
        self.guest.tls = subprocess.CalledProcessError(28, [PRIVATE], stderr=PRIVATE)
        self.assert_rejected("Direct TLS probe exited 28", without_tls=False)

    def test_dns_drift_is_reported_with_redacted_structure_and_ignores_mdns(self):
        # Transient mDNS block additions must not fail reuse_gate.
        self.guest.scutil_dns = SCUTIL_DNS + "\nresolver #3\n  domain : 254.169.in-addr.arpa\n  options : mdns\n"
        self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.guest.commands.clear()

        # Dynamic reachability bit changes without resolver changes stay clean.
        self.guest.scutil_dns = SCUTIL_DNS.replace("0x00020002", "0x00000002")
        self.assertEqual(self.verdict(), {"ok": True, "errors": []})
        self.guest.commands.clear()

        # Residual AlwaysConnect DNS service key is rejected explicitly.
        self.guest.ac_services = "subKey [0] = State:/Network/Service/AlwaysConnect/DNS\n"
        self.assert_rejected("AlwaysConnect DNS registration remains")
        self.guest.ac_services = ""

        # Unicast DNS drift includes redacted structural diff without leaking raw domain/IP.
        self.guest.scutil_dns = SCUTIL_DNS + (
            f"\nresolver #4\n  domain : {PRIVATE}\n  nameserver[0] : 10.99.88.77\n  if_index : 5 (en1)\n"
        )
        with patch.object(reuse_gate, "_NETWORK_SETTLE_SECONDS", 0.0):
            result = self.verdict()
        self.assertIs(result["ok"], False)
        self.assertEqual(len(result["errors"]), 1)
        err = result["errors"][0]
        self.assertTrue(err.startswith("Guest DNS state changed ("), err)
        self.assertIn("added=scoped:en1:dom=1:search=0:ns=[private-v4]", err)
        self.assertNotIn(PRIVATE, err)
        self.assertNotIn("10.99.88.77", err)

    def test_rejects_residual_tunnel_proxy_gate_or_capture_processes(self):
        with patch.object(reuse_gate, "_NETWORK_SETTLE_SECONDS", 0.0):
            for proc in ("/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect",
                         "/Library/PrivilegedHelperTools/AlwaysConnect-proxy/bin/alwaysconnect-proxy",
                         "/usr/sbin/tcpdump",
                         "alwaysconnect-gate"):
                with self.subTest(proc=proc):
                    self.guest.ps_output = PS_OUTPUT + proc + "\n"
                    self.assert_rejected("Residual tunnel or capture processes remain")

    def test_rejects_leftover_cstp_keychain_or_changed_app_keychain_entries(self):
        self.guest.keychain_files = KEYCHAIN_FILES + "cstp-0123456789.keychain-db\n"
        self.assert_rejected("Temporary CSTP keychain remains")
        self.guest.keychain_files = KEYCHAIN_FILES
        self.guest.keychain_search = KEYCHAIN_SEARCH + '    "/Users/vmtest/Library/Keychains/cstp-0123456789.keychain-db"\n'
        self.assert_rejected("Temporary CSTP keychain remains")
        self.guest.keychain_search = KEYCHAIN_SEARCH
        self.guest.keychain_items = '    "svce"<blob>="com.alwaysconnect.app"|    "acct"<blob>="vault"\n'
        self.assert_rejected("Guest keychain state changed")
        self.guest.keychain_items = ""
        self.guest.keychain_cstp_system = "SHA-256 hash: " + "a" * 64 + "\n"
        self.assert_rejected("Temporary CSTP CA remains in System.keychain")


if __name__ == "__main__":
    unittest.main()
