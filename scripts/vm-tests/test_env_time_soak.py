"""Offline unit tests for C-08 (ENV-*), C-09 (TIME-*) and C-10 (SOAK-*) test harnesses."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest

RUNNER = Path(__file__).resolve().parent
if str(RUNNER) not in sys.path:
    sys.path.insert(0, str(RUNNER))

import env_time_soak_cases  # noqa: E402
import host as vm_host  # noqa: E402
import protection_cases  # noqa: E402


class EnvTimeSoakHarnessTest(unittest.TestCase):
    def test_short_lived_client_cert_signing_matches_requested_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            before = int(time.time())
            expires = vm_host.stage_cstp_identities(directory, "192.168.127.254", client_valid_seconds=35)
            after = int(time.time())
            self.assertIsNotNone(expires)
            self.assertGreaterEqual(expires, before + 30)
            self.assertLessEqual(expires, after + 40)
            self.assertTrue((directory / "client.p12").is_file())
            self.assertTrue((directory / "client.pem").is_file())
            dates = subprocess.run(
                ["/usr/bin/openssl", "x509", "-in", str(directory / "client.pem"), "-noout", "-dates"],
                check=True, capture_output=True, text=True,
            ).stdout
            self.assertIn("notBefore=", dates)
            self.assertIn("notAfter=", dates)

    def test_soak_cycles_parsing(self):
        self.assertEqual(env_time_soak_cases.soak_cycles(20, {}), 20)
        self.assertEqual(env_time_soak_cases.soak_cycles(200, {"ALWAYSCONNECT_SOAK_CYCLES": "50"}), 50)
        with self.assertRaises(ValueError):
            env_time_soak_cases.soak_cycles(20, {"ALWAYSCONNECT_SOAK_CYCLES": "0"})
        with self.assertRaises(ValueError):
            env_time_soak_cases.soak_cycles(20, {"ALWAYSCONNECT_SOAK_CYCLES": "abc"})

    def test_observer_supports_env_time_soak_and_overlap_sample(self):
        proc = subprocess.run(["/usr/bin/ruby", "-c"], input=protection_cases._OBSERVER,
                              text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ENV-0[1-8]", protection_cases._OBSERVER)
        self.assertIn("TIME-0[1-4]", protection_cases._OBSERVER)
        self.assertIn("SOAK-0[12]", protection_cases._OBSERVER)
        self.assertIn("overlap-sample", protection_cases._OBSERVER)
        self.assertIn("soak-metrics-", protection_cases._OBSERVER)

    def test_soak_compare_metrics_enforces_all_v8_ceilings(self):
        harness = f"""
require 'json'
load {(RUNNER / 'cases_soak.rb').as_posix()!r}
baseline = {{
  'helper' => {{ 'pid' => 100, 'fds' => 40, 'threads' => 12, 'mem_mib' => 24.0, 'idlew_per_s' => 1.0 }},
  'app' => {{ 'pid' => 200, 'fds' => 60, 'threads' => 15, 'mem_mib' => 48.0, 'idlew_per_s' => 2.0 }},
  'log_total_mib' => 0.5,
  'pf_rules_total' => 0,
  'leftover_routes' => [],
  'leftover_utuns' => ['utun0', 'utun1']
}}
ok_after = {{
  'helper' => {{ 'pid' => 100, 'fds' => 44, 'threads' => 13, 'mem_mib' => 30.0, 'idlew_per_s' => 2.0 }},
  'app' => {{ 'pid' => 200, 'fds' => 65, 'threads' => 17, 'mem_mib' => 58.0, 'idlew_per_s' => 4.0 }},
  'log_total_mib' => 2.1,
  'pf_rules_total' => 0,
  'leftover_routes' => [],
  'leftover_utuns' => ['utun0', 'utun1']
}}
bad_after = {{
  'helper' => {{ 'pid' => 100, 'fds' => 70, 'threads' => 20, 'mem_mib' => 55.0, 'idlew_per_s' => 12.0 }},
  'app' => {{ 'pid' => 200, 'fds' => 90, 'threads' => 25, 'mem_mib' => 90.0, 'idlew_per_s' => 15.0 }},
  'log_total_mib' => 31.0,
  'pf_rules_total' => 3,
  'leftover_routes' => ['198.19.128.1 link#9 UHS utun7'],
  'leftover_utuns' => ['utun0', 'utun1', 'utun7']
}}
puts JSON.generate({{
  ok: soak_compare_metrics(baseline, ok_after, SOAK_SHORT_LIMITS),
  bad: soak_compare_metrics(baseline, bad_after, SOAK_SHORT_LIMITS)
}})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"]["ok"], out["ok"])
        self.assertFalse(out["bad"]["ok"])
        violations = "\n".join(out["bad"]["violations"])
        for needle in (
            "helper_fds", "app_fds", "helper_threads", "app_threads",
            "helper_mem_mib", "app_mem_mib", "helper_idlew", "app_idlew",
            "log_total_mib", "leftover_pf_rules", "leftover_routes", "leaked utun",
        ):
            self.assertIn(needle, violations)

    def test_faults_rb_declares_all_new_env_and_time_faults(self):
        text = (RUNNER / "faults.rb").read_text(encoding="utf-8")
        for fault in ("ipv6-only", "mtu-cap", "dhcp-renew-ip", "other-vpn",
                      "system-pac", "internet-sharing", "block-udp", "timezone"):
            self.assertIn(f"'{fault}' =>", text)
        self.assertIn("offset.between?(-7200, 7200) && offset != 0", text)
        self.assertIn("mode == 'hotspot'", text)


if __name__ == "__main__":
    unittest.main()
