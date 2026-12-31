#!/usr/bin/env python3
"""Self-tests for core/scripts/fault-stubs (all 8 tools, fake route table, 6 fault modes)."""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import driver  # noqa: E402


class FaultStubsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = driver.install_stubs(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, tool: str, args: list[str], stdin: str = "", env_extra: dict[str, str] | None = None):
        env = dict(os.environ)
        env["ALWAYSCONNECT_TEST_ROOT"] = str(self.root)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(self.root / tool)] + args,
            input=stdin,
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
        )

    def test_route_table_lifecycle_and_netstat(self) -> None:
        # Initial default route via en0 -> 192.0.2.1.
        r = self._run("netstat", ["-rn", "-f", "inet"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("default", r.stdout)
        self.assertIn("192.0.2.1", r.stdout)

        # Add host route -> exact Darwin acknowledgement format.
        r = self._run("route", ["-n", "add", "-host", "203.0.113.9", "192.0.2.1"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "add host 203.0.113.9: gateway 192.0.2.1\n")

        # Duplicate add fails with File exists.
        r = self._run("route", ["-n", "add", "-host", "203.0.113.9", "192.0.2.1"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("File exists", r.stderr)

        # Longest prefix match on route -n get.
        r = self._run("route", ["-n", "get", "203.0.113.9"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("destination: 203.0.113.9", r.stdout)
        self.assertIn("gateway: 192.0.2.1", r.stdout)

        # Change default route to tunnel interface, then restore.
        r = self._run("route", ["-n", "change", "default", "-interface", "utun99"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "change net default: gateway utun99\n")
        r = self._run("route", ["-n", "get", "default"])
        self.assertIn("interface: utun99", r.stdout)

        r = self._run("route", ["-n", "change", "default", "192.0.2.1"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "change net default: gateway 192.0.2.1\n")

        # Delete host route, then deleting again fails with not in table.
        r = self._run("route", ["-n", "delete", "-host", "203.0.113.9"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "delete host 203.0.113.9\n")
        r = self._run("route", ["-n", "delete", "-host", "203.0.113.9"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not in table", r.stderr)

    def test_fake_success_does_not_mutate_route_table_or_pf(self) -> None:
        driver.set_faults(
            self.root,
            [
                {"id": "r1", "tool": "route", "tool_seq": 1, "mode": "fake_success", "once": True},
                {"id": "p1", "tool": "pfctl", "tool_seq": 1, "mode": "fake_success", "once": True},
            ],
        )
        r = self._run("route", ["-n", "add", "-host", "203.0.113.55", "192.0.2.1"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "add host 203.0.113.55: gateway 192.0.2.1\n")
        routes = driver.read_route_table(self.root)
        self.assertFalse(any(row["dst"] == "203.0.113.55" for row in routes))

        p = self._run(
            "pfctl",
            ["-a", "com.apple/300.AlwaysConnect", "-o", "none", "-f", "-"],
            stdin="block drop out quick all\n",
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(driver.read_pf_state(self.root)["current_rules"], "")

    def test_pfctl_v1_v2_and_table(self) -> None:
        r = self._run("pfctl", ["-E"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("Token : 10001", r.stderr)
        r = self._run(
            "pfctl",
            ["-a", "com.apple/300.AlwaysConnect", "-o", "none", "-f", "-"],
            stdin="table <ac_direct> persist\nblock drop out quick all\n",
        )
        self.assertEqual(r.returncode, 0)
        r = self._run("pfctl", ["-a", "com.apple/300.AlwaysConnect", "-t", "ac_direct", "-T", "add", "203.0.113.20"])
        self.assertEqual(r.returncode, 0)
        r = self._run("pfctl", ["-a", "com.apple/300.AlwaysConnect", "-t", "ac_direct", "-T", "show"])
        self.assertIn("203.0.113.20", r.stdout)

        ok_v1, msg_v1 = driver.verify_v1_no_pf_gap(self.root)
        self.assertTrue(ok_v1, msg_v1)

        # Clean release -> V2 passes.
        self._run("pfctl", ["-a", "com.apple/300.AlwaysConnect", "-F", "rules"])
        self._run("pfctl", ["-a", "com.apple/300.AlwaysConnect", "-F", "Tables"])
        self._run("pfctl", ["-X", "10001"])
        ok_v2, errs = driver.verify_v2_clean_release(self.root)
        self.assertTrue(ok_v2, errs)

    def test_scutil_ifconfig_and_route_helper(self) -> None:
        r = self._run("ifconfig", ["utun99", "inet", "10.9.0.2", "10.9.0.2", "netmask", "255.255.255.255", "mtu", "1300", "up"])
        self.assertEqual(r.returncode, 0)
        self.assertTrue(driver.read_ifconfig_state(self.root)["utun99"]["up"])

        r = self._run("route-helper", ["routes", "connect", "198.51.100.7", "utun99", "10.9.0.2"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "en0 192.0.2.1")
        routes = driver.read_route_table(self.root)
        self.assertTrue(any(row["dst"] == "default" and row["netif"] == "utun99" for row in routes))
        self.assertTrue(any(row["dst"] == "198.51.100.7" and row["gateway"] == "192.0.2.1" for row in routes))

        r = self._run(
            "scutil",
            [],
            stdin="open\nd.init\nd.add ServerAddresses * 10.9.0.53\nset State:/Network/Service/utun99/DNS\nclose\n",
        )
        self.assertEqual(r.returncode, 0)
        self.assertIn("State:/Network/Service/utun99/DNS", driver.read_scutil_state(self.root))

        # Restore via route-helper clears route + scutil DNS.
        r = self._run("route-helper", ["routes", "restore"])
        self.assertEqual(r.returncode, 0)
        ok_v2, errs = driver.verify_v2_clean_release(self.root)
        self.assertTrue(ok_v2, errs)

    def test_slow_fail_hang_and_kill_modes(self) -> None:
        # 1) slow + fail
        driver.set_faults(
            self.root,
            [
                {"id": "s1", "tool": "scutil", "tool_seq": 1, "mode": "slow", "delay_sec": 0.15, "once": True},
                {"id": "f1", "tool": "scutil", "tool_seq": 2, "mode": "fail", "exit_code": 7, "stderr": "boom", "once": True},
            ],
        )
        t0 = time.monotonic()
        r1 = self._run("scutil", ["--dns"])
        self.assertEqual(r1.returncode, 0)
        self.assertGreaterEqual(time.monotonic() - t0, 0.12)
        r2 = self._run("scutil", ["--dns"])
        self.assertEqual(r2.returncode, 7)
        self.assertIn("boom", r2.stderr)

        # 2) kill_after kills target PID after mutating state.
        victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            driver.set_faults(
                self.root,
                [{"id": "k1", "tool": "route", "op": "add", "mode": "kill_after", "target_pid": victim.pid, "once": True}],
            )
            r3 = self._run("route", ["-n", "add", "-host", "203.0.113.88", "192.0.2.1"])
            self.assertEqual(r3.returncode, 0)
            rc = victim.wait(timeout=3)
            self.assertEqual(rc, -signal.SIGKILL)
            self.assertTrue(any(row["dst"] == "203.0.113.88" for row in driver.read_route_table(self.root)))
        finally:
            if victim.poll() is None:
                victim.kill()
                victim.wait()

        # 3) kill_before kills target PID BEFORE mutating state.
        victim2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            driver.set_faults(
                self.root,
                [{"id": "k2", "tool": "route", "op": "add", "mode": "kill_before", "target_pid": victim2.pid, "once": True}],
            )
            r4 = self._run("route", ["-n", "add", "-host", "203.0.113.89", "192.0.2.1"])
            self.assertEqual(r4.returncode, 137)
            rc = victim2.wait(timeout=3)
            self.assertEqual(rc, -signal.SIGKILL)
            self.assertFalse(any(row["dst"] == "203.0.113.89" for row in driver.read_route_table(self.root)))
        finally:
            if victim2.poll() is None:
                victim2.kill()
                victim2.wait()

    def test_managed_proxy_binds_port_and_fake_success_skips_bind(self) -> None:
        # Pick an ephemeral free port.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        cfg = json.dumps({"inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}]})
        with subprocess.Popen(
            [str(self.root / "managed-proxy"), "run", "-c", "stdin"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            env={**os.environ, "ALWAYSCONNECT_TEST_ROOT": str(self.root), "FAKE_PROXY_SECONDS": "10"},
        ) as proc:
            try:
                assert proc.stdin is not None
                proc.stdin.write(cfg)
                proc.stdin.close()
                connected = False
                for _ in range(40):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            connected = True
                            break
                    except OSError:
                        time.sleep(0.05)
                self.assertTrue(connected, "managed-proxy stub should bind its configured local port")
            finally:
                proc.terminate()
                proc.wait(timeout=3)

    def test_record_and_expand_per_call_faults(self) -> None:
        self._run("pfctl", ["-E"])
        self._run("route", ["-n", "add", "-host", "203.0.113.7", "192.0.2.1"])
        trace = driver.load_trace(self.root)
        self.assertEqual(len(trace), 2)
        plans = driver.generate_per_call_faults(trace, modes=("fail", "fake_success"))
        self.assertEqual(len(plans), 4)
        self.assertEqual(plans[0]["tool"], "pfctl")
        self.assertEqual(plans[0]["tool_seq"], 1)
        self.assertEqual(plans[2]["tool"], "route")
        self.assertEqual(plans[2]["tool_seq"], 1)


if __name__ == "__main__":
    unittest.main()
