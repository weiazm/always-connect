import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import usernet  # noqa: E402


class UserNetworkTests(unittest.TestCase):
    def test_the_guest_address_follows_the_clone_mac_and_ssh_stays_on_loopback(self):
        config = usernet.configuration("86:95:e7:17:c6:8c", 50123)
        stack = config["stack"]
        self.assertEqual(stack["dhcpStaticLeases"], {usernet.GUEST_ADDRESS: "86:95:e7:17:c6:8c"})
        self.assertEqual(stack["forwards"], {"127.0.0.1:50123": f"{usernet.GUEST_ADDRESS}:22"})
        # Nothing listens on the host's other interfaces.
        self.assertTrue(all(key.startswith("127.0.0.1:") for key in stack["forwards"]))

    def test_the_frame_socket_greets_gvproxy_and_carries_datagrams(self):
        with tempfile.TemporaryDirectory(prefix="acvm-", dir="/tmp") as directory:
            peer = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.addCleanup(peer.close)
            peer.bind(str(Path(directory) / "gvproxy.sock"))
            frames = usernet.frame_socket(Path(directory) / "gvproxy.sock", Path(directory) / "vm.sock")
            self.addCleanup(frames.close)
            self.assertEqual(peer.recv(64), usernet.HANDSHAKE)
            frames.send(b"frame")
            self.assertEqual(peer.recv(64), b"frame")
            if sys.platform == "darwin":
                # Linux caps the buffer at net.core.rmem_max; the gvproxy
                # socket only runs on macOS.
                self.assertGreaterEqual(frames.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), usernet.RECEIVE_BUFFER)

    def test_a_slow_gvproxy_exit_is_left_to_the_host_check(self):
        network = usernet.UserNetwork("/w", "/w/log", "86:95:e7:17:c6:8c")
        network.process = subprocess.Popen((sys.executable, "-c",
                                            "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"))
        self.addCleanup(network.process.kill)
        time.sleep(0.3)  # let the child install its handler
        with patch.object(usernet, "STOP_GRACE", 0.2), \
             patch.object(network.process, "kill") as kill:  # stands in for a process that will not exit
            network.close()
        kill.assert_called_once()
        self.assertIsNone(network.process.poll())

    def test_the_pinned_tool_lives_in_the_test_directory(self):
        self.assertEqual(usernet.binary("/w"), Path("/w") / f"tool-gvproxy-{usernet.VERSION}" / "gvproxy")
        self.assertTrue(usernet.URL.startswith("https://github.com/containers/gvisor-tap-vsock/releases/"))
        self.assertRegex(usernet.SHA256, r"\A[0-9a-f]{64}\Z")


if __name__ == "__main__":
    unittest.main()
