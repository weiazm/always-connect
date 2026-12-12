import socket
import sys
import tempfile
import unittest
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
            self.assertGreaterEqual(frames.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), usernet.RECEIVE_BUFFER)

    def test_the_pinned_tool_lives_in_the_test_directory(self):
        self.assertEqual(usernet.binary("/w"), Path("/w") / f"tool-gvproxy-{usernet.VERSION}" / "gvproxy")
        self.assertTrue(usernet.URL.startswith("https://github.com/containers/gvisor-tap-vsock/releases/"))
        self.assertRegex(usernet.SHA256, r"\A[0-9a-f]{64}\Z")


if __name__ == "__main__":
    unittest.main()
