"""Userspace networking for test VMs (spec/vm-host-isolation.md 4.1).

Tart's default shared (NAT) networking makes macOS Internet Sharing build a
bridge, turn on IP forwarding and rewrite the host firewall. Test VMs instead
get their network card from gvproxy (gvisor-tap-vsock), a userspace network
stack: guest traffic leaves as ordinary sockets of an unprivileged host
process, so the host's network configuration is never touched.

gvproxy listens on a private unixgram socket. We bind our own datagram
socket, connect it to gvproxy and hand the descriptor to ``tart run
--net-fd``; the socket then carries raw Ethernet frames, one per datagram.
gvproxy leases GUEST_ADDRESS to the clone's MAC address, forwards host
127.0.0.1:<ssh port> to the guest's SSH port and maps HOST_ADDRESS inside the
guest network to host loopback.
"""

import hashlib
import json
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import suppress
from pathlib import Path

VERSION = "0.9.1"
URL = f"https://github.com/containers/gvisor-tap-vsock/releases/download/v{VERSION}/gvproxy-darwin"
SHA256 = "25d14c07b1aa04a99ceca014be7fb723be045a8884320b59e5b14dbe58e1eff3"
# gvproxy's default 192.168.127.0/24 network: router, guest, host loopback.
GATEWAY_ADDRESS = "192.168.127.1"
GUEST_ADDRESS = "192.168.127.2"
HOST_ADDRESS = "192.168.127.254"
# The same router under a second address, for a guest that changes networks.
SECOND_ROUTER = "192.168.127.253"
# A device one router further than the guest's own network, like the modem's
# page at home. It leads to host loopback too, so nothing real is contacted.
SECOND_HOP = "192.168.200.1"
# Virtualization.framework wants a receive buffer at least four times the
# send buffer on a file-handle network attachment; gvproxy uses the same.
SEND_BUFFER = 1 << 20
RECEIVE_BUFFER = 4 << 20
# Older gvproxy builds expect this greeting before the first frame; newer
# ones consume it if present (pkg/transport/unixgram_unix.go).
HANDSHAKE = b"VFKT"
# With two VMs running, gvproxy has taken over 15 s to exit after SIGTERM.
STOP_GRACE = 30


def binary(work):
    return Path(work) / f"tool-gvproxy-{VERSION}" / "gvproxy"


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ensure(work):
    """Return the pinned gvproxy, downloading it over HTTPS on first use."""
    path = binary(work)
    if path.is_file() and _digest(path) == SHA256:
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".download")
    partial.unlink(missing_ok=True)
    subprocess.run(("/usr/bin/curl", "--disable", "--proto", "=https", "--tlsv1.2", "--fail", "--silent",
                    "--show-error", "--location", "--max-time", "300", "--output", str(partial), URL),
                   check=True, timeout=320)
    if _digest(partial) != SHA256:
        partial.unlink()
        raise RuntimeError("The downloaded gvproxy does not match its pinned checksum")
    partial.chmod(0o755)
    partial.replace(path)
    return path


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def configuration(mac, ssh_port):
    """gvproxy's config file. Its built-in lease of GUEST_ADDRESS is for one
    fixed MAC, and Tart gives a clone a new MAC when another running VM uses
    the same one, so each VM's network leases the address to its own MAC.
    gvproxy's own defaults are HOST_ADDRESS in both of the next entries."""
    return {"stack": {"dhcpStaticLeases": {GUEST_ADDRESS: mac},
                      "nat": {HOST_ADDRESS: "127.0.0.1", SECOND_HOP: "127.0.0.1"},
                      "gatewayVirtualIPs": [HOST_ADDRESS, SECOND_ROUTER],
                      "forwards": {f"127.0.0.1:{ssh_port}": f"{GUEST_ADDRESS}:22"}}}


def frame_socket(gvproxy_socket, own_socket):
    """A datagram socket connected to gvproxy, ready for ``tart run --net-fd``."""
    frames = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        frames.bind(str(own_socket))
        frames.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SEND_BUFFER)
        frames.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
        frames.connect(str(gvproxy_socket))
        frames.send(HANDSHAKE)
    except OSError:
        frames.close()
        raise
    return frames


class UserNetwork:
    """One gvproxy per VM. Use as a context manager around the VM's lifetime."""

    def __init__(self, work, log, mac):
        self.work = Path(work)
        self.log = Path(log)
        self.mac = mac
        self.ssh_port = None
        self.process = None
        self.frames = None
        self.directory = None

    @property
    def fd(self):
        return self.frames.fileno()

    def tart_arguments(self):
        return (f"--net-fd={self.fd}",)

    def reopen_frames(self):
        """Re-create the frame socket for a hard-restarted VM on the same gvproxy."""
        if self.directory is None or self.process is None or self.process.poll() is not None:
            raise RuntimeError("Cannot reopen VM frame socket without a running gvproxy")
        if self.frames is not None:
            self.frames.close()
            self.frames = None
        own_socket = self.directory / "vm.sock"
        own_socket.unlink(missing_ok=True)
        self.frames = frame_socket(self.directory / "gvproxy.sock", own_socket)
        return self.frames

    def __enter__(self):
        gvproxy = ensure(self.work)
        # Unix socket paths are limited to 104 bytes; the workspace can be
        # deeper than that, so the sockets live in a private temporary folder.
        self.directory = Path(tempfile.mkdtemp(prefix="acvm-"))
        try:
            listening = self.directory / "gvproxy.sock"
            self.ssh_port = _free_port()
            config = self.directory / "gvproxy.json"  # YAML accepts JSON
            config.write_text(json.dumps(configuration(self.mac, self.ssh_port)))
            with self.log.open("ab") as stream:
                # Stay in the dedicated batch process group so a forced stop
                # can reap the network process along with its guest.
                self.process = subprocess.Popen(
                    (str(gvproxy), "-config", str(config), "-listen-vfkit", f"unixgram://{listening}"),
                    stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
            end = time.monotonic() + 10
            while not listening.exists():
                if self.process.poll() is not None:
                    raise RuntimeError(f"gvproxy exited {self.process.returncode} before listening")
                if time.monotonic() >= end:
                    raise RuntimeError("gvproxy did not create its VM socket")
                time.sleep(0.05)
            self.frames = frame_socket(listening, self.directory / "vm.sock")
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.frames is not None:
            self.frames.close()
            self.frames = None
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=STOP_GRACE)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    self.process.kill()
                # A slow exit must not turn passed cases into blocked ones.
                # A gvproxy that is still running is reported by the batch's
                # host network check, which fails the batch with exit 6.
                with suppress(subprocess.TimeoutExpired):
                    self.process.wait(timeout=STOP_GRACE)
        if self.directory is not None:
            shutil.rmtree(self.directory, ignore_errors=True)
            self.directory = None

    def __exit__(self, *_):
        self.close()
        return False


def running_processes():
    """Names of gvproxy processes still running, for leftover checks."""
    result = subprocess.run(("/usr/bin/pgrep", "-x", "gvproxy"), text=True, capture_output=True, timeout=8)
    return result.stdout.split() if result.returncode == 0 else []


