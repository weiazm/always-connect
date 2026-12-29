"""No-VM end-to-end staging check for the guest test-only sing-box server.

Verifies host.stage_proxy_test_server builds/reuses the pinned sing-box server,
stages it into guest inputs with 0755 permissions and zero host-path dependency,
forbids shipping it inside AlwaysConnect.app, integrates with retention cleanup,
and proves the EXACT staged inputs/sing-box-test-server completes a real HY2
loopback round-trip + auth/pin rejection with alwaysconnect-proxy and parses
cleanly through Ruby's vm_hysteria_connection_times.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host
import regression_retention


def _free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _socks5_connect(proxy_port, user, password, dest_host, dest_port, timeout=5.0):
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    # Greeting: VER=5, NMETHODS=1, USER/PASS=2
    sock.sendall(b"\x05\x01\x02")
    if sock.recv(2) != b"\x05\x02":
        sock.close()
        raise RuntimeError("SOCKS5 server did not accept username/password auth")
    ub, pb = user.encode(), password.encode()
    sock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
    if sock.recv(2) != b"\x01\x00":
        sock.close()
        raise RuntimeError("SOCKS5 username/password auth failed")
    hb = dest_host.encode()
    req = bytes([5, 1, 0, 3, len(hb)]) + hb + dest_port.to_bytes(2, "big")
    sock.sendall(req)
    hdr = sock.recv(4)
    if len(hdr) < 4:
        sock.close()
        raise RuntimeError("truncated SOCKS5 reply")
    rep = hdr[1]
    atyp = hdr[3]
    if atyp == 1:
        sock.recv(6)
    elif atyp == 3:
        n = sock.recv(1)[0]
        sock.recv(n + 2)
    elif atyp == 4:
        sock.recv(18)
    return sock, rep


class ProxyServerStagingTests(unittest.TestCase):
    def test_retention_and_outage_reason_match_unified_engine(self):
        self.assertIn("sing-box-test-server", regression_retention.STAGED_FILES)
        log = "\n".join([
            "2026-12-19T10:00:01Z managed proxy[0]: 连不上服务器（连接超时或不可达）",
            "2026-12-19T10:00:02Z split proxy: 经代理打开 vm-hysteria.example 失败：TLS 握手中断（服务器关闭或重置连接）",
            "2026-12-19T10:00:03Z hysteria2[0]: UDP 出不去",
        ])
        self.assertEqual(
            host.hysteria_outage_reason(log, "2026-12-19T10:00:00Z", "2026-12-19T10:00:01Z"),
            {"at": "2026-12-19T10:00:01Z", "reason": "连不上服务器（连接超时或不可达）"},
        )
        self.assertEqual(
            host.hysteria_outage_reason(log, "2026-12-19T10:00:01Z", "2026-12-19T10:00:02Z"),
            {"at": "2026-12-19T10:00:02Z", "reason": "TLS 握手中断（服务器关闭或重置连接）"},
        )
        self.assertEqual(
            host.hysteria_outage_reason(log, "2026-12-19T10:00:00Z", "2026-12-19T10:00:05Z"),
            {"at": "2026-12-19T10:00:03Z", "reason": "UDP 出不去"},
        )

    @unittest.skipUnless(sys.platform == "darwin", "macOS staging test")
    def test_stage_and_real_hy2_loopback_from_staged_guest_inputs(self):
        with tempfile.TemporaryDirectory(prefix="ac-vm-stage-") as td:
            root = Path(td)
            inputs = root / "inputs"
            scripts_dir = inputs / "scripts/vm-tests"
            scripts_dir.mkdir(parents=True)

            # 1. Stage the test-only server via host.stage_proxy_test_server (real path)
            staged = host.stage_proxy_test_server(inputs)
            self.assertEqual(staged, inputs / "sing-box-test-server")
            self.assertTrue(staged.is_file() and not staged.is_symlink())
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o755)
            # Reuse check: cached binary mtime must stay unchanged on second stage call.
            version = host.pinned_sing_box_version()
            cached = host.REPO / ".local-build/sing-box-cache" / f"sing-box-test-server-{version}-darwin-{platform.machine()}"
            mtime_before = cached.stat().st_mtime_ns
            host.stage_proxy_test_server(inputs)
            self.assertEqual(cached.stat().st_mtime_ns, mtime_before)

            # 2. verify_staged_app must reject any App containing sing-box-test-server,
            #    and the real built App (if present) must not contain it.
            built_app = host.REPO / ".local-build/AlwaysConnect.app"
            if built_app.is_dir():
                self.assertEqual(list(built_app.rglob("sing-box-test-server")), [])
                self.assertFalse((built_app / "Contents/Resources/hysteria").exists())
            fake_app = root / "Fake.app"
            for comp in (
                "Contents/MacOS/AlwaysConnect",
                "Contents/Library/LaunchDaemons/AlwaysConnectHelper",
                "Contents/Resources/openconnect/bin/openconnect",
                "Contents/Resources/openconnect/bin/alwaysconnect-gate",
                "Contents/Resources/proxy-engine/bin/alwaysconnect-proxy",
                "Contents/Resources/proxy-engine/bin/sing-box-test-server",
            ):
                p = fake_app / comp
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"#!/bin/sh\n")
                # Not left to the umask: the regression runner's is 077.
                os.chmod(p.parent, 0o755)
                os.chmod(p, 0o755)
            # Verify our forbidden-file guard fires (after codesign stub or direct check).
            with unittest.mock.patch.object(host, "command"):
                with self.assertRaisesRegex(RuntimeError, "sing-box-test-server"):
                    host.verify_staged_app(fake_app)

            # 3. Generate the exact guest fixture TLS certificate in inputs/
            tls_cnf = inputs / "fixture-tls.cnf"
            tls_cnf.write_text(
                "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = tls\n"
                f"[dn]\nCN = {host.FIXTURE_CERTIFICATE_NAME}\n"
                "[tls]\nbasicConstraints = critical,CA:TRUE\n"
                "keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign\n"
                "extendedKeyUsage = serverAuth\n"
                "subjectAltName = DNS:vm-proxy.example,DNS:vm-hysteria.example,IP:127.0.0.1\n"
            )
            subprocess.run(
                ["/usr/bin/openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                 "-days", "2", "-config", str(tls_cnf),
                 "-keyout", str(inputs / "fixture-key.pem"),
                 "-out", str(inputs / "fixture-cert.pem")],
                check=True, capture_output=True,
            )
            der = subprocess.run(
                ["/usr/bin/openssl", "x509", "-in", str(inputs / "fixture-cert.pem"), "-outform", "DER"],
                check=True, capture_output=True,
            ).stdout
            leaf_pin_b64 = base64.b64encode(hashlib.sha256(der).digest()).decode()
            wrong_pin_b64 = base64.b64encode(bytes([0xAB] * 32)).decode()

            # 4. Copy guest Ruby helpers into inputs/scripts/vm-tests (no host path!)
            for rb in ("cases_proxy.rb", "cases_hysteria.rb"):
                shutil.copy2(host.REPO / "scripts/vm-tests" / rb, scripts_dir / rb)

            # 5. Start a local TCP echo origin
            origin_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            origin_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            origin_sock.bind(("127.0.0.1", 0))
            origin_sock.listen(16)
            origin_port = origin_sock.getsockname()[1]
            origin_stop = threading.Event()

            def serve_origin():
                origin_sock.settimeout(0.2)
                while not origin_stop.is_set():
                    try:
                        conn, _ = origin_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        data = conn.recv(1024)
                        if data:
                            conn.sendall(b"ECHO:" + data)
                    finally:
                        conn.close()

            origin_thread = threading.Thread(target=serve_origin, daemon=True)
            origin_thread.start()

            # 6. Locate or build alwaysconnect-proxy client binary
            engine_bin = built_app / "Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
            if not engine_bin.is_file() or not os.access(engine_bin, os.X_OK):
                engine_out = root / "engine-out"
                subprocess.run(
                    ["/bin/bash", str(host.REPO / "scripts/bundle-proxy-engine.sh"), str(engine_out), "-"],
                    check=True, capture_output=True,
                )
                engine_bin = engine_out / "bin/alwaysconnect-proxy"

            # 7. Launch staged inputs/sing-box-test-server using the EXACT vm_hysteria_server
            #    config shape and relative path (ALWAYSCONNECT_VM_PROXY_TEST_SERVER unset!)
            hy2_port = _free_udp_port()
            srv_log = root / "server.log"
            srv_cfg = root / "server.json"
            srv_cfg.write_text(json.dumps({
                "log": {"level": "info", "timestamp": True},
                "inbounds": [{
                    "type": "hysteria2", "tag": "hy2-in",
                    "listen": "127.0.0.1", "listen_port": hy2_port,
                    "users": [{"password": "vm-fixture-auth"}],
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(inputs / "fixture-cert.pem"),
                        "key_path": str(inputs / "fixture-key.pem"),
                    },
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}],
                "route": {
                    "rules": [{
                        "domain_suffix": ["vm-hysteria.example"],
                        "port": [origin_port],
                        "action": "route",
                        "outbound": "direct",
                        "override_address": "127.0.0.1",
                    }],
                    "final": "block",
                },
            }))

            # Verify cases_proxy.rb's relative resolution from inputs/scripts/vm-tests resolves
            # strictly to inputs/sing-box-test-server without ANY env var or host path.
            env_clean = {k: v for k, v in os.environ.items() if k != "ALWAYSCONNECT_VM_PROXY_TEST_SERVER"}
            resolved_path = subprocess.run(
                ["/usr/bin/ruby", "-e",
                 f'dir = {str(scripts_dir)!r}; puts File.expand_path("../../sing-box-test-server", dir)'],
                check=True, capture_output=True, text=True, env=env_clean,
            ).stdout.strip()
            self.assertEqual(Path(resolved_path).resolve(), staged.resolve())

            srv_proc = None
            eng_proc = None
            try:
                with open(srv_log, "w") as lf:
                    srv_proc = subprocess.Popen(
                        [resolved_path, "run", "-c", str(srv_cfg)],
                        stdout=lf, stderr=subprocess.STDOUT, env=env_clean,
                    )
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    if srv_proc.poll() is not None:
                        self.fail(f"staged sing-box-test-server exited early:\n{srv_log.read_text()}")
                    if "sing-box started" in srv_log.read_text():
                        break
                    time.sleep(0.05)
                else:
                    self.fail(f"staged sing-box-test-server never became ready:\n{srv_log.read_text()}")

                # Start alwaysconnect-proxy with 3 entrances: valid, wrong-pass, wrong-pin
                p_ok, p_pw, p_pin = _free_tcp_port(), _free_tcp_port(), _free_tcp_port()
                eng_cfg = {
                    "log": {"level": "warn", "timestamp": False},
                    "inbounds": [
                        {"type": "socks", "tag": "in-ok", "listen": "127.0.0.1", "listen_port": p_ok,
                         "users": [{"username": "u0", "password": "p0"}]},
                        {"type": "socks", "tag": "in-pw", "listen": "127.0.0.1", "listen_port": p_pw,
                         "users": [{"username": "u1", "password": "p1"}]},
                        {"type": "socks", "tag": "in-pin", "listen": "127.0.0.1", "listen_port": p_pin,
                         "users": [{"username": "u2", "password": "p2"}]},
                    ],
                    "outbounds": [
                        {"type": "block", "tag": "reject"},
                        {"type": "hysteria2", "tag": "out-ok", "server": "127.0.0.1", "server_port": hy2_port,
                         "password": "vm-fixture-auth",
                         "tls": {"enabled": True, "server_name": "vm-proxy.example",
                                 "certificate_sha256": [leaf_pin_b64]}},
                        {"type": "hysteria2", "tag": "out-pw", "server": "127.0.0.1", "server_port": hy2_port,
                         "password": "wrong-password",
                         "tls": {"enabled": True, "server_name": "vm-proxy.example",
                                 "certificate_sha256": [leaf_pin_b64]}},
                        {"type": "hysteria2", "tag": "out-pin", "server": "127.0.0.1", "server_port": hy2_port,
                         "password": "vm-fixture-auth",
                         "tls": {"enabled": True, "server_name": "vm-proxy.example",
                                 "certificate_sha256": [wrong_pin_b64]}},
                    ],
                    "route": {
                        "rules": [
                            {"inbound": ["in-ok"], "outbound": "out-ok"},
                            {"inbound": ["in-pw"], "outbound": "out-pw"},
                            {"inbound": ["in-pin"], "outbound": "out-pin"},
                        ],
                        "final": "reject",
                    },
                }
                eng_proc = subprocess.Popen(
                    [str(engine_bin), "run", "-c", "stdin"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                eng_proc.stdin.write(json.dumps(eng_cfg).encode())
                eng_proc.stdin.close()
                # Wait for local SOCKS5 ports to listen
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", p_ok), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)

                # Helper to call Ruby's vm_hysteria_connection_times(log) from staged cases_hysteria.rb
                def ruby_conn_times():
                    code = (
                        f'require "json"; require "time"; '
                        f'load {str(scripts_dir / "cases_hysteria.rb")!r}; '
                        f'puts JSON.generate(vm_hysteria_connection_times({str(srv_log)!r}))'
                    )
                    out = subprocess.run(["/usr/bin/ruby", "-e", code], check=True, capture_output=True, text=True).stdout
                    return json.loads(out)

                # A. Valid HY2 round-trip through staged sing-box-test-server
                sock, rep = _socks5_connect(p_ok, "u0", "p0", "vm-hysteria.example", origin_port)
                self.assertEqual(rep, 0x00, f"expected SOCKS5 success via staged server, got {rep:#x}")
                sock.sendall(b"staged-hy2-ok")
                self.assertEqual(sock.recv(64), b"ECHO:staged-hy2-ok")
                sock.close()

                times_after_ok = ruby_conn_times()
                self.assertGreaterEqual(len(times_after_ok), 1, f"vm_hysteria_connection_times missed HY2 session:\n{srv_log.read_text()}")
                self.assertGreater(times_after_ok[0], 1_700_000_000_000.0)

                # B. Wrong password -> 0x82 and ZERO new authenticated sessions
                sock_pw, rep_pw = _socks5_connect(p_pw, "u1", "p1", "vm-hysteria.example", origin_port)
                sock_pw.close()
                self.assertEqual(rep_pw, 0x82, f"expected 0x82 auth failure, got {rep_pw:#x}")
                self.assertEqual(len(ruby_conn_times()), len(times_after_ok))

                # C. Wrong pin -> 0x81 and ZERO new authenticated sessions
                sock_pin, rep_pin = _socks5_connect(p_pin, "u2", "p2", "vm-hysteria.example", origin_port)
                sock_pin.close()
                self.assertEqual(rep_pin, 0x81, f"expected 0x81 cert failure, got {rep_pin:#x}")
                self.assertEqual(len(ruby_conn_times()), len(times_after_ok))
            finally:
                if eng_proc:
                    if eng_proc.poll() is None:
                        eng_proc.terminate()
                        eng_proc.wait(timeout=5)
                    for stream in (eng_proc.stdout, eng_proc.stderr):
                        if stream:
                            stream.close()
                if srv_proc and srv_proc.poll() is None:
                    srv_proc.terminate()
                    srv_proc.wait(timeout=5)
                origin_stop.set()
                origin_sock.close()
                origin_thread.join(timeout=2)


if __name__ == "__main__":
    program = unittest.main(exit=False)
    res = program.result
    if not res.wasSuccessful() or res.skipped or res.testsRun < 2:
        if res.skipped:
            sys.stderr.write(f"FAIL: direct staging check must not skip tests ({len(res.skipped)} skipped)\n")
        elif res.testsRun < 2:
            sys.stderr.write(f"FAIL: expected at least 2 staging tests, ran {res.testsRun}\n")
        sys.exit(1)
