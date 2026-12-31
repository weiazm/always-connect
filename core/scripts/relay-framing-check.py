#!/usr/bin/env python3
"""End-to-end checks of the App's certificate relay (DESIGN.md §二十三).

Loopback only, test certificates only. Run by scripts/relay-test.sh with
a RelayHarness relay already listening on <relay-port> and forwarding to
<fixture-port>, where this script plays the gateway.

  relay-framing-check.py frames <relay-port> <fixture-port> <dir>
      A fragmented CONNECT goes through, the fixture answers 200, then
      CSTP packets written split and coalesced on both sides must reach
      the other side one TLS record per packet (the PoC's §22.13 bug).
      The fixture also demands the "company" client certificate, so a
      pass proves the relay presented it.
  relay-framing-check.py dtls <relay-port> <fixture-port> <dir>
      The DTLS channel (§26.10): the CONNECT reaching the gateway no
      longer offers PSK-NEGOTIATE (other suites and the master secret
      intact); the gateway's X-DTLS-Port comes back pointing at a local
      UDP port of the relay; datagrams sent there reach the gateway's
      UDP port unchanged and its answers come back, small and full-size.
  relay-framing-check.py access <relay-port> <fixture-port> <dir> <cert-name|none>
      With a fixture gateway answering every request, a client without
      the Helper's relay certificate must get nothing back; the relay
      certificate itself (the positive control) must get the answer.
  relay-framing-check.py presents <relay-port> <fixture-port> <dir> <name>
      One relayed connection; the fixture reads which client
      certificate the relay presented and expects <name> (its CN):
      an expired automatic choice is swapped for the renewal (§45).

<dir> holds ca.pem, gateway.pem/.key (fixture identity) and
relay-client.pem/.key (what the Helper hands openconnect).
"""
import os
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True


def packet(body):
    return b"STF\x01" + len(body).to_bytes(2, "big") + b"\x00\x00" + body


FRAMES = [packet(b"a" * 40), packet(b"b" * 1300), packet(b"c" * 600)]
TOTAL = sum(map(len, FRAMES))


def client_context(d, name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # The relay's listener is a throwaway self-signed identity that
    # openconnect pins; this test client does not need to check it.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if name != "none":
        ctx.load_cert_chain(d / (name + ".pem"), d / (name + ".key"))
    return ctx


def frames(relay_port, fixture_port, d):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "gateway.pem", d / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(10)
    observed, errors = [], []

    def serve():
        try:
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True) as conn:
                conn.settimeout(10)
                if not conn.getpeercert():
                    raise AssertionError("no client certificate")
                request = b""
                while b"\r\n\r\n" not in request:
                    request += conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 Connected\r\n\r\n")
                while sum(map(len, observed)) < TOTAL:
                    part = conn.recv(65536)
                    if not part:
                        raise EOFError("relay closed")
                    observed.append(part)
                combined = b"".join(FRAMES)
                conn.sendall(combined[:5])
                time.sleep(0.05)
                conn.sendall(combined[5:])
                time.sleep(0.3)
        except Exception as error:  # reported below
            errors.append(repr(error))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with client_context(d, "relay-client").wrap_socket(
            socket.create_connection(("127.0.0.1", relay_port), timeout=10),
            server_hostname="localhost") as conn:
        conn.sendall(b"CON")
        conn.sendall(b"NECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: localhost\r\n\r\n")
        header = b""
        while b"\r\n\r\n" not in header:
            header += conn.recv(4096)
        combined = b"".join(FRAMES)
        conn.sendall(combined[:3])
        time.sleep(0.05)
        conn.sendall(combined[3:])
        received = []
        while sum(map(len, received)) < TOTAL:
            part = conn.recv(65536)
            if not part:
                break
            received.append(part)
    thread.join(timeout=5)
    listener.close()
    ok = True
    for name, good in (("fixture saw the company client certificate", not errors),
                       ("openconnect -> gateway: one TLS record per CSTP packet", observed == FRAMES),
                       ("gateway -> openconnect: one TLS record per CSTP packet", received == FRAMES)):
        print(("PASS " if good else "FAIL ") + name)
        ok = ok and good
    if errors:
        print("fixture error: " + "; ".join(errors))
    return ok


def dtls(relay_port, fixture_port, d):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "gateway.pem", d / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(10)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", fixture_port))
    udp.settimeout(10)
    seen, request_box, errors = [], [], []
    done = threading.Event()

    def serve_tls():
        try:
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True) as conn:
                conn.settimeout(10)
                request = b""
                while b"\r\n\r\n" not in request:
                    request += conn.recv(4096)
                request_box.append(request)
                conn.sendall(b"HTTP/1.1 200 OK\r\nX-CSTP-MTU: 1300\r\nX-DTLS-Port: "
                             + str(fixture_port).encode() + b"\r\nX-DTLS-Session-ID: "
                             + b"ab" * 32 + b"\r\n\r\n")
                done.wait(15)
        except Exception as error:
            errors.append(repr(error))

    def serve_udp():
        try:
            while not done.is_set():
                data, peer = udp.recvfrom(65535)
                seen.append(data)
                udp.sendto(b"echo:" + data, peer)
        except Exception:
            pass

    threading.Thread(target=serve_tls, daemon=True).start()
    threading.Thread(target=serve_udp, daemon=True).start()
    local_port, echoes = None, []
    sent = [b"hello", bytes(range(256)) * 5 + b"x" * 120]
    try:
        with client_context(d, "relay-client").wrap_socket(
                socket.create_connection(("127.0.0.1", relay_port), timeout=10),
                server_hostname="localhost") as conn:
            conn.sendall(b"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: localhost\r\n"
                         b"X-DTLS-Master-Secret: " + b"00" * 48 + b"\r\n"
                         b"X-DTLS-CipherSuite: PSK-NEGOTIATE:OC-DTLS1_2-AES256-GCM:AES128-SHA\r\n"
                         b"X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384\r\n\r\n")
            header = b""
            while b"\r\n\r\n" not in header:
                header += conn.recv(4096)
            for line in header.split(b"\r\n"):
                if line.lower().startswith(b"x-dtls-port:"):
                    local_port = int(line.split(b":", 1)[1])
            if local_port:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.settimeout(3)
                for payload in sent:
                    client.sendto(payload, ("127.0.0.1", local_port))
                    try:
                        echoes.append(client.recvfrom(65535)[0])
                    except socket.timeout:
                        echoes.append(None)
                client.close()
    finally:
        done.set()
        time.sleep(0.2)
        listener.close()
        udp.close()
    request = request_box[0] if request_box else b""
    ok = True
    for label, good in (
            ("CONNECT reaches the gateway without PSK-NEGOTIATE, other suites intact",
             b"X-DTLS-CipherSuite: OC-DTLS1_2-AES256-GCM:AES128-SHA\r\n" in request
             and b"X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384\r\n" in request
             and b"X-DTLS-Master-Secret: " + b"00" * 48 in request
             and b"PSK-NEGOTIATE" not in request),
            ("X-DTLS-Port is rewritten to a local relay port",
             local_port is not None and local_port != fixture_port),
            ("datagrams reach the gateway's DTLS port unchanged", seen == sent),
            ("the gateway's datagrams come back, small and full-size",
             echoes == [b"echo:" + p for p in sent])):
        print(("PASS " if good else "FAIL ") + label)
        ok = ok and good
    if errors:
        print("fixture error: " + "; ".join(errors))
    return ok


def access(relay_port, fixture_port, d, name, gateway="gateway", trusted=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / (gateway + ".pem"), d / (gateway + ".key"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(8)

    received = threading.Event()
    def serve():
        try:
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True) as conn:
                conn.settimeout(8)
                request = b""
                while b"\r\n\r\n" not in request:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    received.set()
                    request += chunk
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                time.sleep(0.3)
        except Exception:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with client_context(d, name).wrap_socket(
                socket.create_connection(("127.0.0.1", relay_port), timeout=8),
                server_hostname="localhost") as conn:
            conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            answered = conn.recv(4096).startswith(b"HTTP/1.1 204")
    except (ssl.SSLError, ConnectionError, OSError):
        answered = False
    thread.join(timeout=3)
    listener.close()
    if not trusted:
        good = not answered and not received.is_set()
        label = gateway + " is rejected without forwarding application bytes"
    elif name == "relay-client":
        good, label = answered, "relay passes the Helper's own certificate through (control)"
    else:
        good = not answered
        label = "relay refuses " + ("no client certificate" if name == "none"
                                    else "a certificate other than the relay's (" + name + ")")
    print(("PASS " if good else "FAIL ") + label)
    return good


def presents(relay_port, fixture_port, d, expected):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "gateway.pem", d / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(8)
    seen = []

    def serve():
        try:
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True) as conn:
                conn.settimeout(8)
                subject = dict(item[0] for item in conn.getpeercert().get("subject", ()))
                seen.append(subject.get("commonName", ""))
                request = b""
                while b"\r\n\r\n" not in request:
                    request += conn.recv(4096)
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                time.sleep(0.3)
        except Exception:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with client_context(d, "relay-client").wrap_socket(
                socket.create_connection(("127.0.0.1", relay_port), timeout=8),
                server_hostname="localhost") as conn:
            conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            conn.recv(4096)
    except (ssl.SSLError, ConnectionError, OSError):
        pass
    thread.join(timeout=3)
    listener.close()
    got = seen[0] if seen else "nothing"
    good = got == expected
    print(("PASS " if good else "FAIL ") + "relay presented the " + expected
          + " certificate" + ("" if good else " (got " + got + ")"))
    return good


def unreachable(relay_port, fixture_port, d, kind):
    import struct
    listener = None
    thread = None
    if kind == "reset":
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", fixture_port))
        listener.listen()
        listener.settimeout(8)

        def serve():
            for _ in range(3):
                try:
                    conn, _ = listener.accept()
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    conn.close()
                except Exception:
                    break

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

    for _ in range(3):
        try:
            with client_context(d, "relay-client").wrap_socket(
                    socket.create_connection(("127.0.0.1", relay_port), timeout=5),
                    server_hostname="localhost") as conn:
                conn.settimeout(2)
                conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                conn.recv(1024)
        except (ssl.SSLError, ConnectionError, OSError):
            pass
        time.sleep(0.15)
    if thread:
        thread.join(timeout=3)
    if listener:
        listener.close()
    return True


def back_again(relay_port, fixture_port, d, relay_pid):
    """Silent three times, asked again (still silent), then it answers and one
    connection stays open: asked again now, the relay has nothing to say (§175.7)."""
    unreachable(relay_port, fixture_port, d, "refused")
    os.kill(relay_pid, signal.SIGUSR2)
    time.sleep(0.4)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "gateway.pem", d / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(8)
    done = threading.Event()

    def serve():
        conn, _ = listener.accept()
        with ctx.wrap_socket(conn, server_side=True) as conn:
            conn.settimeout(5)
            conn.recv(1024)
            conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            done.wait(5)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with client_context(d, "relay-client").wrap_socket(
                socket.create_connection(("127.0.0.1", relay_port), timeout=5), server_hostname="localhost") as conn:
            conn.settimeout(5)
            conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            ok = b"200 OK" in conn.recv(1024)
            os.kill(relay_pid, signal.SIGUSR2)
            time.sleep(0.4)
    finally:
        done.set()
        thread.join(timeout=5)
        listener.close()
    return ok


def stall_cert(relay_port, fixture_port, d, attempts):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "gateway.pem", d / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(8)

    def serve():
        for _ in range(attempts):
            try:
                conn, _ = listener.accept()
                conn.settimeout(3)
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except Exception:
                    pass
                finally:
                    conn.close()
            except Exception:
                break

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    elapsed = []
    for _ in range(attempts):
        t0 = time.monotonic()
        try:
            with client_context(d, "relay-client").wrap_socket(
                    socket.create_connection(("127.0.0.1", relay_port), timeout=5),
                    server_hostname="localhost") as conn:
                conn.settimeout(5)
                conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                conn.recv(1024)
        except (ssl.SSLError, ConnectionError, OSError):
            pass
        elapsed.append(time.monotonic() - t0)
        time.sleep(0.1)
    thread.join(timeout=4)
    listener.close()
    print(f"STALL_ELAPSED {','.join(f'{x:.2f}' for x in elapsed)}")
    return all(x < 3.0 for x in elapsed)


def path_events(relay_port, fixture_port, d, relay_pid, case):
    """Exercise NWConnection betterPath / viability updates on real loopback sockets (§137.8)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "gateway.pem", d / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(d / "ca.pem")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", fixture_port))
    listener.listen()
    listener.settimeout(10)

    def read_until(conn, marker):
        buf = b""
        while marker not in buf:
            part = conn.recv(4096)
            if not part:
                break
            buf += part
        return buf

    try:
        if case == "login-better-viable":
            errors = []
            def serve():
                try:
                    conn, _ = listener.accept()
                    with ctx.wrap_socket(conn, server_side=True) as conn:
                        conn.settimeout(5)
                        req = read_until(conn, b"</password>")
                        if b"<password>" not in req:
                            raise AssertionError("missing login POST body")
                        # Better path arrives while original path stays viable.
                        os.kill(relay_pid, signal.SIGUSR1)
                        # Wait well past betterPathDelay (0.4 s) before answering.
                        time.sleep(1.0)
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n"
                            b'<config-auth><auth id="success"/></config-auth>'
                        )
                        time.sleep(0.2)
                except Exception as error:
                    errors.append(repr(error))

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            reply = b""
            try:
                with client_context(d, "relay-client").wrap_socket(
                        socket.create_connection(("127.0.0.1", relay_port), timeout=5),
                        server_hostname="localhost") as conn:
                    conn.settimeout(5)
                    body = b"<password>secret</password>"
                    conn.sendall(
                        b"POST /auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                        + str(len(body)).encode() + b"\r\n\r\n" + body
                    )
                    reply = read_until(conn, b"</config-auth>")
            except Exception as error:
                errors.append(repr(error))
            thread.join(timeout=5)
            ok = not errors and b"HTTP/1.1 200 OK" in reply and b'auth id="success"' in reply
            print(("PASS " if ok else "FAIL ") + "pre-tunnel better path with viable link keeps login open and delivers answer")
            if errors or not ok:
                print(f"  errors={errors} reply={reply!r}")
            return ok

        if case == "login-better-unviable":
            all_ok = True
            for order in ("better-then-unviable", "unviable-then-better"):
                errors = []
                trigger_at = [0.0]
                premature = [False]
                def serve(order=order):
                    try:
                        conn, _ = listener.accept()
                        with ctx.wrap_socket(conn, server_side=True) as conn:
                            conn.settimeout(5)
                            req = read_until(conn, b"</password>")
                            if b"<password>" not in req:
                                raise AssertionError("missing login POST body")
                            if order == "better-then-unviable":
                                os.kill(relay_pid, signal.SIGUSR1)
                                # Must remain open past betterPathDelay (0.4 s) while still viable.
                                time.sleep(0.6)
                                trigger_at[0] = time.monotonic()
                                os.kill(relay_pid, signal.SIGUSR2)
                            else:
                                os.kill(relay_pid, signal.SIGUSR2)
                                time.sleep(0.1)
                                trigger_at[0] = time.monotonic()
                                os.kill(relay_pid, signal.SIGUSR1)
                            # Keep server open until relay closes the pair.
                            try:
                                while conn.recv(4096):
                                    pass
                            except OSError:
                                pass
                    except Exception as error:
                        errors.append(repr(error))

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                closed_at = 0.0
                try:
                    with client_context(d, "relay-client").wrap_socket(
                            socket.create_connection(("127.0.0.1", relay_port), timeout=5),
                            server_hostname="localhost") as conn:
                        conn.settimeout(5)
                        body = b"<password>secret</password>"
                        conn.sendall(
                            b"POST /auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                            + str(len(body)).encode() + b"\r\n\r\n" + body
                        )
                        try:
                            data = conn.recv(4096)
                            if data:
                                errors.append(f"unexpected data: {data!r}")
                        except (ssl.SSLError, ConnectionError, OSError):
                            pass
                        closed_at = time.monotonic()
                        if trigger_at[0] == 0.0:
                            premature[0] = True
                except Exception as error:
                    errors.append(repr(error))
                thread.join(timeout=5)
                elapsed = (closed_at - trigger_at[0]) if trigger_at[0] > 0 else -1.0
                # Must close far faster than pathGoneDelay (3.0 s) and never before unviable.
                ok = not errors and not premature[0] and 0.05 <= elapsed < 1.2
                print(("PASS " if ok else "FAIL ")
                      + f"pre-tunnel better path + unviable ({order}) closes promptly ({elapsed:.2f}s)")
                if not ok:
                    print(f"  errors={errors} premature={premature[0]} elapsed={elapsed:.2f}")
                all_ok = all_ok and ok
                time.sleep(0.15)
            return all_ok

        if case == "tunnel-better":
            errors = []
            trigger_at = [0.0]
            def serve():
                try:
                    conn, _ = listener.accept()
                    with ctx.wrap_socket(conn, server_side=True) as conn:
                        conn.settimeout(5)
                        read_until(conn, b"\r\n\r\n")
                        conn.sendall(b"HTTP/1.1 200 Connected\r\n\r\n")
                        got = b""
                        while len(got) < len(FRAMES[0]):
                            part = conn.recv(4096)
                            if not part:
                                raise EOFError("closed before first CSTP frame")
                            got += part
                        trigger_at[0] = time.monotonic()
                        os.kill(relay_pid, signal.SIGUSR1)
                        try:
                            while conn.recv(4096):
                                pass
                        except OSError:
                            pass
                except Exception as error:
                    errors.append(repr(error))

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            closed_at = 0.0
            try:
                with client_context(d, "relay-client").wrap_socket(
                        socket.create_connection(("127.0.0.1", relay_port), timeout=5),
                        server_hostname="localhost") as conn:
                    conn.settimeout(5)
                    conn.sendall(b"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    header = read_until(conn, b"\r\n\r\n")
                    if b"200 Connected" not in header:
                        raise AssertionError(f"unexpected CONNECT header: {header!r}")
                    conn.sendall(FRAMES[0])
                    try:
                        while conn.recv(4096):
                            pass
                    except (ssl.SSLError, ConnectionError, OSError):
                        pass
                    closed_at = time.monotonic()
            except Exception as error:
                errors.append(repr(error))
            thread.join(timeout=5)
            elapsed = (closed_at - trigger_at[0]) if trigger_at[0] > 0 else -1.0
            ok = not errors and trigger_at[0] > 0 and 0.15 <= elapsed < 1.5
            print(("PASS " if ok else "FAIL ")
                  + f"in-tunnel better path still closes on betterPathDelay ({elapsed:.2f}s)")
            if not ok:
                print(f"  errors={errors} elapsed={elapsed:.2f}")
            return ok

        raise ValueError(f"unknown path_events case: {case}")
    finally:
        listener.close()


def main():
    mode = sys.argv[1]
    if mode == "frames":
        ok = frames(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]))
    elif mode == "dtls":
        ok = dtls(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]))
    elif mode == "access":
        ok = access(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), sys.argv[5])
    elif mode == "trust":
        ok = True
        for cert, trusted in [("gateway", True), ("wrong-name", False), ("untrusted", False), ("gateway", True)]:
            ok = access(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), "relay-client", cert, trusted) and ok
    elif mode == "presents":
        ok = presents(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), sys.argv[5])
    elif mode == "unreachable":
        ok = unreachable(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), sys.argv[5])
    elif mode == "back_again":
        ok = back_again(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]))
    elif mode == "stall_cert":
        ok = stall_cert(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]))
    elif mode == "path_events":
        ok = path_events(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
    else:
        sys.exit(2)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
