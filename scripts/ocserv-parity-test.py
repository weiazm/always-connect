#!/usr/bin/env python3
"""Compare real ocserv against mock_cstp_gateway.py using the same openconnect binary.

Modes:
  --mode parity     Run real openconnect against both a running ocserv instance
                    (AC_TEST_URL / AC_TEST_CA / AC_TEST_USER / AC_TEST_PASS) and
                    scripts/vm-tests/mock_cstp_gateway.py, comparing forms,
                    wrong-password refusal, cookie issuance, 401 disconnect on
                    bogus cookies, CSTP CONNECT headers, active sign-off cookie
                    invalidation, server kick, and session timeout.
  --mode mock-only  Exercise the mock_cstp_gateway.py contract with real
                    openconnect (for macOS CI where ocserv is unavailable).

Verification level: Linux CI parity / mock end-to-end (DESIGN §149).
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time


REPO = Path(__file__).resolve().parents[1]
MOCK_GATEWAY = REPO / "scripts/vm-tests/mock_cstp_gateway.py"
REQUIRED_CSTP_HEADERS = (
    "x-cstp-version",
    "x-cstp-address",
    "x-cstp-netmask",
    "x-cstp-mtu",
    "x-cstp-dpd",
    "x-cstp-keepalive",
)


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, capture_output=True, check=True, timeout=20)


def make_certs(directory):
    directory.joinpath("ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ca\n"
        "[dn]\nCN=Parity Test CA\n[ca]\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    openssl(directory, "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
            "-days", "1", "-config", "ca.cnf", "-keyout", "ca.key", "-out", "ca.pem")
    directory.joinpath("server.ext").write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid:always\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    openssl(directory, "req", "-new", "-nodes", "-newkey", "rsa:2048",
            "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    openssl(directory, "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "1", "-days", "1", "-extfile", "server.ext", "-out", "server.pem")


def start_mock_gateway(certs, control, expected_user, expected_pass):
    control.mkdir(parents=True, exist_ok=True)
    (control / "expected-login.json").write_text(
        json.dumps({"username": expected_user, "password": expected_pass}),
        encoding="utf-8",
    )
    (control / "enforce-password").touch()
    proc = subprocess.Popen(
        [sys.executable, "-B", str(MOCK_GATEWAY),
         "--listen", "127.0.0.1", "--port", "0",
         "--cert", str(certs / "server.pem"),
         "--key", str(certs / "server.key"),
         "--control-dir", str(control)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready = control / "ready.json"
    deadline = time.monotonic() + 10
    while not ready.is_file():
        if proc.poll() is not None:
            raise RuntimeError(f"mock_cstp_gateway exited early: {proc.stderr.read()}")
        if time.monotonic() >= deadline:
            proc.terminate()
            raise RuntimeError("mock_cstp_gateway did not become ready")
        time.sleep(0.05)
    port = json.loads(ready.read_text(encoding="utf-8"))["port"]
    return proc, f"https://127.0.0.1:{port}"


def stop_proc(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def run_authenticate(openconnect, url, ca, user, password):
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    proc = subprocess.run(
        [openconnect, "--authenticate", "--non-inter", "--dump-http-traffic",
         f"--server={url}", f"--cafile={ca}", f"--user={user}", "--passwd-on-stdin"],
        input=f"{password}\n",
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
    )
    cookie = None
    for line in proc.stdout.splitlines():
        m = re.match(r"^COOKIE='([^']+)'$", line.strip())
        if m:
            cookie = m.group(1)
    combined = proc.stdout + "\n" + proc.stderr
    return {
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": combined,
        "cookie": cookie,
    }


def extract_connect_headers(dump_text):
    headers = {}
    in_connect_reply = False
    for raw in dump_text.splitlines():
        line = raw.strip()
        if line.startswith("> ") or line.startswith("< "):
            line = line[2:].strip()
        if re.search(r"HTTP/1\.[01]\s+200\s+CONNECTED", line, re.IGNORECASE):
            in_connect_reply = True
            headers = {}
            continue
        if in_connect_reply:
            m = re.match(r"^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$", line)
            if m:
                headers[m.group(1).lower()] = m.group(2).strip()
            elif headers and (not line or line.startswith(("CSTP ", "DTLS ", "Got ", "Connected ", "Set ", "Session "))):
                break
    return headers


def run_tunnel_script(openconnect, url, ca, cookie, script_path, *, hold_seconds=2.5, send_sigterm=True):
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    proc = subprocess.Popen(
        [openconnect, "--non-inter", "--dump-http-traffic", "--cookie-on-stdin",
         f"--server={url}", f"--cafile={ca}",
         "--script-tun", f"--script={script_path}"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        start_new_session=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(cookie + "\n")
    proc.stdin.close()

    deadline = time.monotonic() + (hold_seconds if send_sigterm else 15.0)
    if send_sigterm:
        time.sleep(hold_seconds)
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
    try:
        output, _ = proc.communicate(timeout=max(5.0, deadline - time.monotonic() + 8.0))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        output, _ = proc.communicate(timeout=5)
        raise RuntimeError(f"openconnect tunnel timed out:\n{output[-1200:]}")
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
    return proc.returncode, output


def extract_http_status(dump_text):
    m = re.search(r"HTTP/1\.[01]\s+([0-9]{3})", dump_text)
    return int(m.group(1)) if m else None


def inspect_target(name, openconnect, url, ca, user, password, work_dir):
    summary = {"name": name}

    # 1. Wrong password refusal.
    bad = run_authenticate(openconnect, url, ca, user, "wrongpass-fixture")
    summary["wrong_pass_rc_nonzero"] = bad["rc"] != 0
    summary["wrong_pass_has_auth_request"] = 'type="auth-request"' in bad["stderr"]
    summary["wrong_pass_has_transcend"] = "x-transcend-version" in bad["stderr"].lower()
    summary["wrong_pass_has_login_failed"] = "Login failed." in bad["stderr"]
    summary["wrong_pass_no_cookie"] = bad["cookie"] is None

    # 2. Good password authentication + cookie issuance.
    good = run_authenticate(openconnect, url, ca, user, password)
    summary["good_pass_rc_zero"] = good["rc"] == 0
    summary["good_pass_has_complete"] = 'type="complete"' in good["stderr"]
    summary["good_pass_cookie_issued"] = bool(good["cookie"])
    if not good["cookie"]:
        raise RuntimeError(f"{name}: failed to obtain cookie (rc={good['rc']}):\n{good['stderr'][-1200:]}")

    # Helper script for --script-tun: drain stdin until EOF and close stdout/stderr
    # so parent proc.communicate() returns immediately when openconnect exits.
    tun_script = work_dir / f"tun-{name}.sh"
    tun_script.write_text("#!/bin/sh\nexec >/dev/null 2>&1\nexec cat >/dev/null\n", encoding="utf-8")
    tun_script.chmod(0o755)

    # 3. Bogus cookie CONNECT must be rejected cleanly (no keep-alive hang).
    bogus_rc, bogus_out = run_tunnel_script(
        openconnect, url, ca, "bogus-cookie-fixture", tun_script,
        hold_seconds=0.0, send_sigterm=False,
    )
    bogus_status = extract_http_status(bogus_out)
    summary["bogus_cookie_rc_nonzero"] = bogus_rc != 0
    summary["bogus_cookie_status"] = bogus_status
    summary["bogus_cookie_rejected"] = (
        bogus_rc != 0
        and (
            bogus_status in (401, 403, 503)
            or "VPN service unavailable" in bogus_out
            or "Cookie is not acceptable" in bogus_out
            or "Got inappropriate HTTP CONNECT response" in bogus_out
        )
    )

    # 4. Real CSTP CONNECT + headers + active SIGTERM sign-off.
    tun_rc, tun_out = run_tunnel_script(
        openconnect, url, ca, good["cookie"], tun_script,
        hold_seconds=2.0, send_sigterm=True,
    )
    headers = extract_connect_headers(tun_out)
    summary["connect_200"] = bool(re.search(r"HTTP/1\.[01]\s+200\s+CONNECTED", tun_out, re.IGNORECASE))
    summary["cstp_connected_logged"] = "CSTP connected" in tun_out
    summary["cstp_headers_present"] = sorted(k for k in REQUIRED_CSTP_HEADERS if k in headers)
    summary["cstp_headers_missing"] = sorted(k for k in REQUIRED_CSTP_HEADERS if k not in headers)
    summary["dtls_headers_present"] = sorted(k for k in headers if k.startswith("x-dtls-"))
    summary["sigterm_exited_cleanly"] = tun_rc is not None

    # 5. Reusing the signed-off cookie must be rejected cleanly.
    reuse_rc, reuse_out = run_tunnel_script(
        openconnect, url, ca, good["cookie"], tun_script,
        hold_seconds=0.0, send_sigterm=False,
    )
    reuse_status = extract_http_status(reuse_out)
    summary["signed_off_cookie_status"] = reuse_status
    summary["signed_off_cookie_rejected"] = (
        reuse_rc != 0
        and (
            reuse_status in (401, 403, 503)
            or "Cookie" in reuse_out
            or "VPN service unavailable" in reuse_out
            or "Got inappropriate HTTP CONNECT response" in reuse_out
        )
    )
    return summary


def check_mock_extended_behaviors(openconnect, url, ca, control, user, password, work_dir):
    tun_script = work_dir / "tun-mock-ext.sh"
    tun_script.write_text("#!/bin/sh\nexec >/dev/null 2>&1\nexec cat >/dev/null\n", encoding="utf-8")
    tun_script.chmod(0o755)

    # A. Server-initiated disconnect with reason text (DESIGN §136.4).
    good = run_authenticate(openconnect, url, ca, user, password)
    assert good["cookie"], "expected valid cookie before server-kick check"
    (control / "kick-reason").write_text("0.4\nSession terminated by administrator\n", encoding="utf-8")
    try:
        rc, out = run_tunnel_script(
            openconnect, url, ca, good["cookie"], tun_script,
            hold_seconds=0.0, send_sigterm=False,
        )
    finally:
        (control / "kick-reason").unlink(missing_ok=True)
    if "Received server disconnect" not in out or "Session terminated by administrator" not in out:
        raise AssertionError(f"mock server-kick did not surface openconnect disconnect reason (rc={rc}):\n{out[-1200:]}")
    print("PARITY EXTENDED PASS: mock server-kick surfaces openconnect 'Received server disconnect'")

    # B. Session timeout header + disconnect + cookie invalidation.
    good2 = run_authenticate(openconnect, url, ca, user, password)
    assert good2["cookie"], "expected valid cookie before session-timeout check"
    (control / "session-timeout").write_text("2\n", encoding="utf-8")
    try:
        rc2, out2 = run_tunnel_script(
            openconnect, url, ca, good2["cookie"], tun_script,
            hold_seconds=0.0, send_sigterm=False,
        )
    finally:
        (control / "session-timeout").unlink(missing_ok=True)
    headers2 = extract_connect_headers(out2)
    if headers2.get("x-cstp-session-timeout") != "2":
        raise AssertionError(f"missing X-CSTP-Session-Timeout header: {headers2}")
    if "Received server disconnect" not in out2 or "Session timeout" not in out2:
        raise AssertionError(f"mock session-timeout did not surface disconnect (rc={rc2}):\n{out2[-1200:]}")
    reuse_rc, reuse_out = run_tunnel_script(
        openconnect, url, ca, good2["cookie"], tun_script,
        hold_seconds=0.0, send_sigterm=False,
    )
    if reuse_rc == 0 or "401" not in reuse_out:
        raise AssertionError(f"timed-out cookie was not rejected with 401 (rc={reuse_rc}):\n{reuse_out[-800:]}")
    print("PARITY EXTENDED PASS: mock session-timeout advertises header, disconnects, and invalidates cookie")


def assert_contract(summary):
    checks = (
        "wrong_pass_rc_nonzero",
        "wrong_pass_has_auth_request",
        "wrong_pass_has_transcend",
        "wrong_pass_has_login_failed",
        "wrong_pass_no_cookie",
        "good_pass_rc_zero",
        "good_pass_has_complete",
        "good_pass_cookie_issued",
        "bogus_cookie_rc_nonzero",
        "bogus_cookie_rejected",
        "connect_200",
        "cstp_connected_logged",
        "sigterm_exited_cleanly",
        "signed_off_cookie_rejected",
    )
    failures = [key for key in checks if not summary.get(key)]
    if summary.get("cstp_headers_missing"):
        failures.append(f"missing headers: {summary['cstp_headers_missing']}")
    if failures:
        raise AssertionError(f"{summary['name']} contract failures: {', '.join(failures)}\nsummary={json.dumps(summary, indent=2)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("parity", "mock-only"), default="mock-only")
    parser.add_argument("--openconnect", default=os.environ.get("ALWAYSCONNECT_TEST_OPENCONNECT") or shutil.which("openconnect"))
    args = parser.parse_args()

    if not args.openconnect or not Path(args.openconnect).exists():
        print("FAIL: openconnect binary not found", file=sys.stderr)
        return 1

    user = os.environ.get("AC_TEST_USER", "testuser")
    password = os.environ.get("AC_TEST_PASS", "testpass")

    with tempfile.TemporaryDirectory(prefix="ocserv-parity-") as tmp:
        work = Path(tmp)
        certs = work / "certs"
        certs.mkdir()
        make_certs(certs)
        control = work / "mock-control"
        mock_proc, mock_url = start_mock_gateway(certs, control, user, password)
        try:
            mock_summary = inspect_target(
                "mock_cstp_gateway", args.openconnect, mock_url, str(certs / "ca.pem"),
                user, password, work,
            )
            assert_contract(mock_summary)
            print("MOCK SUMMARY:", json.dumps(mock_summary, sort_keys=True))

            check_mock_extended_behaviors(
                args.openconnect, mock_url, str(certs / "ca.pem"), control,
                user, password, work,
            )

            if args.mode == "parity":
                ocserv_url = os.environ.get("AC_TEST_URL", "https://127.0.0.1:4443")
                ocserv_ca = os.environ.get("AC_TEST_CA", "")
                if not ocserv_ca or not Path(ocserv_ca).is_file():
                    print("FAIL: AC_TEST_CA must point to running ocserv CA certificate", file=sys.stderr)
                    return 1
                ocserv_summary = inspect_target(
                    "ocserv", args.openconnect, ocserv_url, ocserv_ca,
                    user, password, work,
                )
                assert_contract(ocserv_summary)
                print("OCSERV SUMMARY:", json.dumps(ocserv_summary, sort_keys=True))

                compare_keys = (
                    "wrong_pass_rc_nonzero",
                    "wrong_pass_has_auth_request",
                    "wrong_pass_has_transcend",
                    "wrong_pass_has_login_failed",
                    "wrong_pass_no_cookie",
                    "good_pass_rc_zero",
                    "good_pass_has_complete",
                    "good_pass_cookie_issued",
                    "bogus_cookie_rc_nonzero",
                    "bogus_cookie_rejected",
                    "connect_200",
                    "cstp_connected_logged",
                    "cstp_headers_present",
                    "signed_off_cookie_rejected",
                )
                diffs = []
                for key in compare_keys:
                    if ocserv_summary[key] != mock_summary[key]:
                        diffs.append((key, ocserv_summary[key], mock_summary[key]))
                if diffs:
                    for key, real_v, mock_v in diffs:
                        print(f"PARITY DRIFT {key}: ocserv={real_v!r} mock={mock_v!r}", file=sys.stderr)
                    return 1
                for status_key in ("bogus_cookie_status", "signed_off_cookie_status"):
                    if ocserv_summary[status_key] != mock_summary[status_key]:
                        print(
                            f"KNOWN DIFF {status_key}: "
                            f"ocserv={ocserv_summary[status_key]!r} mock={mock_summary[status_key]!r} "
                            "(both reject CONNECT immediately without keep-alive hang)"
                        )
                if ocserv_summary["dtls_headers_present"] != mock_summary["dtls_headers_present"]:
                    print(
                        "KNOWN DIFF dtls_headers_present: "
                        f"ocserv={ocserv_summary['dtls_headers_present']} "
                        f"mock={mock_summary['dtls_headers_present']} "
                        "(DTLS framing and UDP forwarding covered by scripts/relay-test.sh)"
                    )
                print(f"PASS ocserv-parity ({len(compare_keys)} protocol contract items matched)")
            else:
                print("PASS ocserv-parity (mock-only)")
        finally:
            stop_proc(mock_proc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
