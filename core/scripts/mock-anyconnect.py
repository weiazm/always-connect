#!/usr/bin/env python3
"""Minimal mock AnyConnect server for Helper engine tests.

Replays the exact auth-form XML that ocserv 1.2.4 returns (captured
2026-10-31 via openconnect --dump-http-traffic), issues a fixed test
cookie, and answers CSTP CONNECT with 401. It is NOT a VPN server:
it never establishes a tunnel. That is precisely the point — the
engine test needs auth + cookie capture + Transient classification,
all without a real gateway or a tun device.

Flow (global request sequence, connections may vary):
  POST /     -> username form (body 1)
  POST /auth -> password form (body 2, first /auth only)
  POST /auth -> complete + Set-Cookie: webvpn=MOCK_COOKIE (later /auth)
  CONNECT /CSCOSSLC/tunnel -> 401 (tunnel never comes up)

The engine's cookie capture is proven when the run-once output shows
a later attempt using "credential cookie" and the CookieStore file
contains MOCK_COOKIE.

Request logging records method + path only, never headers (the
CONNECT request carries the cookie).

Usage:
  mock-anyconnect.py <port> <cert.pem> <key.pem> <ca-cert.pem> [--require-client-cert]
  Use port 0 to bind an available loopback port and read it from the listening message.
    (cert/key are the server identity; ca-cert is only echoed for
    the caller, the client passes it via --cafile. With
    --require-client-cert the handshake demands a client certificate
    issued by ca-cert, like the company gateway: the certificate relay
    test, DESIGN.md §二十三.)
  The server runs in the foreground; stop it with SIGINT/SIGTERM.

  Phone-approval shapes (DESIGN.md §30.9), on the password reply:
    --approval-hold N     answer only after N seconds (the gateway waits
                          for the phone, then lets the login through)
    --approval-expire N   wait N seconds, then fail the login (nobody
                          tapped the approval)
    --reject-password     fail the login at once (a wrong password)
  A failed login answers with the password form again carrying
  "Login failed.", which openconnect prints as such.
"""

import http.server
import socketserver
import ssl
import sys
import threading
import time

MOCK_COOKIE = "mockcookie123"
MOCK_CONTEXT = "mockctx456"

BODY_USER = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Please enter your username.</message>
<form method="post" action="/auth">
<input type="text" name="username" label="Username:" />
</form></auth>
</config-auth>
"""

BODY_USER_BANNER = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<banner>Authorized access only. Login failed attempts or expired sessions are audited.</banner>
<message>Please enter your username.</message>
<form method="post" action="/auth">
<input type="text" name="username" label="Username:" />
</form></auth>
</config-auth>
"""

BODY_CERT_EXPIRED = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<error id="86">Certificate Validation Failure</error>
<form method="post" action="/auth">
<select name="group_list" label="GROUP:"><option selected="true">Staff</option><option>Ops</option></select>
</form></auth>
</config-auth>
"""

BODY_PASS = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Please enter your password.</message>
<form method="post" action="/auth">
<input type="password" name="password" label="Password:" />
</form></auth>
</config-auth>
"""

BODY_FAILED = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Login failed.</message>
<form method="post" action="/auth">
<input type="password" name="password" label="Password:" />
</form></auth>
</config-auth>
"""

BODY_DONE = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete">
<version who="sg">0.1(1)</version>
<auth id="success">
<title>SSL VPN Service</title></auth></config-auth>
"""

BODY_GROUPS = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Please enter your username and password.</message>
<form method="post" action="/auth">
<select name="group_list" label="GROUP:"><option selected="true">Staff</option><option>Ops</option></select>
<input type="text" name="username" label="Username:" />
<input type="password" name="password" label="Password:" />
</form></auth>
</config-auth>
"""

BODY_OTP = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Please enter your credentials and OTP.</message>
<form method="post" action="/auth">
<input type="text" name="username" label="Username:" />
<input type="password" name="password" label="Password:" />
<input type="password" name="secondary_password" label="OTP:" />
</form></auth>
</config-auth>
"""

CODE = "246810"

# What a gateway may send after the password (DESIGN §126). The first is the
# shape a user reported: a raw ">" inside the attribute that holds the text.
QUESTIONS = {
    "arrow": """<config-auth client="vpn" type="auth-request">
<auth id="challenge">
<message id="2" param1="请打开手机上的验证 App -> 工作台 -> 动态口令，输入六位验证码." param2="">%s</message>
<form method="post" action="/auth">
<input type="password" name="answer" label="Response:"></input>
</form></auth>
</config-auth>""",
    # No config-auth around it, an id and a field name of its own, no label.
    "other-names": """<auth id="sms"><message><![CDATA[Code sent -> check your phone]]></message>
<form method="post" action="/auth"><input type="text" name="sms_code"/></form></auth>""",
    "two-fields": """<config-auth client="vpn" type="auth-request"><auth id="step2">
<form method="post" action="/auth"><input type="text" name="serial" label="Serial:"/>
<input type="password" name="pin" label="序号后面的口令："/></form></auth></config-auth>""",
    # A choice of ways first (RADIUS challenges of Duo and Okta): "1" sends a
    # request to the phone, "2" a text message with a code.
    "menu": """<config-auth client="vpn" type="auth-request"><auth id="challenge">
<message>Choose how to verify:&#x0A;1 - Push to phone&#x0A;2 - Text message&#x0A;Enter a number or a passcode</message>
<form method="post" action="/auth"><input type="password" name="answer" label="Response:"/></form></auth></config-auth>""",
    "sms": """<config-auth client="vpn" type="auth-request"><auth id="challenge">
<message>Enter the code from the text message</message>
<form method="post" action="/auth"><input type="password" name="answer" label="Response:"/></form></auth></config-auth>""",
    "new-password": """<config-auth client="vpn" type="auth-request"><auth id="main">
<message>Your password has expired.</message><form method="post" action="/auth">
<input type="password" name="new_password" label="New Password:"/><input type="password" name="verify_password" label="Verify:"/>
</form></auth></config-auth>""",
    # The login form again: a refusal, though nothing says "Login failed."
    "bare-refusal": """<auth id="main"><message>Invalid credentials.</message>
<form method="post" action="/auth"><input type="password" name="password" label="Password:"/></form></auth>""",
}

# First replies that ask for more than answers. %s: how to open the browser.
SSO = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="main"><title>Login</title>
<message>Please complete the authentication process in the AnyConnect Login window.</message>
<sso-v2-login>https://127.0.0.1/saml/login</sso-v2-login><sso-v2-login-final>https://127.0.0.1/saml/done</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name><sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>
%s<form><input type="sso" name="sso-token"></input></form></auth></config-auth>"""
FIRST = {
    "sso": SSO % "",
    "sso-external": SSO % "<sso-v2-browser-mode>external</sso-v2-browser-mode>",
    "posture": """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<auth id="main"><message>Login</message><form method="post" action="/auth"><input type="text" name="username" label="Username:"/>
<input type="password" name="password" label="Password:"/></form></auth><host-scan>
<host-scan-ticket>1234</host-scan-ticket><host-scan-token>5678</host-scan-token>
<host-scan-base-uri>/CACHE/sdesktop/install</host-scan-base-uri><host-scan-wait-uri>/+CSCOE+/sdesktop/wait.html</host-scan-wait-uri>
</host-scan></config-auth>""",
}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(self, *args, **kwargs):
        # Auth state is PER CONNECTION (each engine attempt opens a
        # new TLS connection): first /auth -> password form, later
        # /auth on the same connection -> complete. A global counter
        # (the first version's bug) corrupts later attempts: attempt 3
        # would get "complete" after only the username step.
        self.auth_count = 0
        super().__init__(*args, **kwargs)

    def log_message(self, *args):  # keep stdout clean for the test
        sys.stderr.write("MOCK %s %s\n" % (self.command, self.path))

    def setup(self):
        super().setup()
        peer = self.connection.getpeercert()
        if peer:
            sys.stderr.write("MOCK client certificate verified\n")

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode() if length else ""

    def _check_code(self, sent):
        """The reply to a request that must carry the right code."""
        right = ">%s</" % CODE in sent
        sys.stderr.write("MOCK code %s\n" % ("accepted" if right else "refused"))
        time.sleep(MODE["code_hold"])
        self._send_xml(BODY_DONE if right else BODY_PASS.replace("Please enter your password.", "Try again."), [
            "webvpncontext=%s; Secure; HttpOnly" % MOCK_CONTEXT,
        ] + (["webvpn=%s; Secure; HttpOnly" % MOCK_COOKIE] if right else []))

    def _send_xml(self, body, cookies):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("X-Transcend-Version", "1")
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, status_code, body):
        data = body.encode("utf-8")
        self.close_connection = True
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_redirect(self, port):
        self.close_connection = True
        self.send_response(302)
        self.send_header("Location", f"https://127.0.0.1:{port}{self.path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if MODE["redirect_port"]:
            self._send_redirect(MODE["redirect_port"])
            return
        if MODE["html_status"] is not None:
            self._send_html(MODE["html_status"], "<html><body><h1>Gateway Portal / Maintenance</h1></body></html>")
            return
        self.send_error(404)

    def do_POST(self):
        sent = self._read_body()
        if MODE["redirect_port"]:
            self._send_redirect(MODE["redirect_port"])
            return
        if MODE["html_status"] is not None:
            self._send_html(MODE["html_status"], "<html><body><h1>Gateway Portal / Maintenance</h1></body></html>")
            return
        if self.path == "/":
            if MODE["cert_expired"]:
                body = BODY_CERT_EXPIRED
            elif MODE["first"]:
                body = FIRST[MODE["first"]]
            elif MODE["groups"]:
                body = BODY_GROUPS
            elif MODE["otp"]:
                body = BODY_OTP
            elif MODE["banner_keywords"]:
                body = BODY_USER_BANNER
            else:
                body = BODY_USER
            self._send_xml(body, [
                "webvpncontext=; expires=Thu, 01 Jan 1970 22:00:00 GMT; "
                "path=/; Secure; HttpOnly",
            ])
        elif self.path == "/auth":
            self.auth_count += 1
            if MODE["otp"]:
                self._check_code(sent)
            elif MODE["groups"] and "<username>" in sent and "<password>" in sent:
                if MODE["hold"]:
                    time.sleep(MODE["hold"])
                self._send_xml(BODY_DONE, [
                    "webvpncontext=%s; Secure; HttpOnly" % MOCK_CONTEXT,
                    "webvpn=%s; Secure; HttpOnly" % MOCK_COOKIE,
                ])
            elif self.auth_count == 1:
                self._send_xml(BODY_PASS, [
                    "webvpncontext=%s; Max-Age=120; Secure; HttpOnly"
                    % MOCK_CONTEXT,
                ])
            elif MODE["nonstandard_refusal"] is not None:
                if MODE["hold"]:
                    time.sleep(MODE["hold"])
                msg = MODE["nonstandard_refusal"]
                refusal_xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<config-auth client="vpn" type="auth-request">\n'
                    '<auth id="main">'
                    f'<message>{msg}</message>'
                    '<form method="post" action="/auth">'
                    '<input type="password" name="password" label="Password:" />'
                    '</form></auth></config-auth>\n'
                )
                self._send_xml(refusal_xml, [])
            elif MODE["question"] and self.auth_count == 2:
                if MODE["hold"]:
                    time.sleep(MODE["hold"])
                self._send_xml('<?xml version="1.0" encoding="UTF-8"?>\n' + QUESTIONS[MODE["question"]], [])
            elif MODE["question"] == "menu" and ">2</" in sent:
                self._send_xml('<?xml version="1.0" encoding="UTF-8"?>\n' + QUESTIONS["sms"], [])
            elif MODE["question"]:
                self._check_code(sent.replace(">1</", ">%s</" % CODE) if MODE["question"] == "menu" else sent)
            elif MODE["reject"]:
                self._send_xml(BODY_FAILED, [])
            elif MODE["expire"] is not None:
                time.sleep(MODE["expire"])
                self._send_xml(BODY_FAILED, [])
            else:
                if MODE["hold"]:
                    time.sleep(MODE["hold"])
                self._send_xml(BODY_DONE, [
                    "webvpncontext=%s; Secure; HttpOnly" % MOCK_CONTEXT,
                    "webvpn=%s; Secure; HttpOnly" % MOCK_COOKIE,
                ])
        else:
            self.send_error(404)

    def do_CONNECT(self):
        # Tunnel never comes up: the client classifies this Transient.
        # Close the connection afterwards, as a real gateway does on
        # a failed CONNECT: with HTTP/1.1 keep-alive and no close, a
        # client that waits for EOF after the 401 deadlocks against
        # this handler waiting for its next request (measured
        # 2026-10-31: macOS openconnect 9.21 stuck forever on a
        # keep-alive 401, no exit, no further traffic).
        self.close_connection = True
        data = b"Cookie is not acceptable"
        self.send_response(401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


MODE = {"hold": 0.0, "expire": None, "reject": False, "groups": False, "otp": False,
        "question": None, "code_hold": 0.0, "first": None,
        "banner_keywords": False, "cert_expired": False,
        "nonstandard_refusal": None, "html_status": None, "redirect_port": 0}



class LocalServer(http.server.ThreadingHTTPServer):
    """No reverse lookup of 127.0.0.1 before listening: HTTPServer's
    server_bind calls getfqdn, which can stall for many seconds on CI
    runners while every client is already waiting to connect."""

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]


def main():
    args = sys.argv[5:]
    for flag in ("--approval-hold", "--approval-expire"):
        if flag in args:
            value = float(args[args.index(flag) + 1])
            MODE["hold" if flag == "--approval-hold" else "expire"] = value
    if "--question" in args:
        MODE["question"] = args[args.index("--question") + 1]
    if "--first" in args:
        MODE["first"] = args[args.index("--first") + 1]
    if "--code-hold" in args:
        MODE["code_hold"] = float(args[args.index("--code-hold") + 1])
    if "--nonstandard-refusal" in args:
        MODE["nonstandard_refusal"] = args[args.index("--nonstandard-refusal") + 1]
    if "--html-status" in args:
        MODE["html_status"] = int(args[args.index("--html-status") + 1])
    if "--redirect-port" in args:
        MODE["redirect_port"] = int(args[args.index("--redirect-port") + 1])
    MODE["reject"] = "--reject-password" in args
    MODE["groups"] = "--groups" in args
    MODE["otp"] = "--otp" in args
    MODE["banner_keywords"] = "--banner-keywords" in args
    MODE["cert_expired"] = "--cert-expired-form" in args
    port = int(sys.argv[1])
    cert, key = sys.argv[2], sys.argv[3]
    server = LocalServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if "--require-client-cert" in sys.argv[5:]:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(sys.argv[4])
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"MOCK listening on 127.0.0.1:{server.server_port}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
