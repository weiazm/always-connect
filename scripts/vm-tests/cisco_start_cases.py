"""Open the signed guest App with deliberately late startup prerequisites."""

import base64
import json
import plistlib
import re
import shlex
import subprocess
import time
from contextlib import suppress

import lifecycle_cases as lifecycle


VPN = "/opt/cisco/secureclient/bin/vpn"
LABEL = "com.alwaysconnect.vm-tests.cisco-start"
GATEWAY = "198.51.100.9"
ACCOUNT = "vm-fixture"

# Runs in the dedicated guest after the host has checked its identity. The
# launchd job survives loss of SSH. Root uses only system tools; App and CLI
# run in the graphical test user's session.
STARTUP_JOB = r"""
set -eu
mode=$1
uid=$2
app=$3
cli=$4
attempts=$5
helper=$6
anchor=$7
finish=$8
iface=$9
paused=0
link_cut=0

as_user() {
    /bin/launchctl asuser "$uid" /usr/bin/sudo -u vmtest -H "$@"
}
cleanup() {
    status=$?
    trap - EXIT
    if [ "$paused" = 1 ]; then /bin/launchctl kill SIGCONT "$helper" || status=1; fi
    if [ "$link_cut" = 1 ]; then /usr/sbin/ipconfig set "$iface" DHCP || status=1; fi
    if [ "$status" -ne 0 ]; then
        as_user "$cli" --json status || true
        /usr/bin/grep -F 'protected login' '/Library/Logs/AlwaysConnect/helper.log' | /usr/bin/tail -12 || true
    fi
    as_user "$cli" disconnect >/dev/null || status=1
    printf '%s\n' "$status" > "$finish"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
wait_for() {
    limit=$1
    shift
    for ((i=0; i<limit; i++)); do
        "$@" && return 0
        /bin/sleep 1
    done
    echo "Timed out waiting for $1"
    return 1
}
has_router() {
    /usr/sbin/ipconfig getoption "$iface" router >/dev/null 2>&1 &&
        /sbin/route -n get -inet default 2>/dev/null | /usr/bin/grep -Eq "interface: $iface$"
}
no_router() { ! has_router; }
held() {
    /sbin/pfctl -a "$anchor" -sr 2>/dev/null | /usr/bin/grep -q '^block drop out quick all'
}
offline() {
    link_cut=1
    /usr/sbin/ipconfig set "$iface" NONE
    wait_for 8 no_router
}
online() {
    /usr/sbin/ipconfig set "$iface" DHCP
    wait_for 24 has_router
    link_cut=0
}
connecting() {
    as_user "$cli" --json status 2>/dev/null |
        /usr/bin/plutil -extract connection.state raw -o - - 2>/dev/null |
        /usr/bin/grep -qx connecting
}
started() { test -s "$attempts"; }
require_no_login() {
    if started; then echo "Cisco started before prerequisites"; return 1; fi
}
require_no_hold() {
    if held; then echo "The suspended service changed the anchor"; return 1; fi
}

test "$(/usr/sbin/sysctl -n kern.hv_vmm_present)" = 1
test "$(/usr/bin/stat -f %Su /dev/console)" = vmtest
has_router
case "$mode" in
    service|both|flap)
        /bin/launchctl kickstart "$helper"
        /bin/launchctl kill SIGSTOP "$helper"
        paused=1
        ;;
esac
case "$mode" in
    network|both|flap) offline ;;
esac
as_user /usr/bin/open -g "$app"
wait_for 18 connecting
case "$mode" in
    service|both|flap)
        # Exceed the old three-call timeout window. During the flap, a
        # real DHCP lease returns and is lost again before service thaw.
        if [ "$mode" = flap ]; then
            online
            /bin/sleep 3
            require_no_login
            offline
            echo route_flapped
        fi
        /bin/sleep 18
        require_no_login
        require_no_hold
        echo waited_for_service
        /bin/launchctl kill SIGCONT "$helper"
        paused=0
        ;;
esac
if [ "$mode" != service ]; then
    wait_for 48 held
    for tick in 1 2 3 4 5; do
        no_router
        held
        require_no_login
        /bin/sleep 1
    done
    echo held_before_dhcp
    online
fi
wait_for 38 started
held
/bin/sleep 5
test "$(/usr/bin/wc -l < "$attempts" | /usr/bin/tr -d ' ')" = 1
held
echo one_protected_login
"""


def _write_root(guest, path, payload):
    encoded = base64.b64encode(payload).decode()
    guest.root("/bin/sh", "-ec", 'umask 077; printf %s "$1" | /usr/bin/base64 -D > "$2"',
               "sh", encoded, path)


def _prepare(guest):
    lifecycle._open_app(guest)
    guest.root("/bin/test", "!", "-e", VPN)
    route = guest.call("/sbin/route", "-n", "get", "-inet", "default", capture_output=True, timeout=8).stdout
    interface = re.search(r"^\s*interface: (en[0-9]+)$", route, re.M)
    lifecycle._require(interface, "Expected a guest physical IPv4 default route")
    packet = guest.call("/usr/sbin/ipconfig", "getpacket", interface[1], capture_output=True, timeout=8)
    lifecycle._require("dhcp_message_type" in packet.stdout, "The guest physical interface did not use DHCP")
    for key, value in (
        ("general.auto_connect_on_launch", "off"),
        ("local.on_demand_enabled", "off"),
        ("local.connection_mode", "cisco"),
        ("general.drop_protection", "on"),
        ("cisco.server", json.dumps([{"name": "VPN-A", "address": GATEWAY}])),
        ("cisco.selected", "VPN-A"),
    ):
        guest.call(guest.cli, "config", "set", key, value, timeout=12)
    guest.graphical_call("/usr/bin/defaults", "write", "group.com.alwaysconnect.app", "username", "-string", ACCOUNT)
    credential = f"{ACCOUNT}@account"
    guest.graphical_call("/usr/bin/security", "add-generic-password", "-s", "com.alwaysconnect.app",
                         "-a", "vault", "-G", json.dumps([credential]),
                         "-w", json.dumps({credential: "synthetic-vm-password"}), "-T", lifecycle.APP_EXEC)
    guest.call(guest.cli, "config", "set", "general.auto_connect_on_launch", "on", timeout=12)

    # Fresh clone and a synthetic peer. Seed the cache to exercise the
    # established-server path without opening a TLS discovery window.
    cache = {"version": 1, "gateways": [{"gateway": {"host": GATEWAY, "port": 443},
                                        "peers": [{"address": GATEWAY, "used_at": int(lifecycle._guest_time(guest))}]}]}
    path = f"{lifecycle.SUPPORT}/login-gateway-cache.json"
    guest.root("/bin/test", "!", "-e", path)
    _write_root(guest, path, json.dumps(cache).encode())

    fixture = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-cisco.XXXXXXXX",
                         capture_output=True, timeout=8).stdout.strip()
    lifecycle._require(re.fullmatch(r"/tmp/alwaysconnect-cisco\.[A-Za-z0-9]{8}", fixture),
                       "Expected a private guest Cisco fixture directory")
    attempts = f"{fixture}/attempts"
    program = f"""#!/bin/bash
case "${{1:-}}" in
    -s) echo login >> {shlex.quote(attempts)}
        printf 'VPN>   >> state: Connecting\\n  >> contacting host for login information...\\n'
        exec /bin/sleep 60 ;;
    *) printf 'VPN>   >> state: Disconnected\\n' ;;
esac
"""
    guest.root("/bin/mkdir", "-p", VPN.rsplit("/", 1)[0])
    _write_root(guest, VPN, program.encode())
    guest.root("/bin/chmod", "0755", VPN)
    guest.call(guest.cli, "app", "quit", timeout=12)
    lifecycle._host().await_condition(20, "The old App did not quit before fault injection",
                                      lambda: lifecycle._app_pid(guest) is None)
    return interface[1], attempts


def _run(guest, mode, output):
    host = lifecycle._host()
    interface, attempts = _prepare(guest)
    private = guest.root("/usr/bin/mktemp", "-d", "/var/root/alwaysconnect-cisco.XXXXXXXX").stdout.strip()
    lifecycle._require(re.fullmatch(r"/var/root/alwaysconnect-cisco\.[A-Za-z0-9]{8}", private),
                       "Expected a private guest startup job directory")
    log, finish = f"{private}/worker.log", f"{private}/exit-code"
    plist = f"{private}/worker.plist"
    job = {
        "Label": LABEL, "RunAtLoad": True, "StandardOutPath": log, "StandardErrorPath": log,
        "ProgramArguments": ["/bin/bash", "-c", STARTUP_JOB, LABEL, mode, guest.graphical_uid(), lifecycle.APP,
                             guest.cli, attempts, lifecycle.HELPER, host.PROTECTION_ANCHOR, finish, interface],
    }
    _write_root(guest, plist, plistlib.dumps(job))
    guest.root("/bin/launchctl", "bootstrap", "system", plist)

    approved = False
    next_approval = 0.0

    def result():
        nonlocal approved, next_approval
        if not approved and time.monotonic() >= next_approval:
            with suppress(OSError, RuntimeError, ValueError):
                approved = guest.approve_fixture_vault()
            next_approval = time.monotonic() + 2
        with suppress(*lifecycle.SSH_ERRORS):
            code = guest.root("/bin/cat", finish, timeout=8).stdout.strip()
            return (int(code),) if code else None
        return None

    (status,) = host.await_condition(195, "Guest startup job did not finish", result)
    worker_log = guest.root("/bin/cat", log).stdout
    (output / "startup-worker.log").write_text(worker_log)
    markers = worker_log.splitlines()
    expected = {"one_protected_login"}
    if mode != "network":
        expected.add("waited_for_service")
    if mode != "service":
        expected.add("held_before_dhcp")
    if mode == "flap":
        expected.add("route_flapped")
    lifecycle._require(status == 0 and expected <= set(markers),
                       f"{mode}: startup assertions failed (exit {status}, observations {sorted(expected & set(markers))})")
    guest.root("/bin/launchctl", "bootout", f"system/{LABEL}")
    host.await_condition(8, "Protection anchor remained after disconnect", lambda: lifecycle._anchor_count(guest) == 0)
    host.probe_guest_https(guest, host.GUEST_PROBE_HOST, use_system_dns=True)
    return {"observed": sorted(expected), "post_disconnect_https": True}


def case_cstart_01(guest, output):
    return _run(guest, "network", output)


def case_cstart_02(guest, output):
    return _run(guest, "service", output)


def case_cstart_03(guest, output):
    return _run(guest, "both", output)


def case_cstart_04(guest, output):
    return _run(guest, "flap", output)
