"""Host observations for the destructive recovery and reboot guest cases."""

from contextlib import suppress
import json
import re
import subprocess
import time

from lifecycle_cases import (
    FALLBACK_RESETTING, FALLBACK_VERIFIED, GuestCaseFailure, SSH_ERRORS, SUPPORT,
    _anchor_count, _app_pid, _await_file, _await_reboot, _boot, _configured_routes, _expect_fallback_events,
    _fallback_clean, _file_absent, _guest_result, _guest_time, _host, _https, _idle_recovery_network,
    _launch, _lease, _observe_detached_case, _open_app, _open_panel, _product_failure,
    _require, _require_idle_recovery_network, _seed_hold_account,
)
from service_cases import _status


def _guest_marker(output, name, seconds):
    return json.loads(_await_file(output, name, seconds).read_text())


def _recover_authorization(guest, *, submit, seconds):
    host = _host()
    return host.await_condition(seconds, "The guest Recover authorization dialog was not observed",
                               lambda: guest.approve_password_prompt(
                                   lambda text: ("alwaysconnect" in text and "恢复到直连" in "".join(text.split())
                                                 or host.admin_access_prompt(text)),
                                   submit=submit))


def case_run_09(guest, output):
    host = _host()
    boot = _boot(guest)
    observed = {}
    # A DNS socket on the disabled NIC can fail independently of the
    # application's recovery. Keep the fixed public probes on loopback.
    with host.test_dns(guest, product_probe=True, loopback=True) as peers, \
            _observe_detached_case(guest, output, "RUN-09"):
        host.batch.write_report(output / "https-controls.json", peers)
        for phase in ("approved", "control"):
            _await_file(output, f"armed-{phase}", 16)
            deadline = _lease(guest, boot)
            since = _guest_time(guest, "+%Y-%m-%d %H:%M:%S")
            sampled_before = time.time()
            guest_clock = float(guest.call("/usr/bin/ruby", "-e", "puts Time.now.to_f",
                                           capture_output=True, timeout=5).stdout.strip())
            sampled_after = time.time()
            clock_offset_upper = guest_clock - sampled_before
            clock_offset_lower = guest_clock - sampled_after
            _require(clock_offset_upper - clock_offset_lower < 1,
                     "Could not bound the guest clock tightly enough to measure the prompt")
            (output / f"lease-{phase}").touch()
            offline = _guest_marker(output, f"offline-{phase}", 20)
            until = offline["at"] - clock_offset_upper + 15
            _recover_authorization(guest, submit=False, seconds=max(0, until - time.time()))
            prompt_delay = time.time() + clock_offset_upper - offline["at"]
            observed[phase] = {"prompt_delay_seconds": round(prompt_delay, 3), "registered_deadline": deadline}
            host.batch.write_report(output / "run-observation.json", observed)
            _require(0 <= prompt_delay <= 15, "Recover did not show its authorization dialog within 15 seconds")
            if phase == "approved":
                _recover_authorization(guest, submit=True, seconds=10)
                _await_file(output, "approved-complete", 150)
                guest.connect(same_boot=True)
                _require(_fallback_clean(guest), "run did not disarm the independent fallback after approval")
                _require(int(_guest_time(guest)) < deadline, "Recovery after approval missed the fallback deadline")
                (output / "start-control").touch()
            else:
                host_deadline = deadline - clock_offset_lower
                _await_file(output, "link-restored-control", 65)
                guest.connect(same_boot=True)
                _require(_anchor_count(guest) > 0 and _lease(guest, boot) == deadline,
                         "The no-approval control lost its stale rule or registered deadline")
                host.await_condition(max(10, host_deadline - time.time() + 10), "The independent fallback deadline did not elapse",
                                     lambda: time.time() >= host_deadline)
                # The worker first makes two HTTPS probes (15 s combined),
                # then runs the emergency reset and its final readback.
                facts = _expect_fallback_events(guest, since, (FALLBACK_RESETTING, FALLBACK_VERIFIED), seconds=45)
                _require(_fallback_clean(guest) and _anchor_count(guest) == 0,
                         "Independent fallback left an active registration or protection rules")
                observed[phase].update(facts, https_status=_https(guest))
                host.batch.write_report(output / "run-observation.json", observed)
                (output / "fallback-verified").touch()
        return {**_guest_result(output, 35), "recovery_observation": observed}


def case_prx_20(guest, output):
    host = _host()
    boot = _boot(guest)
    trace = output / "route-observation.json"
    public_address = host.probe_guest_https(guest, host.GUEST_PROBE_HOST)
    _launch(guest, output, "PRX-20")
    before = _guest_marker(output, "before-reboot", 70)
    host.batch.write_report(trace, {"stage": "ready-to-reboot", "before": before})
    try:
        guest.root("/sbin/shutdown", "-r", "now", timeout=14)
    except subprocess.CalledProcessError as error:
        if error.returncode != 255:
            raise
    _await_reboot(guest, boot)
    host.batch.write_report(trace, {"stage": "boot-changed-before-login", "before": before})
    _require(_anchor_count(guest) == 0, "The rebooted guest started with project firewall rules")
    with _product_failure("The guest did not reach public HTTPS before login"):
        answer = guest.call("/usr/bin/curl", "--disable", "--noproxy", "*", "--silent", "--fail", "--ipv4",
                            "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "8",
                            "--resolve", f"{host.GUEST_PROBE_HOST}:443:{public_address}",
                            f"https://{host.GUEST_PROBE_HOST}/", capture_output=True, timeout=12)
    public_before_login = int(answer.stdout)
    _require(200 <= public_before_login < 400, "The guest did not reach public HTTPS before login")
    host.batch.write_report(trace, {"stage": "direct-before-login", "https_status": public_before_login})
    # Restore the fixture at its original endpoint before the App starts.
    (output / "exit-code").unlink(missing_ok=True)
    host.launch_detached(guest, "case", "PRX-20/result.json", "PRX-20")
    _await_file(output, "fixture-online-after-reboot", 18)
    guest.login()
    started = time.monotonic()
    samples = []
    while time.monotonic() - started < 60:
        try:
            status = _status(guest)
            sample = {"vpn": status["connection"]["state"], "holding": status["drop_protection"]["holding"],
                      "proxy_on": status["split"]["proxy"], "proxy_running": status["split"]["proxy_running"],
                      "egress_on": status["egress"]["on"], "egress_active": status["egress"]["active"],
                      "matching_service": status["helper"]["matches_bundle"], "waiting": status["waiting"]}
        except SSH_ERRORS:
            sample = {"status_available": False}
        sample["seconds"] = round(time.monotonic() - started, 2)
        samples.append(sample)
        if "vpn" in sample:
            _require(sample["vpn"] == "disconnected" and sample["holding"] is False,
                     "Automatic login unexpectedly started or held a VPN connection")
            if sample["proxy_running"] and sample["egress_active"] and sample["seconds"] <= 60:
                break
        delay = started + len(samples) * 5 - time.monotonic()
        if delay > 0:
            time.sleep(delay)
    host.batch.write_report(trace, {"boot_status_samples": samples, "https_status_before_login": public_before_login})
    _require(samples and samples[-1].get("proxy_running") and samples[-1].get("egress_active") and samples[-1]["seconds"] <= 60,
             "Proxy and exit protection did not automatically resume within 60 seconds of login")
    _require(_app_pid(guest) and _anchor_count(guest) == 0, "The automatic launch left a protection hold")
    (output / "validate-traffic").touch()
    return {"before": before, "after": _guest_result(output, 48), "boot_changed": True,
            "public_https_before_login": public_before_login, "status_samples": samples}


def _routes(guest):
    result = guest.call("/usr/sbin/netstat", "-rn", "-f", "inet", capture_output=True, timeout=8)
    return _configured_routes(result.stdout)


def _synthetic_routes(rows):
    return {row for row in rows if re.fullmatch(r"198\.19\.(?:1[2-9][0-9]|2[0-5][0-9])(?:\.\d+)?(?:/\d+)?", row[0])
            and int(row[0].split("/")[0].split(".")[2]) >= 128}


def _no_route_residue(guest, baseline, project_routes):
    rows = _routes(guest)
    return (not _synthetic_routes(rows) and not project_routes.intersection(rows - baseline)
            and all(_file_absent(guest, f"{SUPPORT}/{name}") for name in ("route-ledger", "route-state", "direct-routes")))


def case_route_01(guest, output):
    host = _host()
    observed = {}
    baseline = _routes(guest)
    with host.own_tunnel_fixture(guest, output, "ROUTE-01"), _observe_detached_case(guest, output, "ROUTE-01"):
        for action in ("quit", "recover", "disconnect"):
            host.wait_for_guest_case(guest, "ROUTE-01", output / "exit-code",
                                     ready=output / f"{action}-installed", timeout=100)
            stage = _guest_marker(output, f"{action}-installed", 100)
            installed = _routes(guest)
            project_routes = {row for row in installed - baseline if row[3] == stage["tunnel"] or row in _synthetic_routes(installed)
                              or re.fullmatch(r"203\.0\.113(?:\.0)?/24", row[0])}
            _require(bool(project_routes) and (action == "disconnect" or bool(_synthetic_routes(installed))), "No project routes were observed before teardown")
            journal = next((name for name in ("route-ledger", "direct-routes")
                            if not _file_absent(guest, f"{SUPPORT}/{name}")), None)
            _require(journal, "No project route journal was installed before teardown")
            (output / f"{action}-observed").touch()
            if action == "recover":
                _await_file(output, "recover-started", 10)
                _recover_authorization(guest, submit=True, seconds=20)
            elif action == "disconnect":
                _await_file(output, "disconnect-request-hold", 12)
                (output / "cstp/reject-connect").touch()
                (output / "cstp/drop-tunnel").touch()
                (output / "disconnect-gateway-cut").touch()
                _await_file(output, "disconnect-holding", 40)
                _require(_anchor_count(guest) > 0, "The firewall was not blocking before manual disconnect")
                (output / "disconnect-hold-verified").touch()
            _await_file(output, f"{action}-finished", 33)
            host.await_condition(15, f"Project routes or journal remained after {action}",
                                 lambda: _no_route_residue(guest, baseline, project_routes))
            observed[action] = {"project_routes_before": len(project_routes), "project_routes_after": 0,
                                "journal_before": journal, "route_journals_after": 0,
                                "public_https_status": _https(guest)}
            host.batch.write_report(output / "route-observation.json", observed)
            if action == "quit":
                host.await_condition(18, "The App was still running after its quit", lambda: _app_pid(guest) is None)
                _open_app(guest)
            (output / f"{action}-clean").touch()
        result = {**_guest_result(output, 15), "route_cleanup": observed}
        # Disarm the synthetic 480s fallback lease that cases_release_recovery.rb armed
        # (reset-network.sh intentionally preserves an active independent fallback job).
        with suppress(subprocess.SubprocessError):
            guest.root("/bin/rm", "-f", host.FALLBACK_FILE, timeout=8)
        with suppress(subprocess.SubprocessError):
            guest.root("/bin/launchctl", "kill", "SIGTERM", host.FALLBACK_JOB, timeout=10)
        host.await_condition(10, "The guarded guest run left a fallback registration", lambda: _fallback_clean(guest))
        return result


def case_rcv_02(guest, output):
    from lifecycle_cases import _seeded_hold_account
    host = _host()
    baseline = _idle_recovery_network(guest)
    _require_idle_recovery_network(guest, baseline)
    dns_key = "State:/Network/Service/utun999/DNS"
    reset = f"{SUPPORT}/network-fallback/reset-network.sh"
    cfg_dir = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-rcv02.XXXXXXXX",
                         capture_output=True, timeout=8).stdout.strip()
    cfg_snap = f"{cfg_dir}/settings.json"
    guest.call(guest.cli, "config", "export", cfg_snap, "--snapshot", timeout=12)
    prev_user = guest.graphical_call(
        "/bin/sh", "-c",
        '/usr/bin/defaults read group.com.alwaysconnect.app username 2>/dev/null || printf "__UNSET__"',
        timeout=8,
    ).stdout.strip()

    def scutil(script):
        return subprocess.run(guest.root_args("/usr/sbin/scutil"), input=host.password() + "\n" + script,
                              capture_output=True, check=True, text=True, timeout=8).stdout.strip()

    try:
        with _seeded_hold_account(guest), _observe_detached_case(guest, output, "RCV-02"):
            ready = _guest_marker(output, "ready", 60)
            _require(ready["holding"] and _anchor_count(guest) > 0, "Guest never entered a firewall hold")
            project_routes = _synthetic_routes(_routes(guest))
            _require(bool(project_routes), "The held guest had no proxy routes to recover")
            _lease(guest, _boot(guest))
            _require(scutil(f"show {dns_key}\nquit\n") == "No such key", "The injected DNS key was already present")
            try:
                scutil(f"open\nd.init\nd.add ServerAddresses * 192.0.2.53\nset {dns_key}\nclose\nquit\n")
                _require("192.0.2.53" in scutil(f"show {dns_key}\nquit\n"), "The stale project DNS entry was not installed")
                old_app = _app_pid(guest)
                _require(old_app is not None, "The App exited before the standalone reset")
                # A paused App cannot answer the standalone script or clean the
                # fault itself. Always unpause it if the reset didn't terminate it.
                guest.root("/bin/kill", "-STOP", str(old_app))
                try:
                    result = guest.root("/bin/bash", reset, timeout=65)
                finally:
                    if _app_pid(guest) == old_app:
                        guest.root("/bin/kill", "-CONT", str(old_app))
                clean = _idle_recovery_network(guest)
                _require_idle_recovery_network(guest, clean, after_reset=True)
                _require(_no_route_residue(guest, baseline["routes_v4"], project_routes), "Standalone reset left project routes")
                _require(scutil(f"show {dns_key}\nquit\n") == "No such key", "Standalone reset left the stale DNS entry")
                after = _app_pid(guest)
                host.batch.write_report(output / "route-observation.json", {
                    "old_app_pid": old_app, "app_pid_after_reset": after,
                    "reset_logged_app_stop": "stop AlwaysConnect App" in result.stdout,
                    "pf_route_dns_clean": True, "https_status": _https(guest),
                })
                _require(after is None, "The standalone reset left the paused App running or started a new one")
                public = _https(guest)
                (output / "standalone-reset-complete").touch()
                offline = _guest_result(output, 20)
            finally:
                with suppress(subprocess.SubprocessError):
                    scutil(f"open\nremove {dns_key}\nclose\nquit\n")
            _open_app(guest)
            status = _status(guest)
            _require(status["connection"]["state"] == "disconnected" and not status["drop_protection"]["holding"],
                     "The restarted App did not reflect the recovered network")
            panel = _open_panel(guest)
            host.await_condition(10, "The panel did not report an inactive connection after the reset",
                                 lambda: any("未连接" in "".join(row["text"].split()) for row in panel()))
            # Restore baseline settings (turns off fixture proxy/egress left saved before reset)
            # and restore group username modified by release_prepare_hold so reuse_gate sees clean private config.
            guest.call(guest.cli, "egress", "set", "off", timeout=12)
            guest.call(guest.cli, "split", "proxy", "off", timeout=12)
            guest.call(guest.cli, "config", "import", cfg_snap, "--snapshot", timeout=12)
            if prev_user == "__UNSET__":
                guest.graphical_call(
                    "/bin/sh", "-c",
                    '/usr/bin/defaults delete group.com.alwaysconnect.app username >/dev/null 2>&1 || true',
                )
            else:
                guest.graphical_call("/usr/bin/defaults", "write", "group.com.alwaysconnect.app",
                                     "username", "-string", prev_user)
            host.await_condition(10, "RCV-02 cleanup did not restore idle proxy/egress state",
                                 lambda: (st := _status(guest)) and not st["split"]["proxy_running"] and not st["egress"]["active"])
            # Disarm the synthetic 125s fallback lease that cases_release_recovery.rb armed
            # without unloading the LaunchDaemon (delete deadline.json, then SIGTERM worker).
            with suppress(subprocess.SubprocessError):
                guest.root("/bin/rm", "-f", host.FALLBACK_FILE, timeout=8)
            with suppress(subprocess.SubprocessError):
                guest.root("/bin/launchctl", "kill", "SIGTERM", host.FALLBACK_JOB, timeout=10)
            host.await_condition(8, "RCV-02 teardown did not disarm synthetic fallback", lambda: _fallback_clean(guest))
            return {**offline, "https_status": public, "pf_clean": True, "routes_clean": True, "dns_clean": True,
                    "panel_disconnected": True}
    finally:
        with suppress(subprocess.SubprocessError):
            guest.call("/bin/rm", "-rf", cfg_dir, timeout=8)


def case_flt_05(guest, output):
    """Real-guest verification of §145.4 emergency recovery hardening:
    1) Root ignores hostile TMPDIR and hostile ALWAYSCONNECT_RESET_CMD_TIMEOUT.
    2) A SIGTERM-ignoring hung auxiliary command (dscacheutil) is bounded without
       blocking on wait; real kernel PF is cleared and HTTPS recovers <= 15 s.
    """
    host = _host()
    reset = "/Applications/AlwaysConnect.app/Contents/Resources/reset-network.sh"
    evil_tmp = "/tmp/ac-flt05-user-tmpdir"
    pwn_marker = "/private/tmp/ac-flt05-pwn-timeout"
    hang_bin = "/private/var/root/ac-flt05-hang-bin"
    anchor = "com.apple/300.AlwaysConnect"

    baseline = _idle_recovery_network(guest)
    _require_idle_recovery_network(guest, baseline)
    guest.call("/bin/rm", "-rf", evil_tmp, timeout=5)
    guest.call("/bin/mkdir", "-p", evil_tmp, timeout=5)
    guest.root("/bin/rm", "-rf", pwn_marker, hang_bin, timeout=5)
    try:
        # Install a real kernel blocking rule in our PF anchor + guard.json.
        pf_load = (
            "set -e\n"
            f"tok=$(/sbin/pfctl -E 2>&1 | sed -n 's/.*Token : \\([0-9]*\\).*/\\1/p' | head -n 1)\n"
            # Allow loopback and RFC1918 LAN (matching core/src/pf.rs) so the guest's
            # gvproxy SSH link survives while all public egress is blocked by kernel PF.
            f"printf 'pass out quick on lo0 all\\npass out quick to {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} no state\\nblock drop out quick all\\n' | /sbin/pfctl -a {anchor} -f -\n"
            f"mkdir -p '{SUPPORT}'\n"
            f"printf '{{\"bootSession\":\"B\",\"token\":\"%s\",\"holder\":\"own:1\",\"connected\":false}}\\n' \"$tok\" > '{SUPPORT}/guard.json'\n"
            f"mkdir -p '{hang_bin}' && chmod 700 '{hang_bin}'\n"
            f"printf '#!/bin/bash\\ntrap \"\" TERM\\nsleep 30\\n' > '{hang_bin}/dscacheutil'\n"
            f"chmod 755 '{hang_bin}/dscacheutil'\n"
        )
        guest.root("/bin/bash", "-c", pf_load, timeout=15)
        _require(_anchor_count(guest) > 0, "Real kernel PF anchor did not arm before reset-network.sh")

        t0 = time.monotonic()
        res = guest.root(
            "/usr/bin/env",
            f"TMPDIR={evil_tmp}",
            f"ALWAYSCONNECT_RESET_CMD_TIMEOUT=a[$(touch {pwn_marker})]",
            f"PATH={hang_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "/bin/bash",
            reset,
            timeout=25,
        )
        elapsed = time.monotonic() - t0
        out_text = (res.stdout or "") + (res.stderr or "")
        anchor_after = _anchor_count(guest)
        public = _https(guest)
        evil_entries = guest.call("/bin/ls", "-A", evil_tmp, capture_output=True, timeout=5).stdout.strip()
        pwn_absent = _file_absent(guest, pwn_marker)
        host.batch.write_report(output / "flt05-observation.json", {
            "elapsed_seconds": round(elapsed, 2),
            "anchor_after": anchor_after,
            "https_status": public,
            "evil_tmpdir_entries": evil_entries,
            "pwn_marker_absent": pwn_absent,
            "summary_logged": "以下步骤未能完成或已超时" in out_text,
        })
        _require(anchor_after == 0, f"Kernel PF anchor still had {anchor_after} rules after bounded reset")
        _require(200 <= public < 400, f"Public HTTPS did not recover after bounded reset (status={public})")
        _require(elapsed <= 15.0, f"Emergency reset with hung dscacheutil exceeded 15 s ({elapsed:.2f}s)")
        _require(not evil_entries, f"Root reset-network.sh wrote into user TMPDIR: {evil_entries}")
        _require(pwn_absent, "Hostile ALWAYSCONNECT_RESET_CMD_TIMEOUT executed as root")
        _require("以下步骤未能完成或已超时" in out_text, "Failed/timed-out summary was not reported")
        return {
            "elapsed_seconds": round(elapsed, 2),
            "anchor_after": anchor_after,
            "https_status": public,
            "tmpdir_clean": True,
            "timeout_env_ignored": True,
        }
    finally:
        with suppress(subprocess.SubprocessError):
            guest.root("/sbin/pfctl", "-a", anchor, "-F", "all", timeout=8)
        with suppress(subprocess.SubprocessError):
            guest.root("/bin/rm", "-rf", hang_bin, pwn_marker, evil_tmp, f"{SUPPORT}/guard.json", timeout=8)
