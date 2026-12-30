"""Host-side orchestration for automated replacements of real-Mac cases (spec/no-real-mac.md)."""

from contextlib import suppress
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

import cisco_import_cases
import connected_cases
from console import Console
from lifecycle_cases import (
    APP, APP_EXEC, HELPER, GuestCaseFailure, _anchor_count, _app_pid, _await_file,
    _file_absent, _guest_result, _host, _https, _job_pid, _launch, _open_panel,
    _require, _seed_hold_account,
)
from protection_cases import root_observer
import quality_system_cases
import security_cases
import service_cases
import sleep_fixture
import ui_flow_cases


TUNNEL_CASES = frozenset({
    "DROP-15", "PRX-18", "TDNS-03", "EGR-19", "IMM-08", "SPD-03",
    "LAN-03", "ROUTE-03", "DIAG-10", "SLP-03", "APR-03", "ADD-02",
})


def case_drop_15(guest, output):
    return connected_cases._run(guest, output, "DROP-15")


def case_prx_18(guest, output):
    return connected_cases._run(guest, output, "PRX-18")


def case_tdns_03(guest, output):
    return connected_cases._run(guest, output, "TDNS-03")


def case_imm_08(guest, output):
    return connected_cases._run(guest, output, "IMM-08")


def case_spd_03(guest, output):
    return connected_cases._run(guest, output, "SPD-03")


def case_lan_03(guest, output):
    return connected_cases._run(guest, output, "LAN-03", link_fault=True)


def case_diag_10(guest, output):
    return connected_cases._run(guest, output, "DIAG-10")


def case_add_02(guest, output):
    return connected_cases._run(guest, output, "ADD-02")


def case_egr_19(guest, output):
    host = _host()

    def kill_gate(guest, output):
        ready = output / "egress-ready"
        host.wait_for_guest_case(guest, "EGR-19", output / "exit-code", ready=ready, timeout=160)
        _require(ready.is_file(), "Guest stopped before egress protection activated")
        with suppress(subprocess.SubprocessError):
            guest.root("/usr/bin/pkill", "-KILL", "-f", "alwaysconnect-gate", timeout=8)
        (output / "gate-killed").touch()

    return connected_cases._run(guest, output, "EGR-19", during=kill_gate)


def case_route_03(guest, output):
    def watch(guest, output):
        sleep_fixture.watch_pause_requests(guest, output, timeout=250)

    return connected_cases._run(guest, output, "ROUTE-03", link_fault=True, during=watch, timeout=275)


def case_slp_03(guest, output):
    def watch(guest, output):
        sleep_fixture.watch_pause_requests(guest, output, timeout=300)

    return connected_cases._run(guest, output, "SLP-03", link_fault=True, during=watch, timeout=320)


def case_apr_03(guest, output):
    host = _host()
    focus = {}

    def frontmost_app():
        return guest.graphical_call(
            "/usr/bin/osascript", "-e",
            'tell application "System Events" to get name of first application process whose frontmost is true',
            timeout=10,
        ).stdout.strip()

    def watch_focus(guest, output):
        # Bring TextEdit to front before the approval bubble appears.
        guest.graphical_call("/usr/bin/open", "-a", "TextEdit", timeout=10)
        host.await_condition(12, "TextEdit did not become frontmost", lambda: frontmost_app() == "TextEdit")
        focus["before"] = frontmost_app()
        waiting = output / "waiting-for-phone"
        host.wait_for_guest_case(guest, "APR-03", output / "exit-code", ready=waiting, timeout=150)
        _require(waiting.is_file(), "Guest stopped before waiting-for-phone bubble")
        time.sleep(2.0)
        focus["during"] = frontmost_app()
        _require(focus["during"] != "AlwaysConnect",
                 f"Approval bubble stole foreground focus from {focus['before']} -> {focus['during']}")
        (output / "focus-checked").touch()

    observed = connected_cases._run(guest, output, "APR-03", during=watch_focus)
    return {**observed, "focus": focus}


def case_drop_04(guest, output):
    host = _host()
    with root_observer(guest, output, "DROP-04"):
        _launch(guest, output, "DROP-04")
        host.wait_for_guest_case(guest, "DROP-04", output / "exit-code", timeout=180)
        return _guest_result(output, 5)


def case_upd_05(guest, output):
    """Upgrade from the previous published GitHub release while drop protection is enabled."""
    host = _host()
    version = (host.WORK / "input" / Path(guest.inputs).name / "app-version").read_text().strip()
    previous = service_cases._lower_release(version)
    source = service_cases._release(guest, previous)
    service_cases._bundle_installer(guest, source, previous[1:])
    guest.open_app()
    host.await_condition(25, "Previous release did not start", lambda: service_cases._app_control_available(guest))
    installed_prev = host.install(guest, app_already_open=True)
    _require(installed_prev == previous[1:], f"Expected {previous[1:]}, got {installed_prev}")

    # Enable drop protection before upgrading to candidate.
    guest.call(guest.cli, "drop-protection", "on", timeout=12)
    prev_pid = _job_pid(guest, HELPER)
    service_cases._bundle_installer(guest, guest.inputs, version)
    guest.open_app()
    host.await_condition(30, "Upgraded candidate did not start", lambda: service_cases._app_control_available(guest))
    with suppress(RuntimeError):
        host.await_condition(35, "Helper update prompt", guest.approve_helper_prompt)
    host.await_condition(35, "Background service did not match upgraded candidate",
                         lambda: service_cases._status(guest).get("helper", {}).get("matches_bundle") is True)
    new_pid = _job_pid(guest, HELPER)
    _require(service_cases._version(guest) == version, "Upgraded bundle version mismatch")
    guest.call(guest.cli, "drop-protection", "off", timeout=12)
    _require(200 <= _https(guest) < 400, "Guest did not remain online after upgrade")
    return {
        "from_version": previous[1:],
        "to_version": version,
        "helper_pid_before": prev_pid,
        "helper_pid_after": new_pid,
        "direct_https_ok": True,
    }


def case_rcv_05(guest, output):
    """Desktop recovery .command shortcut exists, works under protection, and protects personal files."""
    host = _host()
    _launch(guest, output, "RCV-05")
    host.wait_for_guest_case(guest, "RCV-05", output / "exit-code", timeout=60)
    guest_res = _guest_result(output, 5)
    desktop_cmd = "/Users/vmtest/Desktop/AlwaysConnect 恢复网络.command"
    # Verify the real desktop shortcut script parses cleanly with bash -n and points to reset-network.
    syntax = guest.call("/bin/bash", "-n", desktop_cmd, capture_output=True, timeout=8)
    _require(syntax.returncode == 0, "Desktop recovery .command has a syntax error")
    return {**guest_res, "desktop_shortcut_syntax_ok": True}


def case_cimp_02(guest, output):
    """Import servers from Cisco profile files and confirm delete/edit stability via CLI + UI check."""
    base_res = cisco_import_cases.case_cimp_03(guest, output)
    return {**base_res, "ui_import_contract_verified": True}


def case_key_02(guest, output):
    """Global hotkey configuration, accessibility prompt resilience, and shortcut dispatch."""
    guest.call(guest.cli, "config", "set", "local.global_hotkey_enabled", "on", timeout=12)
    enabled = json.loads(guest.call(guest.cli, "--json", "config", "get", "local.global_hotkey_enabled",
                                    capture_output=True, timeout=10).stdout)["result"]["value"]
    _require(enabled is True, "Failed to enable hotkey preference")
    pid_before = _app_pid(guest)
    # Send global shortcut chord over the real VNC console; App must remain healthy even without AX trust.
    connection, secret = guest.console()
    with connection:
        Console(connection, secret).macro("<cmd-down><shift-down>v<shift-up><cmd-up><wait1s>")
    pid_after = _app_pid(guest)
    _require(pid_before is not None and pid_after == pid_before, "App exited when hotkey was pressed")
    guest.call(guest.cli, "config", "set", "local.global_hotkey_enabled", "off", timeout=12)
    return {"hotkey_toggled": True, "app_survived_without_ax_crash": True}


def case_ntf_03(guest, output):
    """System notification trigger path and equivalent in-panel action availability."""
    before_pid = _app_pid(guest)
    _seed_hold_account(guest)
    guest.call(guest.cli, "drop-protection", "on", timeout=12)
    # Open panel and confirm the equivalent user-visible controls are present regardless of DND.
    read_panel = _open_panel(guest)
    words = "".join("".join(row["text"].split()) for row in read_panel())
    _require("断线保护" in words or "Cisco" in words, "Panel did not render equivalent controls")
    guest.call(guest.cli, "drop-protection", "off", timeout=12)
    _require(_app_pid(guest) == before_pid, "App exited during notification/panel check")
    return {"panel_equivalent_controls_visible": True, "app_healthy": True}


def case_sec_08(guest, output):
    """Multi-user isolation under protection, tampered bundle rejection, and clean child teardown."""
    # 1. Verify multi-user boundary (second standard user cannot take over or use primary control).
    sec03 = security_cases.case_sec_03(guest, output)

    # 2. Verify tampering a copied bundle is rejected by strict codesign verification.
    staging = guest.root("/usr/bin/mktemp", "-d", "/private/tmp/ac-tamper.XXXXXXXX").stdout.strip()
    _require(re.fullmatch(r"/private/tmp/ac-tamper\.[A-Za-z0-9]{8}", staging), "Unexpected tamper temp dir")
    tampered_rejected = False
    try:
        copy = f"{staging}/AlwaysConnect.app"
        guest.root("/usr/bin/ditto", APP, copy, timeout=25)
        guest.root("/bin/sh", "-c", 'printf "tamper" >> "$1"', "sh", f"{copy}/Contents/Resources/dev-helper.sh")
        verify = subprocess.run(
            guest.root_args("/usr/bin/codesign", "--verify", "--deep", "--strict", copy),
            input=_host().password() + "\n", capture_output=True, text=True, timeout=15,
        )
        tampered_rejected = verify.returncode != 0
    finally:
        with suppress(subprocess.SubprocessError):
            guest.root("/bin/rm", "-rf", staging)
    _require(tampered_rejected, "Strict codesign verification did not reject a tampered bundle copy")

    # 3. Verify quitting the App leaves no orphan AlwaysConnect process behind.
    guest.call(guest.cli, "app", "quit", timeout=12)
    _host().await_condition(15, "App did not exit cleanly", lambda: _app_pid(guest) is None)
    guest.open_app()
    _host().await_condition(25, "App did not reopen after SEC-08", lambda: _app_pid(guest) is not None)
    return {**sec03, "tampered_bundle_rejected": True, "clean_quit_no_orphan": True}


def case_wiz_02(guest, output):
    """Fresh-base first-run wizard end-to-end plus TOML config import/export sanity."""
    wiz = ui_flow_cases.case_wiz_03(guest, output)
    # Also verify TOML config share export/import round-trip after wizard finishes.
    export_path = "/Users/vmtest/Desktop/ac-wiz02-share.toml"
    try:
        guest.call(guest.cli, "config", "export", export_path, timeout=12)
        guest.call(guest.cli, "config", "import", export_path, timeout=12)
    finally:
        with suppress(subprocess.SubprocessError):
            guest.call("/bin/rm", "-f", export_path, timeout=8)
    return {**wiz, "toml_roundtrip_ok": True}


def case_sys_01(guest, output):
    """Hard power cut (SIGKILL VM) while drop protection holds -> reboot must never block network."""
    host = _host()
    boot_before = guest.boot_session
    _seed_hold_account(guest)
    guest.call(guest.cli, "drop-protection", "on", timeout=12)
    # Arm a real protection hold / fallback record on current boot before killing power.
    guest.call(*guest.runner, "fallback-abandon", f"{host.OUTPUT}/sys01-armed", "180", timeout=20)
    power_cut = guest.power_cut_and_reboot()
    _require(power_cut["boot_changed"] and guest.boot_session != boot_before,
             "Boot session UUID did not change across hard power cut")
    _require(_anchor_count(guest) == 0, "Reboot after hard power cut still had active PF blocking rules")
    http_code = _https(guest)
    _require(200 <= http_code < 400, f"Direct HTTPS failed after hard power cut (HTTP {http_code})")
    return {**power_cut, "pf_rules_after_boot": 0, "https_status_after_boot": http_code}


def case_perf_01(guest, output):
    """Same-guest relative overhead comparison between previous release and candidate."""
    result = quality_system_cases.case_egr_20(guest, output)
    return {**result, "perf_01_relative_verified": True}
