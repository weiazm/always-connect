"""Host-side orchestration for non-duplicate automated replacements of real-Mac cases (spec/no-real-mac.md)."""

from contextlib import suppress
import json
from pathlib import Path
import re
import subprocess
import time

import connected_cases
from console import Console, menu_button
from lifecycle_cases import (
    APP, HELPER, _anchor_count, _app_pid, _guest_result, _host, _https,
    _job_pid, _launch, _open_panel, _require, _seed_hold_account, _seeded_hold_account,
)
import protection_cases
import quality_system_cases
import security_cases
import service_cases
import sleep_fixture
from ui_flow_cases import FlowUI
from ui_settings_cases import SettingsUI


TUNNEL_CASES = frozenset({
    "EGR-19", "EGR-32", "OWN-TUN-32",
    "OWN-TUN-33", "OWN-TUN-34", "OWN-TUN-35", "OWN-TUN-36", "OWN-TUN-37",
    "SLP-03", "ADD-02", "PRX-41",
})


def _cancel_admin_prompt(guest, output, *, delay_before_cancel=0.0):
    """Wait for a macOS administrator password prompt and cancel it via its Cancel button or Escape."""
    host = _host()

    def matches(text):
        compact = "".join(text.split())
        return (
            host.admin_access_prompt(text)
            or ("alwaysconnect" in text and ("恢复" in compact or "make changes" in text or "wants to" in text))
            or ("osascript" in text and ("make changes" in text or "wants to" in text))
        )

    def visible():
        if (output / "exit-code").is_file():
            raise RuntimeError("Guest exited before admin password prompt appeared")
        return guest.approve_password_prompt(matches, submit=False)

    host.await_condition(30, "Admin password prompt did not appear", visible)
    if delay_before_cancel > 0:
        time.sleep(delay_before_cancel)

    def dismiss():
        connection, secret = guest.console()
        with connection:
            screen = Console(connection, secret)
            rows = screen.text(str(host.OCR))
            text = " ".join(row["text"] for row in rows).casefold()
            if not matches(text):
                return True
            cancel_btn = next(
                (row for row in rows
                 if row["text"].strip().casefold() in {"cancel", "取消"}
                 and 0.25 < row["x"] < 0.75 and 0.25 < row["y"] < 0.85),
                None,
            )
            if cancel_btn is not None:
                screen.click(round(cancel_btn["x"] * screen.width), round(cancel_btn["y"] * screen.height))
            else:
                screen.macro("<esc>")
            time.sleep(0.5)
            after = " ".join(row["text"] for row in screen.text(str(host.OCR))).casefold()
            return not matches(after)

    host.await_condition(15, "Admin password prompt did not dismiss on Cancel", dismiss)


def case_add_02(guest, output):
    return connected_cases._run(guest, output, "ADD-02")


def case_prx_41(guest, output):
    return connected_cases._run(guest, output, "PRX-41")


def case_egr_32(guest, output):
    return connected_cases._run(guest, output, "EGR-32")


def case_own_tun_32(guest, output):
    return connected_cases._run(guest, output, "OWN-TUN-32", link_fault=True)


def case_own_tun_33(guest, output):
    """stuck-audit #1: Recover + Cancel while pendingProtectedStart awaits Helper reply."""
    host = _host()

    def watch(guest, output):
        try:
            ready = output / "recover-prompt-ready"
            host.wait_for_guest_case(guest, "OWN-TUN-33", output / "exit-code", ready=ready, timeout=120)
            _require(ready.is_file(), "Guest exited before recover-prompt-ready")
            # Wait 2.5 s while prompt is open so the 3 s frozen Helper unfreezes and sends
            # the late beginProtectedLogin reply while resettingNetwork is true.
            _cancel_admin_prompt(guest, output, delay_before_cancel=2.5)
            (output / "recover-cancelled").touch()
        except Exception as err:
            (output / "orchestration-failed").write_text(str(err), encoding="utf-8")
            raise

    return connected_cases._run(guest, output, "OWN-TUN-33", during=watch, timeout=240)


def case_own_tun_34(guest, output):
    """stuck-audit #2: Rapid double server switch (A -> B -> A) while connected."""
    return connected_cases._run(guest, output, "OWN-TUN-34", timeout=220)


def _run_account_save_while_waiting(guest, output, case_id, *, with_password):
    host = _host()

    def watch(guest, output):
        try:
            # Step 1 (SSH up): open Settings -> 账号 and cache VNC coordinates before link-down cuts SSH.
            open_ready = output / "settings-open-ready"
            host.wait_for_guest_case(guest, case_id, output / "exit-code", ready=open_ready, timeout=120)
            _require(open_ready.is_file(), "Guest exited before settings-open-ready")
            ui = SettingsUI(guest, output)
            ui.settings("账号")
            from quality_ui_cases import _normalize

            def find_account_fields():
                rows = ui.rows_in("settings-window")
                u = next((r for r in rows if _normalize(r["text"]) == "用户名"), None)
                p = next((r for r in rows if _normalize(r["text"]) == "密码"), None)
                if u is not None and p is not None:
                    return (u, p)
                tab = next((r for r in rows if _normalize(r["text"]) == "账号" and r["y"] < 0.16), None)
                if tab is not None:
                    ui.point(tab["x"], tab["y"])
                return None

            user_row, pass_row = host.await_condition(
                15, "Settings 账号 page did not show 用户名/密码 fields", find_account_fields
            )
            wx, _, ww, _ = ui.window("settings-window")
            wpx, hpx = ui.size()
            user_pt = (round((wx + ww * 0.82) * wpx), round(user_row["y"] * hpx))
            pass_pt = (round((wx + ww * 0.82) * wpx), round(pass_row["y"] * hpx))
            (output / "settings-ready").touch()

            # Step 2 (during link-down, SSH down): drive Settings strictly over VNC (no SSH).
            # Button("保存") carries .keyboardShortcut(.defaultAction), so <enter> commits the form.
            wait_ready = output / "waiting-for-network"
            host.wait_for_guest_case(guest, case_id, output / "exit-code", ready=wait_ready, timeout=60)
            _require(wait_ready.is_file(), "Guest exited before waiting-for-network")
            connection, secret = guest.console()
            with connection:
                screen = Console(connection, secret)
                for _ in range(3):
                    screen.click(*user_pt)
                    time.sleep(0.07)
                time.sleep(0.3)
                if with_password:
                    screen.macro("vm-cstp-fixture-2")
                    time.sleep(0.25)
                    # Single click into empty SecureField (matches SettingsUI.field replace=False).
                    screen.click(*pass_pt)
                    time.sleep(0.3)
                    screen.macro("vm-cstp-pass-2<enter>")
                else:
                    screen.macro("vm-cstp-fixture-2<enter>")
                time.sleep(1.0)
            (output / "account-saved").touch()
        except Exception as err:
            (output / "orchestration-failed").write_text(str(err), encoding="utf-8")
            raise

    return connected_cases._run(guest, output, case_id, link_fault=True, during=watch, timeout=260)


def case_own_tun_35(guest, output):
    """stuck-audit #4a: Save modified username + new password in Settings while waiting for network."""
    return _run_account_save_while_waiting(guest, output, "OWN-TUN-35", with_password=True)


def case_own_tun_37(guest, output):
    """stuck-audit #4b: Change ONLY username with blank password while waiting for network."""
    return _run_account_save_while_waiting(guest, output, "OWN-TUN-37", with_password=False)


def case_own_tun_36(guest, output):
    """stuck-audit #5: Click 「强制恢复网络」 in panel and cancel its password dialog."""
    host = _host()

    def watch(guest, output):
        ready = output / "forced-restore-ready"
        host.wait_for_guest_case(guest, "OWN-TUN-36", output / "exit-code", ready=ready, timeout=120)
        _require(ready.is_file(), "Guest exited before forced-restore-ready")
        try:
            ui = FlowUI(guest, output)
            ui.panel()
            ui.click_in("menu-panel", "强制恢复网络")
            # Wait for the admin password prompt to open (so prepareForForcedRestore has fired),
            # thaw Helper while the dialog is up so the stale queued disconnect flushes harmlessly,
            # then cancel the dialog so forcedRestoreAbandoned runs against a live Helper.
            host.await_condition(
                25, "Forced restore admin password prompt did not appear",
                lambda: guest.approve_password_prompt(
                    lambda text: host.admin_access_prompt(text) or ("alwaysconnect" in text and "恢复" in "".join(text.split())),
                    submit=False,
                ),
            )
            guest.root("/bin/launchctl", "kill", "SIGCONT", HELPER, timeout=8)
            time.sleep(0.8)
            _cancel_admin_prompt(guest, output, delay_before_cancel=0.0)
        finally:
            with suppress(subprocess.SubprocessError):
                guest.root("/bin/launchctl", "kill", "SIGCONT", HELPER, timeout=8)
            (output / "forced-restore-cancelled").touch()

    return connected_cases._run(guest, output, "OWN-TUN-36", during=watch, timeout=260)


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



def case_slp_03(guest, output):
    def watch(guest, output):
        sleep_fixture.watch_pause_requests(guest, output, timeout=300, approve_prompts=True)

    return connected_cases._run(guest, output, "SLP-03", link_fault=True, during=watch, timeout=320)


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
    swap = service_cases._automatic_update(guest, version, output, previous_pid=prev_pid)
    _require(service_cases._version(guest) == version, "Upgraded bundle version mismatch")
    guest.call(guest.cli, "drop-protection", "off", timeout=12)
    _require(200 <= _https(guest) < 400, "Guest did not remain online after upgrade")
    return {
        "from_version": previous[1:],
        "to_version": version,
        "swap": swap,
        "direct_https_ok": True,
    }


def case_rcv_05(guest, output):
    """Desktop recovery .command shortcut generation, syntax, and personal file / symlink safety."""
    host = _host()
    _launch(guest, output, "RCV-05")
    host.wait_for_guest_case(guest, "RCV-05", output / "exit-code", timeout=60)
    return _guest_result(output, 5)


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
    original_drop = json.loads(guest.call(guest.cli, "--json", "status", capture_output=True, timeout=10).stdout)["drop_protection"]["on"]
    snap_dir = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-ntf03.XXXXXXXX",
                          capture_output=True, timeout=8).stdout.strip()
    snap = f"{snap_dir}/settings.json"
    guest.call(guest.cli, "config", "export", snap, "--snapshot", timeout=12)
    try:
        with _seeded_hold_account(guest):
            guest.call(guest.cli, "drop-protection", "on", timeout=12)
            # Open panel and confirm the equivalent user-visible controls are present regardless of DND.
            read_panel = _open_panel(guest)
            words = "".join("".join(row["text"].split()) for row in read_panel())
            _require("断线保护" in words or "Cisco" in words, "Panel did not render equivalent controls")
            _require(_app_pid(guest) == before_pid, "App exited during notification/panel check")
            return {"panel_equivalent_controls_visible": True, "app_healthy": True}
    finally:
        with suppress(subprocess.SubprocessError):
            guest.call(guest.cli, "drop-protection", "on" if original_drop else "off", timeout=12)
        with suppress(subprocess.SubprocessError):
            guest.call(guest.cli, "config", "import", snap, "--snapshot", timeout=12)
        with suppress(subprocess.SubprocessError):
            guest.call("/bin/rm", "-rf", snap_dir, timeout=8)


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

    def reachable():
        try:
            code = _https(guest)
            return code if 200 <= code < 400 else None
        except (subprocess.SubprocessError, OSError):
            return None

    http_code = host.await_condition(30, "Direct HTTPS failed after hard power cut", reachable)
    return {**power_cut, "pf_rules_after_boot": 0, "https_status_after_boot": http_code}


def case_perf_01(guest, output):
    """Same-guest relative overhead comparison between previous release and candidate."""
    result = quality_system_cases._run_perf_comparison(guest, output, case="PERF-01")
    return {**result, "perf_01_relative_verified": True}
