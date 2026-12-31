"""Registered lifecycle cases that need the disposable guest's console or root."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, suppress
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import UUID

from console import menu_button


APP = "/Applications/AlwaysConnect.app"
APP_EXEC = f"{APP}/Contents/MacOS/AlwaysConnect"
HELPER = "system/com.alwaysconnect.app.helper"
SUPPORT = "/Library/Application Support/AlwaysConnect"
FALLBACK_ONLINE = "deadline reached, HTTPS reachable"
FALLBACK_RESETTING = "deadline reached, HTTPS unavailable; restoring network"
FALLBACK_VERIFIED = "network reset verified"
FALLBACK_EVENTS = (FALLBACK_ONLINE, FALLBACK_RESETTING, FALLBACK_VERIFIED,
                   "network reset did not verify connectivity", "HTTPS probe could not run; recovery skipped",
                   "could not read or wait for the recovery deadline")
SSH_ERRORS = (subprocess.CalledProcessError, subprocess.TimeoutExpired)


def _host():
    # host.py also runs as a script. Reuse that module's Guest helpers.
    main = sys.modules.get("__main__")
    if getattr(main, "__file__", None) and Path(main.__file__).resolve() == Path(__file__).with_name("host.py").resolve():
        return main
    import host
    return host


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _launch(guest, output, case_id):
    _require(output.name == case_id, f"Expected the shared output directory for {case_id}")
    output.mkdir(parents=True, exist_ok=True)
    (output / "orchestrated").touch(exist_ok=False)
    host = _host()
    host.launch_detached(guest, "case", f"{case_id}/result.json", case_id,
                         graphical=case_id in host.GRAPHICAL_UPDATE_CASES)


@contextmanager
def _observe_detached_case(guest, output, case_id):
    reason = ""
    host = _host()
    marker_ctx = host.test_env_marker(guest) if case_id in host.GRAPHICAL_UPDATE_CASES else nullcontext()
    with marker_ctx:
        try:
            _launch(guest, output, case_id)
            yield
        except Exception as error:
            reason = str(error)[:200]
            raise
        finally:
            if (output / "heartbeat").is_file() and not (output / "exit-code").is_file():
                # The guest half reports it: its result is what the reader sees first.
                (output / "orchestration-failed").write_text(reason, encoding="utf-8")
                # Leave the inner run enough time to disarm its recovery lease.
                # The caller closes the clone if the runner is still unsettled.
                with suppress(RuntimeError):
                    _await_file(output, "exit-code", 45)


def _await_file(output, name, seconds):
    path = output / name

    def ready():
        if path.is_file():
            return path
        if name != "exit-code" and (output / "exit-code").is_file():
            _guest_result(output, 1)
            raise RuntimeError(f"{output.name} finished before publishing {name}")
        return None

    return _host().await_condition(seconds, f"{output.name} did not publish {name}", ready)


class GuestCaseFailure(RuntimeError):
    def __init__(self, case_id, reply):
        super().__init__(reply.get("notes") or f"{case_id}: guest assertion failed")
        self.status = reply["status"]
        self.observed = reply.get("observed")
        self.stop_clone = reply.get("stop_clone") is True


def _guest_result(output, seconds=60):
    code = int(_await_file(output, "exit-code", seconds).read_text())
    path = output / "result.json"
    _require(path.is_file(), f"{output.name} exited {code} without evidence")
    reply = json.loads(path.read_text())
    status = reply["status"]
    if code == 1 and status in ("fail", "blocked", "inject-failed"):
        raise GuestCaseFailure(output.name, reply)
    if code == 0 and status == "not-run":
        raise GuestCaseFailure(output.name, reply)
    _require(code == 0 and status == "pass", f"{output.name} returned inconsistent guest evidence")
    observed = reply["observed"]
    _require(isinstance(observed, dict) and bool(observed), f"{output.name} returned empty guest evidence")
    return observed


def _boot(guest):
    reply = guest.call("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid", capture_output=True, timeout=8)
    return UUID(reply.stdout.strip())


def _guest_time(guest, format_string="+%s"):
    return guest.call("/bin/date", format_string, capture_output=True, timeout=8).stdout.strip()


def _job_pid(guest, job):
    details = guest.root("/bin/launchctl", "print", job).stdout
    pid = re.search(r"^\s+pid = ([1-9][0-9]*)$", details, re.M)
    return int(pid[1]) if pid else None


def _app_pid(guest):
    try:
        reply = guest.call("/usr/bin/pgrep", "-fx", re.escape(APP_EXEC), capture_output=True, timeout=8)
    except subprocess.CalledProcessError as error:
        if error.returncode == 1:
            return None
        raise
    pid = reply.stdout.strip()
    _require(pid.isdecimal() and int(pid) > 1, "Expected exactly one graphical guest App process")
    return int(pid)


def _open_app(guest):
    guest.login()
    if _app_pid(guest) is None:
        guest.open_app()

    def app_ready():
        try:
            guest.call(*guest.runner, "verify", timeout=8, capture_output=True)
        except SSH_ERRORS:
            return False
        return True

    _host().await_condition(24, "The guest App and its matching service did not become ready", app_ready)


def _file_absent(guest, path):
    result = guest.root("/bin/sh", "-c", 'if test -e "$1" || test -L "$1"; then printf present; else printf absent; fi',
                        "sh", path).stdout
    _require(result in ("present", "absent"), "Could not check the guest's recovery file")
    return result == "absent"


def _fallback_status(guest):
    host = _host()
    absent = _file_absent(guest, host.FALLBACK_FILE)
    details = guest.root("/bin/launchctl", "print", host.FALLBACK_JOB).stdout
    state = re.search(r"^[ \t]+state = (.+)$", details, re.M)
    pid = re.search(r"^[ \t]+pid = ([1-9][0-9]*)$", details, re.M)
    return {"deadline_present": not absent, "launchctl_state": state[1] if state else None,
            "launchctl_pid": int(pid[1]) if pid else None}


def _fallback_is_clean(status):
    # Removing the queue entry can schedule one last launchd wakeup. The
    # loaded job has no running worker while that launch is pending.
    return (not status["deadline_present"] and status["launchctl_pid"] is None
            and status["launchctl_state"] in ("not running", "spawn scheduled"))


def _fallback_clean(guest):
    return _fallback_is_clean(_fallback_status(guest))


def _wait_fallback_clean(guest, output, phase, seconds, **facts):
    host = _host()
    last = {}

    def clean():
        try:
            last.update(_fallback_status(guest))
        except SSH_ERRORS as error:
            last["observation_error"] = type(error).__name__
            return False
        last.pop("observation_error", None)
        return _fallback_is_clean(last)

    try:
        host.await_condition(seconds, f"{phase}: fallback did not settle", clean)
    except RuntimeError as error:
        raise RuntimeError(f"{error} ({json.dumps(last)})") from error
    finally:
        host.batch.write_report(output / "fallback-observation.json", {"phase": phase, **facts, **last})
    return last


def _lease(guest, boot):
    receipt = json.loads(guest.root("/bin/cat", _host().FALLBACK_FILE).stdout)
    deadline = receipt["deadline"]
    _require(UUID(receipt["boot"]) == boot and type(deadline) is int and deadline > int(_guest_time(guest)),
             "The fallback registration did not have a future deadline for this boot")
    return deadline


def _fallback_events(guest, since):
    predicate = " OR ".join(f'(eventMessage == "{event}" OR '
                            f'eventMessage == "AlwaysConnect-network-fallback: {event}")' for event in FALLBACK_EVENTS)
    logs = guest.root("/usr/bin/log", "show", "--style", "json", "--info", "--start", since,
                      "--predicate", predicate, timeout=16).stdout
    return [row["eventMessage"].removeprefix("AlwaysConnect-network-fallback: ") for row in json.loads(logs)]


def _expect_fallback_events(guest, since, expected, *, seconds=12):
    def read():
        events = _fallback_events(guest, since)
        _require(events == list(expected)[:len(events)], f"The independent fallback logged unexpected actions: {events}")
        return {"fallback_events": events} if events == list(expected) else None

    return _host().await_condition(seconds, "The independent fallback did not log the expected outcome", read)


@contextmanager
def _product_failure(message):
    """Fail the case when a guest command in this block exits with an error.

    Exit 255 is SSH losing its connection. That says nothing about the
    product and stays an environment problem.
    """
    try:
        yield
    except subprocess.CalledProcessError as error:
        if error.returncode == 255:
            raise
        raise RuntimeError(f"{message} (exit {error.returncode})") from error


def _https(guest):
    """Public HTTPS from the guest."""
    with _product_failure("The guest did not reach public HTTPS"):
        reply = guest.call("/usr/bin/curl", "--disable", "--noproxy", "*", "--silent", "--fail",
                           "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "6",
                           f"https://{_host().GUEST_PROBE_HOST}/", capture_output=True, timeout=9)
    code = int(reply.stdout)
    _require(200 <= code < 400, "The guest did not reach public HTTPS")
    return code


def _anchor_count(guest):
    rules = guest.root("/sbin/pfctl", "-a", _host().PROTECTION_ANCHOR, "-sr").stdout
    return sum(bool(line.strip()) for line in rules.splitlines())


def _seed_hold_account(guest):
    guest.graphical_call("/usr/bin/security", "add-generic-password", "-U", "-s", "com.alwaysconnect.app",
                         "-a", "vm-fixture@account", "-w", "synthetic-vm-password", "-T", APP_EXEC)


@contextmanager
def _seeded_hold_account(guest):
    had_vault = guest.graphical_call(
        "/bin/sh", "-c",
        '/usr/bin/security find-generic-password -s com.alwaysconnect.app -a vault >/dev/null 2>&1 && printf yes || printf no',
        timeout=8,
    ).stdout.strip() == "yes"
    _seed_hold_account(guest)
    try:
        yield
    finally:
        guest.graphical_call(
            "/bin/sh", "-c",
            '/usr/bin/security delete-generic-password -s com.alwaysconnect.app -a vm-fixture@account >/dev/null 2>&1 || true',
        )
        if not had_vault:
            guest.graphical_call(
                "/bin/sh", "-c",
                '/usr/bin/security delete-generic-password -s com.alwaysconnect.app -a vault >/dev/null 2>&1 || true',
            )


@contextmanager
def _saved_guest_config(guest):
    """Snapshot and restore private App settings + group username around UI/fixture cases."""
    snap_dir = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-cfg-save.XXXXXXXX",
                          capture_output=True, timeout=8).stdout.strip()
    snap = f"{snap_dir}/settings.json"
    guest.call(guest.cli, "config", "export", snap, "--snapshot", timeout=12)
    prev_user = guest.graphical_call(
        "/bin/sh", "-c",
        '/usr/bin/defaults read group.com.alwaysconnect.app username 2>/dev/null || printf "__UNSET__"',
        timeout=8,
    ).stdout.strip()
    try:
        yield
    finally:
        with suppress(RuntimeError, OSError, subprocess.SubprocessError):
            guest.call(guest.cli, "config", "import", snap, "--snapshot", timeout=12)
        with suppress(RuntimeError, OSError, subprocess.SubprocessError):
            if prev_user == "__UNSET__":
                guest.graphical_call(
                    "/bin/sh", "-c",
                    '/usr/bin/defaults delete group.com.alwaysconnect.app username >/dev/null 2>&1 || true',
                )
            else:
                guest.graphical_call("/usr/bin/defaults", "write", "group.com.alwaysconnect.app",
                                     "username", "-string", prev_user)
        with suppress(RuntimeError, OSError, subprocess.SubprocessError):
            guest.call("/bin/rm", "-rf", snap_dir, timeout=8)


# Start this observer over SSH before arming the hold. It checks the firewall
# and performs the authorized disruption even if the guest's SSH link drops.
_HOLD_OBSERVER = r"""
trap '' HUP
marker=$1
anchor=$2
lease=$3
action=$4
app_pid=$5
for tick in $(/usr/bin/jot 37); do
    if [ -s "$marker" ]; then
        rules=$(/sbin/pfctl -a "$anchor" -sr) || exit 2
        blocks=$(printf '%s\n' "$rules" | /usr/bin/grep -c '^block') || exit 3
        printf '%s\n' "$blocks"
        /bin/cat "$lease" || exit 4
        printf '\n'
        /bin/date +%s
        if [ "$action" = reboot ]; then
            exec /sbin/shutdown -r now
        fi
        /bin/launchctl kill SIGKILL system/com.alwaysconnect.app.helper && /bin/kill -KILL "$app_pid"
        exit $?
    fi
    /bin/sleep 1
done
exit 5
"""


def _disrupt_hold(guest, output, case_id, *, reboot):
    host = _host()
    app_pid = _app_pid(guest)
    _require(app_pid is not None and _job_pid(guest, HELPER) is not None, "App and service must be running before the hold")
    _require(_file_absent(guest, f"{SUPPORT}/login-gateway-cache.json"), "Expected a guest without a trusted gateway cache")
    boot = _boot(guest)
    marker = f"{host.OUTPUT}/{case_id}/fallback-offline"
    action = "reboot" if reboot else "crash"
    with ThreadPoolExecutor(max_workers=1) as executor:
        observer = executor.submit(guest.root, "/bin/sh", "-c", _HOLD_OBSERVER, "sh", marker,
                                   host.PROTECTION_ANCHOR, host.FALLBACK_FILE, action, str(app_pid), timeout=52)
        _launch(guest, output, case_id)
        try:
            observed = observer.result().stdout
        except subprocess.CalledProcessError as error:
            if not reboot or error.returncode != 255:
                raise
            observed = error.stdout
    _require((output / "fallback-offline").is_file(), "The guest did not report holding with HTTPS unavailable")
    lines = observed.splitlines()
    _require(len(lines) >= 3 and lines[0].isdecimal() and int(lines[0]) > 0,
             "The guest root observer did not confirm active block rules")
    receipt = json.loads(lines[1])
    disrupted_at = int(lines[2])
    deadline = receipt["deadline"]
    _require(UUID(receipt["boot"]) == boot and type(deadline) is int and disrupted_at < deadline,
             "The guest did not initiate the disruption before its armed deadline")
    return boot, {"holding_block_rules": int(lines[0]), "holding_https_failed": True,
                  "disrupted_at": disrupted_at, "fallback_deadline": deadline, "trusted_gateway_cache_present": False}


def case_fb_01(guest, output):
    host = _host()
    with host.test_dns(guest, product_probe=True):
        _wait_fallback_clean(guest, output, "before hold", 12)
        _seed_hold_account(guest)
        since = _guest_time(guest, "+%Y-%m-%d %H:%M:%S")
        _, observed = _disrupt_hold(guest, output, "FB-01", reboot=False)

        def recovered():
            try:
                return _https(guest)
            except (RuntimeError, *SSH_ERRORS):
                return None

        http = host.await_condition(74, "Public HTTPS did not recover after the held process crash", recovered)
        _require(int(_guest_time(guest)) >= observed["fallback_deadline"], "Public HTTPS recovered before fallback was due")
        observed.update(_expect_fallback_events(guest, since, (FALLBACK_RESETTING, FALLBACK_VERIFIED)))
        _require(_app_pid(guest) is None, "The App reopened before the independent reset was observed")
        anchor = _anchor_count(guest)
        _require(anchor == 0, "The protection anchor retained rules")
        journals = ("route-ledger", "route-state", "direct-routes", "proxy-routes")
        remaining = [name for name in journals if not _file_absent(guest, f"{SUPPORT}/{name}")]
        _require(not remaining, f"Route ledgers remained: {', '.join(remaining)}")
        clean = _wait_fallback_clean(guest, output, "after independent recovery", 20,
                                     **observed, https_status=http, protection_rules_after=anchor)
        _open_app(guest)
        (output / "app-reopened").touch()
        guest_evidence = _guest_result(output)
        _require(guest_evidence["https_restored_at"] >= observed["fallback_deadline"],
                 "The guest observed HTTPS recovery before the deadline")
        return {**guest_evidence, **observed, **clean, "https_status": http, "protection_rules_after": anchor,
                "route_ledgers_remaining": 0, "deadline_removed": True, "fallback_job_idle": True,
                "app_and_service_sigkill": True}


def case_fb_03(guest, output):
    host = _host()
    with host.test_dns(guest):
        _wait_fallback_clean(guest, output, "before cancellation", 12)
        boot = _boot(guest)
        _launch(guest, output, "FB-03")
        _await_file(output, "registered-child", 28)
        deadline = _lease(guest, boot)
        (output / "finish-child").touch()
        observed = _guest_result(output, 30)
        on_return = _fallback_status(guest)
        absent_at = int(_guest_time(guest))
        host.batch.write_report(output / "fallback-observation.json",
                                {"phase": "at run return", **on_return, "fallback_deadline": deadline,
                                 "checked_at": absent_at})
        _require(not on_return["deadline_present"], "The deadline record still existed when run returned")
        _require(absent_at < deadline, "Cancellation was not observed before expiration")
        clean = _wait_fallback_clean(guest, output, "after cancellation", 15, at_run_return=on_return,
                                     fallback_deadline=deadline, record_absent_at=absent_at)
        return {**observed, **clean, "fallback_deadline": deadline, "record_absent_at": absent_at,
                "deadline_removed_on_return": True, "fallback_job_idle": True}


def _await_reboot(guest, old_boot):
    def departing():
        try:
            return _boot(guest) != old_boot
        except SSH_ERRORS:
            return True

    _host().await_condition(22, "The guest did not start rebooting", departing)
    guest.connect()
    _require(_boot(guest) != old_boot, "The guest boot UUID did not change")
    _require(_app_pid(guest) is None, "The App started after reboot before the network check")


def case_fb_04(guest, output):
    host = _host()
    _require(_fallback_clean(guest), "The guest already has an active fallback")
    boot = _boot(guest)
    since = _guest_time(guest, "+%Y-%m-%d %H:%M:%S")
    began = int(_guest_time(guest))
    _launch(guest, output, "FB-04")
    observed = _guest_result(output, 16)
    deadline = _lease(guest, boot)
    _require(150 <= deadline - began <= 166, "The guest did not register the specified 150-second fallback")
    try:
        guest.root("/sbin/shutdown", "-r", "now", timeout=15)
    except subprocess.CalledProcessError as error:
        if error.returncode != 255:
            raise
    _await_reboot(guest, boot)
    http = _https(guest)
    host.await_condition(24, "The previous boot's fallback record was not discarded", lambda: _fallback_clean(guest))
    cleared = int(_guest_time(guest))
    _require(cleared < deadline, "The old record was not observed clearing before its deadline")
    _require(_app_pid(guest) is None, "The App started during the after-boot checks")
    return {**observed, **_expect_fallback_events(guest, since, ()), "boot_changed": True, "app_running": False,
            "https_status": http, "fallback_deadline": deadline, "record_absent_at": cleared}


def case_drop_12(guest, output):
    # FB-04 precedes this case in the same clone and verifies boot without login.
    _open_app(guest)
    guest.call(guest.cli, "config", "set", "general.auto_connect_on_launch", "off", timeout=12)
    _require(_fallback_clean(guest), "The previous guest boot left an active fallback")
    _seed_hold_account(guest)
    since = _guest_time(guest, "+%Y-%m-%d %H:%M:%S")
    boot, observed = _disrupt_hold(guest, output, "DROP-12", reboot=True)
    _await_reboot(guest, boot)
    http = _https(guest)
    anchor = _anchor_count(guest)
    _require(anchor == 0, "The rebooted guest's protection anchor was not empty")
    _require(_app_pid(guest) is None, "The App started during the after-boot checks")
    observed.update(_expect_fallback_events(guest, since, ()), boot_changed=True, https_status=http)
    # The service does not start at boot. Opening the App starts it, and only
    # then is the record of the earlier boot's hold read (DESIGN §23.12).
    _open_app(guest)
    status = json.loads(guest.call(guest.cli, "--json", "status", capture_output=True, timeout=8).stdout)
    _require(status["connection"]["state"] == "disconnected" and status["drop_protection"]["holding"] is False,
             "Opening the App after the reboot brought the old hold back")
    _require(_anchor_count(guest) == 0, "Opening the App after the reboot loaded protection rules")
    return {**observed, "https_after_opening_app": _https(guest), "protection_rules_after": anchor}


def _panel_frame(guest):
    """The open menu panel as fractions of the screen; None without one."""
    try:
        return tuple(map(float, guest.graphical_call(f"{guest.inputs}/system-check", "menu-panel").stdout.split())) or None
    except (subprocess.SubprocessError, ValueError):
        return None


def _dismiss_blocking_prompts(guest):
    """Dismiss covering macOS system prompts (Local Network or login Keychain)
    via one unified Guest entry point, keeping unit-test Mocks compatible.

    Wait 0.5 s after dismissal before clicking the menu bar icon again: dismissing
    a system modal collapses the panel and the App ignores clicks within 0.3 s.
    """
    if callable(getattr(type(guest), "dismiss_blocking_prompts", None)):
        return guest.dismiss_blocking_prompts()
    if guest.approve_local_network_prompt():
        time.sleep(0.5)
        return True
    return False


def _open_panel(guest):
    host = _host()
    x, y = menu_button(guest)

    def read(*, click=False):
        connection, secret = guest.console()
        with connection:
            connection.settimeout(4)
            screen = host.Console(connection, secret)
            if click:
                screen.click(round(x * screen.width), round(y * screen.height))
                time.sleep(0.3)
            image = screen.screenshot()
            rows = screen.text(str(host.OCR), image=image)
            # Vision can skip the whole toolbar when a window behind the panel
            # has text of its own (the wizard in PRX-09). Read the panel alone then.
            if not visible(rows) and (area := _panel_frame(guest)):
                panel = screen.text(str(host.OCR), region=area, image=image)
                if visible(panel):
                    return panel
            return rows

    def visible(rows):
        text = "".join(re.sub(r"\s+", "", row["text"]) for row in rows)
        toolbar = "诊断包" in text and "恢复网络" in text
        panel_rows = all(term in text for term in ("分流代理", "出口保护", "断线保护"))
        return toolbar or (panel_rows and any(term in text for term in ("诊断包", "恢复网络", "网络已拦截", "退出")))

    # The first panel of a guest can raise a macOS Local Network or Keychain prompt,
    # which closes or covers it. Dismiss that and open the panel once more.
    for _ in range(2):
        if not visible(read()):
            read(click=True)
        with suppress(RuntimeError):
            host.await_condition(8, "The guest menu panel did not open", lambda: visible(read()))
            return read
        _dismiss_blocking_prompts(guest)
    # Keep what was there: a panel without its toolbar is a product fault.
    connection, secret = guest.console()
    with connection:
        connection.settimeout(4)
        screen = host.Console(connection, secret)
        image = screen.screenshot()
        shown = "\n".join(row["text"] for row in screen.text(str(host.OCR), image=image))
    if directory := getattr(guest, "evidence_dir", None):
        (directory / "panel-not-open.png").write_bytes(image)
        (directory / "panel-not-open.txt").write_text(shown + "\n")
    raise RuntimeError(f"The guest menu panel or its toolbar did not show. On screen: {' '.join(shown.split())[-150:]}")


def _panel_caption_matches(text, caption):
    text = text.lstrip("•·●")
    if caption == "未生效":
        return text == caption or text.startswith((caption + ":", caption + "："))
    return text == caption


def _panel_state(rows, title, caption):
    # The native panel renders captions below the title or at its right edge.
    lines = [(re.sub(r"\s+", "", row["text"]), row["x"], row["y"]) for row in rows]
    for text, x, y in lines:
        if title not in text:
            continue
        if _panel_caption_matches(text.replace(title, "", 1).lstrip("⌄﹀⌵▼"), caption):
            return caption
        for other, other_x, other_y in lines:
            below = abs(other_x - x) < 0.095 and 0 < other_y - y <= 0.032
            trailing = 0 < other_x - x < 0.25 and abs(other_y - y) <= 0.008
            if (below or trailing) and _panel_caption_matches(other, caption):
                return caption
    return None


def _panel_state_with_row_crop(rows, title, caption, *, read_region=None, panel_area=None):
    """Read a panel row caption, falling back to a tight trailing crop of the row
    when Vision OCR drops a single-character pill (e.g. '关') in a crowded frame.
    Never waives the caption check: the exact expected caption must still be read."""
    matched = _panel_state(rows, title, caption)
    if matched is not None or read_region is None:
        return matched
    lines = [(re.sub(r"\s+", "", row["text"]), row["x"], row["y"]) for row in rows]
    title_row = next(((x, y) for text, x, y in lines if title in text), None)
    if title_row is None:
        return None
    tx, ty = title_row
    if panel_area is not None:
        px, py, pw, ph = panel_area
        left = max(px, min(tx + 0.02, px + pw * 0.55))
        right = min(1.0, px + pw)
        top = max(py, ty - 0.022)
        bottom = min(py + ph, ty + 0.022)
    else:
        left = min(0.98, tx + 0.02)
        right = min(1.0, tx + 0.24)
        top = max(0.0, ty - 0.022)
        bottom = min(1.0, ty + 0.022)
    if right <= left + 0.01 or bottom <= top + 0.008:
        return None
    strip_rows = read_region((left, top, right - left, bottom - top))
    for row in strip_rows:
        token = re.sub(r"\s+", "", row["text"])
        if _panel_caption_matches(token, caption):
            return caption
    return None


def case_egr_12(guest, output):
    host = _host()
    with host.test_dns(guest):
        host.trust_fixture_certificate(guest)
        with _observe_detached_case(guest, output, "EGR-12"):
            _await_file(output, "ready", 45)
            panel = _open_panel(guest)
            before = _job_pid(guest, HELPER)
            _require(before is not None, "The background service was idle before kickstart")
            with ThreadPoolExecutor(max_workers=1) as executor:
                def restart():
                    (output / "restart").touch()
                    return guest.root("/bin/launchctl", "kickstart", "-k", HELPER, timeout=15)

                task = executor.submit(restart)
                inactive = host.await_condition(30, "Panel never displayed inactive exit protection during restart",
                                                lambda: _panel_state(panel(), "出口保护", "未生效"))
                task.result()
            after = _job_pid(guest, HELPER)
            _require(after is not None and after != before, "Kickstart did not replace the background service")
            return {**_guest_result(output), "helper_pid_changed": True, "panel_during_restart": inactive}


def _recover_case(guest, output, case_id, *, verify_proxy):
    host = _host()
    with host.test_dns(guest, product_probe=True):
        host.trust_fixture_certificate(guest)
        with _observe_detached_case(guest, output, case_id):
            _await_file(output, "ready", 45)
            (output / "recover").touch()

            def approved():
                if (output / "recovered").is_file() or (output / "exit-code").is_file():
                    raise RuntimeError("Recover completed without a verified console authorization")
                return guest.approve_helper_prompt()

            host.await_condition(45, "The Recover authorization dialog was not approved in the guest console", approved)
            _await_file(output, "recovered", 25)
            _open_panel(guest)
            last_rows = []
            last_image = [None]

            def paused():
                area = _panel_frame(guest)
                connection, secret = guest.console()
                with connection:
                    connection.settimeout(4)
                    screen = host.Console(connection, secret)
                    image = screen.screenshot()
                    last_image[0] = image
                    # Prefer cropping strictly to the menu panel so a background wizard
                    # window cannot crowd Vision OCR and drop 1-character pills like '关'.
                    rows = screen.text(str(host.OCR), region=area, image=image) if area else []
                    if not rows:
                        rows = screen.text(str(host.OCR), image=image)
                    last_rows[:] = rows
                    read_strip = lambda region: screen.text(str(host.OCR), region=region, image=image)
                    egress = _panel_state_with_row_crop(rows, "出口保护", "已暂停", read_region=read_strip, panel_area=area)
                    proxy = (
                        _panel_state_with_row_crop(rows, "分流代理", "关", read_region=read_strip, panel_area=area)
                        if verify_proxy else None
                    )
                if not egress or (verify_proxy and not proxy):
                    return None
                return {"panel_egress": egress, **({"panel_proxy": proxy} if verify_proxy else {})}

            try:
                captions = host.await_condition(12, "The recovered panel did not agree with the paused CLI status", paused)
            except RuntimeError:
                # This is OCR from the disposable guest, which uses only fixture data.
                (output / "panel-observation.json").write_text(json.dumps(last_rows, ensure_ascii=False) + "\n")
                if last_image[0]:
                    (output / "panel-failed.png").write_bytes(last_image[0])
                raise
            (output / "panel-verified").touch()
            idle_network_changes = None
            if case_id == "RCV-01":
                # Folded from RCV-03: verify a second recover on an already-clean
                # guest leaves routes, DNS, firewall rules, and journals unchanged.
                _await_file(output, "idle-recover-ready", 25)
                idle_before = _idle_recovery_network(guest)
                _require_idle_recovery_network(guest, idle_before, after_reset=True)
                (output / "idle-recover").touch()

                def idle_approved():
                    if (output / "idle-recovered").is_file() or (output / "exit-code").is_file():
                        raise RuntimeError("Idle Recover completed without console authorization")
                    return guest.approve_helper_prompt()

                host.await_condition(35, "The idle Recover authorization dialog was not approved", idle_approved)
                _await_file(output, "idle-recovered", 35)
                idle_after = _idle_recovery_network(guest)
                idle_network_changes = sorted(field for field in idle_before if idle_before[field] != idle_after[field])
                (output / "idle-network-observed").touch()
                _require(not idle_network_changes,
                         f"Idle Recover changed guest network configuration: {idle_network_changes}")
            result = {**_guest_result(output), **captions, "console_authorization_observed": True}
            if idle_network_changes is not None:
                result["idle_network_changes"] = idle_network_changes
            return result


def case_egr_13(guest, output):
    return _recover_case(guest, output, "EGR-13", verify_proxy=False)


def case_rcv_01(guest, output):
    return _recover_case(guest, output, "RCV-01", verify_proxy=True)


def _configured_routes(text):
    """Use route identity from netstat and omit link-layer neighbor cache rows."""
    columns = None
    routes = set()
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[:3] == ["Destination", "Gateway", "Flags"] and "Netif" in fields:
            columns = (0, 1, 2, fields.index("Netif"))
            continue
        if columns is None:
            continue
        _require(len(fields) > columns[-1], "Incomplete row in the guest route table")
        destination, gateway, flags, interface = (fields[index] for index in columns)
        if "L" in flags and (gateway.startswith("link#") or ":" in gateway):
            continue
        routes.add((destination, gateway, flags, interface))
    _require(columns is not None, "Could not read the guest route table header")
    return routes


def _idle_recovery_network(guest):
    def read(*args, **kwargs):
        return guest.call(*args, capture_output=True, timeout=8, **kwargs).stdout

    def pf(*args):
        return guest.root("/sbin/pfctl", *args, timeout=8).stdout.strip()

    pf_status = re.search(r"^Status: (Enabled|Disabled)\b", pf("-s", "info"), re.M)
    dns = read("/usr/sbin/scutil", "--dns")
    _require(pf_status and re.search(r"^\s*nameserver\[\d+\]", dns, re.M),
             "The idle guest PF or resolver state could not be observed")
    proxy_anchor = "com.apple/301.AlwaysConnectProxy"
    return {
        "routes_v4": _configured_routes(read("/usr/sbin/netstat", "-rn", "-f", "inet")),
        "routes_v6": _configured_routes(read("/usr/sbin/netstat", "-rn", "-f", "inet6")),
        "dns": dns,
        "proxy_dns": read("/usr/sbin/scutil",
                          input="show State:/Network/Service/AlwaysConnect-Proxy/DNS\nquit\n").strip(),
        "pf": (pf_status[1], pf("-sr"), pf("-sn")),
        "protection_anchor": pf("-a", _host().PROTECTION_ANCHOR, "-sr"),
        "proxy_filter": pf("-a", proxy_anchor, "-sr"),
        "proxy_redirect": pf("-a", proxy_anchor, "-sn"),
    }


def _require_idle_recovery_network(guest, before, *, after_reset=False):
    """A dirty guest blocks the case. The same state left behind by a reset fails it."""
    routes = before["routes_v4"]
    direct = any(dst == "default" and re.fullmatch(r"en[0-9]+", interface)
                 for dst, _, _, interface in routes)
    synthetic = any(re.fullmatch(r"198\.19\.128(?:\.0)?/17", dst) for dst, _, _, _ in routes)
    journals = ("direct-routes", "route-ledger", "route-state", "proxy-routes")
    if (not direct or synthetic or before["proxy_dns"] != "No such key"
            or any(before[name] for name in ("protection_anchor", "proxy_filter", "proxy_redirect"))
            or not all(_file_absent(guest, f"{SUPPORT}/{name}") for name in journals)):
        if after_reset:
            raise RuntimeError("The reset left routes, DNS, firewall rules or a route journal behind")
        raise GuestCaseFailure("RCV-03", {"status": "blocked",
                                          "notes": "Idle Recover needs a clean guest without active project network state"})


def _recover_prompt(guest, output, case_id, *, submit):
    def seen():
        if (output / "exit-code").is_file():
            _guest_result(output, 1)
            raise RuntimeError("Guest finished before console authorization")
        _require(not (output / "recover-returned").is_file(),
                 "Recover returned before the required console authorization")
        return guest.approve_password_prompt(
            lambda text: ("alwaysconnect" in text and "恢复到直连" in "".join(text.split())
                          or _host().admin_access_prompt(text)),
            submit=submit,
        )

    try:
        return _host().await_condition(22, "The guest Recover authorization dialog was unavailable", seen)
    except GuestCaseFailure:
        raise
    except RuntimeError as error:
        raise GuestCaseFailure(case_id, {"status": "inject-failed", "notes": str(error),
                                         "stop_clone": True}) from error


def _run_recovery_boundary(guest, output, case_id, *, edit_rule):
    host = _host()
    with host.test_dns(guest, product_probe=True), _observe_detached_case(guest, output, case_id):
        _await_file(output, "ready", 45)
        if not edit_rule:
            before = _idle_recovery_network(guest)
            _require_idle_recovery_network(guest, before)
        (output / "recover").touch()
        try:
            _await_file(output, "recover-started", 20)
            _recover_prompt(guest, output, case_id, submit=False)
            if edit_rule:
                (output / "edit-while-pending").touch()
                _await_file(output, "rule-saved", 25)
            _recover_prompt(guest, output, case_id, submit=True)

            if edit_rule:
                observed = _guest_result(output, 90)
            else:
                _await_file(output, "recovered", 70)
                after = _idle_recovery_network(guest)
                changed = sorted(field for field in before if before[field] != after[field])
                # The guest can finish its guarded snapshot rollback after this sample.
                (output / "network-observed").touch()
                observed = _guest_result(output, 50)
                observed["network_changes"] = changed
                if changed:
                    raise GuestCaseFailure(case_id, {"status": "fail", "observed": observed,
                                                     "notes": "Idle Recover changed guest network configuration"})
            host.await_condition(6, "The guarded guest left a fallback registration", lambda: _fallback_clean(guest))
        except GuestCaseFailure as error:
            error.stop_clone = True
            raise
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            raise GuestCaseFailure(case_id, {"status": "fail", "stop_clone": True,
                                             "notes": f"Could not finish guarded Recover ({type(error).__name__})"}) from error
        return {**observed, "console_authorization_observed": True}


def case_imm_09(guest, output):
    return _run_recovery_boundary(guest, output, "IMM-09", edit_rule=True)
