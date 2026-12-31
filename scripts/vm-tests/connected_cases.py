"""Host side of the cases where the VPN is already up when something goes wrong."""

from contextlib import contextmanager
import time

import service_cases
from console import Console, menu_button
from lifecycle_cases import HELPER, _file_absent, _guest_result, _host, _job_pid, _launch, _open_panel, _require
from protection_cases import root_observer
from quality_ui_cases import _normalize
from ui_flow_cases import FlowUI


CASES = frozenset(f"OWN-TUN-{number:02d}" for number in range(3, 32)) | {"DNS-07", "DNS-08", "DNS-09"}
# These log in to a gateway that asks for no client certificate: openconnect
# goes there itself, without the App's certificate relay.
NO_CERTIFICATE_CASES = frozenset({"OWN-TUN-24", "MIG-05"})
FAULT_WORKER = "/private/var/root/alwaysconnect-vm-tests/faults.rb"


def _run(guest, output, case_id, *, link_fault=False, during=None, timeout=275):
    """during(guest, output) acts on the host side once the case is running."""
    host = _host()
    if link_fault and _file_absent(guest, FAULT_WORKER):
        host.provision_fault_worker(guest)
    with host.own_tunnel_fixture(guest, output, case_id), root_observer(guest, output, case_id):
        _launch(guest, output, case_id)
        if during is not None:
            during(guest, output)
        try:
            host.wait_for_guest_case(guest, case_id, output / "exit-code", timeout=timeout)
        finally:
            if link_fault:
                guest.connect(same_boot=True)
        return _guest_result(output, 5)


def case_dns_07(guest, output):
    return _run(guest, output, "DNS-07")


def case_dns_08(guest, output):
    return _run(guest, output, "DNS-08")


def case_dns_09(guest, output):
    return _run(guest, output, "DNS-09")


def case_own_tun_03(guest, output):
    return _run(guest, output, "OWN-TUN-03", link_fault=True)


def case_own_tun_04(guest, output):
    return _run(guest, output, "OWN-TUN-04")


def case_own_tun_05(guest, output):
    return _run(guest, output, "OWN-TUN-05")


def case_own_tun_06(guest, output):
    host = _host()

    def read_panel(guest, output):
        ended = output / "ended"
        host.wait_for_guest_case(guest, "OWN-TUN-06", output / "exit-code", ready=ended, timeout=220)
        _require(ended.is_file(), "The guest stopped before the App ended the VPN")
        rows = _open_panel(guest)
        host.await_condition(20, "The panel did not say why the App ended the VPN",
                             lambda: "上不了网" in "".join("".join(row["text"].split()) for row in rows()))
        (output / "panel-verified").touch()

    return _run(guest, output, "OWN-TUN-06", during=read_panel)


def case_own_tun_07(guest, output):
    return _run(guest, output, "OWN-TUN-07", link_fault=True)


def case_own_tun_08(guest, output):
    return _run(guest, output, "OWN-TUN-08")


def case_own_tun_09(guest, output):
    return _run(guest, output, "OWN-TUN-09")


def case_own_tun_10(guest, output):
    host = _host()
    services = {}

    def approve(guest, output):
        started = output / "install-started"
        host.wait_for_guest_case(guest, "OWN-TUN-10", output / "exit-code", ready=started, timeout=100)
        _require(started.is_file(), "The guest stopped before it asked for the service update")
        services["before"] = _job_pid(guest, HELPER)
        host.await_condition(35, "Installing the background service did not ask for an administrator",
                             guest.approve_helper_prompt)

    observed = _run(guest, output, "OWN-TUN-10", during=approve)
    services["after"] = _job_pid(guest, HELPER)
    _require(services["before"] and services["after"] and services["before"] != services["after"],
             "The background service was not replaced")
    return {**observed, "service_replaced": True}


def case_own_tun_11(guest, output):
    return _run(guest, output, "OWN-TUN-11")


def case_own_tun_12(guest, output):
    return _run(guest, output, "OWN-TUN-12", link_fault=True)


def case_own_tun_13(guest, output):
    return _run(guest, output, "OWN-TUN-13")


def case_own_tun_14(guest, output):
    return _run(guest, output, "OWN-TUN-14", link_fault=True)


def case_own_tun_15(guest, output):
    return _run(guest, output, "OWN-TUN-15", link_fault=True)


def case_own_tun_16(guest, output):
    host = _host()
    focus = {}

    def frontmost_app():
        # Query LaunchServices directly without System Events Automation prompts.
        out = guest.graphical_call(
            "/bin/sh", "-c",
            '/usr/bin/lsappinfo info -only name "$(/usr/bin/lsappinfo front)" | /usr/bin/head -n 1',
            timeout=8,
        ).stdout.strip()
        # Line format: '"TextEdit" ASN:0x0-...:'
        if out.startswith('"') and '"' in out[1:]:
            return out[1:out.index('"', 1)]
        return out

    def bubble():
        connection, secret = guest.console()
        with connection:
            rows = Console(connection, secret).text(str(host.OCR))
        return "手机上点确认" in "".join("".join(row["text"].split()) for row in rows)

    def reached(name, timeout):
        marker = output / name
        host.wait_for_guest_case(guest, "OWN-TUN-16", output / "exit-code", ready=marker, timeout=timeout)
        _require(marker.is_file(), f"The guest stopped before {name}")

    def watch(guest, output):
        # Folded from APR-03: verify waiting-for-phone approval bubble does not steal focus from TextEdit.
        guest.graphical_call("/usr/bin/open", "-a", "TextEdit", timeout=10)
        host.await_condition(12, "TextEdit did not become frontmost", lambda: frontmost_app() == "TextEdit")
        focus["before"] = frontmost_app()
        try:
            reached("waiting-for-phone", 140)
            host.await_condition(20, "No bubble asked to approve the login on the phone", bubble)
            focus["during"] = frontmost_app()
            _require(focus["during"] != "AlwaysConnect",
                     f"Approval bubble stole foreground focus from {focus['before']} -> {focus['during']}")
            (output / "bubble-seen").touch()
            reached("approved", 60)
            host.await_condition(20, "The bubble stayed after the login was approved", lambda: not bubble())
            (output / "bubble-gone").touch()
            reached("no-phone-needed", 60)
            (output / "watching").touch()
            while not (output / "connected-without-phone").is_file():
                _require(not (output / "exit-code").is_file(), "The guest stopped before the second login")
                _require(not bubble(), "A login that needed no phone showed the approval bubble")
            (output / "no-bubble").touch()
        finally:
            guest.graphical_call("/bin/sh", "-c", "/usr/bin/pkill -x TextEdit >/dev/null 2>&1 || true", timeout=8)

    observed = _run(guest, output, "OWN-TUN-16", during=watch)
    return {**observed, "focus": focus}


def case_own_tun_17(guest, output):
    return _run(guest, output, "OWN-TUN-17")


def case_own_tun_19(guest, output):
    return _run(guest, output, "OWN-TUN-19")


def case_own_tun_18(guest, output):
    host = _host()
    source, version = service_cases._next_signed_bundle(guest, service_cases._version(guest))

    def update(guest, output):
        ready = output / "update-ready"
        host.wait_for_guest_case(guest, "OWN-TUN-18", output / "exit-code", ready=ready, timeout=120)
        _require(ready.is_file(), "The guest stopped before the new version was installed")
        previous = _job_pid(guest, HELPER)
        service_cases._bundle_installer(guest, source, version)
        guest.open_app()
        host.await_condition(45, "The new version did not ask to update the background service",
                             guest.approve_helper_prompt)
        (output / "approved").touch()
        host.await_condition(40, "The background service was not replaced",
                             lambda: _job_pid(guest, HELPER) not in (None, previous))

    observed = _run(guest, output, "OWN-TUN-18", during=update)
    _require(service_cases._version(guest) == version, "The new version was not the one that connected")
    return observed


class Questions:
    """Answers the gateway's questions on the screen, as the user would."""

    def __init__(self, guest, output, case_id):
        self.ui = FlowUI(guest, output)
        self.guest, self.output, self.case_id = guest, output, case_id

    @contextmanager
    def evidence(self):
        """What was on the screen when a step failed."""
        try:
            yield
        except Exception:
            self.ui.shot("failed")
            raise

    def reached(self, name, timeout=140):
        marker = self.output / name
        _host().wait_for_guest_case(self.guest, self.case_id, self.output / "exit-code", ready=marker, timeout=timeout)
        _require(marker.is_file(), f"The guest stopped before {name}")

    def says(self, *words, seconds=20):
        self.ui.expect(f"The screen did not show {words}", lambda rows: all(
            _normalize(word) in "".join(_normalize(row["text"]) for row in rows) for word in words), seconds=seconds)

    def bubble_gone(self):
        self.ui.expect("The question stayed on the screen", lambda rows: not any(
            "输入验证码" in _normalize(row["text"]) for row in rows), seconds=20)

    def answer(self, number, words, text, *, panel=False, button=False):
        self.reached(f"question-{number}")
        if panel:
            self.ui.panel()
        self.says("输入验证码", *words)
        self.ui.shot(f"question-{number}")
        field = self.ui.expect("The field for the code was not visible", lambda rows: next(
            (row for row in rows if "验证码或选项" in _normalize(row["text"])), None))
        if not panel:
            # The panel puts the cursor in the field itself. The bubble must
            # not take the keyboard from another program, so click it there.
            self.ui.point(field["x"], field["y"])
            time.sleep(0.5)  # A key sent before the field has the cursor is lost.
        self.ui.keys(text if button else f"{text}<enter>")
        if button:
            time.sleep(0.5)
            self.ui.shot(f"typed-{number}")
            # Vision misses the white label on the button. It ends the field's
            # row: 224 points right of the placeholder's middle, on a 2x screen.
            self.ui.point(field["x"] + 448 / 2048, field["y"])
        (self.output / f"answered-{number}").touch()


def case_own_tun_20(guest, output):
    screen = Questions(guest, output, "OWN-TUN-20")

    def watch(guest, output):
        screen.answer(1, ("动态口令", "六位验证码"), "135790")
        screen.reached("refused", 60)
        screen.bubble_gone()
        screen.ui.panel()
        screen.says("验证码没通过")
        screen.ui.shot("refused")
        (output / "refusal-seen").touch()
        screen.answer(2, ("动态口令", "六位验证码"), "246810", panel=True)
        screen.reached("connected", 60)
        screen.bubble_gone()
        screen.ui.shot("connected")
        (output / "question-gone").touch()

    return _run(guest, output, "OWN-TUN-20", during=watch)


def case_own_tun_21(guest, output):
    screen = Questions(guest, output, "OWN-TUN-21")

    def watch(guest, output):
        screen.answer(1, ("Push to phone", "Text message"), "2", button=True)
        screen.answer(2, ("code from the text message",), "246810")
        screen.answer(3, ("Push to phone", "Text message"), "1")
        screen.reached("phone-chosen", 60)
        screen.says("已提交，等网关确认", "手机有请求就点确认")
        screen.ui.shot("phone-chosen")
        (output / "phone-bubble").touch()
        screen.answer(4, ("Second Password",), "246810")

    return _run(guest, output, "OWN-TUN-21", during=watch)


def case_own_tun_22(guest, output):
    host = _host()
    screen = Questions(guest, output, "OWN-TUN-22")
    ui = screen.ui
    asked = "登录请求已发到手机"

    def words(rows):
        return "".join(_normalize(row["text"]) for row in rows)

    def click_icon(behind):
        """`behind`: the App reads the click that many seconds late, as when it is busy."""
        place = menu_button(guest)
        if behind:
            guest.call("/usr/bin/pkill", "-STOP", "-x", "AlwaysConnect", timeout=8)
        try:
            ui.point(*place)
            time.sleep(behind)
        finally:
            if behind:
                guest.call("/usr/bin/pkill", "-CONT", "-x", "AlwaysConnect", timeout=8)

    def close_by_icon(behind=0):
        """As a user does: the same icon that opened the panel."""
        click_icon(behind)
        host.await_condition(6, "A click on the icon did not close the panel", lambda: ui.window("menu-panel") is None)
        time.sleep(1.5)
        _require(ui.window("menu-panel") is None, "The panel opened again after the icon had closed it")

    def watch(guest, output):
        screen.reached("ready-to-connect")
        ui.panel()
        (output / "panel-open").touch()
        screen.reached("waiting-for-phone")
        rows = ui.expect("The panel did not say what to do on the phone", lambda rows: rows if all(
            word in words(rows) for word in ("在手机上点确认", "登录期间暂停上网", "取消并恢复直连")) else None,
            read=ui.panel_rows)
        ui.shot("panel-waiting")
        _require("awaiting" not in words(rows).casefold(), "The panel showed the engine's own words")
        _require("恢复直连网络" not in words(rows), "The panel showed the red way out for a login that goes well")
        _require(asked not in words(ui.rows()), "The bubble covered the open panel")

        close_by_icon()
        bubble = ui.expect("The bubble did not come back when the panel closed", lambda rows: next(
            (row for row in rows if asked in _normalize(row["text"])), None))
        ui.shot("bubble-back")

        # Closed with its own ×, it stays away for this wait. The bubble hangs
        # centred under the icon; × is 139 points right of the middle.
        ui.point(menu_button(guest)[0] + 278 / 2048, bubble["y"] - 0.008)
        ui.expect("× did not close the bubble", lambda rows: asked not in words(rows))
        ui.panel()
        close_by_icon()
        _require(asked not in words(ui.rows()), "A bubble closed with × came back")

        # The App gets to each click a second late (DESIGN §180).
        for turn in range(2):
            click_icon(1)
            host.await_condition(6, "A click on the icon did not open the panel of a busy App",
                                 lambda: ui.window("menu-panel") is not None)
            time.sleep(1.5)
            _require(ui.window("menu-panel") is not None, "The panel of a busy App closed again by itself")
            close_by_icon(1)
        (output / "card-checked").touch()

    return _run(guest, output, "OWN-TUN-22", during=screen.evidence()(watch))


def case_own_tun_23(guest, output):
    screen = Questions(guest, output, "OWN-TUN-23")

    def watch(guest, output):
        screen.answer(1, ("动态口令", "六位验证码", "登录期间电脑暂停上网"), "135790")
        screen.reached("refused", 60)
        screen.says("验证码没通过", "已停止登录，网络仍暂停")
        screen.ui.shot("refused")
        restore = screen.ui.expect("The card did not offer the direct network", lambda rows: next(
            (row for row in rows if _normalize(row["text"]).endswith("恢复直连")), None))
        # Vision misses white on blue: 「重新登录」 is the button to the left.
        screen.ui.point(restore["x"] - 156 / 2048, restore["y"])
        (output / "login-again").touch()
        screen.answer(2, ("动态口令", "六位验证码"), "246810", panel=True)
        screen.reached("connected", 60)
        screen.bubble_gone()
        screen.ui.shot("connected")
        (output / "question-gone").touch()

    return _run(guest, output, "OWN-TUN-23", during=screen.evidence()(watch))


def case_own_tun_24(guest, output):
    return _run(guest, output, "OWN-TUN-24", link_fault=True)


def case_own_tun_25(guest, output):
    return _run(guest, output, "OWN-TUN-25", link_fault=True, timeout=355)


def case_own_tun_26(guest, output):
    screen = Questions(guest, output, "OWN-TUN-26")
    title = "上不了网了"

    def watch(guest, output):
        screen.reached("cut-off", 200)
        screen.says(title, "网站都没有应答", "重新连接")
        screen.ui.shot("cut-off")
        (output / "bubble-seen").touch()
        screen.reached("online-again", 90)
        screen.ui.expect("The bubble stayed although sites answer again", lambda rows: not any(
            title in _normalize(row["text"]) for row in rows), seconds=20)
        screen.ui.shot("online-again")
        (output / "bubble-gone").touch()
        screen.reached("cut-off-again", 90)
        row = screen.ui.expect("The bubble did not come back for the next outage", lambda rows: next(
            (row for row in rows if title in _normalize(row["text"])), None))
        # The white label on the button is unreadable to Vision. The button's
        # middle is 38 points left of the title's and 44 below it.
        screen.ui.point(row["x"] - 77 / 2048, row["y"] + 88 / 1536)

    return _run(guest, output, "OWN-TUN-26", during=screen.evidence()(watch))


def case_own_tun_27(guest, output):
    return _run(guest, output, "OWN-TUN-27")


def case_own_tun_28(guest, output):
    return _run(guest, output, "OWN-TUN-28", link_fault=True)


def case_own_tun_29(guest, output):
    return _run(guest, output, "OWN-TUN-29", link_fault=True, timeout=340)


def case_own_tun_30(guest, output):
    screen = Questions(guest, output, "OWN-TUN-30")

    def watch(guest, output):
        screen.reached("proxy-warning-ready", 210)
        screen.ui.panel()
        screen.says("系统设置里", "代理", "没有在运行", seconds=25)
        screen.ui.shot("panel-proxy-warning")
        (output / "panel-verified").touch()

    return _run(guest, output, "OWN-TUN-30", link_fault=True, during=screen.evidence()(watch), timeout=290)


def case_own_tun_31(guest, output):
    """Panel 「恢复网络」 while connected with drop protection on, then reconnect (§153.1)."""
    host = _host()
    screen = Questions(guest, output, "OWN-TUN-31")

    def watch(guest, output):
        screen.reached("connected-ready", 200)
        ui = screen.ui
        ui.panel()
        ui.shot("connected-panel")
        ui.click_in("menu-panel", "恢复网络", bottom=True)
        confirm = ui.expect("恢复网络 did not ask first", lambda rows: rows if len(rows) == 2 else None,
                            read=lambda: ui.labels("恢复网络", ui.window("menu-panel")))
        ui.shot("reset-confirm")
        confirm = min(confirm, key=lambda row: row["y"])
        ui.point(confirm["x"], confirm["y"])
        host.await_condition(35, "恢复网络 did not ask for an administrator", guest.approve_helper_prompt)
        (output / "password-approved").touch()

        # Re-open the popover if the macOS password sheet dismissed it, and
        # watch until the guest confirms restore-complete without flashing
        # 「安装后台服务」 or reporting a false failure.
        saw_install = False
        saw_failure = False
        deadline = time.monotonic() + 55
        while time.monotonic() < deadline:
            if ui.window("menu-panel") is None:
                try:
                    ui.panel()
                except Exception:
                    pass
            rows = ui.panel_rows()
            words = "".join(_normalize(row["text"]) for row in rows)
            if "安装后台服务" in words or "后台服务未运行" in words:
                saw_install = True
                ui.shot("unexpected-install-banner")
            if "没有完全恢复" in words or "恢复没有完成" in words:
                saw_failure = True
                ui.shot("unexpected-reset-failure")
            if (output / "reset-observed").is_file() or (output / "exit-code").is_file():
                ui.shot("after-reset-panel")
                break
            time.sleep(0.5)
        _require(not saw_install, "Panel flashed 「安装后台服务」/「后台服务未运行」 during 恢复网络")
        _require(not saw_failure, "Panel reported false failure during 恢复网络")
        _require((output / "reset-observed").is_file(), "Guest did not observe restore-complete in time")
        (output / "panel-verified").touch()

    return _run(guest, output, "OWN-TUN-31", during=screen.evidence()(watch), timeout=290)
