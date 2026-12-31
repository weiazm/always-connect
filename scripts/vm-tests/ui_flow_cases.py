"""Click through the panel, the first-run wizard and Settings in the signed guest.

The guest half (cases_ui_flow.rb) prepares each state and checks the result; the
step under test is always a click here. Every main step leaves a
step-<n>-<name>.png beside the case's result.
"""

import json
from pathlib import Path
import re
import subprocess
import time
import tomllib
from uuid import uuid4

from lifecycle_cases import (
    APP, APP_EXEC, HELPER, _anchor_count, _app_pid, _guest_result, _host, _https, _require,
    _seed_hold_account, _seeded_hold_account,
)
from protection_cases import _panel_caption, root_observer
from quality_ui_cases import GuestUI, _ack, _normalize, _observe_ui, _phase, _read, _ui_report
from service_cases import _status


DOMAINS = ("com.alwaysconnect.app", "group.com.alwaysconnect.app")
KEYCHAIN_SERVICE = "com.alwaysconnect.app"
VAULT = ("-s", KEYCHAIN_SERVICE, "-a", "vault")


class FlowUI(GuestUI):
    """GuestUI plus the App's own windows. A switch has no text to look for, so
    it is found by its place in the window."""

    def __init__(self, guest, output):
        super().__init__(guest)
        self.output = output
        self.shots = 0

    def shot(self, name):
        self.shots += 1
        with self.screen() as screen:
            (self.output / f"step-{self.shots}-{name}.png").write_bytes(screen.screenshot())

    def label_in(self, kind, label, *, bottom=False, seconds=9):
        """Where a label is in one window: the topmost, or the bottom one."""
        def read():
            area = self.window(kind)
            return self.labels(label, area) if area else []

        return self.expect(f"{label} was not visible", lambda rows: (max if bottom else min)(
            rows, key=lambda row: row["y"], default=None), seconds=seconds, read=read)

    def click_in(self, kind, label, *, bottom=False):
        row = self.label_in(kind, label, bottom=bottom)
        self.point(row["x"], row["y"])

    def hover_click_in(self, kind, label, *, bottom=False):
        """Move the pointer onto the button first, re-read its position, then click.

        Matches a real user pointing at the bottom toolbar: once the pointer enters
        the toolbar, PanelController locks window height (DESIGN §152.3) so async
        panel growth cannot push the button away before the click lands.
        """
        row = self.label_in(kind, label, bottom=bottom)
        with self.screen() as screen:
            screen.move(round(row["x"] * screen.width), round(row["y"] * screen.height))
        row = self.label_in(kind, label, bottom=bottom)
        self.point(row["x"], row["y"])

    def pixel(self, x, y):
        with self.screen() as screen:
            screen.click(round(x), round(y))

    def size(self):
        with self.screen() as screen:
            _require((screen.width, screen.height) == (2048, 1536), "Unexpected guest console dimensions")
            return screen.width, screen.height

    def switch(self, name, find, on, *, click=False, seconds=6):
        """Wait until the switch at find() is drawn on or off, then click it."""
        def drawn():
            # A pointer left on a row brings up that row's tooltip, which covers
            # the switch below it. A click goes through it, a look does not.
            with self.screen() as screen:
                screen.move(*DESKTOP)
            at = find()
            if at is None:
                return None
            with self.screen() as screen:
                state = _switch_is_on(screen.frame_pixels(), screen.width, *map(round, at))
            return at if state is on else None

        at = _host().await_condition(seconds, f"{name} was not drawn {'on' if on else 'off'}, which it is", drawn)
        if click:
            self.pixel(*at)

    def panel_point(self, label, from_right, below):
        """Where a control stands on the row with this text, or None for now."""
        area = self.window("menu-panel")
        rows = self.labels(label, area) if area else []
        if not rows:
            return None
        width, height = self.size()
        return (area[0] + area[2]) * width - from_right, min(row["y"] for row in rows) * height + below

    def cisco_switch(self, state, on, *, click=False):
        """The switch beside 「Cisco 未连接」 or 「Cisco 已连接」."""
        # PanelView at the console's 2x: 16 and 14 points of padding, then a
        # 42-point switch centred on a row whose state line sits 10.5 below.
        self.switch("The Cisco switch", lambda: self.panel_point(state, 102, -21), on, click=click)

    def network_card(self):
        """What the panel's network card says, and the wired segment's round trip."""
        area = self.window("menu-panel")
        if area is None:
            return None
        ocr = str(_host().OCR)
        with self.screen() as screen:
            image = screen.screenshot()
            words = "".join(_normalize(row["text"]) for row in screen.text(ocr, region=area, image=image))
            wired = screen.text(ocr, "有线", region=area, image=image)
            value = screen.text(ocr, region=_value_below(wired[0]), image=image) if wired else []
        return {"words": words, "wired_ms": _milliseconds(value)}


# Nothing to click or to point at: beside every window of the App but the
# Settings, whose left margin it is.
DESKTOP = (60, 1000)


def _switch_is_on(pixels, width, x, y):
    # AlwaysSwitchTrack: left of its middle, a switch that is on shows the
    # accent blue and one that is off its white knob. None for anything else,
    # such as a frame the console has not filled yet.
    start = (y * width + x - 20) * 3
    red, green, blue = pixels[start:start + 3]
    if blue > 180 and red < 110 and green < 180:
        return True
    return False if min(red, green, blue) > 200 else None


def _value_below(label):
    """LanesDiagram draws the local network's value 13 points under its name."""
    return label["x"] - 0.036, label["y"] + 0.009, 0.072, 0.02


def _milliseconds(rows):
    # Vision reads a lone zero as the letter O.
    found = re.search(r"([0-9OoQD]+)ms", "".join(_normalize(row["text"]) for row in rows), re.I)
    return int(re.sub("[OoQD]", "0", found[1])) if found else None


def _says(rows, text):
    return _normalize(text) in "".join(_normalize(row["text"]) for row in rows)


def _direct(guest):
    status = _status(guest)
    return status["connection"]["state"] == "disconnected" and not status["drop_protection"]["holding"]


def case_ui_02(guest, output):
    """Cisco on and off with the panel's own switch."""
    host = _host()
    ui = FlowUI(guest, output)
    ui.prepare()
    with host.own_tunnel_fixture(guest, output, "UI-02"), root_observer(guest, output, "UI-02"), \
            _observe_ui(guest, output, ui, prepared=True):
        _phase(guest, output, "ready", seconds=60)
        ui.panel()
        ui.shot("disconnected")
        ui.cisco_switch("未连接", False, click=True)
        _ack(output, "ready")
        # Answers the local network and signing prompts, which close the panel.
        _phase(guest, output, "connected", seconds=110)
        ui.panel()
        ui.text("Cisco 已连接", read=ui.panel_rows)
        ui.shot("connected")
        _require(_status(guest)["connection"]["state"] == "connected", "The panel and the command line disagreed")
        _require(_anchor_count(guest) > 0, "Drop protection had no rules to take away")
        ui.cisco_switch("已连接", True, click=True)
        ui.text("断开后网络恢复直连", read=ui.panel_rows)
        ui.shot("confirm")
        _require(_status(guest)["connection"]["state"] == "connected", "The switch disconnected without asking")
        ui.click_steady("确认断开", region=ui.window("menu-panel"))
        ui.text("Cisco 未连接", seconds=20, read=ui.panel_rows)
        ui.shot("disconnected-again")
        ui.cisco_switch("未连接", False)
        _ack(output, "connected")
        observed = _guest_result(output, 90)
        _require(_anchor_count(guest) == 0, "Protection rules were left after the disconnect")
        return {**observed, "panel_and_cli_agreed": True, "asked_before_disconnecting": True,
                "public_https_status": _https(guest)}


def case_ui_03(guest, output):
    """Out of a hold with the panel's red button, then with 恢复网络."""
    from lifecycle_cases import _seeded_hold_account
    host = _host()
    ui = FlowUI(guest, output)
    evidence = {}

    def blocked(phase):
        snapshot = _phase(guest, output, phase, seconds=75)["snapshot"]
        ui.panel()
        caption = ui.expect("The panel did not say that the network is blocked",
                            lambda rows: _panel_caption(rows, True), read=ui.panel_rows)
        _require(_status(guest)["drop_protection"]["holding"] and _anchor_count(guest) > 0,
                 "The panel reported a block that the command line or the firewall did not have")
        ui.shot(phase)
        return caption, snapshot

    def accepts_settings(snapshot):
        try:
            guest.call(guest.cli, "config", "import", snapshot, "--snapshot", capture_output=True, timeout=20)
        except subprocess.CalledProcessError:
            return False
        return True

    def released(way, seconds):
        started = time.monotonic()
        host.await_condition(seconds, f"The network was still blocked after {way}", lambda: _direct(guest))
        rules = _anchor_count(guest)
        http = _https(guest)
        elapsed = round(time.monotonic() - started, 1)
        _require(rules == 0, f"Protection rules were left after {way}")
        ui.panel()
        ui.expect("The panel still reported a block",
                  lambda rows: _says(rows, "Cisco 未连接") and not _panel_caption(rows, True)
                  and not _says(rows, "恢复直连网络"), read=ui.panel_rows)
        ui.shot(f"after-{way}")
        evidence[way] = {"seconds_to_direct": elapsed, "https_status": http, "protection_rules": rules}
        _ui_report(output, evidence)

    with _seeded_hold_account(guest), _observe_ui(guest, output, ui):
        evidence["caption"], _ = blocked("blocked")
        # 「断开 Cisco，恢复直连网络」. Vision may drop the space or the comma.
        ui.click_steady("恢复直连网络", region=ui.window("menu-panel"))
        released("red-button", 12)
        _ack(output, "blocked")

        _, snapshot = blocked("blocked-again")
        ui.click_in("menu-panel", "恢复网络", bottom=True)
        # The question opens above the toolbar with a second 恢复网络.
        confirm = ui.expect("恢复网络 did not ask first", lambda rows: rows if len(rows) == 2 else None,
                            read=lambda: ui.labels("恢复网络", ui.window("menu-panel")))
        ui.shot("reset-confirm")
        confirm = min(confirm, key=lambda row: row["y"])
        ui.point(confirm["x"], confirm["y"])
        host.await_condition(35, "恢复网络 did not ask for an administrator", guest.approve_helper_prompt)
        approved = time.monotonic()
        released("reset", 45)
        # The network opens first. Until the reset is through the App refuses
        # to restore settings, which the guarded run does after this.
        host.await_condition(45, "The App never finished 恢复网络", lambda: accepts_settings(snapshot))
        evidence["reset"]["seconds_from_password_to_done"] = round(time.monotonic() - approved, 1)
        _ui_report(output, evidence)
        _ack(output, "blocked-again")
        return {**_guest_result(output, 60), **evidence}


def _saved(guest, key, default=None):
    """A setting out of the whole configuration, which leaves out empty lists."""
    value = tomllib.loads(_read(guest, "config", "get")["toml"])
    for part in key.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return default if value is None else value


def _stored_username(guest):
    try:
        return guest.graphical_call("/usr/bin/defaults", "read", DOMAINS[1], "username").stdout.strip()
    except subprocess.CalledProcessError:
        return None


def _keychain_item(guest, *item):
    """The attributes of the App's keychain item, never its secret; None without one."""
    try:
        return guest.graphical_call("/usr/bin/security", "find-generic-password", *item).stdout
    except subprocess.CalledProcessError as error:
        if error.returncode != 44:
            raise
        return None


def _type_into(ui, x, y, text):
    ui.point(x, y)
    time.sleep(0.3)
    ui.keys(text)


def _fill_wizard(ui, server, username, password):
    """The three pages, up to the choice that does not connect."""
    wizard = "wizard-window"

    def shows(text):
        ui.text(text, read=lambda: ui.rows_in(wizard))

    shows("欢迎使用 AlwaysConnect")
    shows("后台服务已在运行")
    ui.shot("wizard-prepare")
    # The sentence above the button names it as well.
    ui.click_in(wizard, "下一步", bottom=True)

    shows("Cisco 服务器与账号")
    ui.click_in(wizard, "添加服务器", bottom=True)
    for prompt, value in (("名称", server["name"]), ("网关地址", server["address"])):
        field = ui.label_in(wizard, prompt)
        _type_into(ui, field["x"], field["y"], value)
    ui.click_in(wizard, "确定")
    shows(server["address"])
    middle = ui.window(wizard)[0] + 0.3
    account = ui.label_in(wizard, "用户名", bottom=True)
    _type_into(ui, middle, account["y"], username)
    # The footnote under the fields starts with the same word.
    _type_into(ui, middle, ui.label_in(wizard, "密码")["y"], password)
    ui.shot("wizard-account")
    ui.click_in(wizard, "下一步", bottom=True)

    shows("最后看一眼")
    ui.shot("wizard-finish")
    ui.click_in(wizard, "稍后连接")
    _host().await_condition(8, "The wizard stayed open after 稍后连接", lambda: ui.window(wizard) is None)


def case_wiz_03(guest, output):
    """The first-run wizard from the first page to a saved account."""
    host = _host()
    ui = FlowUI(guest, output)
    server = {"name": "VPN-A", "address": "vpn-a.example:443"}
    username, password = f"vm-{uuid4().hex[:8]}", uuid4().hex[:16]
    _require(not _stored_username(guest) and _keychain_item(guest, *VAULT) is None and
             _saved(guest, "cisco.server", []) == [],
             "This guest was set up before, which hides the wizard")
    # Keep macOS from rewriting what the case types.
    for key in ("NSAutomaticSpellingCorrectionEnabled", "NSAutomaticCapitalizationEnabled",
                "NSAutomaticPeriodSubstitutionEnabled", "NSAutomaticDashSubstitutionEnabled"):
        guest.graphical_call("/usr/bin/defaults", "write", "-g", key, "-bool", "false")
    guest.call(*guest.runner, "reopen", timeout=55)
    host.await_condition(12, "The first launch did not show the wizard", lambda: ui.window("wizard-window"))
    _fill_wizard(ui, server, username, password)

    stored = {key: _saved(guest, f"cisco.{key}") for key in ("server", "selected")}
    _require(stored == {"server": [server], "selected": server["name"]}, f"The wizard saved another server: {stored}")
    _require(_stored_username(guest) == username, "The wizard saved another user name")
    vault = _keychain_item(guest, *VAULT)
    _require(vault and f"{username}@account" in _printable(vault), "The keychain has no password for the new account")
    _require(_direct(guest), "The choice that does not connect started a connection")
    _ui_report(output, {"server": stored, "account_saved": True})

    # Connecting on launch is on by default and would block this guest.
    guest.call(guest.cli, "config", "set", "general.auto_connect_on_launch", "off", timeout=12)
    guest.call(*guest.runner, "reopen", timeout=55)
    until = time.monotonic() + 6
    while time.monotonic() < until:
        _require(ui.window("wizard-window") is None, "The wizard came back on the next launch")
        time.sleep(0.5)
    ui.shot("relaunched")
    return {"server_saved": True, "username_saved": True, "keychain_password_saved": True,
            "connection_started": False, "wizard_on_next_launch": False}


def _printable(attributes):
    """security prints an attribute as text or, with other bytes in it, as hex."""
    decoded = [bytes.fromhex(digits).decode("utf-8", "replace") for digits in re.findall(r"0x((?:[0-9A-F]{2})+)", attributes)]
    return " ".join((attributes.replace("\\", ""), *decoded))


def _present(guest, paths):
    script = 'for path do if test -e "$path" || test -L "$path"; then printf "%s\\n" "$path"; fi; done'
    return guest.root("/bin/sh", "-c", script, "sh", *paths, timeout=15).stdout.splitlines()


def _uninstall_plan(guest):
    """Everything the shipped uninstaller would remove from this guest now."""
    host = _host()
    script = (host.WORK / "input" / Path(guest.inputs).name / "uninstall-dry-run").read_text()
    listed = guest.root("/bin/bash", "-c", script, timeout=80).stdout
    _require("dry-run done" in listed, "The uninstaller did not finish its dry run")
    return [line.partition("[dry-run] rm -rf ")[2].strip() for line in listed.splitlines() if "[dry-run] rm -rf " in line]


def _click_uninstall(ui):
    """Settings → 通用 → 卸载…, with neither of the two things to keep selected."""
    ui.settings("通用")
    ui.click_scrolled("卸载…")
    # The question opens in place of the row and reaches below the window.
    cancel = ui.scroll_to("取消")
    ui.shot("uninstall-confirm")
    x, y, width, _ = ui.settings_bounds
    # The red button is on the right of 取消.
    ui.click("卸载", region=(cancel["x"], cancel["y"] - 0.015, x + width - cancel["x"], 0.03))


def case_uni_05(guest, output):
    """Uninstall from Settings. The App must quit by itself: it once stayed for
    the 60 seconds after which the uninstaller ends it (DESIGN §37)."""
    host = _host()
    ui = FlowUI(guest, output)
    ui.prepare()
    guest.graphical_call("/usr/bin/security", "add-generic-password", *VAULT, "-w",
                         json.dumps({"vm-ui@account": "synthetic-vm-password"}), "-G", '["vm-ui@account"]', "-T", APP_EXEC)
    home = guest.call("/bin/sh", "-c", 'printf "%s" "$HOME"', capture_output=True, timeout=8).stdout
    preferences = [f"{home}/Library/Preferences/{domain}.plist" for domain in DOMAINS]
    planned = _uninstall_plan(guest)
    _require({APP, *preferences} <= set(planned), "The guest did not have an App with settings to remove")

    _click_uninstall(ui)
    host.await_condition(30, "卸载 did not ask for an administrator", guest.approve_helper_prompt)
    approved = time.monotonic()
    host.await_condition(75, "The App never quit after the uninstall was approved", lambda: _app_pid(guest) is None)
    quit_after = round(time.monotonic() - approved, 1)
    evidence = {"app_quit_seconds": quit_after, "planned_paths": len(planned)}
    _ui_report(output, evidence)
    _require(quit_after <= 20, f"The App needed {quit_after} seconds to quit")

    # The App goes last, once the network is direct and everything else is gone.
    host.await_condition(75, "The uninstaller did not finish", lambda: not _present(guest, [APP]))
    ui.shot("uninstalled")
    left = _present(guest, planned)
    _require(not left, f"The uninstall left {', '.join(left)}")
    for job in (HELPER, host.FALLBACK_JOB):
        try:
            guest.root("/bin/launchctl", "print", job)
        except subprocess.CalledProcessError as error:
            if "could not find service" not in error.stderr.casefold():
                raise
        else:
            raise RuntimeError("A project service was still loaded after the uninstall")
    _require(_keychain_item(guest, "-s", KEYCHAIN_SERVICE) is None, "The keychain password survived the uninstall")
    _require(_anchor_count(guest) == 0, "Protection rules survived the uninstall")
    return {**evidence, "app_service_and_settings_removed": True, "keychain_password_removed": True,
            "public_https_status": _https(guest)}


def case_ui_07(guest, output):
    """The panel with the most to say, on a 1024x768 screen: it stays between the
    menu bar and the Dock, and its first and last controls can be used."""
    host = _host()
    ui = FlowUI(guest, output)
    evidence = {}
    ui.prepare()

    def fits(name):
        # Not window(), which leaves out what is outside the screen.
        x, y, width, height = ui.bounds("menu-panel")
        top, bottom = round(y * 768), round((y + height) * 768)
        ui.shot(name)
        evidence[name] = {"top": top, "bottom": bottom}
        _ui_report(output, evidence)
        _require(x >= 0 and x + width <= 1 and top >= MENU_BAR and bottom <= DOCK,
                 f"The panel reached from {top} to {bottom} points on a screen with room from {MENU_BAR} to {DOCK}")
        ui.text("Cisco 已连接", read=ui.panel_rows)
        ui.label_in("menu-panel", "诊断包")

    with host.own_tunnel_fixture(guest, output, "UI-07"), root_observer(guest, output, "UI-07"), \
            _observe_ui(guest, output, ui, prepared=True):
        _phase(guest, output, "connected", seconds=110)
        ui.panel()
        ui.text("Cisco 已连接", read=ui.panel_rows)
        ui.hover_click_in("menu-panel", "恢复网络", bottom=True)
        ui.expect("恢复网络 did not ask first", lambda rows: len(rows) == 2,
                  read=lambda: ui.labels("恢复网络", ui.window("menu-panel")), seconds=5)
        ui.hover_click_in("menu-panel", "退出", bottom=True)
        ui.text("断开并退出", read=ui.panel_rows)
        fits("two-questions")
        ui.cisco_switch("已连接", True)
        ui.click_steady("断开并退出", region=ui.window("menu-panel"))
        host.await_condition(20, "断开并退出 did not quit the App", lambda: _app_pid(guest) is None)
        _ack(output, "connected")
        return {**_guest_result(output, 100), "panel": evidence, "quit_from_panel": True}


# The guest screen in points: 1024x768, its menu bar and the top of its Dock.
MENU_BAR, DOCK = 24, 710


# The card may never name another segment while only the local one is slow.
BLAMES_ANOTHER = ("外网慢", "都慢", "外网不通", "代理连不上", "代理有网站打不开", "代理没接通")


def _healthy_card(card):
    return card and "网络良好" in card["words"] and card["wired_ms"] is not None and card["wired_ms"] < 30 and card


def _slow_local_card(card):
    return (card and all(text in card["words"] for text in ("本机网络慢", "到路由器", "检查网线和交换机"))
            and card["wired_ms"] is not None and card["wired_ms"] >= 300 and card)


def case_nq_03(guest, output):
    """The network card names the slow local network, and not the proxy."""
    ui = FlowUI(guest, output)
    evidence = {}

    def measured():
        # Without the permission the router never answers and is not judged.
        if guest.approve_local_network_prompt():
            ui.panel()
        return ui.network_card()

    def observe(phase, verdict, seconds, *, read=ui.network_card):
        card = ui.expect(f"The network card was not right while {phase}", verdict, seconds=seconds, read=read)
        blamed = [text for text in BLAMES_ANOTHER if text in card["words"]]
        _require(not blamed, f"The network card blamed {', '.join(blamed)} while {phase}")
        ui.shot(phase)
        evidence[phase] = {"wired_ms": card["wired_ms"]}
        _ui_report(output, evidence)
        _ack(output, phase)

    with _seeded_hold_account(guest), _observe_ui(guest, output, ui):
        _phase(guest, output, "healthy")
        ui.answer_network_prompt()
        ui.panel()
        observe("healthy", _healthy_card, 40, read=measured)
        evidence["injected"] = _phase(guest, output, "slowed", seconds=70)
        observe("slowed", _slow_local_card, 30)
        _phase(guest, output, "recovered", seconds=70)
        observe("recovered", _healthy_card, 35)
        return {**_guest_result(output, 60), "card": evidence}


def case_upd_07(guest, output):
    """The menu-bar panel shows the cross-version update highlights in the signed guest."""
    ui = FlowUI(guest, output)
    with _seeded_hold_account(guest), _observe_ui(guest, output, ui):
        _phase(guest, output, "notes_ready", seconds=90)
        ui.answer_network_prompt()
        ui.panel()

        def matches(rows):
            joined = "".join(_normalize(row["text"]) for row in rows)
            needed = (
                "有新版本",
                "99.0.0",
                "包含98.0.0",
                "共2个版本",
                "改动",
                "双网卡切换更稳",
                "更新提示列出主要变化",
                "连接断开更快恢复直连",
                "另有1项",
            )
            if not all(term in joined for term in needed):
                return None
            _require("预发布重复项不应显示" not in joined,
                     "Deduped pre-release highlight appeared in the panel")
            return joined

        panel_text = ui.expect(
            "The update banner did not display the expected release highlights",
            matches,
            seconds=20,
            read=ui.panel_rows,
        )
        ui.shot("update-notes-panel")
        _ack(output, "notes_ready")
        return {**_guest_result(output, 60), "panel_text": panel_text, "stop_clone": True}
