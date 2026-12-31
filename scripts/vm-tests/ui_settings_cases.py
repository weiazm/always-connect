"""Click the account page, the panel's switches and the lists in Settings.

After every click the case reads the setting back through the command line, so
a control bound to the wrong field cannot pass on its looks.
"""

from contextlib import contextmanager
import json
import re
import subprocess
import time
from uuid import uuid4

from connected_cases import FAULT_WORKER
from lifecycle_cases import _file_absent, _guest_result, _host, _require
from protection_cases import root_observer
from quality_ui_cases import _ack, _cli, _normalize, _observe_ui, _phase, _rule_editor_point, _ui_report
from service_cases import _status
from ui_flow_cases import DOMAINS, VAULT, FlowUI, _keychain_item, _printable, _saved, _stored_username


SETTINGS = "settings-window"
# Clicks inside a row, in pixels of the console's 2x display.
NAME_TO_ROW = 14  # a two-line row's middle, below its name
# From the middle of the window and from the row's own text.
LAN_SWITCH_X, LAN_SWITCH_Y = 649, 12
PROXY_MENU_X, EXIT_TRASH_X = 662, 659


class SettingsUI(FlowUI):
    """FlowUI plus the controls of a Settings page that carry no text."""

    def field(self, label, value, *, replace=False):
        """Type into the text field on a form row, found by the row's label.
        Only the whole label counts: other lines mention 密码 and 地址 too."""
        row = self.expect(f"There was no field {label}", lambda rows: next(
            (row for row in rows if _normalize(row["text"]) == label), None), read=lambda: self.rows_in(SETTINGS))
        x, _, width, _ = self.window(SETTINGS)
        width_px, height_px = self.size()
        at = round((x + width * 0.82) * width_px), round(row["y"] * height_px)
        with self.screen() as screen:
            # Three clicks select the line. The console's Command key arrives
            # as Option in the guest, where Option-A types å.
            for _ in range(3 if replace else 1):
                screen.click(*at)
                time.sleep(0.07)
            time.sleep(0.3)
            screen.macro(value)

    def sheet_label(self, label, seconds=9):
        """A label on an open sheet, which can reach below its window, once two
        reads in a row find it in the same place: sheets slide in."""
        last = None

        def settled(rows):
            nonlocal last
            row = min(rows, key=lambda row: row["y"], default=None)
            steady = row and last and abs(row["y"] - last["y"]) < 0.003 and abs(row["x"] - last["x"]) < 0.01
            last = row
            return row if steady else None

        return self.expect(f"The sheet did not show {label}", settled, seconds=seconds, read=lambda: self.rows(label))

    def click_sheet(self, label, seconds=9):
        row = self.sheet_label(label, seconds)
        self.point(row["x"], row["y"])

    def type_below(self, label, pixels, value):
        """Type into the box that starts under a label on a sheet."""
        row = self.sheet_label(label)
        _, height = self.size()
        self.point(row["x"], row["y"] + pixels / height)
        time.sleep(0.3)
        self.keys(value)

    def save_editor(self):
        """The 保存 beside the open editor's 取消. The page's header says
        还没保存密码 above it, and the page has a 保存 of its own below."""
        cancel = self.label_in(SETTINGS, "取消")
        x, _, width, _ = self.settings_bounds
        self.click("保存", region=(cancel["x"], cancel["y"] - 0.015, x + width - cancel["x"], 0.03))

    def row_button(self, label, button):
        """The pencil or the red remove circle of the list row with this name."""
        self.scroll_to(label)
        # The page's header can name the same entry.
        row = self.label_in(SETTINGS, label, bottom=True)
        width, height = self.size()
        left, _, span, _ = self.settings_bounds
        with self.screen() as screen:
            x, y = _rule_editor_point(screen.frame_pixels(), width, height, round(row["y"] * height) + NAME_TO_ROW,
                                      round((left + span * 0.5) * width), round((left + span) * width))
        self.pixel(x if button == "edit" else x + 49, y)

    def row_end(self, label, x):
        """Click a control at the end of a list row, level with this text."""
        row = self.label_in(SETTINGS, label)
        width, height = self.size()
        left, _, span, _ = self.window(SETTINGS)
        self.pixel((left + span / 2) * width + x, row["y"] * height)

    def panel_switch(self, title, on, *, click=False):
        """A switch on the panel by its row's title."""
        # The proxies' 42-point switch is centred on a two-line row, the
        # 32-point ones sit on the title's own line.
        offsets = (102, 16) if title == "分流代理" else (84, 0)
        self.switch(title, lambda: self.panel_point(title, *offsets), on, click=click)


def _expect_value(description, read, expected, seconds=8):
    seen = {}

    def matches():
        seen["value"] = read()
        return seen["value"] == expected

    try:
        _host().await_condition(seconds, description, matches)
    except RuntimeError as error:
        raise RuntimeError(f"{error}: {seen.get('value')!r} instead of {expected!r}") from error


def _type_as_is(guest):
    """Keep macOS from rewriting what a case types."""
    for key in ("NSAutomaticSpellingCorrectionEnabled", "NSAutomaticCapitalizationEnabled",
                "NSAutomaticPeriodSubstitutionEnabled", "NSAutomaticDashSubstitutionEnabled",
                "NSAutomaticQuoteSubstitutionEnabled"):
        guest.graphical_call("/usr/bin/defaults", "write", "-g", key, "-bool", "false")


@contextmanager
def _no_account(guest):
    """Take the gateway fixture's account away, so the page has to save its own.
    The fixture removes an account at the end and needs one to be there."""
    defaults = ("/usr/bin/defaults",)
    guest.graphical_call("/usr/bin/security", "delete-generic-password", *VAULT)
    guest.graphical_call(*defaults, "delete", DOMAINS[1], "username")
    try:
        yield
    finally:
        if _keychain_item(guest, *VAULT) is None:
            guest.graphical_call("/usr/bin/security", "add-generic-password", *VAULT, "-w", "{}")
        if not _stored_username(guest):
            guest.graphical_call(*defaults, "write", DOMAINS[1], "username", "-string", "vm-ui")


def _fill_account_page(ui, read_servers, endpoint, username, password):
    """New account; add a server, correct its address, remove the other one."""
    added, wrong = "VPN-NEW", "vm-wrong.example:443"
    ui.settings("账号")
    ui.field("用户名", username)
    ui.field("密码", password)
    before = read_servers()
    ui.click_scrolled("添加服务")  # Vision can lose the last character.
    ui.field("名称", added)
    ui.field("地址", wrong)
    ui.save_editor()
    _expect_value("Adding a server was not saved", read_servers, [*before, {"name": added, "address": wrong}])
    ui.shot("server-added")

    ui.row_button(added, "edit")
    ui.field("地址", endpoint, replace=True)
    ui.save_editor()
    _expect_value("The corrected address was not saved", read_servers, [*before, {"name": added, "address": endpoint}])
    ui.shot("server-corrected")

    ui.row_button(before[0]["name"], "remove")
    _expect_value("Removing a server was not saved", read_servers, [{"name": added, "address": endpoint}])
    ui.shot("server-removed")
    return added


def case_ui_04(guest, output):
    """Account page: the new account and the edited server are what logs in."""
    host = _host()
    ui = SettingsUI(guest, output)
    username, password = f"vm-{uuid4().hex[:8]}", uuid4().hex[:16]
    ui.prepare()
    _type_as_is(guest)
    with host.own_tunnel_fixture(guest, output, "UI-04"), _no_account(guest), \
            root_observer(guest, output, "UI-04"), _observe_ui(guest, output, ui, prepared=True):
        # The gateway only records whether a login matched this.
        (output / "cstp" / "expected-login.json").write_text(json.dumps({"username": username, "password": password}))
        endpoint = _phase(guest, output, "ready", seconds=60)["endpoint"]
        added = _fill_account_page(ui, lambda: _saved(guest, "cisco.server", []), endpoint, username, password)
        _expect_value("The remaining server was not selected", lambda: _saved(guest, "cisco.selected"), added)
        _require(not _stored_username(guest) and _keychain_item(guest, *VAULT) is None,
                 "The account was saved before 保存并连接")
        ui.click_scrolled("保存并连接")
        ui.shot("save-and-connect")
        _ack(output, "ready")
        _phase(guest, output, "connected", seconds=110)
        _require(_stored_username(guest) == username, "The page saved another user name")
        vault = _keychain_item(guest, *VAULT)
        _require(vault and f"{username}@account" in _printable(vault), "The keychain has no password for the new account")
        ui.shot("connected")
        _ack(output, "connected")
        return {**_guest_result(output, 90), "server_added_edited_and_selected": True, "other_server_removed": True,
                "username_and_password_saved": True}


# What each switch on the panel stands for in the status the command line reads.
SWITCHES = {
    "分流代理": lambda status: status["split"]["proxy"],
    "出口保护": lambda status: status["egress"]["on"],
    "分流直连": lambda status: status["split"]["direct"],
    "断线保护": lambda status: status["drop_protection"]["on"],
}


def case_ui_05(guest, output):
    """Each switch on the panel, off and on again. The guest half checks after
    every click what happens to the traffic."""
    host = _host()
    ui = SettingsUI(guest, output)
    evidence = {}
    ui.prepare()
    host.trust_fixture_certificate(guest)
    if _file_absent(guest, FAULT_WORKER):
        host.provision_fault_worker(guest)

    def others(status, title):
        return {name: read(status) for name, read in SWITCHES.items() if name != title}

    def flip(phase, title, seconds):
        _phase(guest, output, phase, seconds=seconds)
        turn_on = phase.endswith("-on")
        ui.panel()
        before = _status(guest)
        _require(SWITCHES[title](before) is not turn_on, f"{title} was already {'on' if turn_on else 'off'}")
        ui.panel_switch(title, not turn_on, click=True)
        _expect_value(f"The switch did not change {title}", lambda: SWITCHES[title](_status(guest)), turn_on)
        after = _status(guest)
        _require(others(after, title) == others(before, title), f"The switch of {title} changed another setting")
        ui.panel_switch(title, turn_on)
        ui.shot(phase)
        evidence[phase] = {"on": turn_on, "others_unchanged": True}
        _ui_report(output, evidence)
        _ack(output, phase)

    with host.own_tunnel_fixture(guest, output, "UI-05"), _observe_ui(guest, output, ui, prepared=True):
        _phase(guest, output, "ready", seconds=60)
        ui.answer_network_prompt()
        _ack(output, "ready")
        flip("proxy-off", "分流代理", 45)
        flip("proxy-on", "分流代理", 40)
        flip("egress-off", "出口保护", 40)
        flip("egress-on", "出口保护", 40)
        # These two are on the panel only while connected.
        with root_observer(guest, output, "UI-05"):
            flip("direct-off", "分流直连", 130)
            flip("direct-on", "分流直连", 40)
            flip("drop-off", "断线保护", 40)
            flip("drop-on", "断线保护", 40)
            return {**_guest_result(output, 90), "switches": evidence}


def _direct_list(ui, read, site):
    ui.settings("分流")
    ui.click("分流直连", region=_segments(ui), contains=True)
    button = ui.label_in(SETTINGS, "添加")
    x, _, width, _ = ui.window(SETTINGS)
    # The middle of the box, far from its text on the right. On 2026-12-23
    # only the text itself could be clicked.
    ui.point(x + width * 0.4, button["y"])
    time.sleep(0.3)
    ui.keys(site)
    ui.click("添加", region=ui.settings_bounds)
    _expect_value("Adding a site was not saved", read, [site])
    ui.shot("direct-added")
    ui.row_button(site.partition(":")[2], "remove")
    _expect_value("Removing the site was not saved", read, [])
    ui.shot("direct-removed")


def _segments(ui):
    """The strip with 分流直连, 分流代理 and 局域网 above the page."""
    row = ui.label_in(SETTINGS, "局域网")
    x, _, width, _ = ui.window(SETTINGS)
    return x, row["y"] - 0.015, width, 0.03


def _lan_switch(ui, read):
    ui.click("局域网", region=_segments(ui))
    row = ui.label_in(SETTINGS, "本地局域网直连", bottom=True)
    width, height = ui.size()
    x, _, span, _ = ui.window(SETTINGS)
    at = (x + span / 2) * width + LAN_SWITCH_X, row["y"] * height + LAN_SWITCH_Y
    before = read()
    for turn_on in (not before, before):
        ui.switch("本地局域网直连", lambda: at, not turn_on, click=True)
        _expect_value("The switch did not change 本地局域网直连", read, turn_on)
        ui.shot(f"lan-{'on' if turn_on else 'off'}")


def _edit_proxy(ui, link, site):
    """Fill the open editor and save, although nothing answers at the address."""
    # The page behind says 代理地址 as well until the sheet covers it.
    ui.sheet_label("经这个代理访问")
    ui.type_below("代理地址", 58, link)
    ui.type_below("经这个代理访问", 140, site)
    ui.shot("proxy-editor")
    ui.click_sheet("完成")
    ui.click_sheet("仍然保存", seconds=30)


def _proxy_list(ui, read, site):
    ui.click("分流代理", region=_segments(ui), contains=True)
    ui.click_in(SETTINGS, "添加第一个代理")
    _edit_proxy(ui, "socks5://127.0.0.1:1080", site)
    # The configuration leaves a proxy's address out on purpose, the page has it.
    _expect_value("The new proxy was not saved", read, [("{host}:1080", [site])])
    ui.text("127.0.0.1:1080", read=lambda: ui.rows_in(SETTINGS))
    ui.shot("proxy-added")

    def menu():
        # A proxy that is on makes macOS ask about the local network.
        ui.guest.approve_local_network_prompt()
        ui.row_end("条规则", PROXY_MENU_X)
        time.sleep(0.5)
        return ui.rows("删除")

    row = _host().await_condition(20, "The proxy's menu did not open", menu)[0]
    ui.point(row["x"], row["y"])
    _expect_value("Deleting the proxy was not saved", read, [])
    ui.shot("proxy-removed")


def _exit_rules(ui, read, site):
    ui.settings("出口保护", reopen=False)
    ui.click_in(SETTINGS, "添加保护")
    ui.sheet_label("添加出口保护")
    ui.type_below("要保护的网站或网段", 170, site)
    ui.click_sheet("选国家或地区")
    ui.click_sheet("搜索国家或地区")
    ui.keys("US")
    ui.click_sheet("美国")
    ui.shot("exit-editor")
    ui.click_sheet("开始保护")
    added = [{"rules": [site], "countries": ["US"]}]
    on = lambda: _status(ui.guest)["egress"]["on"]
    _expect_value("The new protection was not saved", read, added)
    _expect_value("The new protection was not on", on, True)
    ui.shot("exit-added")

    def remove():
        ui.row_end("美国", EXIT_TRASH_X)
        _expect_value("Deleting the protection was not saved", read, [])

    remove()
    # Offered for twelve seconds.
    ui.click("撤销", region=ui.settings_bounds)
    _expect_value("撤销 did not bring the protection back", read, added)
    _expect_value("撤销 did not turn the protection on again", on, True)
    ui.shot("exit-undone")
    remove()
    ui.shot("exit-removed")


def case_ui_06(guest, output):
    """Add and remove one entry in each list of Settings."""
    from lifecycle_cases import _saved_guest_config

    host = _host()
    ui = SettingsUI(guest, output)
    evidence = {}
    with _saved_guest_config(guest):
        ui.prepare()
        _type_as_is(guest)
        _cli(guest, "drop-protection", "on")

        def proxies():
            return [(re.sub(r"^\w+://", "", proxy.get("link", "")), proxy.get("rules", []))
                    for proxy in _saved(guest, "proxy", [])]

        def exit_rules():
            return [{key: rule[key] for key in ("rules", "countries")} for rule in _saved(guest, "egress.rule", [])]

        def idle():
            status = _status(guest)
            return not status["egress"]["on"] and not status["egress"]["active"] and not status["split"]["proxy_running"]

        direct = lambda: _saved(guest, "split.direct.rules", [])
        _require(direct() == [] and proxies() == [] and exit_rules() == [] and idle(), "The guest had lists before the case")
        try:
            _direct_list(ui, direct, "full:vm-ui-direct.example")
            evidence["direct"] = "added and removed"
            _lan_switch(ui, lambda: _saved(guest, "general.auto_lan"))
            evidence["lan"] = "off and on"
            _proxy_list(ui, proxies, "full:vm-ui-proxy.example")
            evidence["proxy"] = "added and removed"
            _exit_rules(ui, exit_rules, "full:vm-ui-exit.example")
            evidence["exit_protection"] = "added, removed, undone, removed"
            host.await_condition(15, "The background service still ran a deleted rule", idle)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
            _ui_report(output, evidence)
            raise
        _require(direct() == [] and proxies() == [] and exit_rules() == [], "A deleted entry was still configured")
        _ui_report(output, evidence)
        return {**evidence, "rules_left": 0, "service_idle": True}


