"""Read the real menu bar and Settings in the signed, disposable guest."""

from contextlib import contextmanager, suppress
import json
import re
import subprocess
import time

from lifecycle_cases import (
    HELPER, _app_pid, _await_file, _guest_result, _host, _job_pid, _open_panel,
    _observe_detached_case, _panel_state, _require, _seed_hold_account,
)
from protection_cases import _panel_caption
from service_cases import _status


def _normalize(text):
    return re.sub(r"\s+", "", text).replace("...", "…")


class GuestUI:
    def __init__(self, guest):
        self.guest = guest

    def prepare(self):
        self.guest.graphical_call(*self.guest.runner, "reopen-ui", timeout=55)
        _host().prepare_idle_checkup(self.guest)

    @contextmanager
    def screen(self):
        connection, secret = self.guest.console()
        with connection:
            connection.settimeout(4)
            yield _host().Console(connection, secret)

    def rows(self, label=None):
        with self.screen() as screen:
            return screen.text(str(_host().OCR), label)

    def expect(self, description, predicate, *, seconds=9, read=None):
        read = read or self.rows
        return _host().await_condition(seconds, description, lambda: predicate(read()))

    def text(self, label, *, seconds=9, read=None):
        return self.expect(f"The guest did not show {label}",
                           lambda rows: _normalize(label) in "".join(_normalize(r["text"]) for r in rows),
                           seconds=seconds, read=read)

    def click(self, label, *, contains=False, bottom=False):
        key = _normalize(label)

        def matches(rows):
            candidates = [row for row in rows if
                          (key in _normalize(row["text"]) if contains else key == _normalize(row["text"]))]
            if candidates:
                return (max if bottom else min)(candidates, key=lambda row: row["y"])
            return None

        row = self.expect(f"The guest did not show the control {label}", matches,
                          read=lambda: self.rows(None if contains else label))
        with self.screen() as screen:
            screen.click(round(row["x"] * screen.width), round(row["y"] * screen.height))

    def keys(self, macro):
        with self.screen() as screen:
            screen.macro(macro)

    def settings(self, page, *, reopen=True):
        if reopen:
            _open_panel(self.guest)
            self.click("设置")
        self.click(page)

    def panel(self):
        return _open_panel(self.guest)

    def scroll_to(self, label):
        key = _normalize(label)
        for _ in range(6):
            if any(key in _normalize(row["text"]) for row in self.rows()):
                return
            with self.screen() as screen:
                screen.scroll_down(round(screen.width * 0.58), round(screen.height * 0.57), 5)
        raise RuntimeError(f"Settings did not reveal {label}")


def _cli(guest, *args):
    return guest.call(guest.cli, *args, capture_output=True, timeout=12).stdout


def _read(guest, *args):
    return json.loads(_cli(guest, "--json", *args))["result"]


def _phase(guest, output, name, *, seconds=45):
    host = _host()
    host.wait_for_guest_case(guest, output.name, output / "exit-code", ready=output / name, timeout=seconds)
    if not (output / name).is_file():
        _guest_result(output, 1)
        raise RuntimeError(f"The guest finished before the {name} observation")
    return json.loads((output / name).read_text())


def _ack(output, phase):
    (output / f"{phase}-observed").touch()


def _ui_report(output, evidence):
    _host().batch.write_report(output / "quality-observation.json", evidence)


@contextmanager
def _observe_ui(guest, output, ui):
    ui.prepare()
    with _observe_detached_case(guest, output, output.name):
        try:
            yield
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
            with suppress(RuntimeError, OSError, ValueError, subprocess.SubprocessError):
                with ui.screen() as screen:
                    (output / "quality-ui.png").write_bytes(screen.screenshot())
            raise


def _neighboring_caption(rows, title, captions):
    for row in rows:
        if _normalize(row["text"]) != _normalize(title):
            continue
        nearby = [r for r in rows if abs(r["x"] - row["x"]) < 0.13 and 0 < r["y"] - row["y"] < 0.045]
        text = "".join(_normalize(r["text"]) for r in nearby)
        if any(caption in text for caption in captions):
            return True
    return False


def _synchronized_change(guest, ui, *, action, panel_title, panel_caption, settings_caption, state):
    """The panel stays open over the existing Settings window during the CLI change."""
    read_panel = ui.panel()
    started = time.monotonic()
    _cli(guest, *action)

    def all_surfaces(rows):
        panel = _panel_state(rows, panel_title, panel_caption)
        joined = "".join(_normalize(row["text"]) for row in rows)
        if panel and _normalize(settings_caption) in joined and state(_status(guest)):
            return round(time.monotonic() - started, 3)
        return None

    elapsed = ui.expect(f"{panel_title} did not converge in the panel, Settings and CLI",
                        all_surfaces, seconds=5, read=read_panel)
    _require(elapsed <= 5, "The three views converged after the five-second limit")
    ui.keys("<esc>")
    return elapsed


def case_cli_11(guest, output):
    ui = GuestUI(guest)
    with _observe_ui(guest, output, ui):
        fixture = _phase(guest, output, "fixture")
        changes = {}
        ui.settings("分流")
        ui.click("分流代理")
        changes["proxy"] = _synchronized_change(
            guest, ui, action=("split", "proxy", "off"), panel_title="分流代理", panel_caption="关",
            settings_caption="分流代理已在菜单栏面板上关闭",
            state=lambda status: status["split"]["proxy"] is False and not status["split"]["proxy_running"])
        ui.settings("出口保护", reopen=False)
        changes["egress"] = _synchronized_change(
            guest, ui, action=("egress", "set", "off"), panel_title="出口保护", panel_caption="已暂停",
            settings_caption="已全部暂停",
            state=lambda status: status["egress"]["on"] is False and not status["egress"]["active"])
        ui.settings("连接", reopen=False)
        ui.scroll_to("断线了怎么办")
        changes["drop"] = _synchronized_change(
            guest, ui, action=("drop-protection", "off"), panel_title="断线保护",
            panel_caption="关·掉线走本地网络", settings_caption="Cisco 断开后直接用本地网络上网",
            state=lambda status: status["drop_protection"] == {"on": False, "holding": False})
        ui.settings("分流", reopen=False)
        ui.click("分流代理")
        _require(_read(guest, "config", "get", "local.split_proxy")["value"] is False, "Proxy was not paused")
        ui.panel()
        started = time.monotonic()
        _cli(guest, "config", "import", fixture["share"])
        ui.click("分流代理")
        ui.expect("The panel and settings did not show the imported proxy",
                  lambda rows: any(_normalize(row["text"]).startswith("VMsharefixture：") for row in rows) and
                  any(_normalize(row["text"]) == "VMsharefixture" for row in rows), seconds=5)
        _require(len(_read(guest, "config", "get", "local.proxy_order")["value"]["ids"]) == 2,
                 "The CLI did not report both configured proxies after import")
        changes["import"] = round(time.monotonic() - started, 3)
        ui.keys("<esc>")
        changes["rollback"] = _synchronized_change(
            guest, ui, action=("config", "import", fixture["rollback"], "--snapshot"),
            panel_title="分流代理", panel_caption="关", settings_caption="分流代理已在菜单栏面板上关闭",
            state=lambda status: not status["split"]["proxy"] and status["drop_protection"]["on"] and
            status["egress"]["on"] and len(_read(guest, "config", "get", "local.proxy_order")["value"]["ids"]) == 1)
        _require(changes["import"] <= 5, "The imported configuration took longer than five seconds to display")
        _ui_report(output, changes)
        _ack(output, "fixture")
        return {**_guest_result(output, 20), "seconds_to_converge": changes}


def case_drop_13(guest, output):
    _seed_hold_account(guest)
    host = _host()
    ui = GuestUI(guest)

    def verify(phase):
        holding = _status(guest)["drop_protection"]["holding"]
        rules = guest.root("/sbin/pfctl", "-a", host.PROTECTION_ANCHOR, "-sr").stdout
        pf_enabled = guest.root("/sbin/pfctl", "-s", "info").stdout.startswith("Status: Enabled")
        blocks = sum(row.startswith("block") for row in rules.splitlines())
        _require(holding and pf_enabled and blocks > 0, f"Protection is not holding in the CLI and kernel {phase}")
        return {"cli_holding": holding, "blocking_rules": blocks, "pf_enabled": pf_enabled}

    def caption(holding):
        caption = ui.expect("The panel did not report the verified packet filter hold",
                            lambda rows: _panel_caption(rows, holding), read=ui.panel())
        return caption

    with _observe_ui(guest, output, ui):
        _phase(guest, output, "held")
        evidence = {"before_crash": verify("before the crash")}
        evidence["before_crash"]["panel"] = caption(True)
        _ui_report(output, evidence)
        previous = _app_pid(guest)
        _require(previous is not None, "The protected App process was absent")
        guest.call("/bin/kill", "-KILL", str(previous), timeout=6)
        (output / "crashed").touch()
        host.await_condition(65, "The App did not restart after the crash",
                             lambda: (current := _app_pid(guest)) and current != previous)
        _phase(guest, output, "resumed")
        evidence["after_crash"] = verify("after the crash")
        _ui_report(output, evidence)
        evidence["after_crash"]["panel"] = caption(True)
        _ui_report(output, evidence)
        _ack(output, "resumed")
        return {**_guest_result(output, 25), **evidence}


def case_prx_16(guest, output):
    ui = GuestUI(guest)
    evidence = {}
    with _observe_ui(guest, output, ui):
        for phase in ("healthy", "mixed"):
            status = _phase(guest, output, phase)
            read_panel = ui.panel()
            if phase == "healthy":
                ui.text("正常", read=read_panel)
            else:
                ui.text("1 个正常", read=read_panel)
                ui.text("1 个连不上", read=read_panel)
            ui.click("分流代理")
            expected = {"VM SOCKS5": "正常", "VM second SOCKS5": "正常" if phase == "healthy" else "连不上"}
            for name, caption in expected.items():
                ui.expect(f"The panel menu did not show the health of {name}", lambda rows: any(
                    _normalize(row["text"]).startswith(_normalize(name) + "：") and
                    caption in _normalize(row["text"]) for row in rows))
            ui.keys("<esc>")
            ui.settings("分流")
            ui.click("分流代理")
            for name, caption in expected.items():
                ui.expect(f"Settings did not show the health of {name}",
                          lambda rows: _neighboring_caption(rows, name, [caption]))
            evidence[phase] = {"count": status["proxy_count"], "health": status["split"],
                               "panel_and_settings_verified": True}
            _ui_report(output, evidence)
            _ack(output, phase)
        return {**_guest_result(output, 20), "ui": evidence}


def case_egr_16(guest, output):
    host = _host()
    ui = GuestUI(guest)
    evidence = {}
    with _observe_ui(guest, output, ui):
        for phase, panel, settings in (
            ("normal", "正常", "一切正常"),
            ("blocked", "拦截", "已拦下"),
        ):
            actual = _phase(guest, output, phase)
            read_panel = ui.panel()
            if phase == "normal":
                observed_rows = ui.expect("The panel did not report normal exit protection",
                                          lambda rows: rows if (
                                              _panel_state(rows, "出口保护", panel) or
                                              _neighboring_caption(rows, "出口保护", [panel])) else None,
                                          read=read_panel)
            else:
                ui.text(panel, read=read_panel)
                observed_rows = read_panel()
            evidence[phase] = {
                "cli": actual,
                "panel_caption": _panel_state(observed_rows, "出口保护", panel),
                "panel_named_proxy": any("VMSOCKS5" in _normalize(row["text"]) for row in observed_rows),
            }
            _ui_report(output, evidence)
            ui.text("VM SOCKS5" if phase == "normal" else "加拿大", read=read_panel)
            ui.settings("出口保护")
            ui.text(settings)
            evidence[phase]["settings_confirmed"] = True
            _ack(output, phase)
        _phase(guest, output, "restart")
        previous = _job_pid(guest, HELPER)
        plist = "/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist"
        _require(previous is not None, "The helper was not running before restart")
        guest.root("/bin/launchctl", "bootout", HELPER)
        try:
            ui.expect("The panel did not mark exit protection inactive with the service stopped",
                      lambda rows: _panel_state(rows, "出口保护", "未生效"), read=ui.panel())
            actual = _read(guest, "egress", "status")
            _require(actual["on"] and not actual["active"], "The CLI did not distinguish intent from enforcement")
            ui.settings("出口保护")
            ui.text("个保护已开启")
            evidence["service_stopped"] = {"on": actual["on"], "active": actual["active"]}
        finally:
            guest.root("/bin/launchctl", "bootstrap", "system", plist)
        host.await_condition(12, "launchd did not replace the service process",
                             lambda: (pid := _job_pid(guest, HELPER)) and pid != previous)
        _ack(output, "restart")
        paused = _phase(guest, output, "paused")
        _require(not paused["on"] and not paused["active"], "The CLI did not report paused protection")
        ui.text("已暂停", read=ui.panel())
        ui.settings("出口保护")
        ui.text("已全部暂停")
        evidence["paused"] = paused
        _ui_report(output, evidence)
        _ack(output, "paused")
        return {**_guest_result(output, 20), "ui": evidence}


def case_egr_17(guest, output):
    ui = GuestUI(guest)
    with _observe_ui(guest, output, ui):
        denied = _phase(guest, output, "country")
        read_panel = ui.panel()
        def blocked_caption(rows):
            text = "".join(_normalize(row["text"]) for row in rows)
            return text if any(label in text for label in ("重新检查出口", "暂停这个保护", "允许加拿大")) else None

        captions = ui.expect("The panel did not show an exit-protection alert", blocked_caption, read=read_panel)
        _ui_report(output, {"before": denied,
                            "panel_recheck": "重新检查出口" in captions,
                            "panel_pause": "暂停这个保护" in captions,
                            "panel_allow_country": "允许加拿大" in captions,
                            "panel_add_exception": "加入例外" in captions})
        ui.text("加拿大", read=read_panel)
        ui.click("允许加拿大")
        ui.text("以后也允许从加拿大出去")
        ui.click("允许加拿大", bottom=True)
        _ack(output, "country")
        _phase(guest, output, "exception")
        ui.text("vm-egress-other.example", read=ui.panel())
        ui.click("加入例外…")
        ui.text("跳过 vm-egress-other.example 的出口检查")
        ui.click("加入例外", bottom=True)
        _ack(output, "exception")
        _phase(guest, output, "persisted")
        ui.keys("<esc>")
        ui.settings("出口保护")
        ui.keys("<cmd-down>w<cmd-up>")
        ui.settings("出口保护")
        ui.text("美国")
        ui.text("加拿大")
        ui.click("Exception fixture")
        ui.scroll_to("vm-egress-other.example")
        ui.text("vm-egress-other.example")
        _ui_report(output, {"before": denied, "persisted_after_reopen": True})
        _ack(output, "persisted")
        return {**_guest_result(output, 20), "persisted_after_reopen": True}


def _read_speed(rows):
    values = {}
    for label in ("代理", "直连"):
        for row in rows:
            text = _normalize(row["text"]).strip("●•·")
            if text != label and not text.startswith(label + "↓"):
                continue
            nearby = [r for r in rows if 0 <= r["y"] - row["y"] < 0.044 and abs(r["x"] - row["x"]) < 0.05]
            for line in sorted(nearby, key=lambda item: item["y"]):
                download = line["text"].partition("↑")[0]
                rate = re.search(r"([\d.,]+)\s*(MB|KB|B)\s*/\s*s", download)
                if rate:
                    values[label] = float(rate[1].replace(",", ".")) * {"B": 1, "KB": 1_000, "MB": 1_000_000}[rate[2]]
                    break
    return values if len(values) == 2 else None


def case_trf_02(guest, output):
    ui = GuestUI(guest)
    with _observe_ui(guest, output, ui):
        _phase(guest, output, "idle-before")
        panel = ui.panel()
        idle = ui.expect("The panel did not report an idle proxy", lambda rows: (
            rates if (rates := _read_speed(rows)) and rates["代理"] == 0 else None), read=panel)
        _ack(output, "idle-before")
        samples = []
        for _ in range(3):
            sample = ui.expect("The panel did not report a proxied download", lambda rows: (
                rates if (rates := _read_speed(rows)) and rates["代理"] > 0 else None), seconds=12, read=panel)
            samples.append(sample)
            time.sleep(3)
        actual = _phase(guest, output, "idle-after")
        after = ui.expect("The proxy speed did not return to zero", lambda rows: (
            rates if (rates := _read_speed(rows)) and rates["代理"] == 0 else None), seconds=10, read=panel)
        expected = actual["bytes_per_second"]
        evidence = {"idle": idle, "active": samples, "idle_after": after, **actual}
        _ui_report(output, evidence)
        _require(all(expected / 3 <= row["代理"] <= expected * 3 and row["直连"] < expected / 10
                     for row in samples), "The panel attributed the measured download to the wrong rate or path")
        _ack(output, "idle-after")
        return {**_guest_result(output, 10), "speed": evidence}


def case_od_03(guest, output):
    ui = GuestUI(guest)
    ui.prepare()
    ui.settings("连接")
    ui.scroll_to("添加第一条规则")

    def begin():
        ui.click("添加第一条规则")
        ui.scroll_to("保存")

    def entry(label, value):
        ui.click(label, contains=True)
        ui.keys(value)

    evidence = {}
    for label, value in (("Wi-Fi 名称", "Fixture-WiFi"), ("DNS 搜索域", "corp.test"), ("URL 返回 200", None)):
        begin()
        if value is None:
            ui.click("不使用")
            ui.click("URL 返回 200", contains=True)
            entry("https://intranet.example.com/", "http://fixture.example/")
        else:
            entry(label, value)
        ui.text("条件可被伪造")
        ui.text("受系统信任的内网 HTTPS 探针")
        evidence[label] = "warning and HTTPS alternative visible"
        ui.click("取消")
    begin()
    ui.click("不使用")
    ui.click("URL 返回 200", contains=True)
    entry("https://intranet.example.com/", "https://fixture.example/")
    ui.text("仅经物理网卡")
    _require(not any("条件可被伪造" in _normalize(r["text"]) for r in ui.rows()),
             "The editor still marked the certificate-validated HTTPS option as spoofable")
    ui.click("取消")
    return {"weak_conditions": evidence, "https_selectable": True}
