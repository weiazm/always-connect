"""Read the real menu bar and Settings in the signed, disposable guest."""

from contextlib import contextmanager, suppress
import json
import re
import subprocess
import time
import tomllib
from uuid import uuid4

from console import png
from lifecycle_cases import (
    HELPER, _app_pid, _await_file, _guest_result, _host, _job_pid,
    _observe_detached_case, _open_panel, _panel_state, _require, _seed_hold_account,
)
from protection_cases import _panel_caption
from service_cases import _status


def _normalize(text):
    return re.sub(r"\s+", "", text).replace("...", "…").translate(str.maketrans("•・", "··"))


def _has_local_network_prompt(rows):
    text = _normalize("".join(row["text"] for row in rows)).casefold()
    return "alwaysconnect" in text and ("devicesonlocalnetworks" in text or "本地网络" in text)


class GuestUI:
    def __init__(self, guest):
        self.guest = guest
        self.settings_bounds = None

    def prepare(self):
        self.guest.graphical_call(*self.guest.runner, "reopen-ui", timeout=55)
        _host().prepare_idle_checkup(self.guest)

    @contextmanager
    def screen(self):
        connection, secret = self.guest.console()
        with connection:
            connection.settimeout(4)
            yield _host().Console(connection, secret)

    def rows(self, label=None, *, region=None):
        with self.screen() as screen:
            return screen.text(str(_host().OCR), label, region=region)

    def point(self, x, y):
        with self.screen() as screen:
            screen.click(round(x * screen.width), round(y * screen.height))

    def bounds(self, kind):
        raw = self.guest.graphical_call(f"{self.guest.inputs}/system-check", kind, timeout=7).stdout
        return tuple(map(float, raw.split()))

    def window(self, kind):
        """The part of an App window that is on the screen, or None without one."""
        try:
            x, y, width, height = self.bounds(kind)
        except (ValueError, subprocess.SubprocessError):
            return None
        left, top = max(0, x), max(0, y)
        return left, top, min(1, x + width) - left, min(1, y + height) - top

    def rows_in(self, kind):
        """Read one window only, so nothing behind or beside it can answer."""
        area = self.window(kind)
        return self.rows(region=area) if area else []

    def panel_rows(self):
        rows = self.rows_in("menu-panel")
        if not rows and self.guest.approve_local_network_prompt():
            _open_panel(self.guest)
            rows = self.rows_in("menu-panel")
        return rows

    def labels(self, label, region):
        rows = self.rows(label, region=region)
        if rows or region is None:
            return rows
        x, y, width, height = region
        return [row for row in self.rows(label)
                if x <= row["x"] <= x + width and y <= row["y"] <= y + height]

    def expect(self, description, predicate, *, seconds=9, read=None):
        read = read or self.rows

        def check():
            rows = read()
            result = predicate(rows)
            if not result and _has_local_network_prompt(rows) and self.guest.approve_local_network_prompt():
                result = predicate(read())
            return result

        return _host().await_condition(seconds, description, check)

    def text(self, label, *, seconds=9, read=None):
        return self.expect(f"The guest did not show {label}",
                           lambda rows: _normalize(label) in "".join(_normalize(r["text"]) for r in rows),
                           seconds=seconds, read=read)

    def click(self, label, *, contains=False, bottom=False, region=None, seconds=9):
        key = _normalize(label)

        def matches(rows):
            candidates = [row for row in rows if
                          (key in _normalize(row["text"]) if contains else key == _normalize(row["text"]))]
            if candidates:
                return (max if bottom else min)(candidates, key=lambda row: row["y"])
            return None

        row = self.expect(f"The guest did not show the control {label}", matches, seconds=seconds,
                          read=lambda: self.rows(region=region) if contains else self.labels(label, region))
        self.point(row["x"], row["y"])

    def click_steady(self, label, *, region):
        """Click a panel row once two reads in a row find it in the same place."""
        last = None

        def settled(rows):
            nonlocal last
            row = min((row for row in rows if _normalize(row["text"]) == _normalize(label)),
                      key=lambda row: row["y"], default=None)
            steady = row and last and abs(row["y"] - last["y"]) < 0.003
            last = row
            return row if steady else None

        row = self.expect(f"The panel row {label} did not settle", settled, read=lambda: self.labels(label, region))
        self.point(row["x"], row["y"])

    def keys(self, macro):
        with self.screen() as screen:
            screen.macro(macro)

    def settings(self, page, *, reopen=True, via_panel_row=False):
        if reopen:
            self.panel()
            if via_panel_row:
                label = via_panel_row if isinstance(via_panel_row, str) else page
                self.click_steady(label, region=(0.58, 0.06, 0.37, 0.70))
            else:
                footer = self.expect("The menu panel toolbar was not visible",
                                     lambda rows: max(rows, key=lambda row: row["y"], default=None),
                                     read=lambda: self.rows("恢复网络"))
                x, y = footer["x"], footer["y"]
                region = (max(0, x - 0.23), y - 0.022, 0.155, 0.044)
                label = self.labels("设置", region) or self.labels("没置", region)
                self.point(label[0]["x"] if label else x - 0.15, y)

        def panel_row():
            # The speed card grows once it has measured, which moves the rows
            # between reading and clicking them. Look again if nothing opened.
            for _ in range(2):
                with suppress(RuntimeError):
                    return _host().await_condition(4, "The panel row did not open Settings", settings_window)
                with suppress(RuntimeError):
                    self.click_steady(label, region=(0.58, 0.06, 0.37, 0.70))
            return settings_window()

        def settings_window():
            try:
                x, y, width, height = self.bounds("settings-window")
                return max(0, x), max(0, y), min(width, 1 - max(0, x)), min(height, 1 - max(0, y))
            except (ValueError, subprocess.SubprocessError):
                return None

        opened = panel_row() if reopen and via_panel_row else None
        self.settings_bounds = opened or _host().await_condition(
            12, "The App did not show its Settings window", settings_window)
        x, y, width, height = self.settings_bounds
        if not via_panel_row:
            entries = ("通用", "账号", "连接", "分流", "出口保护", "流量", "诊断")
            bar = (x, y, width, min(height, 0.09))
            labels = self.labels(page, bar)
            if labels:
                self.point(labels[0]["x"], labels[0]["y"])
            else:
                with self.screen() as screen:
                    _require((screen.width, screen.height) == (2048, 1536), "Unexpected guest console dimensions")
                    # SettingsTabBar centers seven 62-point buttons with 2-point
                    # spacing in a 52-point bar. This Retina fixture is 2x.
                    offset = (entries.index(page) - 3) * 128
                    screen.click(round((x + width / 2) * screen.width + offset), round(y * screen.height + 52))
        heading = {"连接": "打开 App 时自动连接", "分流": "同一网站命中多处时", "出口保护": "添加保护"}.get(page)
        if heading:
            self.text(heading, read=lambda: self.rows(region=self.settings_bounds))
        return self.settings_bounds

    def close_settings(self):
        """By the red button: Command-W would arrive as Option-W."""
        x, y, _, _ = self.bounds("settings-window")
        with self.screen() as screen:
            _require((screen.width, screen.height) == (2048, 1536), "Unexpected guest console dimensions")
            screen.click(round(x * screen.width) + 51, round(y * screen.height) + 51)
        _host().await_condition(6, "Settings did not close", lambda: self.window("settings-window") is None)

    def panel(self):
        """Open the panel. macOS can ask about the local network right then,
        above all after the App restarted, and the question closes the panel."""
        try:
            read = _open_panel(self.guest)
        except RuntimeError:
            if not self.guest.approve_local_network_prompt():
                raise
            read = _open_panel(self.guest)

        def rows():
            seen = read()
            if "devicesonlocalnetworks" in _normalize("".join(row["text"] for row in seen)).casefold() \
                    and self.guest.approve_local_network_prompt():
                _open_panel(self.guest)
                seen = read()
            return seen

        return rows

    def answer_network_prompt(self, seconds=8):
        """Answer the local network prompt before a case clicks anything.

        On macOS 27 the App first asks when the open panel measures the
        network with a proxy on, so the image cannot be baked past it.
        """
        self.panel()
        with suppress(RuntimeError):
            _host().await_condition(seconds, "No local network prompt", self.guest.approve_local_network_prompt)

    def scroll_to(self, label):
        x, y, width, height = self.settings_bounds
        for ticks in (5,) * 10 + (-5,) * 12:
            matches = self.labels(label, self.settings_bounds)
            if matches:
                return matches[0]
            with self.screen() as screen:
                screen.scroll_down(round(screen.width * (x + width * 0.67)),
                                   round(screen.height * (y + height * 0.63)), ticks)
        raise RuntimeError(f"Settings did not reveal {label}")

    def click_scrolled(self, label):
        row = self.scroll_to(label)
        self.point(row["x"], row["y"])

    def select(self, label, current, desired):
        row = self.scroll_to(label)
        x, _, width, _ = self.settings_bounds
        right = x + width * 0.5
        self.click(current, region=(right, row["y"] - 0.018, width * 0.5, 0.036))
        top = max(0, row["y"] - 0.12)
        self.click(desired, region=(right, top, width * 0.5, min(0.24, 1 - top)))


def _repeated_sentence(rows, length=8):
    """Eight characters in a row that a panel shows twice, or None. A sentence
    can wrap and Vision varies its punctuation, so compare the characters only."""
    text = "".join(re.sub(r"[\W_]", "", row["text"]) for row in sorted(rows, key=lambda row: row["y"]))
    return next((part for start in range(len(text) - length)
                 if (part := text[start:start + length]) in text[start + length:]), None)


def _cli(guest, *args):
    return guest.call(guest.cli, *args, capture_output=True, timeout=12).stdout


def _read(guest, *args):
    return json.loads(_cli(guest, "--json", *args))["result"]


def _egress_share_names(guest):
    configuration = tomllib.loads(_read(guest, "config", "get")["toml"])
    return [rule["name"] for rule in configuration.get("egress", {}).get("rule", [])]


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
def _observe_ui(guest, output, ui, *, prepared=False):
    if not prepared:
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


def _health_text(text, expected):
    if expected == "正常":
        # A measured latency is the healthy label's optional suffix.
        return "正常" in text or bool(re.search(r"\b\d+(?:\.\d+)?\s*ms\b", text, re.I))
    if expected == "连不上":
        return any(reason in _normalize(text) for reason in ("连不上", "与代理通信出错"))
    return expected in _normalize(text)


def _proxy_menu_health(rows, name, expected):
    return any(_normalize(row["text"]).replace("：", ":").split(":", 1)[0] == _normalize(name) and
               _health_text(row["text"], expected) for row in rows
               if ":" in row["text"] or "：" in row["text"])


def _synchronized_change(guest, ui, *, action, panel_title, panel_caption, settings_caption, state, output):
    """The panel stays open over the existing Settings window during the CLI change."""
    read_panel = ui.panel()
    started = time.monotonic()
    _cli(guest, *action)
    samples = []

    def all_surfaces(rows):
        normalized = [{**row, "text": _normalize(row["text"])} for row in rows]
        panel = _panel_state(normalized, panel_title, _normalize(panel_caption))
        joined = "".join(_normalize(row["text"]) for row in rows)
        cli = _status(guest)
        matched = {"panel": bool(panel), "settings": _normalize(settings_caption) in joined, "cli": state(cli)}
        elapsed = round(time.monotonic() - started, 3)
        samples.append({**matched, "seconds": elapsed})
        if all(matched.values()):
            return elapsed
        return None

    try:
        elapsed = ui.expect(f"{panel_title} did not converge in the panel, Settings and CLI",
                            all_surfaces, seconds=max(0.01, 5 - (time.monotonic() - started)), read=read_panel)
    finally:
        found = output / "quality-observation.json"
        evidence = json.loads(found.read_text()) if found.is_file() else {}
        evidence[panel_title + " " + panel_caption] = samples
        _ui_report(output, evidence)
    _require(elapsed <= 5, "The three views converged after the five-second limit")
    ui.keys("<esc>")
    return elapsed


def case_cli_11(guest, output):
    ui = GuestUI(guest)
    ui.prepare()
    host = _host()
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, "CLI-11"), _observe_ui(guest, output, ui, prepared=True):
        _phase(guest, output, "fixture")
        ui.answer_network_prompt()
        changes = {}
        ui.settings("分流")
        ui.click("分流代理", region=ui.settings_bounds)
        changes["proxy"] = _synchronized_change(
            guest, ui, action=("split", "proxy", "off"), panel_title="分流代理", panel_caption="关",
            settings_caption="分流代理已在菜单栏面板上关闭",
            # Exit protection still uses the shared service session after
            # the proxy rules have been paused (DESIGN §71).
            state=lambda status: status["split"]["proxy"] is False and status["split"]["proxy_running"] and
            status["egress"]["on"] and status["egress"]["active"], output=output)
        ui.settings("出口保护", reopen=False)
        changes["egress"] = _synchronized_change(
            guest, ui, action=("egress", "set", "off"), panel_title="出口保护", panel_caption="已暂停",
            settings_caption="已全部暂停",
            state=lambda status: status["egress"]["on"] is False and not status["egress"]["active"] and
            not status["split"]["proxy_running"], output=output)
        _ack(output, "fixture")
        _phase(guest, output, "connected", seconds=100)
        ui.settings("连接", reopen=False)
        ui.scroll_to("Cisco 断开时暂停上网")
        changes["drop"] = _synchronized_change(
            guest, ui, action=("drop-protection", "off"), panel_title="断线保护",
            panel_caption="关·掉线走本地网络", settings_caption="Cisco 断开后直接用本地网络上网",
            state=lambda status: status["drop_protection"] == {"on": False, "holding": False}, output=output)
        _ack(output, "connected")
        fixture = _phase(guest, output, "sharing", seconds=50)
        ui.settings("出口保护", reopen=False)
        ui.text("还没开始用")
        changes["import"] = _synchronized_change(
            guest, ui, action=("config", "import", fixture["share"]), panel_title="出口保护",
            panel_caption="已暂停", settings_caption="已全部暂停",
            state=lambda status: not status["egress"]["on"] and not status["egress"]["active"] and
            _egress_share_names(guest) == [fixture["rule_name"]], output=output)
        changes["rollback"] = _synchronized_change(
            guest, ui, action=("config", "import", fixture["rollback"], "--snapshot"),
            panel_title="出口保护", panel_caption="未设置", settings_caption="还没开始用",
            state=lambda status: status["drop_protection"]["on"] and not status["egress"]["on"] and
            _egress_share_names(guest) == [], output=output)
        _ui_report(output, changes)
        _ack(output, "sharing")
        return {**_guest_result(output, 40), "seconds_to_converge": changes}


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
        ui.expect("The panel said the same thing twice",
                  lambda rows: rows and _repeated_sentence(rows) is None, seconds=6, read=ui.panel_rows)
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
        return {**_guest_result(output, 55), **evidence}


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
                ui.expect(f"The panel menu did not show the health of {name}",
                          lambda rows: _proxy_menu_health(rows, name, caption))
            ui.click("管理代理…")
            ui.settings("分流", reopen=False)
            ui.click("分流代理", region=ui.settings_bounds)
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
            # Vision reads the 一 after the status dot as a dash.
            ("normal", r"正常·VMSOCKS5", "切正常"),
            ("blocked", r"已拦下\d+次|地址已拦截", "已拦下"),
        ):
            actual = _phase(guest, output, phase)
            if phase == "normal":
                ui.answer_network_prompt()
            read_panel = ui.panel()
            def exit_caption(rows):
                for title in rows:
                    if title["x"] < 0.57 or "出口保护" not in _normalize(title["text"]):
                        continue
                    trailing = [row for row in rows if abs(row["y"] - title["y"]) <= 0.01 and
                                0 < row["x"] - title["x"] < 0.27]
                    caption = "".join(_normalize(row["text"]) for row in sorted(trailing, key=lambda row: row["x"]))
                    if re.search(panel, caption):
                        return caption
                return None

            shown = ui.expect(f"The panel did not show {phase} exit protection",
                              exit_caption, read=read_panel)
            evidence[phase] = {
                "cli": actual,
                "panel_caption": shown,
                "panel_named_proxy": "VMSOCKS5" in shown,
            }
            _ui_report(output, evidence)
            ui.settings("出口保护", via_panel_row=True)
            ui.text(settings)
            if phase == "blocked":
                ui.text("加拿大")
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
            ui.settings("出口保护", via_panel_row=True)
            page = lambda: ui.rows(region=ui.settings_bounds)
            ui.text("未生效", read=page)
            _require(not any("保护已开启" in _normalize(row["text"]) for row in page()),
                     "Settings called exit protection on while nothing enforced it")
            evidence["service_stopped"] = {"on": actual["on"], "active": actual["active"]}
            _ui_report(output, evidence)
        finally:
            guest.root("/bin/launchctl", "bootstrap", "system", plist)
            guest.root("/bin/launchctl", "kickstart", HELPER)
        host.await_condition(12, "launchd did not replace the service process",
                             lambda: (pid := _job_pid(guest, HELPER)) and pid != previous)
        _ack(output, "restart")
        paused = _phase(guest, output, "paused")
        _require(not paused["on"] and not paused["active"], "The CLI did not report paused protection")
        ui.expect("The panel did not show paused exit protection",
                  lambda rows: _panel_state(rows, "出口保护", "已暂停"), read=ui.panel())
        ui.settings("出口保护", via_panel_row=True)
        ui.text("已全部暂停")
        evidence["paused"] = paused
        _ui_report(output, evidence)
        _ack(output, "paused")
        return {**_guest_result(output, 20), "ui": evidence}


def case_egr_17(guest, output):
    ui = GuestUI(guest)
    with _observe_ui(guest, output, ui):
        denied = _phase(guest, output, "country")
        ui.answer_network_prompt()
        ui.settings("出口保护", via_panel_row=True)
        ui.click_scrolled("允许加拿大")
        ui.text("以后也允许从加拿大出去")
        ui.click("允许加拿大", bottom=True)
        _ui_report(output, {"before": denied, "settings_allowed_country": True})
        _ack(output, "country")
        _phase(guest, output, "exception")
        ui.scroll_to("vm-egress-other.example")
        ui.click_scrolled("加入例外…")
        # macOS 27 wraps this title, and Vision reads the page behind between
        # the two lines. The name and the button identify the dialog.
        ui.text("跳过 vm-egress-other.example")
        ui.text("继续拦着")
        ui.click("加入例外", bottom=True)
        _ack(output, "exception")
        _phase(guest, output, "persisted")
        ui.close_settings()
        ui.settings("出口保护", via_panel_row=True)
        ui.text("美国", read=lambda: ui.rows(region=ui.settings_bounds))
        ui.text("加拿大", read=lambda: ui.rows(region=ui.settings_bounds))
        ui.click("Exception fixture", region=ui.settings_bounds)
        ui.scroll_to("vm-egress-other.example")
        ui.text("vm-egress-other.example")
        _ui_report(output, {"before": denied, "persisted_after_reopen": True})
        _ack(output, "persisted")
        return {**_guest_result(output, 20), "persisted_after_reopen": True}


def _parse_rate(text):
    # Vision reads a lone zero as the letter O.
    rate = re.fullmatch(r"\s*([0-9O]+(?:[.,][0-9O]+)?)\s*(MB|KB|B)\s*/\s*s\s*", text, re.I)
    if rate:
        return float(re.sub("O", "0", rate[1], flags=re.I).replace(",", ".")) * {"B": 1, "KB": 1_000, "MB": 1_000_000}[rate[2].upper()]
    return None


# LanesDiagram on a 1024x768 point screen: the lanes are 35 points apart, a
# speed is on the line of its lane's name and ends 131 points right of it.
LANE, SPEED_END = 35 / 768, 133 / 1024
# A healthy lane says 空闲, one that is down only what is wrong with it.
NO_SPEED = {"空闲", "不通", "连不上", "到不了"}


def _download_start(frame, label):
    # Vision reads the "↓" as a digit now and then. The first dark glyph right
    # of the lane's name is that arrow; the value starts one space after it.
    pixels, width, height = frame
    top, bottom = (min(height, max(0, round((label["y"] + offset) * height))) for offset in (-0.0065, 0.0065))
    left, right = (min(width, max(0, round((label["x"] + offset) * width))) for offset in (0.03, SPEED_END))
    arrow = None
    for x in range(left, right):
        if any(sum(pixels[(y * width + x) * 3:(y * width + x) * 3 + 3]) < 300 for y in range(top, bottom)):
            if arrow is not None and x - arrow[1] > 2:
                break
            arrow = (arrow[0] if arrow else x, x)
    return None if arrow is None else (arrow[1] + 1) / width + 0.0025


def _speed_regions(rows, frame):
    """Where the card shows each lane's download; None for a lane without one."""
    # Vision may read the icon in front of a name as up to two characters.
    found = [(match[1], r) for r in rows if r["y"] > 0.2 and r["x"] > 0.5
             and (match := re.fullmatch(r"(?!分流).{0,2}(代理|直连)", _normalize(r["text"])))]
    lanes = next(({"代理": proxy, "直连": direct} for name, proxy in found if name == "代理"
                  for other, direct in found if other == "直连" and abs(direct["y"] - proxy["y"] - LANE) < 0.01
                  and abs(direct["x"] - proxy["x"]) < 0.02), None)
    regions = {}
    for label, r in (lanes or {}).items():
        if (start := _download_start(frame, r)) is not None:
            # Without the arrow, and without the upload under the value.
            regions[label] = (start, r["y"] - 0.012, r["x"] + SPEED_END - start, 0.023)
        elif any(_normalize(row["text"]) in NO_SPEED and -0.004 < row["y"] - r["y"] < 0.025 for row in rows):
            regions[label] = None
    return regions


def _read_speed(ui):
    # One window is read at twice the size; in the whole screen Vision now and
    # then leaves out a lane's name.
    area = ui.window("menu-panel")
    if area is None:
        return None
    with ui.screen() as screen:
        pixels = screen.frame_pixels()
        image = png(screen.width, screen.height, pixels)
        ocr = str(_host().OCR)
        labels = screen.text(ocr, region=area, image=image)
        values = {}
        for label, region in _speed_regions(labels, (pixels, screen.width, screen.height)).items():
            if region is None:
                values[label] = 0
                continue
            rates = [_parse_rate(row["text"]) for row in screen.text(ocr, region=region, image=image)]
            valid = [rate for rate in rates if rate is not None]
            if len(valid) == 1:
                values[label] = valid[0]
    return values if len(values) == 2 else None


def _scroll_to_speeds(ui):
    """The panel stops at the edge of a screen this small and scrolls (§125.9).
    The network card is at the end of the part that scrolls, and its lanes
    go out of sight again when it has more to say above them."""
    area = ui.window("menu-panel")
    if area is None:
        return
    x, y, width, height = area
    with ui.screen() as screen:
        screen.scroll_down(round(screen.width * (x + width / 2)), round(screen.height * (y + height * 0.6)), 30)
        screen.move(round(screen.width * 0.25), round(screen.height * 0.5))


def case_trf_02(guest, output):
    ui = GuestUI(guest)
    with _observe_ui(guest, output, ui):
        _phase(guest, output, "idle-before")
        ui.answer_network_prompt()
        ui.panel()

        def first_reading():
            rates = _read_speed(ui)
            if rates is None:
                _scroll_to_speeds(ui)
            return rates

        idle = ui.expect("The panel did not report an idle proxy", lambda rates: (
            rates if rates and rates["代理"] == 0 else None), seconds=25, read=first_reading)
        _ack(output, "idle-before")
        samples = []

        def downloading():
            return ui.expect("The panel did not report a proxied download", lambda rates: (
                rates if rates and rates["代理"] > 0 else None), seconds=12, read=lambda: _read_speed(ui))

        # The first reading can cover only part of an interval.
        downloading()
        time.sleep(3)
        for _ in range(3):
            sample = downloading()
            samples.append(sample)
            time.sleep(3)
        actual = _phase(guest, output, "idle-after")
        after = ui.expect("The proxy speed did not return to zero", lambda rates: (
            rates if rates and rates["代理"] == 0 else None), seconds=12, read=lambda: _read_speed(ui))
        expected = actual["bytes_per_second"]
        evidence = {"idle": idle, "active": samples, "idle_after": after, **actual}
        _ui_report(output, evidence)
        _require(all(expected / 3 <= row["代理"] <= expected * 3 and row["直连"] < expected / 10
                     for row in samples), "The panel attributed the measured download to the wrong rate or path")
        _ack(output, "idle-after")
        return {**_guest_result(output, 10), "speed": evidence}


def case_svc_08(guest, output):
    """The split page names what is really missing after a service install."""
    ui = GuestUI(guest)
    ui.prepare()
    component = "/Library/PrivilegedHelperTools/AlwaysConnect-openconnect"
    guest.root("/bin/test", "-x", f"{component}/bin/openconnect")
    _require(_status(guest)["helper"]["installed"], "The background service was not installed")
    ui.settings("分流")
    read_page = lambda: ui.rows(region=ui.settings_bounds)
    # No login certificate in this guest: that is the one thing to report.
    ui.text("钥匙串里没有找到公司发的证书", read=read_page)
    _require(not any(word in _normalize(row["text"]) for row in read_page() for word in ("还没装上", "还没安装")),
             "Settings reported the installed background service as missing")
    evidence = {"component_mode": guest.root("/usr/bin/stat", "-f", "%Lp", component).stdout.strip(),
                "reported": "certificate"}
    _ui_report(output, evidence)
    return evidence


def case_od_03(guest, output):
    ui = GuestUI(guest)
    ui.prepare()
    examples = (
        ("VM WiFi", {"ssids": ["fixture-wifi"]}, "fixture-wifi", "disconnect", True),
        ("VM DNS", {"domains": ["corp.test"]}, "corp.test", "disconnect", True),
        ("VM Plain", {"probe": {"kind": "url", "target": "http://fixture.example/"}}, "http://fixture.example/", "ignore", False),
        ("VM TLS", {"probe": {"kind": "url", "target": "https://fixture.example/"}}, "https://fixture.example/", "disconnect", False),
    )
    # Supply exact inputs through the public configuration API. The native
    # Settings rules display must classify each condition independently.
    rules = [{"id": str(uuid4()), "name": name, "network": "any", "action": action,
              "ssids": [], "domains": [], "servers": [], **fields}
             for name, fields, _, action, _ in examples]
    configuration = {"enabled": False, "rules": rules}
    _cli(guest, "config", "set", "local.on_demand", json.dumps(configuration))
    _require(_read(guest, "config", "get", "local.on_demand")["value"] == configuration,
             "The guest did not store the on-demand fixtures")
    ui.settings("连接", via_panel_row="断线保护")
    evidence = {"phase": "settings rule list", "displayed_conditions": {}}
    for name, _, value, _, weak in examples:
        title = ui.scroll_to(name)
        x, y = title["x"], title["y"]
        settings = ui.settings_bounds
        # The warning sits on the title line. The saved condition is below
        # it, so a neighboring rule's warning cannot satisfy this check.
        width = min(settings[0] + settings[2] - x + 0.08, 0.55)
        read_title = lambda: ui.rows(region=(x - 0.08, y - 0.011, width, 0.022))
        read_summary = lambda: ui.rows(region=(x - 0.08, y + 0.007, width, 0.022))
        ui.text(value, read=read_summary)
        ui.expect(f"Settings warning differed for {name}",
                  lambda rows: any(_normalize(name) in _normalize(r["text"]) for r in rows) and
                  any("可被伪造" in _normalize(r["text"]) for r in rows) == weak, read=read_title)
        evidence["displayed_conditions"][name] = {"condition_visible": True, "spoofable": weak}
        _ui_report(output, evidence)

    evidence["phase"] = "HTTPS probe editor"
    _ui_report(output, evidence)
    ui.click_scrolled("添加规则")
    ui.select("探针", "不使用", "URL 返回 200")
    ui.scroll_to("https://intranet.example.com")
    ui.scroll_to("仅经物理网卡")
    ui.click_scrolled("取消")
    evidence["https_selectable"] = True

    # Edit the saved HTTP example using the pencil on its row.
    evidence["phase"] = "HTTP rule editor"
    _ui_report(output, evidence)
    title = ui.scroll_to("VM Plain")
    left, _, width, _ = ui.settings_bounds
    with ui.screen() as screen:
        _require((screen.width, screen.height) == (2048, 1536), "The rule editor needs the Retina test console")
        row_y = round((title["y"] + 0.007) * screen.height)
        target = _rule_editor_point(screen.frame_pixels(), screen.width, screen.height, row_y,
                                    round((left + width * 0.5) * screen.width),
                                    round((left + width) * screen.width))
        screen.click(*target)
    ui.scroll_to("规则名称")
    ui.scroll_to("http://fixture.example")
    ui.select("命中后", "忽略", "断开")
    ui.scroll_to("条件可被伪造")
    ui.click_scrolled("保存")
    ui.scroll_to("断开规则不能使用")
    _require(_read(guest, "config", "get", "local.on_demand")["value"] == configuration,
             "The plaintext probe changed the saved disconnect policy")
    evidence.update(phase="verified", http_disconnect_rejected=True)
    _ui_report(output, evidence)
    return evidence


def _rule_editor_point(pixels, width, height, row_y, left, right):
    # The red remove circle anchors the row's controls. The native pencil
    # sits 49 pixels to its left at the disposable Retina console's 2x scale.
    marked = []
    for y in range(max(0, row_y - 8), min(height, row_y + 9)):
        for x in range(max(0, left), min(width, right)):
            start = (y * width + x) * 3
            red, green, blue = pixels[start:start + 3]
            if red > 195 and green < 108 and blue < 125:
                marked.append((x, y))
    _require(len(marked) >= 45 and 12 <= max(x for x, _ in marked) - min(x for x, _ in marked) <= 32,
             "The rule row did not have one visible remove circle")
    center = round(sum(x for x, _ in marked) / len(marked))
    return center - 49, row_y
