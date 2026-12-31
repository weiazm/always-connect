"""UI-10: who is in front when the panel, Settings and `open -a` meet.

Every step runs while front-trace records, in the guest, which App process is
active, whether the panel is on screen and when the mouse went down. The trace
is kept (front-trace.json), so a failure says whether the click reached the row.
"""

import json
import threading
import time

from lifecycle_cases import HELPER, _host, _job_pid, _require
from ui_settings_cases import SETTINGS, SettingsUI

DESKTOP = (0.012, 0.92)        # left of the Dock, below the Settings window
SETTINGS_EDGE = (0.03, 0.65)   # an empty part of the Settings window


class Front:
    def __init__(self, guest, output, ui):
        self.guest, self.output, self.ui = guest, output, ui
        self.steps = []

    def record(self, name, action, *, seconds=6, lead=1.0):
        """Run `action` one second into a trace; return the changes after it."""
        reply = {}

        def trace():
            try:
                reply["text"] = self.guest.graphical_call(
                    f"{self.guest.inputs}/front-trace", str(seconds), timeout=seconds + 10).stdout
            except Exception as error:  # noqa: BLE001 - reported below, on the main thread
                reply["error"] = repr(error)

        thread = threading.Thread(target=trace, daemon=True)
        thread.start()
        time.sleep(lead)
        action()
        thread.join(seconds + 12)
        _require("text" in reply, f"{name}: no trace ({reply.get('error')})")
        rows = [json.loads(line) for line in reply["text"].splitlines() if line.startswith("{")]
        final = {row["kind"]: row["value"] for row in rows}
        self.steps.append({"step": name, "final": final, "trace": rows})
        (self.output / "front-trace.json").write_text(json.dumps(self.steps, ensure_ascii=False, indent=1) + "\n")
        self.ui.shot(name)
        return final, rows

    def expect(self, name, final, **wanted):
        wrong = {key: final.get(key) for key, value in wanted.items() if final.get(key) != value}
        self.steps[-1]["wrong"] = wrong
        return [f"{name}: {key} is {value}, expected {wanted[key]}" for key, value in wrong.items()]


def case_ui_10(guest, output):
    """Panel rows, `open -a` and the menu-bar icon, with Settings already open."""
    from lifecycle_cases import _saved_guest_config, menu_button

    host = _host()
    ui = SettingsUI(guest, output)
    front = Front(guest, output, ui)
    wrong = []
    with _saved_guest_config(guest):
        ui.prepare()
        ui.answer_network_prompt()
        ui.settings("通用")
        icon = menu_button(guest)

        def press(point, held=0.0):
            with ui.screen() as screen:
                x, y = round(point[0] * screen.width), round(point[1] * screen.height)
                screen.hold(x, y, held) if held else screen.click(x, y)
                time.sleep(0.1)

        def two_presses(first, second, gap):
            with ui.screen() as screen:
                at = lambda point: (round(point[0] * screen.width), round(point[1] * screen.height))
                screen.click(*at(first))
                time.sleep(gap)
                screen.click(*at(second))
                time.sleep(0.1)

        def cover():
            guest.graphical_call("/usr/bin/open", "-a", "TextEdit", timeout=20)
            time.sleep(1.5)

        def open_app():
            guest.graphical_call("/usr/bin/open", "-a", "/Applications/AlwaysConnect.app", timeout=20)

        def restart_helper():
            before = _job_pid(guest, HELPER)
            guest.root("/bin/launchctl", "kickstart", "-k", HELPER)
            host.await_condition(12, "launchd did not replace the service process",
                                 lambda: (pid := _job_pid(guest, HELPER)) and pid != before)

        # a. A panel row, with Settings in front, behind another app, and right
        # after the service came back (EGR-16 failed there).
        for name, before in (("row-settings-in-front", None), ("row-settings-behind", cover),
                             ("row-service-restarted", restart_helper), ("row-again", None)):
            if before:
                before()
            ui.panel()
            label = ui.label_in("menu-panel", "出口保护")
            final, _ = front.record(name, lambda: ui.point(label["x"], label["y"]))
            wrong += front.expect(name, final, panel="closed", front="settings", top="settings")
            if final.get("panel") == "open":
                press(icon)

        # b. A sheet stays usable: the first click on it counts.
        ui.click_in(SETTINGS, "添加保护")
        ui.sheet_label("添加出口保护")
        final, _ = front.record("sheet-open-a", open_app)
        wrong += front.expect("sheet-open-a", final, front="settings", top="settings")
        ui.click_sheet("取消")
        try:
            host.await_condition(4, "The first click on the sheet did nothing",
                                 lambda: not ui.rows("添加出口保护", region=ui.window(SETTINGS)))
        except RuntimeError as error:
            wrong.append(str(error))
            ui.click_sheet("取消")

        # c. `open -a` with Settings behind another app, twice, and with the panel open.
        for name in ("open-a-behind", "open-a-behind-again"):
            cover()
            final, _ = front.record(name, open_app)
            wrong += front.expect(name, final, front="settings", top="settings")
        ui.panel()
        final, _ = front.record("open-a-panel-open", open_app)
        wrong += front.expect("open-a-panel-open", final, panel="closed", front="settings", top="settings")

        # d. The icon: its own click closes the panel for good, held or not; the
        # click after one outside opens it.
        for name, held in (("icon-closes", 0.0), ("icon-held", 1.0)):
            ui.panel()
            final, rows = front.record(name, lambda: press(icon, held))
            wrong += front.expect(name, final, panel="closed")
            closed = next((row["ms"] for row in rows if row["kind"] == "panel" and row["value"] == "closed"), None)
            if closed is not None and any(row["kind"] == "panel" and row["value"] == "open" and row["ms"] > closed for row in rows):
                wrong.append(f"{name}: the panel came back")
        for name, outside in (("icon-after-desktop", DESKTOP), ("icon-after-settings", SETTINGS_EDGE)):
            ui.panel()
            final, _ = front.record(name, lambda: two_presses(outside, icon, 0.15))
            wrong += front.expect(name, final, panel="open")
            if final.get("panel") == "open":
                press(icon)
    _require(not wrong, "; ".join(wrong))
    return {"steps": [step["step"] for step in front.steps], "trace": "front-trace.json"}
