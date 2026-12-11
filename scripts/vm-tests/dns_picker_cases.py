"""Exercise the DNS table in the signed disposable guest's Settings window."""

from contextlib import suppress
import re
import subprocess

from lifecycle_cases import _await_file, _guest_result, _host, _observe_detached_case, _require
from quality_ui_cases import GuestUI


def _band(ui, row, header, *, next_header):
    """Crop this candidate's numeric cells, using the address as its second line."""
    # Four CJK glyphs plus the header’s inset must fit even in the narrower guest form.
    left = header - 0.05
    top = max(ui.settings_bounds[1], row["y"] - 0.028)
    return left, top, next_header - left - 0.012, row["y"] + 0.012 - top


def _observed_sample(rows, *, healthy):
    text = "".join(re.sub(r"\s+", "", row["text"]) for row in rows)
    counts = re.search(r"(\d+)/(\d+)成功", text)
    if not counts:
        return None
    successes, total = map(int, counts.groups())
    if not 2 <= total <= 10:
        return None
    if healthy:
        duration = re.search(r"(\d+)ms", text, re.I)
        if duration and 0 < successes <= total:
            return {"successes": successes, "samples": total, "milliseconds": int(duration[1])}
    elif successes == 0 and "查询失败" in text:
        return {"successes": 0, "samples": total, "http_503_shown_as_failure": True}
    return None


def _columns(ui):
    ui.scroll_to("最近延迟")

    def locate():
        with ui.screen() as screen:
            frame = screen.screenshot()
            ocr = str(_host().OCR)
            headings = screen.text(ocr, "最近延迟", image=frame)
            if not headings:
                return None
            anchor = headings[0]
            columns = {"最近延迟": anchor["x"]}
            for label in ("首选", "备用"):
                matches = [r for r in screen.text(ocr, label, image=frame)
                           if abs(r["y"] - anchor["y"]) < 0.015]
                if len(matches) != 1:
                    return None
                columns[label] = matches[0]["x"]
            return columns if columns["最近延迟"] < columns["首选"] < columns["备用"] else None

    return _host().await_condition(10, "Could not identify the DNS table columns", locate)


def _apply_selection(ui):
    # The company-domain editor below the table has its own scroll area.
    # Scroll the outer Form in its right margin, away from that editor.
    x, y, width, height = ui.settings_bounds
    for _ in range(18):
        matches = ui.labels("应用", ui.settings_bounds)
        if matches:
            ui.point(matches[0]["x"], matches[0]["y"])
            return
        with ui.screen() as screen:
            screen.scroll_down(round(screen.width * (x + width * 0.95)),
                               round(screen.height * (y + height * 0.73)), -4)
    raise RuntimeError("The edited DNS form did not show Apply")


def _open_connection_page(ui):
    ui.panel()
    # Crop to the disposable guest's open menu. A full-desktop read can
    # merge the panel footer into the background Terminal window.
    area = (0.57, 0.035, 0.40, 0.71)
    def footer(rows):
        settings = [r for r in rows if re.search(r"(?:^|\s)[设没]置$", r["text"])]
        neighbors = [r for r in rows if any(word in r["text"] for word in ("诊断包", "恢复网络", "退出"))]
        return next((r for r in settings if any(n["x"] > r["x"] and abs(n["y"]-r["y"]) < 0.017
                                                for n in neighbors)), None)
    control = ui.expect("The guest menu did not show its Settings footer", footer,
                        read=lambda: ui.rows(region=area))
    ui.point(control["x"], control["y"])
    ui.settings("连接", reopen=False)


def _select_tab(ui, title):
    x, y, width, height = ui.settings_bounds
    ui.click(title, region=(x, y, width, min(height, 0.09)))


def _wait_sample(ui, host, columns, *, healthy):
    ui.scroll_to(host)
    last = []

    def capture():
        with ui.screen() as screen:
            frame = screen.screenshot()
            # Scrolling can settle after the first OCR match. Locate the address
            # and read its cells from the same frame on each observation.
            matches = screen.text(str(_host().OCR), host, image=frame)
            if not matches:
                return []
            region = _band(ui, matches[0], columns["最近延迟"], next_header=columns["首选"])
            last[:] = screen.text(str(_host().OCR), region=region, image=frame)
            return last

    try:
        return ui.expect(f"The {host} picker row did not show its measured result",
                         lambda rows: _observed_sample(rows, healthy=healthy), read=capture, seconds=32)
    except RuntimeError as exc:
        cells = [r["text"][:32] for r in last]
        raise RuntimeError(f"{exc}; visible measurement cells: {cells}") from exc


def case_dns_23(guest, output):
    case_id = "DNS-23"
    host = _host()
    ui = GuestUI(guest)
    guest.graphical_call(*guest.runner, "reopen-ui", timeout=55)
    with host.own_tunnel_fixture(guest, output, case_id), _observe_detached_case(guest, output, case_id):
        try:
            # Staging the TLS identity relaunches the app and closes Settings.
            # Open the picker only after the guest has installed its DNS pair.
            _await_file(output, "picker-configured", 75)
            _open_connection_page(ui)
            _columns(ui)
            (output / "picker-open").touch()
            host.wait_for_guest_case(guest, case_id, output / "exit-code", ready=output / "tunnel-ready", timeout=100)
            _await_file(output, "tunnel-ready", 1)
            columns = _columns(ui)
            failed = _wait_sample(ui, "vm-dns-primary", columns, healthy=False)
            answered = _wait_sample(ui, "vm-dns-backup", columns, healthy=True)
            with ui.screen() as screen:
                (output / "dns-picker.png").write_bytes(screen.screenshot())

            _select_tab(ui, "通用")
            ui.text("开机时自动打开", read=lambda: ui.rows(region=ui.settings_bounds))
            (output / "picker-hidden").touch()
            _await_file(output, "quiet-confirmed", 30)
            _select_tab(ui, "连接")
            _await_file(output, "resumed", 30)

            columns = _columns(ui)
            for host_label, role in (("1.1.1.1", "首选"), ("8.8.8.8", "备用")):
                address = ui.scroll_to(host_label)
                ui.point(columns[role], address["y"])
            _apply_selection(ui)
            (output / "pair-applied").touch()
            return {**_guest_result(output, 45), "failed_row": failed, "answered_row": answered}
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
            with suppress(RuntimeError, OSError, ValueError, subprocess.SubprocessError):
                with ui.screen() as screen:
                    (output / "dns-picker-failure.png").write_bytes(screen.screenshot())
            raise
