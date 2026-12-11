"""Exercise the DNS table in the signed disposable guest's Settings window."""

from contextlib import suppress
import re
import subprocess

from lifecycle_cases import _await_file, _guest_result, _host, _observe_detached_case, _require
from quality_ui_cases import GuestUI


def _band(ui, row, header, *, next_header):
    """Crop this candidate's numeric cells, using the address as its second line."""
    left = header - 0.022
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
    anchor = ui.scroll_to("最近延迟")
    columns = {}
    for label in ("最近延迟", "首选", "备用"):
        matches = [r for r in ui.labels(label, ui.settings_bounds) if abs(r["y"] - anchor["y"]) < 0.012]
        _require(len(matches) == 1, f"Could not identify the DNS table column {label}")
        columns[label] = matches[0]["x"]
    _require(columns["最近延迟"] < columns["首选"] < columns["备用"], "Unexpected DNS column order")
    return columns


def _select_tab(ui, title):
    x, y, width, height = ui.settings_bounds
    ui.click(title, region=(x, y, width, min(height, 0.09)))


def _wait_sample(ui, host, columns, *, healthy):
    row = ui.scroll_to(host)
    region = _band(ui, row, columns["最近延迟"], next_header=columns["首选"])
    return ui.expect(f"The {host} picker row did not show its measured result",
                     lambda rows: _observed_sample(rows, healthy=healthy),
                     read=lambda: ui.rows(region=region), seconds=32)


def case_dns_23(guest, output):
    case_id = "DNS-23"
    host = _host()
    ui = GuestUI(guest)
    guest.graphical_call(*guest.runner, "reopen-ui", timeout=55)
    ui.settings("通用")
    # Read the window bounds before the tunnel is up; use only the clone's
    # console and the shared evidence directory while testing the VPN.
    with host.own_tunnel_fixture(guest, output, case_id), _observe_detached_case(guest, output, case_id):
        try:
            host.wait_for_guest_case(guest, case_id, output / "exit-code", ready=output / "tunnel-ready", timeout=100)
            _await_file(output, "tunnel-ready", 1)
            _select_tab(ui, "连接")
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
            ui.click_scrolled("应用")
            (output / "pair-applied").touch()
            return {**_guest_result(output, 45), "failed_row": failed, "answered_row": answered}
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
            with suppress(RuntimeError, OSError, ValueError, subprocess.SubprocessError):
                with ui.screen() as screen:
                    (output / "dns-picker-failure.png").write_bytes(screen.screenshot())
            raise
