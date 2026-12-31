"""Native configuration share actions and signed guest import cases."""

from contextlib import contextmanager
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

from console import run_ocr


def case_dns_21(guest, output):
    from lifecycle_cases import _guest_result, _host

    host = _host()
    case_id = "DNS-21"
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, case_id):
        host.launch_detached(guest, "case", f"{case_id}/result.json", case_id, graphical=True)
        host.wait_for_guest_case(guest, case_id, output / "exit-code")
        return _guest_result(output, 1)


def _decode_rgb_png(frame):
    # Console.screenshot emits unfiltered RGB PNG rows.
    if frame[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Expected a console PNG")
    offset = 8
    chunks = []
    while offset < len(frame):
        size, tag = struct.unpack_from("!I4s", frame, offset)
        payload = frame[offset + 8:offset + 8 + size]
        if tag == b"IHDR":
            width, height, depth, color, compression, filters, interlace = struct.unpack("!IIBBBBB", payload)
            if (depth, color, compression, filters, interlace) != (8, 2, 0, 0, 0):
                raise ValueError("Unexpected console PNG format")
        elif tag == b"IDAT":
            chunks.append(payload)
        offset += size + 12
    data = zlib.decompress(b"".join(chunks))
    stride = 1 + width * 3
    if len(data) != height * stride:
        raise ValueError("Unexpected console PNG size")
    return width, height, stride, data


def _green_badge_pixels(frame, location):
    width, height, stride, data = _decode_rgb_png(frame)
    x, y = round(location["x"] * width), round(location["y"] * height)
    if not (17 <= x < width - 17 and 8 <= y < height - 8):
        raise ValueError("DNS replacement badge is outside the console")
    green = 0
    for row in range(y - 8, y + 9):
        start = row * stride
        if data[start] != 0:
            raise ValueError("Expected unfiltered console PNG rows")
        for column in range(x - 17, x + 18):
            pixel = start + 1 + column * 3
            red, green_channel, blue = data[pixel:pixel + 3]
            green += green_channel - max(red, blue) >= 28
    return green


def _switch_center_beside(frame, badge):
    """Locate the Toggle(.switch) directly to the right of `badge` on the import sheet
    by actual rendered geometry (aligned with the active blue toggle on the row above,
    or by finding the switch bounding span past the pill gap) instead of a fixed offset."""
    width, height, stride, data = _decode_rgb_png(frame)
    bx = round(badge["x"] * width)
    by = round(badge["y"] * height)
    # 1. Prefer the active blue switch directly above in the same VStack column
    #    (the egress row right above Cisco DNS starts enabled). Group into
    #    contiguous x-runs and pick ONLY the first run (the sheet's own toggle)
    #    so a second blue toggle on the Settings window behind the sheet cannot
    #    pull the midpoint off the sheet's switch into empty margin (CFG-12).
    top = max(0, by - round(height * 0.12))
    bottom = max(top, by - round(height * 0.03))
    right_limit = min(width, bx + round(width * 0.12))
    blue_cols = []
    for x in range(bx, right_limit):
        hits = 0
        for y in range(top, bottom):
            p = y * stride + 1 + x * 3
            r, g, b = data[p], data[p + 1], data[p + 2]
            if b > 180 and r < 110 and g < 180:
                hits += 1
        if hits >= 3:
            blue_cols.append((x, hits))
    runs = []
    for x, hits in blue_cols:
        if not runs or x > runs[-1][1] + 5:
            runs.append([x, x, hits])
        else:
            runs[-1][1] = x
            runs[-1][2] += hits
    for run_start, run_end, run_pixels in runs:
        if run_pixels >= 20:
            return {"x": ((run_start + run_end) / 2) / width, "y": badge["y"]}
    # 2. Fallback: scan rightward on the badge's own row past the white gap after
    #    the pill to find the grey switch outline/track and click its center.
    band_top = max(0, by - 12)
    band_bot = min(height, by + 13)
    in_gap = False
    switch_xs = []
    for x in range(bx + 10, right_limit):
        dark = False
        for y in range(band_top, band_bot, 2):
            p = y * stride + 1 + x * 3
            if (data[p] + data[p + 1] + data[p + 2]) < 710:
                dark = True
                break
        if not in_gap:
            if not dark:
                in_gap = True
        else:
            if dark:
                switch_xs.append(x)
            elif switch_xs and x - switch_xs[-1] > 18:
                break
    if switch_xs:
        return {"x": ((min(switch_xs) + max(switch_xs)) / 2) / width, "y": badge["y"]}
    raise RuntimeError("Could not locate the DNS replacement switch beside its badge")


def _replacement_badge(rows):
    # Vision drops the 的 between the two Latin words, or reads it as "#9".
    titles = [row for row in rows if re.fullmatch(r"Cisco.{0,3}DNS", "".join(row["text"].split()))]
    if len(titles) != 1:
        return None
    title = titles[0]
    # Vision read the standalone badge as 替換 in both original console frames.
    matches = [
        row for row in rows
        if row["text"].strip() in {"替换", "替換"}
        and abs(row["y"] - title["y"]) < 0.025
        and row["x"] > title["x"] + 0.08
    ]
    return matches[0] if len(matches) == 1 else None


class _ShareImportConsole:
    def __init__(self, guest):
        from lifecycle_cases import _host

        self.guest = guest
        self.host = _host()

    @contextmanager
    def connect(self):
        connection, secret = self.guest.console()
        with connection:
            connection.settimeout(4)
            yield self.host.Console(connection, secret)

    def rows(self, label):
        with self.connect() as screen:
            return screen.text(str(self.host.OCR), label)

    def click(self, row):
        with self.connect() as screen:
            screen.click(round(row["x"] * screen.width), round(row["y"] * screen.height))

    def offset(self, row, *, dx=0, dy=0):
        with self.connect() as screen:
            return {"x": row["x"] + dx / screen.width, "y": row["y"] + dy / screen.height}

    def visible(self, *labels):
        for label in labels:
            items = self.rows(label)
            if items:
                return max(items, key=lambda row: row["y"])
        return None

    def wait(self, label, seconds=10):
        return self.host.await_condition(seconds, f"Guest did not display {label}", lambda: self.visible(label))

    def open_preview(self, filename, *, downloads=False):
        from lifecycle_cases import _open_panel

        _open_panel(self.guest)
        # Use word-level OCR (`self.rows("恢复网络")` / `self.rows("设置")`) rather
        # than whole-line OCR from `_open_panel`: Vision merges the toolbar line
        # into one string ("※ 设置 山 诊断包⑤ 恢复网络"), whose line center would
        # shift `x - 0.15` off the left edge of the panel.
        footer = self.host.await_condition(
            9, "The menu panel toolbar was not visible",
            lambda: max(self.rows("恢复网络"), key=lambda row: row["y"], default=None),
        )
        x, y = footer["x"], footer["y"]
        settings = next(
            (row for label in ("设置", "没置") for row in self.rows(label)
             if max(0.0, x - 0.23) <= row["x"] <= x - 0.04 and abs(row["y"] - y) < 0.022),
            None,
        )
        self.click(settings or {"x": max(0.0, x - 0.15), "y": y})
        self.click(self.wait("通用", 12))
        for _ in range(4):
            row = self.visible("导入…")
            if row:
                self.click(row)
                break
            with self.connect() as screen:
                screen.drag_down(screen.width - 17, screen.height * 22 // 100, screen.height * 83 // 100)
        else:
            raise RuntimeError("The Share Configuration import button was unavailable")

        open_button = lambda: self.visible("Open", "打开")
        self.host.await_condition(10, "The native Open panel did not appear", open_button)
        stem = filename.removesuffix(".toml")
        if not self.visible(stem):
            sidebar = self.visible("Downloads", "下载", "Documents", "文稿") if downloads else None
            if sidebar:
                self.click(sidebar)
            else:
                with self.connect() as screen:
                    screen.macro("<cmd-down><shift-down>g<shift-up><cmd-up><wait0.6s>~/<enter>")
        self.click(self.wait(stem, 12))
        self.click(self.host.await_condition(8, "The native Open button was unavailable", open_button))
        self.wait("导入配置", 12)

    def capture_badge(self, path, *, badge=None):
        with self.connect() as screen:
            frame = screen.screenshot()
        if path is not None:
            path.write_bytes(frame)
        if badge is not None:
            # Once the sheet settled and the grey badge was located, sample the
            # settled badge coordinates directly: Vision OCR frequently drops the
            # low-contrast green-on-light-green "替换" pill after it turns green.
            return (badge, _green_badge_pixels(frame, badge), frame)
        with tempfile.TemporaryDirectory(prefix="alwaysconnect-share-ocr-") as directory:
            temporary_frame = Path(directory) / "preview.png"
            temporary_frame.write_bytes(frame)
            recognized = json.loads(run_ocr((str(self.host.OCR), str(temporary_frame))))
        found = _replacement_badge(recognized)
        return (found, _green_badge_pixels(frame, found), frame) if found else None

    def import_button(self):
        cancel = self.visible("取消")
        return next((row for row in self.rows("导入") if cancel and abs(row["y"] - cancel["y"]) < 0.012
                     and row["x"] > cancel["x"]), None)


def _select_dns_replacement(host, ui, output, badge, frame, *, timeout=12, retry_interval=1.5, max_retries=3, monotonic=None):
    """Click the DNS replacement switch on the already-open import sheet.

    Never runs `open -a /Applications/AlwaysConnect.app`: the Settings window
    runs in the `--settings` child process, so reopening the menu-bar process
    steals focus and can drop clicks on the attached modal sheet (CFG-12).
    Instead, re-click the switch center up to `max_retries` times if the first
    click only activated the sheet.
    """
    import time

    now = monotonic or time.monotonic

    def clear_blocking_prompts():
        guest = getattr(ui, "guest", None)
        if guest is None:
            return False
        from lifecycle_cases import _dismiss_blocking_prompts

        return bool(_dismiss_blocking_prompts(guest))

    def click_once(point):
        ui.click(point)
        with ui.connect() as screen:
            screen.move(60, 1000)

    if clear_blocking_prompts():
        refreshed = ui.capture_badge(
            output / "import-sheet.png" if output is not None else None,
            badge=badge,
        )
        if refreshed:
            badge, _, frame = refreshed
    switch_point = _switch_center_beside(frame, badge)
    click_once(switch_point)
    last_click = now()
    retries = 0

    def selected():
        nonlocal last_click, retries
        observed = ui.capture_badge(
            output / "import-sheet-after.png" if output is not None else None,
            badge=badge,
        )
        if observed and observed[1] >= 16:
            return (*observed, retries + 1)
        if retries < max_retries and (now() - last_click) >= retry_interval:
            retries += 1
            if clear_blocking_prompts():
                refreshed = ui.capture_badge(
                    output / "import-sheet-after.png" if output is not None else None,
                    badge=badge,
                )
                if refreshed:
                    observed = refreshed
                    if observed[1] >= 16:
                        return (*observed, retries)
            point = _switch_center_beside(observed[2], observed[0]) if observed else switch_point
            click_once(point)
            last_click = now()
        return None

    return host.await_condition(timeout, "The DNS replacement did not become selected", selected)


def case_cfg_12(guest, output):
    from lifecycle_cases import _await_file, _guest_result, _host, _observe_detached_case, _require

    case_id = "CFG-12"
    host = _host()
    ui = _ShareImportConsole(guest)
    guest.call(*guest.runner, "reopen-ui", timeout=55)
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, case_id), _observe_detached_case(guest, output, case_id):
        done = output / "exit-code"
        host.wait_for_guest_case(guest, case_id, done, ready=output / "preview-ready", timeout=55)
        ready = json.loads(_await_file(output, "preview-ready", 1).read_text())
        filename = ready["filename"]
        _require(filename == "guestshare.toml", "Unexpected multi-section share fixture")
        ui.open_preview(filename, downloads=True)
        # Wait until the import sheet finishes animating so the switch coordinates are steady.
        last_y = None
        def steady_badge():
            nonlocal last_y
            found = ui.capture_badge(output / "import-sheet.png")
            if not found:
                last_y = None
                return None
            y = found[0]["y"]
            settled = last_y is not None and abs(y - last_y) < 0.003
            last_y = y
            return found if settled else None

        badge, unchecked, frame = host.await_condition(12, "The import sheet did not show the DNS replacement", steady_badge)
        _require(unchecked == 0, "The DNS replacement started selected")
        _, _, _, dns_switch_clicks = _select_dns_replacement(host, ui, output, badge, frame)
        (output / "preview-selected").touch()
        host.wait_for_guest_case(guest, case_id, done, ready=output / "tunnel-ready", timeout=115)
        _await_file(output, "tunnel-ready", 1)
        ui.click(host.await_condition(6, "The selected share could not be imported", ui.import_button))
        ui.wait("撤销", 8)
        (output / "imported").touch()
        _await_file(output, "rollback-ready", 35)
        ui.click(ui.wait("撤销", 4))
        (output / "rolled-back").touch()
        return {**_guest_result(output, 40), "dns_switch_clicks": dns_switch_clicks}
