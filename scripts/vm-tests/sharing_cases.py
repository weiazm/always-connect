"""Native configuration share actions and signed guest import cases."""

from contextlib import contextmanager
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib


def case_dns_21(guest, output):
    from lifecycle_cases import _guest_result, _host

    host = _host()
    case_id = "DNS-21"
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, case_id):
        host.launch_detached(guest, "case", f"{case_id}/result.json", case_id, graphical=True)
        host.wait_for_guest_case(guest, case_id, output / "exit-code")
        return _guest_result(output, 1)


def _green_badge_pixels(frame, location):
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


def _replacement_badge(rows):
    titles = [row for row in rows if "".join(row["text"].split()) == "自建连接的DNS"]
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
        try:
            button = self.guest.graphical_call(f"{self.guest.inputs}/system-check", "menu-button").stdout.split()
            x, y = map(float, button)
        except (subprocess.CalledProcessError, ValueError):
            x, y = 0.767, 0.018  # Baseline position used by host.ui_test.
        if not self.visible("分流直连和断线保护"):
            self.click({"x": x, "y": y})
        footer = self.wait("分流直连和断线保护", 9)
        fallback = self.offset({"x": x, "y": footer["y"]}, dx=-224, dy=86)
        row_y = fallback["y"]
        settings = next((row for row in self.rows("设置") if abs(row["y"] - row_y) < 0.012), None)
        self.click(settings or fallback)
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

    def capture_badge(self, path):
        with self.connect() as screen:
            frame = screen.screenshot()
        if path is not None:
            path.write_bytes(frame)
        with tempfile.TemporaryDirectory(prefix="alwaysconnect-share-ocr-") as directory:
            temporary_frame = Path(directory) / "preview.png"
            temporary_frame.write_bytes(frame)
            recognized = json.loads(subprocess.check_output((str(self.host.OCR), str(temporary_frame)), timeout=12))
        badge = _replacement_badge(recognized)
        return (badge, _green_badge_pixels(frame, badge)) if badge else None

    def import_button(self):
        cancel = self.visible("取消")
        return next((row for row in self.rows("导入") if cancel and abs(row["y"] - cancel["y"]) < 0.012
                     and row["x"] > cancel["x"]), None)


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
        badge, unchecked = host.await_condition(10, "The import sheet did not show the DNS replacement",
                                               lambda: ui.capture_badge(None))
        _require(unchecked == 0, "The DNS replacement started selected")
        ui.click(ui.offset(badge, dx=74))
        host.await_condition(10, "The DNS replacement did not become selected",
                             lambda: (observed := ui.capture_badge(None)) and observed[1] >= 16)
        (output / "preview-selected").touch()
        host.wait_for_guest_case(guest, case_id, done, ready=output / "tunnel-ready", timeout=115)
        _await_file(output, "tunnel-ready", 1)
        ui.click(host.await_condition(6, "The selected share could not be imported", ui.import_button))
        ui.wait("撤销", 8)
        (output / "imported").touch()
        _await_file(output, "rollback-ready", 35)
        ui.click(ui.wait("撤销", 4))
        (output / "rolled-back").touch()
        return _guest_result(output, 40)


def case_cfg_10(guest, output):
    from lifecycle_cases import _await_file, _guest_result, _host, _launch, _require

    host = _host()
    guest.call(*guest.runner, "reopen-ui", timeout=55)
    _launch(guest, output, "CFG-10")
    ui = _ShareImportConsole(guest)

    def current_dns():
        result = guest.call(guest.cli, "--json", "config", "get", "tunnel_dns", timeout=8, capture_output=True)
        reply = json.loads(result.stdout)
        _require(reply.get("ok") is True and reply["result"]["key"] == "tunnel_dns", "Invalid config get reply")
        return reply["result"]["value"]

    try:
        ready = json.loads(_await_file(output, "ready", 40).read_text())
        filename = ready["filename"]
        _require(filename == "vm-dns-preview.toml", "Unexpected DNS-only fixture name")
        local = current_dns()
        ui.open_preview(filename)
        badge, default_green = host.await_condition(12, "The preview did not offer DNS replacement",
                                                    lambda: ui.capture_badge(output / "dns-default.png"))
        _require(default_green == 0, "The replacement row was already selected on opening the preview")

        # The DNS-only sheet cannot import anything while the DNS switch is off.
        ui.click(host.await_condition(8, "The preview import button was unavailable", ui.import_button))
        _, green_after_click = host.await_condition(8, "Default selection allowed the DNS-only share to import",
                                                    lambda: ui.capture_badge(output / "dns-default-after-click.png"))
        _require(green_after_click == 0, "The DNS replacement switch changed during the default import attempt")
        _require(current_dns() == local, "The default preview changed the configured DNS")

        # The small switch is immediately right of the replacement badge.
        ui.click(ui.offset(badge, dx=74))

        def checked():
            observed = ui.capture_badge(output / "dns-checked.png")
            return observed if observed and observed[1] >= 16 else None

        _, checked_green = host.await_condition(12, "The DNS replacement switch did not turn on", checked)
        ui.click(host.await_condition(8, "The selected DNS could not be imported", ui.import_button))
        host.await_condition(12, "The explicit DNS import did not finish", lambda: ui.visible("撤销"))
        (output / "preview-confirmed").touch()
    except Exception as error:
        (output / "preview-aborted").touch()
        try:
            _await_file(output, "exit-code", 75)
        except RuntimeError as cleanup_error:
            raise RuntimeError(f"{error}. The guarded guest did not finish cleanup") from cleanup_error
        raise

    return {
        **_guest_result(output, 75),
        "default_dns_replacement_checked": False,
        "default_import_left_preview_open": True,
        "default_badge_green_pixels": default_green,
        "checked_badge_green_pixels": checked_green,
        "console_frames": ["dns-default.png", "dns-default-after-click.png", "dns-checked.png"],
    }
