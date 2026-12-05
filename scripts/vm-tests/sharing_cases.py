"""Console observations for the guarded CFG-10 guest fixture."""

from contextlib import contextmanager
import json
import struct
import subprocess
import zlib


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


def case_cfg_10(guest, output):
    from lifecycle_cases import _await_file, _guest_result, _host, _launch, _require

    host = _host()
    guest.call(*guest.runner, "reopen-ui", timeout=55)
    _launch(guest, output, "CFG-10")

    @contextmanager
    def console():
        connection, secret = guest.console()
        with connection:
            connection.settimeout(4)
            screen = host.Console(connection, secret)
            _require((screen.width, screen.height) == (2048, 1536), "Expected the guest UI baseline resolution")
            yield screen

    def rows(label):
        with console() as screen:
            return screen.text(str(host.OCR), label)

    def click(row):
        with console() as screen:
            screen.click(round(row["x"] * screen.width), round(row["y"] * screen.height))

    def visible(*labels):
        for label in labels:
            items = rows(label)
            if items:
                return max(items, key=lambda row: row["y"])
        return None

    def open_settings():
        try:
            button = guest.graphical_call(f"{guest.inputs}/system-check", "menu-button").stdout.split()
            x, y = map(float, button)
        except (subprocess.CalledProcessError, ValueError):
            x, y = 0.767, 0.018  # Baseline position used by host.ui_test.
        if not visible("分流直连和断线保护"):
            click({"x": x, "y": y})
        footer = host.await_condition(9, "The menu panel did not open", lambda: visible("分流直连和断线保护"))
        row_y = footer["y"] + 86 / 1536
        settings = next((row for row in rows("设置") if abs(row["y"] - row_y) < 0.012), None)
        click(settings or {"x": x - 224 / 2048, "y": row_y})
        click(host.await_condition(12, "Settings did not open", lambda: visible("通用")))
        for _ in range(4):
            row = visible("导入…")
            if row:
                click(row)
                return
            with console() as screen:
                screen.drag_down(screen.width - 17, screen.height * 22 // 100, screen.height * 83 // 100)
        raise RuntimeError("The Share Configuration import button was unavailable")

    def capture_badge(filename):
        path = output / filename
        with console() as screen:
            frame = screen.screenshot()
        path.write_bytes(frame)

        recognized = json.loads(subprocess.check_output((str(host.OCR), str(path)), timeout=12))
        badge = _replacement_badge(recognized)
        return (badge, _green_badge_pixels(frame, badge)) if badge else None

    def import_button():
        cancel = visible("取消")
        return next((row for row in rows("导入") if cancel and abs(row["y"] - cancel["y"]) < 0.012
                     and row["x"] > cancel["x"]), None)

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
        open_settings()
        host.await_condition(10, "The native Open panel did not appear", lambda: visible("Open", "打开"))
        with console() as screen:
            screen.macro("<cmd-down><shift-down>g<shift-up><cmd-up><wait0.6s>~/<enter>")
        row = host.await_condition(12, "The DNS-only share was unavailable",
                                   lambda: visible(filename.removesuffix(".toml")))
        click(row)
        click(host.await_condition(8, "The native Open button was unavailable", lambda: visible("Open", "打开")))
        host.await_condition(12, "The share preview did not open", lambda: visible("导入配置"))
        badge, default_green = host.await_condition(12, "The preview did not offer DNS replacement",
                                                    lambda: capture_badge("dns-default.png"))
        _require(default_green == 0, "The replacement row was already selected on opening the preview")

        # The DNS-only sheet cannot import anything while the DNS switch is off.
        click(host.await_condition(8, "The preview import button was unavailable", import_button))
        _, green_after_click = host.await_condition(8, "Default selection allowed the DNS-only share to import",
                                                    lambda: capture_badge("dns-default-after-click.png"))
        _require(green_after_click == 0, "The DNS replacement switch changed during the default import attempt")
        _require(current_dns() == local, "The default preview changed the configured DNS")

        # The small switch is immediately right of the replacement badge.
        click({"x": badge["x"] + 74 / 2048, "y": badge["y"]})

        def checked():
            observed = capture_badge("dns-checked.png")
            return observed if observed and observed[1] >= 16 else None

        _, checked_green = host.await_condition(12, "The DNS replacement switch did not turn on", checked)
        click(host.await_condition(8, "The selected DNS could not be imported", import_button))
        host.await_condition(12, "The explicit DNS import did not finish", lambda: visible("撤销"))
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
