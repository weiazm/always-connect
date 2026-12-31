#!/usr/bin/env python3
"""Keyboard input and screenshots over Tart's loopback VNC console."""

import argparse
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote, urlsplit
import zlib


KEYS = {
    "tab": 0xFF09, "enter": 0xFF0D, "esc": 0xFF1B, "backspace": 0xFF08,
    "spacebar": 0x20, "left": 0xFF51, "up": 0xFF52, "right": 0xFF53, "down": 0xFF54,
    "shift": 0xFFE1, "ctrl": 0xFFE3, "alt": 0xFFE9, "cmd": 0xFFE7,
    **{f"f{number}": 0xFFBD + number for number in range(1, 13)},
}
SHIFTED_KEYS = dict(zip('!@#$%^&*()_+{}|:"<>?~', "1234567890-=[]\\;',./`"))


def endpoint(log):
    matches = re.findall(r"vnc://[^\s]+", log.read_text(errors="replace"))
    if not matches:
        raise ValueError("Tart has not reported its console address")
    url = urlsplit(matches[-1])
    if url.hostname is None or not ipaddress.ip_address(url.hostname).is_loopback or url.port is None:
        raise ValueError("The console must be bound to a loopback address")
    return url.hostname, url.port, unquote(url.password or url.username or "")


def des_key(password):
    key = password.encode("ascii")[:8].ljust(8, b"\0")
    return bytes(int(f"{value:08b}"[::-1], 2) for value in key)


class Console:
    def __init__(self, connection, password):
        self.connect(connection, password)

    def connect(self, connection, password):
        self.connection = connection
        prefix = self.read(12)
        if not prefix.startswith(b"RFB 003.") or prefix < b"RFB 003.008\n":
            raise ValueError("Expected an RFB 3.8 console")
        connection.sendall(b"RFB 003.008\n")
        types = self.read(self.read(1)[0])
        if 2 in types and password:
            connection.sendall(b"\x02")
            challenge = self.read(16)
            # Classic VNC uses DES with bit order reversed per key byte.
            # Keep the binary key in process memory.
            connection.sendall(vnc_response(challenge, des_key(password)))
        elif 1 in types:
            connection.sendall(b"\x01")
        else:
            raise ValueError("Unsupported console authentication")
        if self.read(4) != b"\0" * 4:
            raise ValueError("Console authentication failed")
        connection.sendall(b"\x01")  # Shared client, so another observer can remain connected.
        self.width, self.height = struct.unpack("!HH", self.read(4))
        self.check_resolution()
        self.pixel_format = self.read(16)
        self.read(struct.unpack("!I", self.read(4))[0])
        # Virtualization.framework requires the DesktopSize pseudo-encoding.
        connection.sendall(struct.pack("!BBHii", 2, 0, 2, 0, -223))

    def check_resolution(self):
        if not self.width or not self.height or self.width * self.height > 8_294_400:
            raise ValueError("Unsupported console resolution")

    def read(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.connection.recv(size - len(data))
            if not chunk:
                raise ConnectionError("The virtual machine console closed")
            data.extend(chunk)
        return bytes(data)

    def key(self, keysym, down):
        self.connection.sendall(struct.pack("!BBHI", 4, int(down), 0, keysym))

    def macro(self, sequence):
        for item in re.findall(r"<[^>]+>|.", sequence.rstrip("\n")):
            shift = False
            if len(item) == 1:
                base = SHIFTED_KEYS.get(item, item.lower())
                shift = base != item
                code = ord(base)
            else:
                name = item[1:-1]
                if match := re.fullmatch(r"wait([0-9.]+)s", name):
                    time.sleep(float(match[1]))
                    continue
                if match := re.fullmatch(r"(shift|ctrl|alt|cmd)-(down|up)", name):
                    self.key(KEYS[match[1]], match[2] == "down")
                    continue
                code = KEYS[name]
            if shift:
                self.key(KEYS["shift"], True)
            self.key(code, True)
            self.key(code, False)
            if shift:
                self.key(KEYS["shift"], False)
            time.sleep(0.025)

    def click(self, x, y):
        if not (0 <= x < self.width and 0 <= y < self.height):
            raise ValueError("Click outside the console")
        for buttons in (0, 1, 0):
            self.connection.sendall(struct.pack("!BBHH", 5, buttons, x, y))

    def hold(self, x, y, seconds):
        self.connection.sendall(struct.pack("!BBHH", 5, 0, x, y))
        self.connection.sendall(struct.pack("!BBHH", 5, 1, x, y))
        time.sleep(seconds)
        self.connection.sendall(struct.pack("!BBHH", 5, 0, x, y))

    def move(self, x, y):
        self.connection.sendall(struct.pack("!BBHH", 5, 0, x, y))

    def scroll_down(self, x, y, ticks):
        # The guest scrolls "naturally", as macOS does by default: the wheel
        # button for down moves towards the top.
        for _ in range(abs(ticks)):
            for buttons in (8 if ticks > 0 else 16, 0):
                self.connection.sendall(struct.pack("!BBHH", 5, buttons, x, y))
            time.sleep(0.08)

    def drag_down(self, x, top, bottom):
        self.connection.sendall(struct.pack("!BBHH", 5, 0, x, top))
        for step in range(11):
            y = top + (bottom - top) * step // 10
            self.connection.sendall(struct.pack("!BBHH", 5, 1, x, y))
            time.sleep(0.05)
        self.connection.sendall(struct.pack("!BBHH", 5, 0, x, bottom))

    def screenshot(self):
        pixels = self.frame_pixels()
        return png(self.width, self.height, pixels)

    def frame_pixels(self):
        bits, _, big_endian, true_color, red, green, blue, *shifts = struct.unpack(
            "!BBBBHHHBBBxxx", self.pixel_format,
        )
        if bits != 32 or not true_color or (red, green, blue) != (255, 255, 255):
            raise ValueError("Unsupported console pixel format")
        channels = [3 - shift // 8 if big_endian else shift // 8 for shift in shifts]
        update = struct.pack("!BBHHHH", 3, 0, 0, 0, self.width, self.height)
        self.connection.sendall(update)
        pixels = bytearray(self.width * self.height * 3)
        retried = False
        while True:
            try:
                kind = self.read(1)[0]
            except TimeoutError:
                if retried:
                    raise
                # The VM can miss an update request during a modal transition.
                self.connection.sendall(update)
                retried = True
                continue
            if kind == 0:
                count = struct.unpack("!BH", self.read(3))[1]
                for _ in range(count):
                    x, y, width, height, encoding = struct.unpack("!HHHHi", self.read(12))
                    if encoding == -223:
                        self.width, self.height = width, height
                        self.check_resolution()
                        pixels = bytearray(width * height * 3)
                        continue
                    if encoding != 0 or x + width > self.width or y + height > self.height:
                        raise ValueError("Unexpected console framebuffer rectangle")
                    for row in range(y, y + height):
                        source = self.read(width * 4)
                        start = (row * self.width + x) * 3
                        stop = start + width * 3
                        for channel, offset in enumerate(channels):
                            pixels[start + channel:stop:3] = source[offset::4]
                break
            if kind == 2:
                continue  # Bell.
            if kind == 3:
                size = struct.unpack("!xxxI", self.read(7))[0]
                self.read(size)  # Server clipboard messages do not affect screenshots.
                continue
            raise ValueError(f"Unexpected console message {kind}")
        return pixels

    def text(self, ocr, label=None, *, region=None, image=None):
        with tempfile.TemporaryDirectory(prefix="ac-guest-console-") as directory:
            frame = Path(directory) / "console.png"
            frame.write_bytes(image if image is not None else self.screenshot())
            query = [ocr, str(frame)]
            if label is not None:
                query.append(label)
            if region is not None:
                query.extend(("--region", *map(str, region)))
            return json.loads(run_ocr(query))


def run_ocr(query):
    """A query takes about 0.3 s. Vision sometimes never answers one (seen on
    macOS 27.2: 45 s at 0% CPU), so start it again instead of waiting. The last
    try allows for a first use that has to compile the model (34 s measured).
    """
    for limit in (6, 6):
        try:
            return subprocess.check_output(query, timeout=limit)
        except subprocess.TimeoutExpired:
            print(f"Restarting a console text query that gave no answer in {limit} s", flush=True)
    return subprocess.check_output(query, timeout=45)


def vnc_response(challenge, key):
    import ctypes

    crypt = ctypes.CDLL("/usr/lib/libSystem.B.dylib").CCCrypt
    crypt.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                      ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                      ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.POINTER(ctypes.c_size_t)]
    crypt.restype = ctypes.c_int32
    response = ctypes.create_string_buffer(len(challenge))
    length = ctypes.c_size_t()
    encrypt, des, ecb_mode = 0, 1, 2
    status = crypt(encrypt, des, ecb_mode, key, len(key), None, challenge, len(challenge),
                   response, len(response), ctypes.byref(length))
    if status != 0 or length.value != len(challenge):
        raise ValueError("The system could not encrypt the VNC challenge")
    return response.raw


def png(width, height, pixels):
    def chunk(tag, content):
        return struct.pack("!I", len(content)) + tag + content + struct.pack("!I", zlib.crc32(tag + content))

    rows = b"".join(b"\0" + pixels[offset:offset + 3 * width]
                    for offset in range(0, len(pixels), 3 * width))
    header = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


# Upper 30x22 region of AlwaysConnect's 2x Retina menu-bar globe icon
# (GlobeGeometry, 2x2-downsampled to 15x11 quantized contrast 0..9). That region
# stays unchanged across all status badges (plain, green arc, orange key, red !,
# amber dots) and dimmed states, while separating cleanly from system icons
# (Spotlight, Control Center, clock) regardless of macOS menu-bar ordering.
_GLOBE_TEMPLATE = tuple(
    int(ch)
    for row in (
        "000257778861000",
        "004752265488300",
        "037301630028720",
        "188877600017460",
        "581147685116173",
        "780063014866055",
        "776360000178236",
        "725840000064856",
        "730785100360296",
        "551714863630094",
        "273700038977891",
    )
    for ch in row
)
_GLOBE_TEMPLATE_MEAN = sum(_GLOBE_TEMPLATE) / len(_GLOBE_TEMPLATE)
_GLOBE_TEMPLATE_NORM = math.sqrt(sum((v - _GLOBE_TEMPLATE_MEAN) ** 2 for v in _GLOBE_TEMPLATE))
_GLOBE_MIN_NCC = 0.55


def _globe_match_score(brightness, width, height, bg, start):
    """Best normalized cross-correlation of a 2x menu-bar cluster with AlwaysConnect's globe."""
    best = -1.0
    n = len(_GLOBE_TEMPLATE)
    for dy in (-2, -1, 0, 1, 2):
        for dx in (-2, -1, 0, 1, 2):
            sx, sy = start + dx, 14 + dy
            vals = []
            for gy in range(11):
                py = sy + gy * 2
                for gx in range(15):
                    px = sx + gx * 2
                    tot = 0.0
                    for oy in (0, 1):
                        yy = py + oy
                        if 0 <= yy < height:
                            for ox in (0, 1):
                                xx = px + ox
                                if 0 <= xx < width:
                                    tot += abs(bg - brightness(xx, yy))
                    vals.append(tot * 0.25)
            mean = sum(vals) / n
            num = 0.0
            den = 0.0
            for v, t in zip(vals, _GLOBE_TEMPLATE):
                dv = v - mean
                num += dv * (t - _GLOBE_TEMPLATE_MEAN)
                den += dv * dv
            if den > 1e-6:
                score = num / (math.sqrt(den) * _GLOBE_TEMPLATE_NORM)
                if score > best:
                    best = score
    return best


def menu_bar_icon(pixels, width, height):
    """Locate AlwaysConnect's globe icon on the right side of a 2x menu bar.

    macOS does not guarantee that our icon stays leftmost (e.g. Spotlight can
    appear to its left on a fresh boot), and the clock shifts everything left at
    ten o'clock. Scan every icon-sized cluster on the right half of the bar and
    pick the one matching our GlobeGeometry fingerprint.
    """
    top, bottom = 12, min(46, height)
    if bottom <= top or width < 64:
        return None
    brightness = lambda x, y: sum(pixels[(y * width + x) * 3:(y * width + x) * 3 + 3])
    right_start = int(width * 0.55)
    bg_samples = sorted(brightness(x, top) for x in range(right_start, width, 4))
    bg = bg_samples[len(bg_samples) // 2] if bg_samples else 690

    clusters = []
    start = None
    last = 0
    for x in range(right_start, width):
        column = [brightness(x, y) for y in range(top, bottom)]
        if max(column) - min(column) > 120:
            start = x if start is None else start
            last = x
        elif start is not None and x - last > 16:
            if 20 <= last - start <= 80:
                clusters.append((start, last))
            start = None
    if start is not None and 20 <= last - start <= 80:
        clusters.append((start, last))

    best = None
    for s, e in clusters:
        score = _globe_match_score(brightness, width, height, bg, s)
        if score >= _GLOBE_MIN_NCC and (best is None or score > best[0]):
            best = (score, s, e)
    if best is None:
        return None
    _, s, e = best
    return (s + e) / 2 / width, (top + bottom) / 2 / height


def menu_button(guest):
    """Where to click for the App's panel, as fractions of the screen."""
    try:
        x, y = map(float, guest.graphical_call(f"{guest.inputs}/system-check", "menu-button").stdout.split())
        return x, y
    except (subprocess.CalledProcessError, ValueError):
        # macOS 27 does not tell another process where a menu-bar icon is.
        connection, secret = guest.console()
        with connection:
            connection.settimeout(4)
            screen = Console(connection, secret)
            return menu_bar_icon(screen.frame_pixels(), screen.width, screen.height) or (0.75, 0.018)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tart_log", type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("keys", help="Send a key sequence from stdin")
    capture = actions.add_parser("capture")
    capture.add_argument("path", type=Path)
    click = actions.add_parser("click")
    click.add_argument("x", type=int)
    click.add_argument("y", type=int)
    text = actions.add_parser("text", help="Read text from the VM screen")
    text.add_argument("ocr")
    click_text = actions.add_parser("click-text", help="Click a unique text label")
    click_text.add_argument("ocr")
    click_text.add_argument("label")
    click_text.add_argument("--prefix", action="store_true")
    args = parser.parse_args()
    host, port, secret = endpoint(args.tart_log)
    with socket.create_connection((host, port), timeout=10) as connection:
        console = Console(connection, secret)
        if args.action == "keys":
            console.macro(sys.stdin.read())
        elif args.action == "capture":
            args.path.write_bytes(console.screenshot())
        elif args.action == "click":
            console.click(args.x, args.y)
        elif args.action == "text":
            print(json.dumps(console.text(args.ocr), ensure_ascii=False))
        else:
            label = args.label.casefold()
            rows = console.text(args.ocr)
            matches = [row for row in rows if row["text"].strip().casefold() == label
                       or (args.prefix and row["text"].strip().casefold().startswith(label))]
            if len(matches) != 1:
                raise ValueError("The console label is missing or ambiguous")
            row = matches[0]
            console.click(round(row["x"] * console.width), round(row["y"] * console.height))


if __name__ == "__main__":
    main()
