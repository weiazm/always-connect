"""Exercise proxy address validation in the signed guest's Settings window."""

import json
import subprocess
import time
from contextlib import suppress

from console import menu_button
from lifecycle_cases import _await_file, _guest_result, _host, _observe_detached_case, _require


def _editor(guest, case_id, *, valid_link=None):
    host = _host()

    def screen_action(action):
        connection, secret = guest.console()
        with connection:
            connection.settimeout(4)
            return action(host.Console(connection, secret))

    def find(label, *, contains=False):
        rows = screen_action(lambda screen: screen.text(str(host.OCR), label if contains else None))
        for row in rows:
            rendered = row["text"].strip().replace("...", "…")
            if (contains and label in rendered) or rendered == label:
                return row
        return None

    def await_row(label, *, contains=False):
        return host.await_condition(10, f"Guest Settings did not display {label}", lambda: find(label, contains=contains))

    def click(row, *, below=0):
        screen_action(lambda screen: screen.click(round(row["x"] * screen.width),
                                                   round(row["y"] * screen.height) + below))

    x, y = menu_button(guest)

    footer = "分流直连和断线保护"
    if not find(footer, contains=True):
        click({"x": x, "y": y})
    # With a proxy on, the open panel raises the local network prompt.
    with suppress(RuntimeError):
        host.await_condition(8, "No local network prompt", guest.approve_local_network_prompt)
    if not find(footer, contains=True):
        click({"x": x, "y": y})
    panel_footer = await_row(footer, contains=True)
    # Same footer geometry as the existing Settings and diagnostics suites.
    row_y = panel_footer["y"] + 86 / 1536
    settings = find("设置", contains=True)
    click(settings if settings and abs(settings["y"] - row_y) < 0.012
          else {"x": x - 224 / 2048, "y": row_y})
    if not find("经代理访问的网站", contains=True):
        click(await_row("分流"))
    if not find("经代理访问的网站", contains=True):
        click(await_row("分流代理", contains=True))
    await_row("经代理访问的网站", contains=True)
    route = await_row("VM SOCKS5", contains=True)

    def edit_route(screen):
        point = (round(route["x"] * screen.width), round(route["y"] * screen.height))
        screen.click(*point)
        time.sleep(0.08)
        screen.click(*point)

    screen_action(edit_route)
    await_row("编辑代理")

    def replace_link(value):
        label = await_row("代理地址")

        def type_link(screen):
            point = (round(label["x"] * screen.width), round(label["y"] * screen.height) + 42)
            # A triple-click selects the line in the native single-line
            # address field. Send the literal input as keyboard events.
            for _ in range(3):
                screen.click(*point)
                time.sleep(0.07)
            screen.macro(value)
            time.sleep(0.5)  # the text on the way there has its own hints

        screen_action(type_link)

    if case_id == "PRX-10":
        replace_link(f"  {valid_link}  ")
        click(await_row("完成"))

        def saved():
            if find("编辑代理") is None:
                return True
            confirm = find("仍然保存")
            if confirm:
                click(confirm)
            return False

        host.await_condition(25, "Proxy editor did not save the trimmed address", saved)
        result = {"valid_editor_submission": True}
    else:
        # Only the hints use these words; 端口 and 密码 are also elsewhere in the
        # editor. The two port links are apart, so that the hint of the one
        # cannot pass for the hint of the other.
        invalid = (
            ("socks5://127.0.0.1:0", "之间的数字"),
            ("ftp://127.0.0.1:1080", "认不出代理类型"),
            ("socks5://127.0.0.1:65536", "之间的数字"),
            ("http://:1080", "地址只能是"),
            ("hy2://vm-proxy.example:443", "还缺密码"),
        )
        for link, message in invalid:
            replace_link(link)
            row = await_row(message, contains=True)
            _require(row["y"] > await_row("代理地址")["y"], "Validation text did not appear beside the proxy input")
            click(await_row("完成"))
            await_row("编辑代理")
        click(await_row("取消"))
        result = {"rejected_editor_submissions": len(invalid)}
    return result


def _run(guest, output, case_id):
    guest.call(*guest.runner, "reopen-ui", timeout=55)
    # Open the real Settings window on the proxy page. These are navigation
    # preferences only. The proxy itself is edited by the native form.
    for key, value in (("settingsTab", "split"), ("splitSection", "proxy")):
        guest.graphical_call("/usr/bin/defaults", "write", "com.alwaysconnect.app", key, "-string", value)
    with _observe_detached_case(guest, output, case_id):
        try:
            setup = json.loads(_await_file(output, "proxy-input-ready", 45).read_text())
            port = setup["valid_port"]
            _require(type(port) is int and 1024 < port <= 65535, "Expected a guest proxy fixture port")
            observed = _editor(guest, case_id, valid_link=f"socks5://127.0.0.1:{port}")
        except Exception:
            (output / "orchestration-failed").touch()
            with suppress(OSError, RuntimeError, subprocess.SubprocessError, ValueError):
                connection, password = guest.console()
                with connection:
                    connection.settimeout(4)
                    (output / "editor-failure.png").write_bytes(_host().Console(connection, password).screenshot())
            raise
        (output / "proxy-input-complete").touch()
        return {**_guest_result(output, 45), **observed}
