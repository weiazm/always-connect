#!/bin/bash
# Exercise the real control socket and ctl client with a simulated App model.
# No VPN, background service, settings, or physical network are used.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d /tmp/ac-control.XXXXXX)
. "$ROOT/scripts/lib-test-identity.sh"
DONE=0
trap 'rc=$?; test_identity_cleanup; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

swiftc -O -parse-as-library \
    "$ROOT/Sources/Shared/ClientRequirement.swift" "$ROOT/Sources/App/ControlClient.swift" \
    "$ROOT/Sources/App/ControlServer.swift" "$ROOT/Sources/App/AppQuit.swift" "$ROOT/core/scripts/ControlTest.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" -o "$WORK/fixture" 2>"$WORK/swift.log" \
    || { cat "$WORK/swift.log"; exit 1; }
test_identity_setup "$WORK"
codesign --force --sign "$TEST_SIGN_NAME" --identifier com.alwaysconnect.app "$WORK/fixture"
cp "$WORK/fixture" "$WORK/adhoc"
codesign --force --sign - --identifier com.alwaysconnect.app "$WORK/adhoc"
cp "$WORK/fixture" "$WORK/other"
codesign --force --sign "$TEST_SIGN_NAME" --identifier com.example.other "$WORK/other"

python3 - "$WORK" "${1:-}" <<'PY'
import json
import fcntl
import os
import select
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys

root = Path(sys.argv[1])
sock = root / "control/control.sock"
fixture = root / "fixture"


def read_ready(stream):
    assert select.select([stream], [], [], 10)[0], "fixture did not write a line"
    return stream.readline()


def start(role):
    proc = subprocess.Popen([fixture, role, sock], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        ready = read_ready(proc.stdout).strip()
        assert ready == "ready", ready or proc.stderr.read()
        return proc
    except BaseException:
        stop(proc)
        raise


def stop(proc, sig=signal.SIGTERM):
    if proc.poll() is None:
        proc.send_signal(sig)
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise


def invoke(*args, want=0, binary=fixture, path=sock, role="client"):
    result = subprocess.run([binary, role, path, *args], cwd=root, capture_output=True, text=True, timeout=12)
    assert result.returncode == want, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout


def ctl(*args, want=0):
    return json.loads(invoke("--json", *args, want=want))


if sys.argv[2] == "--measure":
    for role in ["baseline", "server"] * 3:
        proc = start(role)
        try:
            print(role, flush=True)
            subprocess.run(["footprint", "-p", str(proc.pid)], text=True, check=True)
            subprocess.run(["top", "-l", "4", "-s", "1", "-pid", str(proc.pid),
                            "-stats", "pid,cpu,idlew", "-ncols", "3"], text=True, check=True)
        finally:
            stop(proc)
    sys.exit()

assert ctl("status", want=3)["error"]["code"] == "unavailable"
marker = root / "ran-child"
assert ctl("run", "--", "/usr/bin/touch", str(marker), want=3)["error"]["code"] == "unavailable"
assert ctl("run", "--timeout", "0", "--", "/usr/bin/true", want=2)["error"]["code"] == "usage"
assert not marker.exists()
assert ctl("does-not-exist", want=2)["error"]["code"] == "unknown_action"
long_name = root / ("x" * 104)
assert "过长" in invoke("--json", "status", want=3, path=long_name)

server = start("no-snapshot")
try:
    reply = ctl("config", "export", "snapshot.json", "--snapshot", want=1)
    assert reply["error"]["code"] == "not_implemented"
    assert not (root / "snapshot.json").exists()
    error = ctl("run", "--", "/usr/bin/touch", str(marker), want=1)["error"]
    assert "缺少测试回滚或恢复命令" in error["message"] and not marker.exists()
    assert not list(sock.parent.glob("alwaysconnect-run-*"))
finally:
    stop(server)

server = start("server")
watch = None
try:
    assert stat.S_IMODE(sock.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(sock.stat().st_mode) == 0o600
    inode = sock.stat().st_ino
    contender = subprocess.run([fixture, "server", sock], capture_output=True, timeout=5)
    assert contender.returncode == 3 and sock.stat().st_ino == inode
    assert ctl("status")["connection"]["state"] == "disconnected"
    assert ctl("version")["result"]["version"] == "0.0.1"
    assert ctl("split", "status")["result"] == {"include_direct_rules": True}
    assert ctl("diag", "snapshot", "--redact")["result"] == {"redact": True}
    assert ctl("diag", "incidents", "0a12b34c", "--last", "3")["result"] == {"id": "0a12b34c", "last": 3}
    assert ctl("logs", "--source", "app", "--since", "10m", "--redact")["result"] == {
        "source": "app", "since": "10m", "redact": True,
    }
    assert ctl("logs", "--source", "system", want=2)["error"]["code"] == "usage"
    traffic = ctl("traffic", "--via", "proxy", "--query", "example")["result"]
    assert traffic["matched_rows"] == 1 and traffic["rows"][0]["process"] == "curl"
    assert "代理\tcurl\texample.com (198.19.0.1)" in invoke("traffic", "--via", "proxy")
    assert ctl("traffic", "--via", "bogus", want=2)["error"]["code"] == "usage"
    assert json.loads(invoke("split", "status")) == {}
    actions = ctl("actions")["result"]["actions"]
    action_ids = {action["id"] for action in actions}
    assert {"watch", "run"} <= action_ids
    assert ctl("config", "import", "snapshot.json", "--snapshot")["result"]["args"] == {
        "path": str(root.resolve() / "snapshot.json"), "snapshot": True,
    }
    assert ctl("config", "import", "--replace-dns", "share.toml")["result"]["args"] == {
        "path": str(root.resolve() / "share.toml"), "replace_dns": True,
    }
    for action in actions:
        if action["kind"] != "write" or action["id"] == "run":
            continue
        command = list(action["cli"])
        for arg in action["args"]:
            if not arg["required"]:
                continue
            if arg["flag"]:
                command.append(arg["flag"])
            command.append(arg.get("values", ["test"])[0] if arg["kind"] != "bool" else "on")
        if action["id"] == "app.quit":
            assert ctl(*command, want=1)["error"]["message"] == "quit fixture"
        else:
            assert ctl(*command)["result"]["action"] == action["id"], command
    assert "已断开" in invoke("status")
    assert ctl("wait", "--until", "direct", "--timeout", "0")["ok"]
    assert ctl("wait", "--until", "connected", "--timeout", "0", want=5)["error"]["code"] == "timeout"
    assert ctl("wait", "--until", "holding", "--timeout", "-1", want=2)["error"]["code"] == "usage"

    for other in [root / "adhoc", root / "other"]:
        reply = json.loads(invoke("{}", binary=other, role="raw"))
        assert reply["error"]["code"] == "rejected", reply
        assert json.loads(invoke("--json", "status", want=4, binary=other))["error"]["code"] == "rejected"
    for raw in ['{"v":2,"action":"status","args":{}}',
                '{"v":1,"action":"status","args":{"extra":true}}',
                '{"v":1,"action":"run","args":{"operation":"arm"}}',
                '{"v":1,"action":"run","args":{"operation":"disarm","deadline":20}}',
                '{"v":1,"action":"run","args":{"command":"ignored"}}']:
        assert json.loads(invoke(raw, role="raw"))["error"]["code"] == "usage"
    assert json.loads(invoke(role="oversized"))["error"]["code"] == "usage"
    raw = '{"v":1,"action":"run","args":{"operation":"arm","deadline":20}}'
    assert json.loads(invoke(raw, role="raw"))["result"] == {"operation": "arm", "deadline": 20}
    lock = os.open(sock.parent / "run.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert "另一个" in ctl("run", "--", "/usr/bin/touch", str(marker), want=1)["error"]["message"]
        assert not marker.exists()
    finally:
        os.close(lock)

    # A multi-write reply reaches the requested path, with private mode
    # and no clobber if the name exists or points at another file.
    exported = root / "settings with spaces.toml"
    assert ctl("config", "export", str(exported))["result"]["path"] == str(exported)
    assert exported.stat().st_size == 256 * 1024
    assert stat.S_IMODE(exported.stat().st_mode) == 0o600
    assert ctl("config", "export", str(exported), want=1)["error"]["code"] == "failed"
    symlink = root / "existing-link"
    symlink.symlink_to(exported)
    assert ctl("diag", "export", str(symlink), want=1)["error"]["code"] == "failed"
    assert symlink.is_symlink()
    assert exported.stat().st_size == 256 * 1024
    diagnostic = root / '诊断 "报告".txt'
    diagnostic.write_text("old report")
    diagnostic.chmod(0o644)
    original = root / "linked-original.txt"
    os.link(diagnostic, original)
    assert ctl("diag", "export", diagnostic.name)["result"]["path"] == diagnostic.name
    assert diagnostic.read_text() == "x" * (256 * 1024)
    assert stat.S_IMODE(diagnostic.stat().st_mode) == 0o600
    assert original.read_text() == "old report"
    assert ctl("diag", "export", str(root), want=1)["error"]["code"] == "failed"
    assert not list(root.glob(".alwaysconnect-export.*"))

    snapshot = root / "snapshot with spaces.json"
    reply = ctl("config", "export", "--snapshot", snapshot.name)
    assert Path(reply["result"]["path"]).resolve() == snapshot.resolve()
    assert json.loads(snapshot.read_text()) == {"snapshot_fixture": True}
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    assert ctl("config", "export", snapshot.name, "--snapshot", want=1)["error"]["code"] == "failed"
    raw = '{"v":1,"action":"config.export","args":{"path":"relative.json","snapshot":true}}'
    assert json.loads(invoke(raw, role="raw"))["error"]["code"] == "usage"

    watch = subprocess.Popen([fixture, "client", sock, "watch", "--json"], stdout=subprocess.PIPE)
    first = json.loads(read_ready(watch.stdout))
    assert first["status"]["connection"]["state"] == "disconnected"
    server.send_signal(signal.SIGUSR1)
    second = json.loads(read_ready(watch.stdout))
    assert second["status"]["connection"]["state"] == "connected" and second["t"] >= first["t"]
    assert ctl("wait", "--until", "connected", "--timeout", "0")["ok"]

    # One clean shutdown and one crash. A restart may replace the stale
    # socket, and must retain any unrelated file at that path.
    stop(server)
    assert not sock.exists()
    watch.wait(timeout=5)
    assert watch.returncode == 0
    server = start("server")
    stop(server, signal.SIGKILL)
    assert sock.exists()
    server = start("server")
    assert ctl("status")["connection"]["state"] == "disconnected"
    stop(server)
    sock.write_text("unrelated")
    collision = subprocess.run([fixture, "server", sock], capture_output=True, timeout=5)
    assert collision.returncode == 3 and sock.read_text() == "unrelated"
    sock.unlink()

    # The client authenticates the server too.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as fake:
        fake.bind(str(sock))
        fake.listen()
        assert ctl("status", want=4)["error"]["code"] == "rejected"
finally:
    stop(server)
    if watch is not None:
        stop(watch)

server = start("server-run-old")
try:
    error = ctl("run", "--", "/usr/bin/touch", str(marker), want=1)["error"]
    assert "更新后台服务" in error["message"] and not marker.exists()
    assert ctl("status")["fixture_run_events"] == ["config.export", "arm"]
    # The retired host network receipt flag (§108.5) is a usage error.
    ctl("run", "--require-host-network-restore", "--", "/usr/bin/touch", str(marker), want=2)
    assert not marker.exists()
    assert ctl("status")["fixture_run_events"] == ["config.export", "arm"]
    assert not list(sock.parent.glob("alwaysconnect-run-*"))
finally:
    stop(server)

server = start("server-run")
try:
    # A loopback port we own without a listener deterministically refuses
    # the HTTPS probe. The fixture, not the installed App, handles recover.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocked:
        blocked.bind(("127.0.0.1", 0))
        url = f"https://127.0.0.1:{blocked.getsockname()[1]}"
        invoke("run", "--timeout", "6", "--max-offline", "2", "--probe", url,
               "--", "/bin/sh", "-c", '"$1" client "$2" config set local.fixture changed && exit 23',
               "sh", str(fixture), str(sock), want=23)
    state = ctl("status")
    assert state["fixture_setting"] == "original"
    assert state["fixture_run_events"] == ["config.export", "arm", "config.set", "config.import", "cleanup"]
    assert not list(sock.parent.glob("alwaysconnect-run-*"))
finally:
    stop(server)

# Turned away: the client says why, however soon the App hangs up.
server = start("hangs-up")
try:
    answers = [json.loads(subprocess.run([fixture, "client", sock, "--json", "status"], capture_output=True,
                                         text=True, timeout=15).stdout)["error"]["message"] for _ in range(60)]
    assert set(answers) == {"fixture turned the client away"}, answers
finally:
    stop(server)
sock.unlink()

server = start("server-offline")
try:
    offline = ctl("status")
    assert offline["connection"]["state"] == "reconnecting"
    assert offline["connection"]["pause_reason"] == "no_network"
    assert "等待网络恢复（暂停重连）" in invoke("status")
finally:
    stop(server)

print("PASS control socket, signatures, read/write dispatch, snapshots and guarded tests")
PY
DONE=1
