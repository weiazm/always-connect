#!/bin/bash
# The update check (DESIGN.md §三十三, §一百四十二): the App's UpdateChecker
# and the Rust decision against a local server standing in for GitHub's
# releases list. Touches no network beyond 127.0.0.1 and no App preferences
# (a scratch defaults suite). Verification level: CI harness.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
SERVER=""
# The scratch suite's emptied plist file stays behind otherwise.
SUITE_PLIST="$HOME/Library/Preferences/com.alwaysconnect.update-check-test.plist"
DONE=0
trap 'rc=$?; [ -n "$SERVER" ] && kill $SERVER 2>/dev/null; defaults delete com.alwaysconnect.update-check-test >/dev/null 2>&1 || true; rm -f "$SUITE_PLIST"; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
swiftc -O -D ALWAYSCONNECT_TEST_ENV -parse-as-library "$ROOT/Sources/Shared/PrivatePipe.swift" "$ROOT/Sources/Shared/TestEnvOverrides.swift" "$ROOT/Sources/App/UpdateChecker.swift" "$ROOT/Sources/App/AppQuit.swift" "$ROOT/core/scripts/UpdateCheckTest.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" -o "$WORK/test" 2>&1 | grep -v "built for newer" || true

mkdir -p "$WORK/www"
python3 - "$WORK/www" <<'PY'
import json, pathlib, sys
www = pathlib.Path(sys.argv[1])

def rel(tag, draft=False, pre=False, body="notes"):
    return {
        "tag_name": tag,
        "html_url": f"https://github.com/o/r/releases/tag/{tag}",
        "draft": draft,
        "prerelease": pre,
        "name": tag,
        "body": body,
        "assets": [],
    }

def dump(name, payload):
    (www / name).write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

dump("releases.json", [
    rel("v9.0.0", draft=True),
    rel("v0.2.0-beta.1", pre=True, body="### 主要变化\n- **预发布首项**：说明\n"),
    rel("v0.1.0", pre=True),
])
dump("later.json", [
    rel("v0.3.0", body="### 主要变化\n- **正式版首项**：说明\n- **正式版二项**：说明\n"),
    rel("v0.2.0-beta.1", pre=True, body="### 主要变化\n- **预发布首项**：说明\n"),
    rel("v0.1.0", pre=True),
])
(www / "notfound.json").write_text(
    '{"message":"Not Found","documentation_url":"https://docs.github.com/rest","status":"404"}',
    encoding="utf-8",
)
# Several newer releases at once (current 0.3.0 is absent -> truncated).
dump("several.json", [
    rel("v0.9.0", body="### 主要变化\n- **九版亮点**：说明\n- **九版二项**：说明\n"),
    rel("v0.5.0", body="### 主要变化\n- **五版亮点**：说明\n- **五版二项**：说明\n"),
    rel("v0.4.0", body="## What's Changed\n* auto"),
])
# Editable feed: first version of notes, later mutated in-place by UpdateCheckTest.
dump("editable.json", [
    rel("v0.10.0", body="### 主要变化\n- **初版标题**：说明\n- **初版第二条**：说明\n- **初版第三条**：说明\n- **初版第四条**：说明\n"),
    rel("v0.9.0", body="### 主要变化\n- **九版亮点**：说明\n"),
])
# Multi-version complete list (current 0.10.0 present).
dump("multi.json", [
    rel("v0.15.0", body="### 主要变化\n- **十五版改动一**：说明\n- **十五版改动二**：说明\n"),
    rel("v0.14.0", body="### 主要变化\n- **十四版改动一**：说明\n"),
    rel("v0.13.0", body="## What's Changed\n* no section"),
    rel("v0.12.0", body="### 主要变化\n- **十二版改动一**：说明\n"),
    rel("v0.11.0", body="### 主要变化\n- **十一版改动一**：说明\n"),
    rel("v0.10.0", body=""),
])
PY

# A stand-in for GitHub's ETag: an unchanged list answers 304.
cat > "$WORK/server.py" <<'PY'
import hashlib, http.server, sys
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        path = self.translate_path(self.path)
        try:
            body = open(path, "rb").read()
        except OSError:
            self.send_error(404); return
        tag = '"' + hashlib.md5(body).hexdigest() + '"'
        with open(sys.argv[3], "a") as log:
            log.write(self.path + " " + ("304" if self.headers.get("If-None-Match") == tag else "200") + "\n")
        if self.headers.get("If-None-Match") == tag:
            self.send_response(304); self.send_header("ETag", tag); self.end_headers(); return
        self.send_response(200); self.send_header("ETag", tag)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass
http.server.SimpleHTTPRequestHandler.directory = sys.argv[2]
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])),
    lambda *a, **k: Handler(*a, directory=sys.argv[2], **k)).serve_forever()
PY

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
CLOSED=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 "$WORK/server.py" "$PORT" "$WORK/www" "$WORK/requests.log" >"$WORK/server.log" 2>&1 &
SERVER=$!
disown "$SERVER"
for _ in $(seq 1 40); do nc -z 127.0.0.1 "$PORT" 2>/dev/null && break; sleep 0.25; done
AC_REQUEST_LOG="$WORK/requests.log" AC_WWW_DIR="$WORK/www" "$WORK/test" "http://127.0.0.1:$PORT/" "http://127.0.0.1:$CLOSED/releases"
DONE=1
