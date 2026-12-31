#!/bin/bash
# Script assertions only: never run the generated privileged bootstrap.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
swiftc -O -parse-as-library "$ROOT/Sources/Shared/PrivatePipe.swift" "$ROOT/core/target/release/libalwaysconnect_core.a" "$ROOT/Sources/App/AppIdentity.swift" "$ROOT/Sources/App/AdminScript.swift" \
    "$ROOT/Sources/Shared/RootBootstrap.swift" "$ROOT/Sources/App/PrivilegedBundle.swift" "$ROOT/core/scripts/PrivilegedBundleTest.swift" -o "$WORK/test"
SIM="$WORK/sim"
mkdir -p "$SIM/App.app/Contents/Resources" "$SIM/support/network-fallback" "$SIM/bin" "$SIM/tmp"
"$WORK/test" "$WORK/bootstrap.sh" "$WORK/update.sh" "$WORK/version-check.sh" "$WORK/recover.sh" "$WORK/recover-newer.sh" "$SIM"
bash -n "$WORK/bootstrap.sh"
bash -n "$WORK/update.sh"
bash -n "$WORK/recover.sh"
bash -n "$WORK/recover-newer.sh"
bash -n "$SIM/recover-sim.sh"
echo 'PASS bootstrap and recover shell syntax (not executed)'

# Behavioral fail-closed test for RootBootstrap.recoverScript(preferInstalled: false) (§153.4):
# Failures in readlink, chown, chmod, find or codesign must NEVER execute any
# script and must NEVER fall back to the older installed copy; bundled exit 2
# must NOT be mistaken for snapshot-unavailable; only missing bundle or
# mktemp/ditto failure (e.g. full disk) may fall back to the verified installed copy.
cat > "$SIM/App.app/Contents/Resources/reset-network.sh" <<'SH'
#!/bin/bash
echo "bundled" >> "$SIM_LOG"
exit "${BUNDLED_RC:-0}"
SH
ln -s "reset-network.sh" "$SIM/App.app/Contents/Resources/safe-link"
cat > "$SIM/support/network-fallback/reset-network.sh" <<'SH'
#!/bin/bash
echo "installed" >> "$SIM_LOG"
exit 0
SH
touch "$SIM/helper"
chmod 700 "$SIM/App.app/Contents/Resources/reset-network.sh" "$SIM/support/network-fallback/reset-network.sh" "$SIM/helper"
cat > "$SIM/bin/stat" <<'SH'
#!/bin/bash
case "$2" in
    %u) echo 0 ;;
    %Lp) echo 700 ;;
    *) /usr/bin/stat "$@" ;;
esac
SH
cat > "$SIM/bin/mktemp" <<'SH'
#!/bin/bash
[ "${FAIL_CMD:-}" = mktemp ] && exit 1
/usr/bin/mktemp "$@"
SH
cat > "$SIM/bin/ditto" <<'SH'
#!/bin/bash
[ "${FAIL_CMD:-}" = ditto ] && exit 1
/usr/bin/ditto "$@"
SH
cat > "$SIM/bin/find" <<'SH'
#!/bin/bash
[ "${FAIL_CMD:-}" = find ] && exit 1
/usr/bin/find "$@"
SH
cat > "$SIM/bin/readlink" <<'SH'
#!/bin/bash
[ "${FAIL_CMD:-}" = readlink ] && exit 1
/usr/bin/readlink "$@"
SH
cat > "$SIM/bin/chown" <<'SH'
#!/bin/bash
[ "${FAIL_CMD:-}" = chown ] && exit 1
exit 0
SH
cat > "$SIM/bin/chmod" <<'SH'
#!/bin/bash
if [ "${FAIL_CMD:-}" = chmod ]; then
    for a in "$@"; do [ "$a" = "-R" ] && exit 1; done
fi
/bin/chmod "$@"
SH
cat > "$SIM/bin/codesign" <<'SH'
#!/bin/bash
if [ "${FAIL_CMD:-}" = codesign ]; then
    for a in "$@"; do [ "$a" = "--deep" ] && exit 1; done
fi
exit 0
SH
chmod 755 "$SIM/bin/"*
python3 - "$SIM/recover-sim.sh" "$SIM/recover-sim-stubbed.sh" "$SIM/bin" "$SIM/tmp" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
sbin, stmp = sys.argv[3], sys.argv[4]
for old, new in [
    ("/usr/bin/stat", f"{sbin}/stat"),
    ("/usr/bin/mktemp", f"{sbin}/mktemp"),
    ("/usr/bin/ditto", f"{sbin}/ditto"),
    ("/usr/bin/find", f"{sbin}/find"),
    ("/usr/bin/readlink", f"{sbin}/readlink"),
    ("/usr/sbin/chown", f"{sbin}/chown"),
    ("/bin/chmod", f"{sbin}/chmod"),
    ("/usr/bin/codesign", f"{sbin}/codesign"),
    ("/private/tmp", stmp),
]:
    s = s.replace(old, new)
Path(sys.argv[2]).write_text(s)
PY
# 1..5: readlink, chown, chmod, find, codesign failures must fail closed,
# execute nothing, and NEVER emit the execution marker AC_RESET_STARTED=1.
for fail in readlink chown chmod find codesign; do
    : > "$SIM/ran.log"
    rc=0
    out=$(SIM_LOG="$SIM/ran.log" FAIL_CMD="$fail" /bin/bash "$SIM/recover-sim-stubbed.sh" 2>&1) || rc=$?
    [ "$rc" -ne 0 ] || { echo "FAIL recover-newer succeeded when $fail failed"; exit 1; }
    [ ! -s "$SIM/ran.log" ] || { echo "FAIL recover-newer executed $(cat "$SIM/ran.log") when $fail failed"; exit 1; }
    if printf '%s\n' "$out" | grep -qx 'AC_RESET_STARTED=1'; then
        echo "FAIL recover-newer emitted AC_RESET_STARTED=1 when $fail failed"; exit 1
    fi
done
# 6: bundled script exiting 2 must emit AC_RESET_STARTED=1, propagate 2, and
# NEVER fall back to the old installed script.
: > "$SIM/ran.log"
rc=0
out=$(SIM_LOG="$SIM/ran.log" BUNDLED_RC=2 /bin/bash "$SIM/recover-sim-stubbed.sh" 2>&1) || rc=$?
[ "$rc" -eq 2 ] || { echo "FAIL bundled exit 2 returned $rc"; exit 1; }
[ "$(cat "$SIM/ran.log")" = "bundled" ] || { echo "FAIL bundled exit 2 ran: $(cat "$SIM/ran.log")"; exit 1; }
printf '%s\n' "$out" | grep -qx 'AC_RESET_STARTED=1' || { echo "FAIL bundled exit 2 missing AC_RESET_STARTED=1"; exit 1; }
# 7..8: full-disk snapshot failures (ditto / mktemp) fall back to verified installed script with marker.
for fail in ditto mktemp; do
    : > "$SIM/ran.log"
    out=$(SIM_LOG="$SIM/ran.log" FAIL_CMD="$fail" /bin/bash "$SIM/recover-sim-stubbed.sh" 2>&1)
    [ "$(cat "$SIM/ran.log")" = "installed" ] || { echo "FAIL $fail did not fall back to installed: $(cat "$SIM/ran.log")"; exit 1; }
    printf '%s\n' "$out" | grep -qx 'AC_RESET_STARTED=1' || { echo "FAIL $fail fallback missing AC_RESET_STARTED=1"; exit 1; }
done
# 9: missing/moved bundle falls back to verified installed script with marker.
mv "$SIM/App.app" "$SIM/Moved.app"
: > "$SIM/ran.log"
out=$(SIM_LOG="$SIM/ran.log" /bin/bash "$SIM/recover-sim-stubbed.sh" 2>&1)
[ "$(cat "$SIM/ran.log")" = "installed" ] || { echo "FAIL moved bundle did not fall back to installed: $(cat "$SIM/ran.log")"; exit 1; }
printf '%s\n' "$out" | grep -qx 'AC_RESET_STARTED=1' || { echo "FAIL moved bundle fallback missing AC_RESET_STARTED=1"; exit 1; }
mv "$SIM/Moved.app" "$SIM/App.app"
# 10: happy path runs the newer bundled script with marker, not the old installed copy.
: > "$SIM/ran.log"
out=$(SIM_LOG="$SIM/ran.log" /bin/bash "$SIM/recover-sim-stubbed.sh" 2>&1)
[ "$(cat "$SIM/ran.log")" = "bundled" ] || { echo "FAIL happy path ran: $(cat "$SIM/ran.log")"; exit 1; }
printf '%s\n' "$out" | grep -qx 'AC_RESET_STARTED=1' || { echo "FAIL happy path missing AC_RESET_STARTED=1"; exit 1; }
echo 'PASS recover-newer fails closed on readlink/chown/chmod/find/codesign and only falls back on full-disk or moved App'
# The service's own update (§69.11) refuses older versions: run only the
# version check, on a fake snapshot, never the bootstrap.
for case in "0.2.9 0.2.9 ok" "0.3.0 0.2.9 ok" "0.2.10 0.2.9 ok" "1.0 0.9.9 ok" "0.2.8 0.2.9 stop" "0.2 0.2.1 stop" "x.1 0.2.9 stop" "'' 0.2.9 stop"; do
    set -- $case
    app="$WORK/v/AlwaysConnect.app"; rm -rf "$WORK/v"; mkdir -p "$app/Contents"
    new=${1//\'/}
    if [ -n "$new" ]; then
        /usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string $new" "$app/Contents/Info.plist" >/dev/null
    fi
    got=$(app="$app" MIN="$2" bash -c 'set -euo pipefail; source "$0"; echo ok' "$WORK/version-check.sh" 2>/dev/null || echo stop)
    [ "$got" = "$3" ] || { echo "FAIL version check $1 vs $2: $got"; exit 1; }
done
echo 'PASS update refuses older or unreadable versions, takes equal and newer'
# An ad-hoc bundle cannot satisfy the root bootstrap's certificate pin.
APP="$WORK/AlwaysConnect.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
printf 'int main(void){return 0;}' | cc -x c - -o "$APP/Contents/MacOS/AlwaysConnect"
cat >"$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.alwaysconnect.app</string>
<key>CFBundleExecutable</key><string>AlwaysConnect</string>
</dict></plist>
PLIST
echo 'exit 0' >"$APP/Contents/Resources/dev-helper.sh"
codesign --force --sign - "$APP" 2>/dev/null
if codesign --verify --strict --deep -R='certificate leaf = H"0123456789abcdef0123456789abcdef01234567"' "$APP" 2>/dev/null; then
    echo 'FAIL ad-hoc bundle accepted by certificate pin'; exit 1
fi
echo 'PASS ad-hoc snapshot refused by real codesign requirement'
echo 'changed' >>"$APP/Contents/Resources/dev-helper.sh"
if codesign --verify --strict --deep "$APP" 2>/dev/null; then
    echo 'FAIL changed resource accepted'; exit 1
fi
echo 'PASS changed bundled script refused by real codesign verification'

# F-33 (DESIGN §140.3): VpncScript skips rewriting when an owner-private 0700
# script already matches byte-for-byte, and refuses to reuse tampered or wrong-mode copies.
cat > "$WORK/VpncReuseTest.swift" <<'SWIFT'
import Darwin
import Foundation

enum TestSeam { static var supportDir: URL? = nil }

@main
struct VpncReuseTest {
    static func main() throws {
        let dir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
            .appendingPathComponent("vpnc-dir", isDirectory: true)
        let first = try VpncScript.install(to: dir)
        var before = stat()
        precondition(stat(first, &before) == 0)
        // Lock the directory read-only (simulating a full disk that refuses new temp files).
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path) }
        let second = try VpncScript.install(to: dir)
        var after = stat()
        precondition(stat(second, &after) == 0)
        precondition(first == second && before.st_ino == after.st_ino, "unchanged script must be reused without rewriting")

        // Wrong mode (0755) must NOT be reused: it tries to rewrite and fails in the 0500 dir.
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: first)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        var threw = false
        do { _ = try VpncScript.install(to: dir) } catch { threw = true }
        precondition(threw, "world-readable script must not be silently reused")

        // Modified content must NOT be reused.
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        try Data("# tampered\n".utf8).write(to: URL(fileURLWithPath: first))
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: first)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        threw = false
        do { _ = try VpncScript.install(to: dir) } catch { threw = true }
        precondition(threw, "tampered script must not be silently reused")
        print("PASS VpncScript skips rewrite when identical and rejects tampered or loose-mode copies")
    }
}
SWIFT
swiftc -O -parse-as-library "$ROOT/Sources/Helper/VpncScript.swift" "$WORK/VpncReuseTest.swift" -o "$WORK/vpnc-reuse-test"
"$WORK/vpnc-reuse-test" "$WORK"

# F-33 (DESIGN §140.3): CertificateRelay classifies out-of-space errors cleanly.
cat > "$WORK/DiskFullErrorTest.swift" <<'SWIFT'
import Darwin
import Foundation

@main
struct DiskFullErrorTest {
    static func main() {
        precondition(CertificateRelay.isOutOfSpaceError(CocoaError(.fileWriteOutOfSpace)))
        precondition(CertificateRelay.isOutOfSpaceError(POSIXError(.ENOSPC)))
        let wrapped = NSError(domain: "test", code: 1, userInfo: [NSUnderlyingErrorKey: POSIXError(.ENOSPC)])
        precondition(CertificateRelay.isOutOfSpaceError(wrapped))
        precondition(!CertificateRelay.isOutOfSpaceError(POSIXError(.EACCES)))
        precondition(CertificateRelay.isOutOfSpaceStderr("write error: No space left on device\n"))
        precondition(!CertificateRelay.isOutOfSpaceStderr("permission denied"))
        precondition(CertificateRelay.RelayError.diskFull.errorDescription?.contains("磁盘空间不足") == true)
        print("PASS CertificateRelay out-of-space classification")
    }
}
SWIFT
swiftc -O -parse-as-library \
    "$ROOT/Sources/Shared/Observability.swift" \
    "$ROOT/Sources/Shared/PhysicalConnectivity.swift" \
    "$ROOT/Sources/App/CertificateRelay.swift" \
    "$ROOT/Sources/App/CertificateRelay+Port.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" \
    "$WORK/DiskFullErrorTest.swift" -o "$WORK/disk-full-test"
"$WORK/disk-full-test"
DONE=1
