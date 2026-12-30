#!/bin/bash
# Script assertions only: never run the generated privileged bootstrap.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
swiftc -O -parse-as-library "$ROOT/Sources/Shared/PrivatePipe.swift" "$ROOT/core/target/release/libalwaysconnect_core.a" "$ROOT/Sources/App/AppIdentity.swift" "$ROOT/Sources/App/AdminScript.swift" \
    "$ROOT/Sources/Shared/RootBootstrap.swift" "$ROOT/Sources/App/PrivilegedBundle.swift" "$ROOT/core/scripts/PrivilegedBundleTest.swift" -o "$WORK/test"
"$WORK/test" "$WORK/bootstrap.sh" "$WORK/update.sh" "$WORK/version-check.sh" "$WORK/recover.sh" "$WORK/recover-newer.sh"
bash -n "$WORK/bootstrap.sh"
bash -n "$WORK/update.sh"
bash -n "$WORK/recover.sh"
bash -n "$WORK/recover-newer.sh"
echo 'PASS bootstrap and recover shell syntax (not executed)'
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
    "$ROOT/core/target/release/libalwaysconnect_core.a" \
    "$WORK/DiskFullErrorTest.swift" -o "$WORK/disk-full-test"
"$WORK/disk-full-test"
