#!/bin/bash
# Ordinary-user private pipe/socketpair and Process stdio checks. No VPN or
# system route/PF operation; only short local children and anonymous IPC.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
cat > "$WORK/Test.swift" <<'SWIFT'
import Foundation
import Darwin

@main enum Test {
    static func main() throws {
        guard let input=PrivatePipe(), let output=PrivatePipe(), let errors=PrivatePipe() else { fatalError("private pipe unavailable") }
        for handle in [input.fileHandleForReading,input.fileHandleForWriting,output.fileHandleForReading,output.fileHandleForWriting] {
            precondition(fcntl(handle.fileDescriptor,F_GETFD)&FD_CLOEXEC != 0)
        }
        let child=Process();child.executableURL=URL(fileURLWithPath:"/bin/sh")
        child.arguments=["-c", "IFS= read -r value; printf '%s' \"$value\"; printf 'diagnostic' >&2"]
        child.standardInput=input.fileHandleForReading
        child.standardOutput=output.fileHandleForWriting
        child.standardError=errors.fileHandleForWriting
        try child.run()
        try input.fileHandleForReading.close();try output.fileHandleForWriting.close();try errors.fileHandleForWriting.close()
        try input.fileHandleForWriting.write(contentsOf: Data("fixture-input\n".utf8));try input.fileHandleForWriting.close()
        let captured=output.fileHandleForReading.readDataToEndOfFile()
        let diagnostic=errors.fileHandleForReading.readDataToEndOfFile();child.waitUntilExit()
        precondition(child.terminationStatus==0 && captured==Data("fixture-input".utf8) && diagnostic==Data("diagnostic".utf8))
        guard let pair=PrivateDescriptors.pair(kind:1) else { fatalError("private duplex unavailable") }
        let copy=PrivateDescriptors.duplicate(pair[0]);precondition(copy>=0)
        for fd in pair+[copy] { precondition(fcntl(fd,F_GETFD)&FD_CLOEXEC != 0);Darwin.close(fd) }
        precondition(PrivateDescriptors.duplicate(-1)<0 && PrivateDescriptors.pair(kind:99)==nil)
        print("PASS private descriptors, explicit stdio and EOF")
    }
}
SWIFT
swiftc -O -parse-as-library "$ROOT/Sources/Shared/PrivatePipe.swift" "$WORK/Test.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" -o "$WORK/test" 2>"$WORK/build.log" || { cat "$WORK/build.log"; exit 1; }
python3 - "$WORK/test" <<'PY'
import subprocess,sys
subprocess.run([sys.argv[1]],check=True,timeout=15)
PY
DONE=1
