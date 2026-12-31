#!/bin/bash
# Unit test for HelperUpdateCoordinator deferral, single-flight concurrency exclusion, and auto-resume (DESIGN §146.7).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library \
  "$ROOT/Sources/Shared/HelperUpdateCoordinator.swift" \
  "$ROOT/core/scripts/HelperUpdateRaceTest.swift" \
  -o "$WORK/HelperUpdateRaceTest"
"$WORK/HelperUpdateRaceTest"

# Verify EVERY production caller of HelperUpdateCoordinator.request passes the
# live `helperUpdateSnapshot` (never a hardcoded empty Snapshot, review-a #2),
# and clearing `protectedLoginRetryPending` triggers deferred-update resumption.
python3 - "$ROOT" <<'PY'
from pathlib import Path
import re, sys

root = Path(sys.argv[1])
service_admin = (root / "Sources/App/HelperClient+ServiceAdmin.swift").read_text()
connection = (root / "Sources/App/HelperClient+Connection.swift").read_text()

# 1. Only `var helperUpdateSnapshot` may construct HelperUpdateCoordinator.Snapshot(...).
snapshot_ctors = re.findall(r"HelperUpdateCoordinator\.Snapshot\s*\(", service_admin)
assert len(snapshot_ctors) == 1, (
    f"Expected exactly 1 HelperUpdateCoordinator.Snapshot constructor (in helperUpdateSnapshot), "
    f"found {len(snapshot_ctors)} (hardcoded empty snapshot bypasses deferral!)"
)

# 2. Every `helperUpdateCoordinator.request(...)` across Sources/App must pass helperUpdateSnapshot.
requests = []
for swift_file in sorted((root / "Sources/App").glob("*.swift")):
    text = swift_file.read_text()
    for m in re.finditer(r"helperUpdateCoordinator\.request\(([^)]*)\)", text):
        requests.append((swift_file.name, m.group(1)))
assert len(requests) >= 2, f"Expected >=2 coordinator request call sites, found {requests}"
for fname, args in requests:
    assert "snapshot: helperUpdateSnapshot" in args or "snapshot: self.helperUpdateSnapshot" in args, (
        f"{fname}: helperUpdateCoordinator.request({args}) must pass live helperUpdateSnapshot"
    )

# 3. Clearing protectedLoginRetry notifies deferred helper updates promptly.
cancel_body = connection.split("func cancelProtectedLoginRetry()", 1)[1].split("\n    }", 1)[0]
assert "scheduleDeferredHelperUpdateCheck()" in cancel_body, (
    "cancelProtectedLoginRetry() must notify scheduleDeferredHelperUpdateCheck() when retry clears"
)
print("ok   all HelperUpdateCoordinator call sites use live snapshot & notify on retry clear")
PY
DONE=1
