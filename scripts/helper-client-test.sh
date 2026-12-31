#!/bin/bash
# Who may talk to the root background service (DESIGN.md §36.3):
# only the App signed with the same certificate as the service.
# Binaries are signed with a real certificate (lib-test-identity.sh:
# the local dev identity, or a throwaway one in CI). A second
# certificate is stood in for by a requirement naming another leaf
# hash. The live XPC path (listener refusal, per-message audit-token
# check) needs the real Mac: mac-proof I21.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
# shellcheck source=scripts/lib-test-identity.sh
. "$ROOT/scripts/lib-test-identity.sh"
DONE=0
trap 'rc=$?; test_identity_cleanup; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
FAILS=0
ok() { echo "PASS $1"; }
no() { echo "FAIL $1"; FAILS=$((FAILS+1)); }

swiftc -O -parse-as-library "$ROOT/Sources/Shared/ClientRequirement.swift" \
    "$ROOT/core/scripts/ClientRequirementTest.swift" -o "$WORK/test"
"$WORK/test" unit || FAILS=$((FAILS+1))

test_identity_setup "$WORK"
NAME=$TEST_SIGN_NAME

printf 'int main(void){return 0;}\n' > "$WORK/t.c"
cc "$WORK/t.c" -o "$WORK/bin"
sign() { # out identity id
    cp "$WORK/bin" "$WORK/$1"
    codesign --force --sign "$2" --identifier "$3" "$WORK/$1" 2>/dev/null
}
sign helperA "$NAME" com.alwaysconnect.app.helper
sign appA    "$NAME" com.alwaysconnect.app
sign otherA  "$NAME" com.example.other
sign appAdhoc - com.alwaysconnect.app
sign helperAdhoc - com.alwaysconnect.app.helper

REQ=$("$WORK/test" req "$WORK/helperA")
case "$REQ" in
    'identifier "com.alwaysconnect.app" and certificate leaf = H"'*) ok "self-signed service pins its own certificate" ;;
    *) no "requirement from a self-signed service: $REQ" ;;
esac
"$WORK/test" check "$WORK/appA" "$REQ" && ok "App with the same certificate is accepted" || no "same-certificate App refused"
OTHER=$(printf '%s' "$REQ" | sed -E 's/H"[0-9a-f]{40}"/H"0123456789abcdef0123456789abcdef01234567"/')
"$WORK/test" check "$WORK/appA" "$OTHER" && no "App accepted by a service with another certificate" || ok "another certificate is refused"
"$WORK/test" check "$WORK/otherA" "$REQ" && no "other program with the same certificate accepted" || ok "other identifier is refused"
"$WORK/test" check "$WORK/appAdhoc" "$REQ" && no "ad-hoc App accepted" || ok "ad-hoc App is refused"
[ "$("$WORK/test" req "$WORK/helperAdhoc")" = none ] && ok "ad-hoc service accepts nobody" || no "ad-hoc service derived a requirement"

# Exercise the running service's component check (§104), without executing
# any of the component fixtures or touching an installed background service.
cp "$WORK/test" "$WORK/test-adhoc"
codesign --force --sign "$NAME" "$WORK/test" 2>/dev/null
cat >"$WORK/component.c" <<'EOF'
const char component_marker[] = "original-component-content";
int main(void) { return component_marker[0] == 'o' ? 0 : 1; }
EOF
cc "$WORK/component.c" -o "$WORK/openconnect"
cc -dynamiclib "$WORK/component.c" -o "$WORK/libopenconnect.dylib"
codesign --force --sign "$NAME" "$WORK/openconnect" 2>/dev/null
codesign --force --sign "$NAME" "$WORK/libopenconnect.dylib" 2>/dev/null

check_component() { # expected exit code, label, target
    local status=0
    "$WORK/test" bundled "$3" || status=$?
    [ "$status" -eq "$1" ] && ok "$2" || no "$2 (exit $status)"
}
check_component 0 "same-signer OpenConnect accepted" "$WORK/openconnect"
check_component 0 "same-signer library accepted" "$WORK/libopenconnect.dylib"
check_component 1 "different signer refused" /usr/bin/true
check_component 1 "ad-hoc component refused" "$WORK/appAdhoc"
cp "$WORK/openconnect" "$WORK/unsigned"
codesign --remove-signature "$WORK/unsigned"
check_component 1 "unsigned component refused" "$WORK/unsigned"
status=0
"$WORK/test-adhoc" bundled "$WORK/openconnect" || status=$?
[ "$status" -eq 1 ] && ok "ad-hoc service cannot approve a component" || no "ad-hoc service did not reject with exit 1"

python3 - "$WORK/openconnect" "$WORK/libopenconnect.dylib" <<'PY'
from pathlib import Path
import sys

for filename in sys.argv[1:]:
    path = Path(filename)
    original = path.read_bytes()
    marker = b"original-component-content\0"
    assert original.count(marker) == 1
    path.write_bytes(original.replace(marker, b"modified-component-content\0"))
PY
check_component 1 "OpenConnect modified after verification refused" "$WORK/openconnect"
check_component 1 "library modified after verification refused" "$WORK/libopenconnect.dylib"

[ $FAILS -eq 0 ] && echo "ALL PASS" || { echo "FAILS=$FAILS"; exit 1; }
DONE=1
