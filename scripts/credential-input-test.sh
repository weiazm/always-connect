#!/bin/bash
# Unit test for CredentialInput password/username/group/server line-break sanitization (DESIGN §146.6).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library \
  "$ROOT/Sources/Shared/CredentialInput.swift" \
  "$ROOT/core/scripts/CredentialInputTest.swift" \
  -o "$WORK/CredentialInputTest"
"$WORK/CredentialInputTest"
DONE=1
