#!/bin/bash
# Unit test for CredentialInput password/username/group/server line-break sanitization (DESIGN §147.1).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library \
  "$ROOT/Sources/Shared/CredentialInput.swift" \
  "$ROOT/core/scripts/CredentialInputTest.swift" \
  -o "$WORK/CredentialInputTest"
"$WORK/CredentialInputTest"
