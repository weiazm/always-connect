#!/bin/bash
# The release workflow's temporary signing keychain (DESIGN.md §47, §七十九),
# shared by the arm64 and the x86_64 packaging jobs. GitHub Actions only.
#
#   scripts/release-keychain.sh import   CERTIFICATE_P12 (base64) and
#                                        CERTIFICATE_PASSWORD from the
#                                        release environment's secrets
#   scripts/release-keychain.sh delete   always run at the end of the job
#
# import exports SIGNING_DIR and SIGNING_KEYCHAIN to later steps through
# GITHUB_ENV; delete removes both. The identity is the same existing
# release certificate in every job (install.sh's RELEASE_SIGNER).
set -euo pipefail
case "${1:-}" in
import)
    : "${CERTIFICATE_P12:?}" "${CERTIFICATE_PASSWORD:?}" "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}"
    umask 077
    SIGNING_DIR=$(mktemp -d "$RUNNER_TEMP/release-signing.XXXXXXXX")
    SIGNING_KEYCHAIN="$SIGNING_DIR/release.keychain-db"
    echo "SIGNING_DIR=$SIGNING_DIR" >> "$GITHUB_ENV"
    echo "SIGNING_KEYCHAIN=$SIGNING_KEYCHAIN" >> "$GITHUB_ENV"
    export SIGNING_FILE="$SIGNING_DIR/identity.p12"
    python3 -I -c 'import base64, os, pathlib; pathlib.Path(os.environ["SIGNING_FILE"]).write_bytes(base64.b64decode(os.environ["CERTIFICATE_P12"], validate=True))'
    keychain_password=$(openssl rand -hex 24)
    echo "::add-mask::$keychain_password"
    security create-keychain -p "$keychain_password" "$SIGNING_KEYCHAIN"
    security set-keychain-settings -lut 21600 "$SIGNING_KEYCHAIN"
    security unlock-keychain -p "$keychain_password" "$SIGNING_KEYCHAIN"
    security import "$SIGNING_FILE" -k "$SIGNING_KEYCHAIN" -P "$CERTIFICATE_PASSWORD" -T /usr/bin/codesign
    security list-keychains -d user -s "$SIGNING_KEYCHAIN"
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$SIGNING_KEYCHAIN" >/dev/null
    rm -f "$SIGNING_FILE"
    ;;
delete)
    if [ -n "${SIGNING_KEYCHAIN:-}" ]; then security delete-keychain "$SIGNING_KEYCHAIN" || true; fi
    if [ -n "${SIGNING_DIR:-}" ]; then rm -rf "$SIGNING_DIR"; fi
    ;;
*)
    echo "usage: $0 import|delete" >&2
    exit 2
    ;;
esac
