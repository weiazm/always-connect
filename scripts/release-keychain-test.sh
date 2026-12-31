#!/bin/bash
# scripts/release-keychain.sh with a throwaway identity (DESIGN.md §79.3):
# import, sign, delete, exactly as the release jobs run it, but no secrets.
# GitHub Actions only: the script replaces the user keychain search list
# (this test puts it back afterwards).
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "CI only: it changes the keychain search list" >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
ORIG=$(security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//')
DONE=0
restore() {
    local rc=$?
    set +e
    local IFS=$'\n'
    # shellcheck disable=SC2086
    security list-keychains -d user -s $ORIG
    rm -rf "$W"
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    exit "$rc"
}
trap restore EXIT
NAME="AlwaysConnect Release Keychain Test"
cat >"$W/c.cnf" <<CNF
[req]
distinguished_name=dn
prompt=no
[dn]
CN=$NAME
[ext]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
CNF
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$W/k.pem" -out "$W/c.pem" \
    -config "$W/c.cnf" -extensions ext 2>/dev/null
/usr/bin/openssl pkcs12 -export -inkey "$W/k.pem" -in "$W/c.pem" \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -out "$W/i.p12" -passout pass:ci-only
CERTIFICATE_P12=$(base64 < "$W/i.p12" | tr -d '\n') CERTIFICATE_PASSWORD=ci-only \
    RUNNER_TEMP="$W" GITHUB_ENV="$W/env" "$ROOT/scripts/release-keychain.sh" import
# shellcheck disable=SC1091
set -a; . "$W/env"; set +a
[ -f "$SIGNING_KEYCHAIN" ] || { echo "FAIL no keychain"; exit 1; }
[ ! -e "$SIGNING_DIR/identity.p12" ] || { echo "FAIL the decoded identity file was left behind"; exit 1; }
security find-identity -p codesigning "$SIGNING_KEYCHAIN" | grep -q "\"$NAME\"" || { echo "FAIL identity not imported"; exit 1; }
cp /usr/bin/true "$W/signed"
codesign --force --sign "$NAME" --timestamp=none "$W/signed"
codesign -d -r- "$W/signed" 2>&1 | grep -q 'certificate leaf' || { echo "FAIL not signed with the imported certificate"; exit 1; }
echo "PASS import and sign"
SIGNING_KEYCHAIN="$SIGNING_KEYCHAIN" SIGNING_DIR="$SIGNING_DIR" "$ROOT/scripts/release-keychain.sh" delete
[ ! -e "$SIGNING_KEYCHAIN" ] && [ ! -e "$SIGNING_DIR" ] || { echo "FAIL keychain or directory left behind"; exit 1; }
echo "PASS delete"
DONE=1
