#!/bin/bash
# The disposable macOS runner checks the production proxy-only session,
# system DNS, a real utun, upstream proxies and exit-protection paths.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "$(id -u)" = 0 ] || {
    echo "requires a disposable CI runner and root" >&2
    exit 2
}
CHECK="${1:?path to proxy-only-check}"
cleanup() {
    printf 'open\nremove State:/Network/Service/AlwaysConnect-Proxy/DNS\nclose\n' |
        /usr/sbin/scutil >/dev/null 2>&1 || true
}
trap cleanup EXIT
"$CHECK"
