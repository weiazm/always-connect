#!/bin/bash
# The fake tunnel emits a real engine hook. Give that hook a working test
# firewall even when the runner cannot load PF and never touch the host anchor.
set -eu
[ "$(id -u)" != 0 ] || exit 77
root=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$root"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
cp "$(dirname "$0")/fake-pfctl.sh" "$root/pfctl"
child_rc=0
ALWAYSCONNECT_TEST_ROOT="$root" "$@" || child_rc=$?
DONE=1
exit "$child_rc"
