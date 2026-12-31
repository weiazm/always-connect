# Sourced at the top of tests that run install/uninstall/recovery scripts or
# write user settings (DESIGN.md §168). Needs ROOT. Not a program.
#
# Re-runs the calling test inside scripts/test_jail.py. Judged by what the
# kernel allows, never by a variable alone: a leaked AC_TEST_JAIL cannot turn
# the sandbox off. TEST_JAIL_ARGS may hold extra --allow/--allow-tool pairs.
if [ "$(uname)" = Darwin ]; then
    test_jail_home=$(eval echo "~$(id -un)")
    if [ -w "$test_jail_home" ] || [ -w /Applications ]; then
        if [ -n "${AC_TEST_JAIL:-}" ]; then
            echo "FAIL $0: AC_TEST_JAIL is set but real paths are writable" >&2
            exit 1
        fi
        exec python3 -I "$ROOT/scripts/test_jail.py" ${TEST_JAIL_ARGS[@]+"${TEST_JAIL_ARGS[@]}"} -- /bin/bash "$0" "$@"
    fi
    unset test_jail_home
fi
