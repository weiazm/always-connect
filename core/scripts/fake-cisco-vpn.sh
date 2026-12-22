#!/bin/bash
# Stand-in for Cisco's `vpn` CLI (DESIGN.md §21.4), shaped after the
# 2026-11-03 transcripts: `>> state: X` lines, the Username/Password
# prompts, "Login error." on a rejected login, `vpn stats` Server
# Address. State lives in $FAKE_CISCO_DIR/state. Password "good"
# connects, "bad" is rejected ("Login error."), "noapprove" lets the
# approval expire ("Login failed." after a while), "quickfail" gets
# "Login failed." at once, "pushfail" fails after the password went in
# (a push was sent), anything else fails before the login form
# (gateway unreachable).
DIR=${FAKE_CISCO_DIR:?}
STATE=$(cat "$DIR/state" 2>/dev/null || echo Disconnected)
banner() { printf '\n  >> state: Unknown\nVPN>   >> state: %s\nVPN>   >> registered with local VPN subsystem.\n' "$STATE"; }
case "${1:-}" in
state) banner ;;
stats) banner; printf '[ Address Information ]\n    Server Address:              198.51.100.9\n' ;;
disconnect) echo cancel >> "$DIR/cancellations"; banner; echo Disconnected > "$DIR/state"; printf '  >> state: Disconnecting\n  >> state: Disconnected\n' ;;
-s)
    banner
    read -r cmd || exit 1
    echo "$cmd" >> "$DIR/commands"
    printf 'VPN> %s\n  >> contacting host for login information...\n' "$cmd"
    MODE=$(cat "$DIR/mode" 2>/dev/null || echo "")
    case "$MODE" in
    certfail)
        # The banner may mention a previous session before the current failure.
        printf '  >> state: Connected\n  >> state: Disconnected\n  >> error: Certificate validation failure.'
        exit 1 ;;
    certfail-conflicting)
        # Simulate an old daemon status and a contradictory final CLI line.
        echo Connected > "$DIR/state"
        printf '  >> error: Certificate validation failure.\n'
        sleep 2
        touch "$DIR/certificate-complete"
        printf '  >> Login error.\n  >> state: Connected\n'
        exit 0 ;;
    stale-success)
        # The command claims success, but the daemon has already lost the tunnel.
        printf '  >> state: Connected\n'
        exit 0 ;;
    stale-after-rejection)
        # A later CLI call still sees the old session without authenticating.
        echo Connected > "$DIR/state"
        printf '  >> state: Connected\n'
        exit 0 ;;
    flaky)
        printf '  >> error: The VPN connection failed due to unsuccessful domain name resolution.\nVPN> '
        read -r _rest || true
        exit 0 ;;
    esac
    if [ "$MODE" = password-before-username ]; then
        printf '\nPassword: '
        if read -r repeated; then echo extra > "$DIR/repeated-input"; fi
        exit 0
    fi
    if [ "$MODE" = group-banner ] || [ "$MODE" = banner-username ]; then
        if [ "$MODE" = banner-username ]; then
            printf '\n  >> Connection Banner\n  >> Username:Enter your account\nPassword:Enter your password\n'
        fi
        printf '\n  >> Please enter your username and password.\n0) Staff\n1) Normal\nGroup: [Staff] '
        read -r grp || exit 1
        echo "$grp" > "$DIR/group"
        if [ "$grp" != "Normal" ]; then
            printf '\n  >> Login failed.\nVPN> '
            read -r _rest || true
            exit 0
        fi
        printf '\nUsername: [default] '
    else
        printf '\n  >> Please enter your username and password.\nGroup: Staff\n\nUsername: [default] '
    fi
    read -r user || exit 1
    if [ "$MODE" = password-prompt ]; then
        # A CLI may change input readers between username and password.
        # Reject queued password data until its real password prompt exists.
        printf '\n  >> Password: \nPassword:Enter your password\n'
        if read -r -t 1 premature; then
            echo premature > "$DIR/password-order"
            printf '\n  >> Login error.\n'
            exit 0
        fi
        touch "$DIR/password-requested"
    fi
    if [ "$MODE" = repeat-username ]; then
        printf '\nUsername: [default] '
        if read -r repeated; then echo extra > "$DIR/repeated-input"; fi
        exit 0
    fi
    printf '\nPassword: '
    read -r pass || exit 1
    if [ "$MODE" = password-prompt ]; then echo prompted > "$DIR/password-order"; fi
    if [ "$MODE" = repeat-password ] || [ "$MODE" = repeat-password-certfail ]; then
        printf '\nPassword: '
        if read -r repeated; then echo extra > "$DIR/repeated-input"; fi
        if [ "$MODE" = repeat-password-certfail ]; then
            printf '\n  >> error: Certificate validation failure.'
        fi
        exit 0
    fi
    if [ "$MODE" = banner-username ] && [ "$user" != "u" ]; then
        printf '\n  >> Login failed.\nVPN> '
        read -r _rest || true
        exit 0
    fi
    # Quick failure arrives immediately, well below the 0.5s test threshold.
    # Expiry still waits 0.3 + 1s, clearly above that same threshold.
    case "$pass" in
    fast)
        if [ "$MODE" = group-banner ]; then
            printf '\nAuthorized users only.\naccept? [y/n]: '
            read -r accept || exit 1
            echo "$accept" > "$DIR/banner"
            if [ "$accept" != "y" ]; then
                printf '\n  >> error: Banner declined.\n'
                exit 1
            fi
        fi
        echo Connected > "$DIR/state"
        printf '  >> state: Connecting\n  >> notice: Establishing VPN session...\n  >> state: Connected\nVPN> goodbye...\n'
        exit 0 ;;
    quickfail)
        printf '\n  >> Login failed.\n'
        # Close output but retain the process for 1s: reaping time must
        # not turn this immediate rejection into approval expiration.
        exec 1>&- 2>&-
        sleep 1
        exit 0 ;;
    esac
    sleep 0.3
    case "$pass" in
    slow) echo Connecting > "$DIR/state"; exec sleep 30 ;;
    good) sleep 1; echo Connected > "$DIR/state"
          printf '  >> state: Connecting\n  >> notice: Establishing VPN session...\n  >> state: Connected\nVPN> goodbye...\n' ;;
    bad)  printf '\n  >> Login error.\nVPN> '; read -r _rest || true ;;
    noapprove) sleep 1; printf '\n  >> Login failed.\nVPN> '; read -r _rest || true ;;
    *)    printf '\n  >> error: The VPN connection failed: no response from the gateway.\nVPN> '; read -r _rest || true ;;
    esac
    ;;
esac
