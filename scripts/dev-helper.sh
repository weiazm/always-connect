#!/bin/bash
# Development install of the privileged Helper, for builds WITHOUT a
# developer team (DESIGN.md §20.11). SMAppService only registers
# daemons from a properly signed App; an ad-hoc build cannot use it,
# so this installs the same daemon the classic way: a root-owned copy
# of the Helper in /Library/PrivilegedHelperTools and a LaunchDaemon
# plist declaring the same Mach service the App connects to.
#
# The installed Helper accepts only the App signed with its own
# certificate (DESIGN.md §36.3); an ad-hoc build accepts no App, so
# sign local builds with scripts/dev-signing-identity.sh. Never use
# alongside an SMAppService-installed Helper (same label).
#
# Usage (as root):
#   sudo scripts/dev-helper.sh install [helper]
#                                         copy the Helper (default: the
#                                         .local-build App's), load daemon.
#                                         The App runs this itself from its
#                                         bundle, behind the macOS admin
#                                         password dialog (DESIGN.md §21.8)
#   sudo scripts/dev-helper.sh uninstall  restore network, unload, remove files
#   sudo scripts/dev-helper.sh recover    restore the local network only:
#                                         routes/DNS from the ledger, empty the
#                                         pf anchor, clear held state
#   scripts/dev-helper.sh status          daemon state + held-network files
#   scripts/dev-helper.sh log             follow the daemon log
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LABEL=com.alwaysconnect.app.helper
BIN=/Library/PrivilegedHelperTools/$LABEL
PLIST=/Library/LaunchDaemons/$LABEL.plist
OCDIR=/Library/PrivilegedHelperTools/AlwaysConnect-openconnect
ENGDIR="/Library/Application Support/AlwaysConnect-proxy-engine"
HYDIR="/Library/Application Support/AlwaysConnect-hysteria-client"
HYOLD=/Library/PrivilegedHelperTools/AlwaysConnect-hysteria
HYRUN="/Library/Application Support/AlwaysConnect-hysteria"
LOGDIR=/Library/Logs/AlwaysConnect
SUPPORT="/Library/Application Support/AlwaysConnect"
ANCHOR=com.apple/300.AlwaysConnect
FALLBACK_LABEL=com.alwaysconnect.app.network-fallback
FALLBACK_PLIST="/Library/LaunchDaemons/$FALLBACK_LABEL.plist"
FALLBACK_DIR="$SUPPORT/network-fallback"

need_root() {
    [ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
}

# >>> service-swap (scripts/service-swap-test.sh runs these with a stub launchctl)
# `launchctl bootout` can return while the old service is still exiting:
# seen when the service itself started this update (DESIGN.md §69.12),
# it took 2 s more. A bootstrap in that window fails with "Operation
# already in progress" and leaves no service at all, so wait until
# launchd has removed it (up to 15 s), and retry the bootstrap.
stop_service() {
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    local i
    for i in $(seq 1 30); do
        launchctl print "system/$LABEL" >/dev/null 2>&1 || return 0
        sleep 0.5
    done
    echo "the old service is still loaded after 15 s" >&2
}

service_disabled() {
    local out
    out=$(launchctl print-disabled system 2>/dev/null || true)
    printf '%s\n' "$out" | grep -Eq "\"$LABEL\"[[:space:]]*=>[[:space:]]*(disabled|true)"
}

start_service() {
    if service_disabled; then
        echo "SERVICE_DISABLED_IN_LOGIN_ITEMS: 后台服务已在系统设置的「登录项与扩展」中被关闭，请先在那里重新打开" >&2
        return 78
    fi
    local i
    for i in $(seq 1 9); do
        launchctl bootstrap system "$PLIST" 2>/dev/null && return 0
        sleep 1
    done
    launchctl bootstrap system "$PLIST"
}

kickstart_service() {
    local i
    for i in 1 2; do
        launchctl kickstart "system/$LABEL" 2>/dev/null && return 0
        sleep 1
    done
    launchctl kickstart "system/$LABEL"
}

# The swap of the service as a launchd job of its own (DESIGN.md §69.15).
# When the service updates itself after the user's approval, it starts
# this script, and launchd ends everything a service started once that
# service exits: on 2026-11-26 the script died right after stopping the
# old service and the new one was never loaded. The files are installed
# first, with the old service still running; then this job, which no
# service owns, stops the old one and loads the new.
SWAP_LABEL=com.alwaysconnect.app.service-swap
SWAP_PLIST="$SUPPORT/service-swap.plist"
SWAP_SCRIPT="$SUPPORT/service-swap.sh"
ROLLBACK_DIR="$SUPPORT/install-rollback"

# Root-private, fixed-slot rollback store (DESIGN §121.6): never reads
# arbitrary paths from disk; restores only the five fixed installed targets.
valid_rollback_dir() {
    local slot
    [ -n "${SUPPORT:-}" ] && [ -d "$SUPPORT" ] && [ ! -L "$SUPPORT" ] || return 1
    [ "$(stat -f %Lp "$SUPPORT" 2>/dev/null)" = "700" ] || return 1
    [ -d "$ROLLBACK_DIR" ] && [ ! -L "$ROLLBACK_DIR" ] || return 1
    [ "$(stat -f %Lp "$ROLLBACK_DIR" 2>/dev/null)" = "700" ] || return 1
    [ -f "$ROLLBACK_DIR/active" ] && [ ! -L "$ROLLBACK_DIR/active" ] || return 1
    [ "$(stat -f %Lp "$ROLLBACK_DIR/active" 2>/dev/null)" = "600" ] || return 1
    [ "$(cat "$ROLLBACK_DIR/active" 2>/dev/null)" = "install-rollback-v1" ] || return 1
    if [ "$(id -u)" -eq 0 ]; then
        [ "$(stat -f %u "$SUPPORT" 2>/dev/null)" = "0" ] || return 1
        [ "$(stat -f %u "$ROLLBACK_DIR" 2>/dev/null)" = "0" ] || return 1
        [ "$(stat -f %u "$ROLLBACK_DIR/active" 2>/dev/null)" = "0" ] || return 1
    fi
    for slot in bin oc eng plist ver; do
        [ ! -L "$ROLLBACK_DIR/$slot" ] && [ ! -L "$ROLLBACK_DIR/$slot.absent" ] || return 1
        if [ -e "$ROLLBACK_DIR/$slot" ] && [ -e "$ROLLBACK_DIR/$slot.absent" ]; then
            return 1
        fi
        if [ "$(id -u)" -eq 0 ]; then
            if [ -e "$ROLLBACK_DIR/$slot" ] && [ "$(stat -f %u "$ROLLBACK_DIR/$slot" 2>/dev/null)" != "0" ]; then
                return 1
            fi
            if [ -e "$ROLLBACK_DIR/$slot.absent" ] && [ "$(stat -f %u "$ROLLBACK_DIR/$slot.absent" 2>/dev/null)" != "0" ]; then
                return 1
            fi
        fi
    done
}

cleanup_rollback_dir() {
    [ -n "${ROLLBACK_DIR:-}" ] && [ ! -L "$ROLLBACK_DIR" ] || return 0
    rm -rf "$ROLLBACK_DIR"
}

restore_one_slot() {
    local slot="$1" dst_path="$2"
    [ -n "$dst_path" ] || return 0
    if [ -e "$ROLLBACK_DIR/$slot" ]; then
        [ ! -L "$ROLLBACK_DIR/$slot" ] || return 1
        if [ "$(id -u)" -eq 0 ] && [ "$(stat -f %u "$ROLLBACK_DIR/$slot" 2>/dev/null)" != "0" ]; then
            return 1
        fi
        rm -rf "$dst_path"
        mv "$ROLLBACK_DIR/$slot" "$dst_path" || return 1
    elif [ -e "$ROLLBACK_DIR/$slot.absent" ]; then
        [ -f "$ROLLBACK_DIR/$slot.absent" ] && [ ! -L "$ROLLBACK_DIR/$slot.absent" ] || return 1
        if [ "$(id -u)" -eq 0 ] && [ "$(stat -f %u "$ROLLBACK_DIR/$slot.absent" 2>/dev/null)" != "0" ]; then
            return 1
        fi
        rm -rf "$dst_path"
    fi
}

restore_from_rollback() {
    valid_rollback_dir || return 1
    local failed=0
    restore_one_slot bin "${BIN:-}" || failed=1
    restore_one_slot oc "${OCDIR:-}" || failed=1
    restore_one_slot eng "${ENGDIR:-}" || failed=1
    restore_one_slot plist "${PLIST:-}" || failed=1
    restore_one_slot ver "${SUPPORT:-}/installed-version" || failed=1
    [ "$failed" = 0 ] || return 1
    cleanup_rollback_dir
}

cleanup_legacy_hysteria_dirs() {
    [ -n "${HYDIR:-}" ] && [ ! -L "$HYDIR" ] && rm -rf "$HYDIR" || true
    [ -n "${HYOLD:-}" ] && [ ! -L "$HYOLD" ] && rm -rf "$HYOLD" || true
    [ -n "${HYRUN:-}" ] && [ ! -L "$HYRUN" ] && rm -rf "$HYRUN" || true
}

inside_service() {
    local pid=$$ i command
    for i in 1 2 3 4 5 6 7 8; do
        pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
        [ -n "$pid" ] && [ "$pid" -gt 1 ] 2>/dev/null || return 1
        command=$(ps -o command= -p "$pid" 2>/dev/null)
        case "$command" in "$BIN"|"$BIN "*) return 0 ;; esac
    done
    return 1
}

# Root-private copies only (SUPPORT is root's, 0700): root never runs
# anything from a place others can write.
start_swap_job() {
    launchctl bootout "system/$SWAP_LABEL" 2>/dev/null || true
    cp "$0" "$SWAP_SCRIPT"
    chown root:wheel "$SWAP_SCRIPT"
    chmod 700 "$SWAP_SCRIPT"
    cat > "$SWAP_PLIST" <<SWAPJOB
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$SWAP_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>$SWAP_SCRIPT</string>
    <string>swap</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>$LOGDIR/service-update.log</string>
  <key>StandardErrorPath</key>
  <string>$LOGDIR/service-update.log</string>
</dict>
</plist>
SWAPJOB
    chown root:wheel "$SWAP_PLIST"
    chmod 644 "$SWAP_PLIST"
    launchctl bootstrap system "$SWAP_PLIST"
}

mark_service_update() {
    local marker
    marker=$(mktemp "$SUPPORT/.service-update.XXXXXXXX") || return 0
    mv -f "$marker" "$SUPPORT/service-update.pending" || true
}

swap_service() {
    mark_service_update
    stop_service
    # An older daemon did not take its openconnect down on SIGTERM. HUP:
    # leave without logging the session off, so the App's reconnect can
    # reuse the cookie (DESIGN.md §26.17).
    pkill -HUP -f "^[^ ]*/openconnect .*alwaysconnect-vpnc\.sh" 2>/dev/null || true
    # Start and verify the replacement service before discarding rollback
    # backups or deleting legacy Hysteria2 directories (no RunAtLoad, §25.6).
    if start_service && kickstart_service; then
        if valid_rollback_dir; then
            cleanup_rollback_dir
            cleanup_legacy_hysteria_dirs
        fi
        return 0
    fi
    # Replacement failed to bootstrap or kickstart: unload it and restore the
    # previous working installation if a verified root-private backup exists.
    stop_service
    if restore_from_rollback; then
        if [ -n "${PLIST:-}" ] && [ -f "$PLIST" ]; then
            start_service >/dev/null 2>&1 && kickstart_service >/dev/null 2>&1 || true
        fi
    fi
    return 1
}
# <<< service-swap

# >>> network-fallback (scripts/network-fallback-test.sh)
prepare_network_fallback() {
    local directory
    for directory in "$SUPPORT" "$FALLBACK_DIR" "$FALLBACK_DIR/pending"; do
        [ ! -L "$directory" ] || return 1
        install -d -o root -g wheel -m 700 "$directory"
    done
    fallback_stage=$(mktemp -d "$FALLBACK_DIR/.install.XXXXXXXX")
    trap 'rm -rf "$fallback_stage"' EXIT

    # App and service installs have already verified a root-private snapshot
    # in RootBootstrap. Manual sudo installs take and verify their own copy.
    if [ "${1:-}" != --verified-snapshot ]; then
        local app snap link target links_file
        app=$(cd "$(dirname "$src")/../../.." && pwd -P)
        snap="$fallback_stage/AlwaysConnect.app"
        ditto "$app" "$snap"
        links_file="$fallback_stage/links.nul"
        /usr/bin/find "$snap" -type l -print0 > "$links_file" || return 1
        while IFS= read -r -d '' link; do
            target=$(/usr/bin/readlink "$link") || return 1
            case "$target" in
                /*|..|../*|*/../*|*/..) echo "App 包含不安全的外部链接，已停止" >&2; return 1 ;;
            esac
        done < "$links_file"
        /bin/rm -f "$links_file" || return 1
        chown -R root:wheel "$snap" || return 1
        /bin/chmod -R go-w "$snap" || return 1
        codesign --verify --strict --deep -R='certificate leaf[subject.CN] exists' "$snap"
        src="$snap/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
    fi
    local resources
    resources="$(cd "$(dirname "$src")/../.." && pwd -P)/Resources"
    install -o root -g wheel -m 700 "$resources/reset-network.sh" "$fallback_stage/reset-network.sh"
}

install_network_fallback() {
    cat > "$fallback_stage/job.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$FALLBACK_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string>
    <string>network-fallback</string>
  </array>
  <key>WatchPaths</key>
  <array><string>$FALLBACK_DIR/pending</string></array>
  <!-- A nonempty queue also starts the job if launchd missed a change. -->
  <key>QueueDirectories</key>
  <array><string>$FALLBACK_DIR/pending</string></array>
</dict>
</plist>
EOF
    chown root:wheel "$fallback_stage/job.plist"
    chmod 644 "$fallback_stage/job.plist"
    plutil -lint -s "$fallback_stage/job.plist"
    mv -f "$fallback_stage/reset-network.sh" "$FALLBACK_DIR/reset-network.sh"
    mv -f "$fallback_stage/job.plist" "$FALLBACK_PLIST"
    # Preserve a worker and its pending deadline across a service update.
    launchctl print "system/$FALLBACK_LABEL" >/dev/null 2>&1 ||
        launchctl bootstrap system "$FALLBACK_PLIST"
}
# <<< network-fallback

# >>> install-components (scripts/service-swap-test.sh runs these with stubs)
verify_install_sources() {
    local contents resources
    [ -f "$src" ] && [ -x "$src" ] || { echo "missing helper binary: $src" >&2; return 1; }
    contents="$(cd "$(dirname "$src")/../.." && pwd -P)"
    resources="$contents/Resources"
    install_oc_src="$resources/openconnect"
    install_eng_src="$resources/proxy-engine"
    install_info_plist="$contents/Info.plist"
    [ -x "$install_oc_src/bin/openconnect" ] || { echo "missing bundled openconnect: $install_oc_src/bin/openconnect" >&2; return 1; }
    [ -x "$install_oc_src/bin/alwaysconnect-gate" ] || { echo "missing bundled alwaysconnect-gate: $install_oc_src/bin/alwaysconnect-gate" >&2; return 1; }
    [ -x "$install_eng_src/bin/alwaysconnect-proxy" ] || { echo "missing bundled alwaysconnect-proxy: $install_eng_src/bin/alwaysconnect-proxy" >&2; return 1; }
    install_helper_cdhash=$(codesign -d --verbose=4 "$src" 2>&1 | sed -n 's/^CDHash=\([0-9a-f]\{40\}\)$/\1/p')
    [ "${#install_helper_cdhash}" -eq 40 ] || { echo 'cannot read helper CDHash' >&2; return 1; }
}

cleanup_install_stage() {
    rm -rf "${stage_bin:-}" "${stage_oc:-}" "${stage_eng:-}" "${stage_plist:-}" "${stage_ver:-}"
}

prepare_rollback_dir() {
    [ -n "${SUPPORT:-}" ] && [ ! -L "$SUPPORT" ] || return 1
    install -d -o root -g wheel -m 700 "$SUPPORT"
    [ ! -L "$ROLLBACK_DIR" ] || return 1
    # If an earlier deferred/interrupted update left a verified rollback backup
    # of the last confirmed working installation, keep those slot backups intact
    # so a second overlapping install cannot overwrite them with an unverified build,
    # and cancel any pending swap job from the earlier round before touching files.
    if valid_rollback_dir; then
        launchctl bootout "system/$SWAP_LABEL" 2>/dev/null || true
        [ ! -L "$SWAP_PLIST" ] && rm -f "$SWAP_PLIST" || true
        [ ! -L "$SWAP_SCRIPT" ] && rm -f "$SWAP_SCRIPT" || true
        return 0
    fi
    # A leftover non-symlink directory that failed validation (e.g. interrupted
    # before writing the active marker) must not permanently block future installs.
    if [ -e "$ROLLBACK_DIR" ]; then
        if [ "$(id -u)" -eq 0 ] && [ "$(stat -f %u "$ROLLBACK_DIR" 2>/dev/null)" != "0" ]; then
            return 1
        fi
        rm -rf "$ROLLBACK_DIR"
    fi
    install -d -o root -g wheel -m 700 "$ROLLBACK_DIR"
    printf 'install-rollback-v1\n' > "$ROLLBACK_DIR/active"
    chown root:wheel "$ROLLBACK_DIR/active"
    chmod 600 "$ROLLBACK_DIR/active"
}

rollback_install_components() {
    if [ "${from_service:-0}" = 0 ]; then
        stop_service >/dev/null 2>&1 || true
    fi
    local restored=0
    restore_from_rollback && restored=1 || true
    cleanup_install_stage
    if [ "${from_service:-0}" = 0 ] && { [ "${stopped_old_service:-0}" = 1 ] || [ "$restored" = 1 ]; } && [ -f "$PLIST" ]; then
        start_service >/dev/null 2>&1 && kickstart_service >/dev/null 2>&1 || true
    fi
}

stage_install_components() {
    local suffix="$$"
    mkdir -p "$(dirname "$BIN")" "$(dirname "$PLIST")" "$(dirname "$OCDIR")" "$(dirname "$ENGDIR")" "$LOGDIR" "$SUPPORT"
    chmod 700 "$LOGDIR" "$SUPPORT"

    stage_bin="$BIN.new.$suffix"
    stage_oc="$OCDIR.new.$suffix"
    stage_eng="$ENGDIR.new.$suffix"
    stage_plist="$PLIST.new.$suffix"
    stage_ver=""
    cleanup_install_stage

    install -o root -g wheel -m 755 "$src" "$stage_bin"

    cp -R "$install_oc_src" "$stage_oc"
    chown -R root:wheel "$stage_oc"
    chmod -R go-w "$stage_oc"

    cp -R "$install_eng_src" "$stage_eng"
    chown -R root:wheel "$stage_eng"
    chmod -R go-w "$stage_eng"
    chmod 755 "$stage_eng" "$stage_eng/bin" "$stage_eng/bin/alwaysconnect-proxy"

    local version=""
    if [ -f "$install_info_plist" ]; then
        version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$install_info_plist" 2>/dev/null || true)
    fi
    if [ -n "$version" ]; then
        stage_ver="$SUPPORT/installed-version.new.$suffix"
        printf '%s\n' "$version" > "$stage_ver"
        chown root:wheel "$stage_ver"
        chmod 600 "$stage_ver"
    fi

    local debug_env=""
    if [ "${ALWAYSCONNECT_DEBUG_CHILD_OUTPUT:-}" = 1 ]; then
        debug_env='    <key>ALWAYSCONNECT_DEBUG_CHILD_OUTPUT</key>
    <string>1</string>
'
    fi
    cat > "$stage_plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$LABEL</string>
  <key>AlwaysConnectHelperCDHash</key>
  <string>$install_helper_cdhash</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string>
    <string>daemon</string>
  </array>
  <key>MachServices</key>
  <dict>
    <key>$LABEL</key>
    <true/>
  </dict>
  <key>EnvironmentVariables</key>
  <dict>
    <!-- This service can update itself after the user's approval (§69.11);
         the App reads this world-readable plist to know it may ask. -->
    <key>ALWAYSCONNECT_SERVICE_UPDATE</key>
    <string>1</string>
${debug_env}  </dict>
  <key>StandardErrorPath</key>
  <string>$LOGDIR/helper.log</string>
  <key>KeepAlive</key>
  <dict>
    <key>Crashed</key>
    <true/>
  </dict>
</dict>
</plist>
EOF
    chown root:wheel "$stage_plist"
    chmod 644 "$stage_plist"
    plutil -lint -s "$stage_plist"
}

swap_one_slot() {
    local slot="$1" src_path="$2" dst_path="$3"
    [ ! -L "$ROLLBACK_DIR/$slot" ] && [ ! -L "$ROLLBACK_DIR/$slot.absent" ] || return 1
    # Preserve an existing verified backup from an unfinished earlier update
    # instead of replacing it with the unverified target currently on disk.
    if [ -e "$ROLLBACK_DIR/$slot" ] || [ -f "$ROLLBACK_DIR/$slot.absent" ]; then
        rm -rf "$dst_path"
    elif [ -e "$dst_path" ]; then
        mv "$dst_path" "$ROLLBACK_DIR/$slot" || return 1
    else
        : > "$ROLLBACK_DIR/$slot.absent" || return 1
        chown root:wheel "$ROLLBACK_DIR/$slot.absent"
        chmod 600 "$ROLLBACK_DIR/$slot.absent"
    fi
    mv "$src_path" "$dst_path" || return 1
}

commit_install_components() {
    stopped_old_service=0
    install_rollback_armed=1
    prepare_rollback_dir || { install_rollback_armed=0; return 1; }

    # Stop the old daemon only after all new components are verified and staged.
    if [ "${from_service:-0}" = 0 ]; then
        if launchctl print "system/$LABEL" >/dev/null 2>&1; then
            mark_service_update
            stopped_old_service=1
        fi
        stop_service
        pkill -HUP -f "^[^ ]*/openconnect .*alwaysconnect-vpnc\.sh" 2>/dev/null || true
    fi

    swap_one_slot bin "$stage_bin" "$BIN" || { rollback_install_components; install_rollback_armed=0; return 1; }
    swap_one_slot oc "$stage_oc" "$OCDIR" || { rollback_install_components; install_rollback_armed=0; return 1; }
    swap_one_slot eng "$stage_eng" "$ENGDIR" || { rollback_install_components; install_rollback_armed=0; return 1; }
    swap_one_slot plist "$stage_plist" "$PLIST" || { rollback_install_components; install_rollback_armed=0; return 1; }
    if [ -n "${stage_ver:-}" ]; then
        swap_one_slot ver "$stage_ver" "$SUPPORT/installed-version" || { rollback_install_components; install_rollback_armed=0; return 1; }
    fi

    if [ "${from_service:-0}" = 1 ]; then
        # Leave $ROLLBACK_DIR and legacy Hysteria2 dirs intact until the
        # independent swap job confirms start_service && kickstart_service.
        start_swap_job || { rollback_install_components; install_rollback_armed=0; return 1; }
        install_rollback_armed=0
        cleanup_install_stage
        return 0
    fi

    if ! (start_service && kickstart_service); then
        rollback_install_components
        install_rollback_armed=0
        return 1
    fi

    install_rollback_armed=0
    cleanup_rollback_dir
    cleanup_install_stage
    cleanup_legacy_hysteria_dirs
}
# <<< install-components

recover() {
    # Both recovery entry points stop the writer before replaying cleanup.
    local reset
    reset="$(cd "$(dirname "$0")" && pwd)/reset-network.sh"
    /bin/bash "$reset" --from-app
}

case "${1:-}" in
install)
    need_root
    src=${2:-"$ROOT/.local-build/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"}
    [ -x "$src" ] || { echo "build first: scripts/build-local.sh" >&2; exit 1; }
    install_rollback_armed=0
    fallback_stage=""
    prepare_network_fallback "${3:-}"
    trap '
        if [ "${install_rollback_armed:-0}" = 1 ]; then
            rollback_install_components || true
        else
            cleanup_install_stage || true
        fi
        [ -n "${fallback_stage:-}" ] && rm -rf "$fallback_stage" || true
    ' EXIT
    # Pre-validate all required components (Helper, openconnect, alwaysconnect-gate,
    # alwaysconnect-proxy, and Helper CDHash) BEFORE touching any installed files.
    verify_install_sources
    # Started by the service itself: stage and swap files, leaving daemon restart
    # to an independent launchd job that outlives the old service.
    from_service=0
    inside_service && from_service=1
    stage_install_components
    install_network_fallback
    commit_install_components
    echo "openconnect: $(head -2 "$OCDIR/VERSIONS" 2>/dev/null | tail -1 || echo installed)"
    echo "proxy-engine: $(head -1 "$ENGDIR/VERSIONS" 2>/dev/null || echo installed)"
    if [ "$from_service" = 1 ]; then
        echo "installed; a separate job swaps the service in a moment"
    else
        echo "installed; log: sudo tail -f $LOGDIR/helper.log"
    fi
    ;;
swap)
    # The job started by an update from the service (start_swap_job).
    need_root
    echo "$(date '+%F %T') swapping the service"
    swap_rc=0
    swap_service || { swap_rc=$?; echo "the new service did not load (exit $swap_rc)" >&2; }
    rm -f "$SWAP_PLIST" "$SWAP_SCRIPT"
    # Last: removing this job ends this script.
    launchctl bootout "system/$SWAP_LABEL" 2>/dev/null || true
    exit "$swap_rc"
    ;;
uninstall)
    need_root
    launchctl bootout "system/$FALLBACK_LABEL" 2>/dev/null || true
    rm -f "$FALLBACK_PLIST"
    rm -rf "$FALLBACK_DIR"
    recover
    stop_service
    launchctl bootout "system/$SWAP_LABEL" 2>/dev/null || true
    rm -f "$PLIST" "$BIN" "$SWAP_PLIST" "$SWAP_SCRIPT"
    rm -rf "$OCDIR" "$ENGDIR" "$ROLLBACK_DIR" "$HYDIR" "$HYOLD" "$HYRUN"
    echo "uninstalled (log kept in $LOGDIR)"
    ;;
recover)
    need_root
    recover
    ;;
status)
    launchctl print system/$LABEL 2>/dev/null | grep -E "^\s*(state|pid|last exit code) =" || echo "daemon not loaded"
    for f in guard.json pf-release-token pf-state.json route-state route-ledger; do
        [ -e "$SUPPORT/$f" ] && echo "held: $SUPPORT/$f present" || true
    done
    ;;
log)
    exec sudo tail -f "$LOGDIR/helper.log"
    ;;
*)
    sed -n '2,25p' "$0"
    exit 2
    ;;
esac
