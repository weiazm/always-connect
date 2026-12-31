#!/bin/bash
# Script-level assertions for scripts/uninstall.sh (DESIGN.md §31): runs
# it against a fake file system (ALWAYSCONNECT_UNINSTALL_ROOT) with every
# Mac-changing command logged instead of run. Proves the logic (what goes,
# what stays, the from-App detach and wait), not the effect on a real Mac.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
UNINSTALL="$ROOT/scripts/uninstall.sh"
WORK=$(mktemp -d /tmp/ac-uninstall-test.XXXXXX) || exit 1
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
FAILS=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
gone() { [ ! -e "$1" ] && pass "removed: ${1#$R}" || fail "still there: ${1#$R}"; }
kept() { [ -e "$1" ] && pass "kept: ${1#$R}" || fail "removed but must stay: ${1#$R}"; }
logged() { grep -qF -- "$1" "$R/commands.log" 2>/dev/null && pass "ran: $1" || fail "did not run: $1"; }
not_logged() { grep -qF -- "$1" "$R/commands.log" 2>/dev/null && fail "must not run: $1" || pass "not run: $1"; }

app_bundle() {  # path bundle-id
    mkdir -p "$1/Contents/MacOS"
    cat > "$1/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>$2</string></dict></plist>
EOF
    touch "$1/Contents/MacOS/AlwaysConnect"
}

setup() {
    R=$(mktemp -d "$WORK/case.XXXXXX") || exit 1
    H="$R/Users/someone"
    S="$R/Library/Application Support/AlwaysConnect"
    mkdir -p "$R/Library/LaunchDaemons" "$R/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin" \
        "$R/Library/Application Support/AlwaysConnect-proxy-engine/bin" \
        "$R/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin" \
        "$R/Library/Application Support/AlwaysConnect-hysteria-client/bin" \
        "$R/Library/Application Support/AlwaysConnect-hysteria/run-abc" \
        "$S/relay" "$S/network-fallback/pending" "$S/install-rollback" "$S/incidents" "$R/Library/Logs/AlwaysConnect" \
        "$H/Library/Logs/AlwaysConnect" "$H/Library/Application Support/AlwaysConnect/GeoData" \
        "$H/Library/Application Support/AlwaysConnect/control/alwaysconnect-run-fixture" \
        "$H/Library/Caches/com.alwaysconnect.app" "$H/Library/Preferences" "$H/Desktop" \
        "$H/Library/Saved Application State/com.alwaysconnect.app.savedState" \
        "$R/opt/cisco/secureclient/bin" "$R/Applications/Cisco"
    touch "$R/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist" \
        "$R/Library/LaunchDaemons/com.alwaysconnect.app.network-fallback.plist" \
        "$S/network-fallback/reset-network.sh" "$S/network-fallback/pending/deadline.json" \
        "$S/network-fallback/host-network.json" \
        "$R/Library/LaunchDaemons/com.cisco.secureclient.vpnagentd.plist" \
        "$R/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper" \
        "$R/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect" \
        "$R/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/alwaysconnect-gate" "$S/egress.sock" \
        "$R/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy" \
        "$R/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin/hysteria" \
        "$R/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria" \
        "$R/Library/Application Support/AlwaysConnect-hysteria/run-abc/config.json" \
        "$R/Library/Application Support/AlwaysConnect-test-env" \
        "$S/login-gateway-cache.json" "$S/.login-gateway-cache.interrupted" \
        "$S/route-ledger" "$S/route-ledger.retire-crash" "$S/direct-routes.pending.crash" "$S/direct-routes.retire-crash" "$S/guard.json" "$S/pf-release-token" "$S/route-state" "$S/session.json" "$S/relay/client.key" \
        "$R/Library/Logs/AlwaysConnect/helper.log" \
        "$S/incidents/00000000000000000001-ab01cd23.txt" "$S/incidents/rate.json" "$S/service-update.pending" "$S/install-rollback/active" \
        "$S/events.jsonl" "$H/Library/Application Support/AlwaysConnect/events.jsonl" \
        "$H/Library/Logs/AlwaysConnect/relay.log" "$H/Library/Logs/AlwaysConnect/update.log" \
        "$H/Library/Application Support/AlwaysConnect/control/control.sock" \
        "$H/Library/Application Support/AlwaysConnect/control/run.lock" \
        "$H/Library/Application Support/AlwaysConnect/control/alwaysconnect-run-fixture/snapshot.json" \
        "$H/Library/Application Support/AlwaysConnect/alwaysconnect-vpnc.sh" \
        "$H/Library/Application Support/AlwaysConnect/GeoData/geosite.txt" "$H/Library/Application Support/AlwaysConnect/GeoData/version" \
        "$H/Library/Application Support/AlwaysConnect/settings-backup.json" \
        "$H/Library/Application Support/AlwaysConnect/profile-backup.json" \
        "$H/Library/Preferences/com.alwaysconnect.app.plist" \
        "$H/Library/Preferences/group.com.alwaysconnect.app.plist" \
        "$H/Library/Preferences/group.com.alwaysconnect.render.plist" \
        "$H/Library/Preferences/com.cisco.secureclient.gui.plist" \
        "$R/opt/cisco/secureclient/bin/vpn"
    printf '#!/bin/bash\n# AlwaysConnect emergency network reset (DESIGN.md §24.6).\n' \
        > "$H/Desktop/AlwaysConnect 恢复网络.command"
    cp "$H/Desktop/AlwaysConnect 恢复网络.command" "$H/Desktop/.alwaysconnect-recovery.interrupted"
    touch "$H/Desktop/.alwaysconnect-recovery.empty"
    touch "$H/Desktop/empty-personal-file"
    ln -s "$H/Desktop/empty-personal-file" "$H/Desktop/.alwaysconnect-recovery.link"
    printf 'personal notes\n' > "$H/Desktop/.alwaysconnect-recovery.personal"
    app_bundle "$R/Applications/AlwaysConnect.app" com.alwaysconnect.app
    app_bundle "$R/Applications/Cisco/Cisco Secure Client.app" com.cisco.secureclient.gui
    export ALWAYSCONNECT_UNINSTALL_ROOT="$R" ALWAYSCONNECT_UNINSTALL_HOME="$H"
}

system_and_user_files_gone() {
    gone "$R/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist"
    gone "$R/Library/LaunchDaemons/com.alwaysconnect.app.network-fallback.plist"
    gone "$R/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper"
    gone "$R/Library/PrivilegedHelperTools/AlwaysConnect-openconnect"
    gone "$R/Library/Application Support/AlwaysConnect-proxy-engine"
    gone "$R/Library/PrivilegedHelperTools/AlwaysConnect-hysteria"
    gone "$R/Library/Application Support/AlwaysConnect-hysteria-client"
    gone "$R/Library/Application Support/AlwaysConnect-hysteria"
    gone "$R/Library/Application Support/AlwaysConnect-test-env"
    gone "$S/login-gateway-cache.json"
    gone "$S/.login-gateway-cache.interrupted"
    gone "$S/network-fallback/reset-network.sh"
    gone "$S/network-fallback/pending/deadline.json"
    gone "$S/network-fallback/host-network.json"
    gone "$R/Library/Application Support/AlwaysConnect"
    gone "$R/Library/Application Support/AlwaysConnect/incidents"
    gone "$R/Library/Application Support/AlwaysConnect/events.jsonl"
    gone "$R/Library/Application Support/AlwaysConnect/service-update.pending"
    gone "$R/Library/Application Support/AlwaysConnect/install-rollback"
    gone "$R/Library/Logs/AlwaysConnect"
    gone "$H/Library/Logs/AlwaysConnect"
    gone "$H/Library/Application Support/AlwaysConnect"
    gone "$H/Library/Application Support/AlwaysConnect/events.jsonl"
    gone "$H/Library/Application Support/AlwaysConnect/settings-backup.json"
    gone "$H/Library/Application Support/AlwaysConnect/profile-backup.json"
    gone "$H/Library/Caches/com.alwaysconnect.app"
    gone "$H/Library/Saved Application State/com.alwaysconnect.app.savedState"
    gone "$H/Library/Preferences/group.com.alwaysconnect.render.plist"
    gone "$H/Desktop/AlwaysConnect 恢复网络.command"
    gone "$H/Desktop/.alwaysconnect-recovery.interrupted"
    gone "$H/Desktop/.alwaysconnect-recovery.empty"
    kept "$H/Desktop/.alwaysconnect-recovery.link"
    kept "$H/Desktop/empty-personal-file"
    kept "$H/Desktop/.alwaysconnect-recovery.personal"
    gone "$R/Applications/AlwaysConnect.app"
    logged "reset-network --keep-unloaded"
    logged "launchctl bootout system/com.alwaysconnect.app.helper"
    logged "launchctl bootout system/com.alwaysconnect.app.service-swap"
    logged "launchctl bootout system/com.alwaysconnect.app.network-fallback"
}

cisco_untouched() {
    kept "$R/Library/LaunchDaemons/com.cisco.secureclient.vpnagentd.plist"
    kept "$R/opt/cisco/secureclient/bin/vpn"
    kept "$R/Applications/Cisco/Cisco Secure Client.app"
    kept "$H/Library/Preferences/com.cisco.secureclient.gui.plist"
}

no_stage_left() {
    ls -d "$R"/tmp/alwaysconnect-uninstall.* >/dev/null 2>&1 \
        && fail "staged copy left behind" || pass "staged copy removed"
}

echo "== 1 from a terminal: everything goes"
setup
OUT=$(bash "$UNINSTALL" 2>&1)
echo "$OUT" | grep -q "^== AlwaysConnect 已卸载" && pass "verdict line" || fail "verdict line: $OUT"
system_and_user_files_gone
gone "$H/Library/Preferences/com.alwaysconnect.app.plist"
gone "$H/Library/Preferences/group.com.alwaysconnect.app.plist"
logged "as-user defaults delete com.alwaysconnect.app"
logged "as-user defaults delete group.com.alwaysconnect.app"
logged "as-user security delete-generic-password -s com.alwaysconnect.app"
logged "as-user tccutil reset All com.alwaysconnect.app"
cisco_untouched
no_stage_left
rm -rf "$R"

echo "== 2 keep settings and password"
setup
bash "$UNINSTALL" --keep-settings --keep-password >/dev/null 2>&1
system_and_user_files_gone
kept "$H/Library/Preferences/com.alwaysconnect.app.plist"
kept "$H/Library/Preferences/group.com.alwaysconnect.app.plist"
not_logged "defaults delete"
not_logged "security delete-generic-password"
cisco_untouched
rm -rf "$R"

echo "== 3 from the App: returns at once, finishes after the App quits"
setup
app_bundle "$R/build/AlwaysConnect.app" com.alwaysconnect.app
sleep 30 & FAKE_APP=$!
START=$(date +%s)
OUT=$(bash "$UNINSTALL" --from-app --user someone --app-pid $FAKE_APP --app "$R/build/AlwaysConnect.app" 2>&1)
[ $(( $(date +%s) - START )) -lt 5 ] && pass "returned at once" || fail "blocked on the App"
echo "$OUT" | grep -q "^== 卸载已开始" && pass "start line" || fail "start line: $OUT"
sleep 2
kept "$R/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist"
[ -e "$R/commands.log" ] && fail "acted before the App quit" || pass "waits for the App"
kill $FAKE_APP 2>/dev/null; wait $FAKE_APP 2>/dev/null
for _ in $(seq 1 10); do [ -e "$R/Applications/AlwaysConnect.app" ] || break; sleep 1; done
sleep 1
system_and_user_files_gone
gone "$R/build/AlwaysConnect.app"
gone "$H/Library/Preferences/com.alwaysconnect.app.plist"
not_logged "security delete-generic-password"   # the App did the keychain itself
cisco_untouched
no_stage_left
rm -rf "$R"

echo "== 4 not ours: a foreign bundle and a foreign Desktop file stay"
setup
rm -rf "$R/Applications/AlwaysConnect.app"
app_bundle "$R/Applications/AlwaysConnect.app" com.example.other
echo "my own notes" > "$H/Desktop/AlwaysConnect 恢复网络.command"
bash "$UNINSTALL" >/dev/null 2>&1
kept "$R/Applications/AlwaysConnect.app"
kept "$H/Desktop/AlwaysConnect 恢复网络.command"
gone "$R/Library/Application Support/AlwaysConnect"
rm -rf "$R"

echo "== 5 dry-run changes nothing"
setup
bash "$UNINSTALL" --dry-run >/dev/null 2>&1
kept "$R/Library/Application Support/AlwaysConnect"
kept "$S/login-gateway-cache.json"
kept "$R/Applications/AlwaysConnect.app"
kept "$H/Library/Preferences/com.alwaysconnect.app.plist"
rm -rf "$R"

echo "== 6 missing reset script: release only a valid legacy proxy reference"
cp "$UNINSTALL" "$WORK/uninstall.sh"
setup
printf '1234\n' > "$S/proxy-pf-token"
bash "$WORK/uninstall.sh" >/dev/null 2>&1
logged "pfctl -X 1234"
not_logged "reset-network --keep-unloaded"
gone "$S/proxy-pf-token"
no_stage_left
rm -rf "$R"

setup
printf '12abc34\n' > "$S/proxy-pf-token"
bash "$WORK/uninstall.sh" >/dev/null 2>&1
not_logged "pfctl -X"
gone "$S/proxy-pf-token"
no_stage_left
rm -rf "$R"

CUR_BOOT=$(/usr/sbin/sysctl -n kern.bootsessionuuid)
setup
printf '55555\nboot=00000000-0000-0000-0000-000000000000\n' > "$S/pf-release-token"
bash "$WORK/uninstall.sh" >/dev/null 2>&1
not_logged "pfctl -X 55555"
gone "$S/pf-release-token"
no_stage_left
rm -rf "$R"

setup
printf '66666\nboot=%s\n' "$CUR_BOOT" > "$S/pf-release-token"
bash "$WORK/uninstall.sh" >/dev/null 2>&1
logged "pfctl -X 66666"
gone "$S/pf-release-token"
no_stage_left
rm -rf "$R"

setup
printf '77777\n' > "$S/pf-release-token"
bash "$WORK/uninstall.sh" >/dev/null 2>&1
logged "pfctl -X 77777"
gone "$S/pf-release-token"
no_stage_left
rm -rf "$R"

# The stale-directory cases ask who is running. Show the script only what this
# test started, so another uninstall or recovery test on this Mac cannot interfere.
mkdir -p "$WORK/iso"
cat > "$WORK/iso/ps" <<PS
#!/bin/bash
case "\$1" in -ax*) ;; *) exec /bin/ps "\$@";; esac
/bin/ps "\$@" | /usr/bin/awk -v top=$$ '{ parent[\$1] = \$2; row[\$1] = \$0 }
    END { for (pid in row) { n = 0; for (p = pid; p > 1 && n < 64; p = parent[p]) { if (p == top) { print row[pid]; break } n++ } } }'
PS
chmod +x "$WORK/iso/ps"
sed "s#/bin/ps#$WORK/iso/ps#g" "$UNINSTALL" > "$WORK/iso/uninstall.sh"
[ "$(grep -c "$WORK/iso/ps" "$WORK/iso/uninstall.sh")" -ge 3 ] || fail "process list redirect"
UNINSTALL_ISO="$WORK/iso/uninstall.sh"
echo "== 7 stale temp dir cleanup, root env gate, and FINISH=0 subshells"
setup
STALE_ROOT="$R/tmp"
mkdir -p "$STALE_ROOT/alwaysconnect-uninst.STALE1" \
    "$STALE_ROOT/alwaysconnect-uninst.STALE2" \
    "$STALE_ROOT/alwaysconnect-reset.STALE_DEAD" \
    "$STALE_ROOT/alwaysconnect-reset.STALE_LEGACY" \
    "$STALE_ROOT/alwaysconnect-reset.LIVE" \
    "$STALE_ROOT/alwaysconnect-uninst.LIVE" \
    "$STALE_ROOT/alwaysconnect-reset.CORRUPT" \
    "$STALE_ROOT/alwaysconnect-reset.PIDLINK" \
    "$WORK/victim-reset" "$WORK/victim-uninst"
printf '999999\n' > "$STALE_ROOT/alwaysconnect-uninst.STALE2/owner.pid"
printf '999999\n' > "$STALE_ROOT/alwaysconnect-reset.STALE_DEAD/owner.pid"
printf 'not-a-pid\n' > "$STALE_ROOT/alwaysconnect-reset.CORRUPT/owner.pid"
printf 'keep-reset\n' > "$WORK/victim-reset/keep.txt"
printf 'keep-uninst\n' > "$WORK/victim-uninst/keep.txt"
ln -s "$WORK/victim-reset" "$STALE_ROOT/alwaysconnect-reset.SYMLINK"
ln -s "$WORK/victim-uninst" "$STALE_ROOT/alwaysconnect-uninst.SYMLINK"
ln -s "$WORK/victim-reset/keep.txt" "$STALE_ROOT/alwaysconnect-reset.PIDLINK/owner.pid"
sleep 30 & LIVE_OWNER_PID=$!
printf '%s\n' "$LIVE_OWNER_PID" > "$STALE_ROOT/alwaysconnect-reset.LIVE/owner.pid"
printf '%s\n' "$LIVE_OWNER_PID" > "$STALE_ROOT/alwaysconnect-uninst.LIVE/owner.pid"
bash "$UNINSTALL_ISO" >/dev/null 2>&1
kill "$LIVE_OWNER_PID" 2>/dev/null || true
wait "$LIVE_OWNER_PID" 2>/dev/null || true
# 1) Stale directories are removed
gone "$STALE_ROOT/alwaysconnect-uninst.STALE1"
gone "$STALE_ROOT/alwaysconnect-uninst.STALE2"
gone "$STALE_ROOT/alwaysconnect-reset.STALE_DEAD"
gone "$STALE_ROOT/alwaysconnect-reset.STALE_LEGACY"
# 2) Symlinks are never followed (targets stay intact)
[ -f "$WORK/victim-reset/keep.txt" ] && pass "symlink target kept: victim-reset" || fail "followed symlink into victim-reset"
[ -f "$WORK/victim-uninst/keep.txt" ] && pass "symlink target kept: victim-uninst" || fail "followed symlink into victim-uninst"
[ -L "$STALE_ROOT/alwaysconnect-reset.SYMLINK" ] && pass "symlink untouched: alwaysconnect-reset.SYMLINK" || fail "removed symlink alwaysconnect-reset.SYMLINK"
[ -L "$STALE_ROOT/alwaysconnect-uninst.SYMLINK" ] && pass "symlink untouched: alwaysconnect-uninst.SYMLINK" || fail "removed symlink alwaysconnect-uninst.SYMLINK"
# 3) Active and undetermined directories are kept
kept "$STALE_ROOT/alwaysconnect-reset.LIVE"
kept "$STALE_ROOT/alwaysconnect-uninst.LIVE"
kept "$STALE_ROOT/alwaysconnect-reset.CORRUPT"
kept "$STALE_ROOT/alwaysconnect-reset.PIDLINK"
no_stage_left
rm -rf "$R"
# 3b) Concurrent reset-network.sh without owner.pid (legacy/race): ownership undetermined -> kept
setup
STALE_ROOT="$R/tmp"
mkdir -p "$STALE_ROOT/alwaysconnect-reset.CONCURRENT_NOPID"
printf '#!/bin/bash\nsleep 30\n' > "$WORK/reset-network.sh"
chmod +x "$WORK/reset-network.sh"
/bin/bash "$WORK/reset-network.sh" </dev/null >/dev/null 2>&1 & CONCURRENT_RESET_PID=$!
sleep 0.1
bash "$UNINSTALL_ISO" >/dev/null 2>&1
kill "$CONCURRENT_RESET_PID" 2>/dev/null || true
wait "$CONCURRENT_RESET_PID" 2>/dev/null || true
kept "$STALE_ROOT/alwaysconnect-reset.CONCURRENT_NOPID"
no_stage_left
python3 - "$UNINSTALL" "$WORK" <<'PY'
from pathlib import Path
import os, subprocess, sys
s = Path(sys.argv[1]).read_text()
work = Path(sys.argv[2])
exec_pos = s.index('exec /bin/bash "$STAGE/uninstall.sh"')
mk_pos = s.index('UNINST_TMP=$(make_private_tmp')
if mk_pos < exec_pos:
    between = s[mk_pos:exec_pos]
    assert 'FINISH' in s[max(0, mk_pos - 120):mk_pos] or 'rm -rf "$UNINST_TMP"' in between, (
        "UNINST_TMP created before exec without FINISH=1 guard or pre-exec cleanup"
    )
# R4-C1: root must ignore ALWAYSCONNECT_UNINSTALL_ROOT / ALWAYSCONNECT_UNINSTALL_HOME
# so sudo -E or a polluted root environment can never enter TESTING=1.
seam_start = s.index("# Test seam (scripts/uninstall-test.sh):")
seam_end = s.index('if [ $TESTING = 0 ] && [ $DRY = 0 ]', seam_start)
seam = s[seam_start:seam_end]
probe = (
    "set -u\n"
    "id() { echo 0; }\n"
    + seam + "\n"
    + 'printf "R=%s TESTING=%s\\n" "$R" "$TESTING"\n'
)
out = subprocess.check_output(
    ["/bin/bash", "-c", probe],
    env={"PATH": "/usr/bin:/bin", "ALWAYSCONNECT_UNINSTALL_ROOT": "/tmp/evil", "ALWAYSCONNECT_UNINSTALL_HOME": "/tmp/evil-home"},
    text=True,
)
assert out.strip() == "R= TESTING=0", f"root must ignore ALWAYSCONNECT_UNINSTALL_ROOT, got: {out!r}"
# Review2-a #7: FINISH=0 staging path must not spawn unnecessary dscl / target id -u subshells before exec.
dscl_pos = s.index('dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory')
assert dscl_pos > exec_pos, "FINISH=0 resolves USER_HOME via dscl before exec (wasted subshell)"
target_uid_pos = s.index('TARGET_UID=$(id -u "$TARGET_USER"')
assert target_uid_pos > exec_pos, "FINISH=0 resolves TARGET_UID via id -u before exec (wasted subshell)"
# Runtime spy check on FINISH=0 staging path (with sudo bypassed and exec replaced by exit 0).
spy_dir = work / "spy-bin"
spy_dir.mkdir(exist_ok=True)
spy_log = work / "spy.log"
spy_log.write_text("")
for tool, real in (("dscl", "/usr/bin/dscl"), ("id", "/usr/bin/id")):
    p = spy_dir / tool
    p.write_text(f"#!/bin/bash\nprintf '%s %s\\n' '{tool}' \"$*\" >> '{spy_log}'\nexec '{real}' \"$@\"\n")
    os.chmod(p, 0o755)
stage_only = work / "uninstall-stage-only.sh"
stage_base = work / "stage-base"
stage_base.mkdir(exist_ok=True)
# A missed redirect would run the real uninstall on this Mac: refuse (§168; the whole test is jailed too).
def swap(text, old, new):
    assert text.count(old) == 1, f"redirect no longer matches uninstall.sh: {old!r}"
    return text.replace(old, new)
patched = swap(s, 'if [ $TESTING = 0 ] && [ $DRY = 0 ] && [ "$(id -u)" != 0 ]; then', 'if false; then')
patched = swap(patched, 'BASE=/private/tmp', f'BASE="{stage_base}"')
patched = swap(patched, 'exec /bin/bash "$STAGE/uninstall.sh" ${ARGS[@]+"${ARGS[@]}"}', 'echo "STAGED_OK"; exit 0')
stage_only.write_text(patched)
env = dict(os.environ)
env["PATH"] = f"{spy_dir}:/usr/bin:/bin"
env.pop("ALWAYSCONNECT_UNINSTALL_ROOT", None)
res = subprocess.run(["/bin/bash", str(stage_only), "--user", "someone"], capture_output=True, text=True, env=env, timeout=10)
assert res.returncode == 0 and "STAGED_OK" in res.stdout, f"stage-only failed: {res.returncode} {res.stdout} {res.stderr}"
calls = [line for line in spy_log.read_text().splitlines() if line.strip()]
assert not any(c.startswith("dscl ") for c in calls), f"FINISH=0 called dscl unnecessarily: {calls}"
assert not any(c == "id -u someone" for c in calls), f"FINISH=0 called id -u TARGET_USER unnecessarily: {calls}"
# §168: an ordinary user running it bare must reach sudo (Bash 3.2 aborted on the empty
# array), and options must survive the hop. sudo is a stub that only records its arguments.
sudo_log = work / "sudo.log"
(spy_dir / "sudo").write_text(f"#!/bin/bash\nprintf '[%s]' \"$@\" > '{sudo_log}'\n")
os.chmod(spy_dir / "sudo", 0o755)
for args in ([], ["--keep-settings", "--user", "some one"]):
    sudo_log.unlink(missing_ok=True)
    res = subprocess.run(["/bin/bash", sys.argv[1], *args], capture_output=True, text=True, env=env, timeout=10)
    want = "".join(f"[{a}]" for a in ["/bin/bash", sys.argv[1], *args])
    got = sudo_log.read_text() if sudo_log.exists() else None
    assert res.returncode == 0 and got == want, f"non-root args={args}: rc={res.returncode} sudo={got!r} {res.stderr!r}"
print("  PASS non-root run without arguments reaches sudo")
PY
[ $? -eq 0 ] && pass "root env gate and FINISH=0 subshell checks" || fail "root env gate / FINISH=0 subshell check"
rm -rf "$R"

echo "== 7b leftovers of interrupted runs: staged copies and App snapshots (§168)"
setup
T="$R/tmp"
mkdir -p "$T"
mkdir -m 700 "$T/alwaysconnect-uninstall.OLD" "$T/alwaysconnect-root.OLD" "$T/alwaysconnect-root.NAMED" "$WORK/victim-root"
mkdir -m 755 "$T/alwaysconnect-root.OPEN" "$T/alwaysconnect-uninstall.OPEN"
mkdir -m 700 "$T/alwaysconnect-other.OLD"
app_bundle "$T/alwaysconnect-root.OLD/AlwaysConnect.app" com.alwaysconnect.app
touch "$WORK/victim-root/keep.txt"
ln -s "$WORK/victim-root" "$T/alwaysconnect-root.LINK"
ln -s "$WORK/victim-root" "$T/alwaysconnect-uninstall.LINK"
cp -R "$T" "$WORK/leftovers"   # the same set again, for the case with a running bootstrap
rm -rf "$T/alwaysconnect-root.NAMED"
# Started the way sudo does it: two ancestors whose command line names uninstall.sh.
mkdir -p "$WORK/anc"
printf '#!/bin/bash\nif [ "$1" = outer ]; then /bin/bash "$0" inner "$2"; else /bin/bash "$2"; fi\nexit $?\n' > "$WORK/anc/sudo-uninstall.sh"
/bin/bash "$WORK/anc/sudo-uninstall.sh" outer "$UNINSTALL_ISO" >/dev/null 2>&1
gone "$T/alwaysconnect-uninstall.OLD"
gone "$T/alwaysconnect-root.OLD"
kept "$T/alwaysconnect-root.OPEN"        # not made by mktemp -d: not ours
kept "$T/alwaysconnect-uninstall.OPEN"
kept "$T/alwaysconnect-other.OLD"
kept "$T/alwaysconnect-root.LINK"
kept "$T/alwaysconnect-uninstall.LINK"
kept "$WORK/victim-root/keep.txt"
no_stage() { ls -d "$T"/alwaysconnect-uninstall.?????? >/dev/null 2>&1 && fail "staged copy left behind" || pass "staged copy removed"; }
no_stage
rm -rf "$R"
# A directory named on a live command line stays; so does every snapshot
# while any RootBootstrap runs; a second uninstaller keeps staged copies.
for live in named bootstrap uninstaller; do
    setup
    cp -R "$WORK/leftovers" "$R/tmp"
    T="$R/tmp"
    case $live in
        named) /bin/bash -c 'sleep 30; :' "$T/alwaysconnect-root.NAMED/AlwaysConnect.app/run" >/dev/null 2>&1 & ;;
        bootstrap) /bin/bash -c 'sleep 30; : mktemp -d alwaysconnect-root.XXXXXXXX' >/dev/null 2>&1 & ;;
        uninstaller) mkdir -p "$WORK/other"; printf 'sleep 30\n:\n' > "$WORK/other/uninstall.sh"
            /bin/bash "$WORK/other/uninstall.sh" >/dev/null 2>&1 & ;;
    esac
    LIVE=$!
    sleep 0.1
    bash "$UNINSTALL_ISO" >/dev/null 2>&1
    pkill -P "$LIVE" 2>/dev/null; kill "$LIVE" 2>/dev/null; wait "$LIVE" 2>/dev/null
    echo "-- live: $live"
    case $live in
        named) kept "$T/alwaysconnect-root.NAMED"; kept "$T/alwaysconnect-root.OLD"; gone "$T/alwaysconnect-uninstall.OLD" ;;
        bootstrap) kept "$T/alwaysconnect-root.OLD"; gone "$T/alwaysconnect-uninstall.OLD" ;;
        uninstaller) gone "$T/alwaysconnect-root.OLD"; kept "$T/alwaysconnect-uninstall.OLD" ;;
    esac
    rm -rf "$R"
done
python3 - "$UNINSTALL" "$WORK" <<'PY'
from pathlib import Path
import os, subprocess, sys
s = Path(sys.argv[1]).read_text()
work = Path(sys.argv[2])
funcs = s[s.index("temp_dir_in_use() {"):s.index("if [ $TESTING = 1 ]; then\n    TEMP_BASES=")]
d = work / "alwaysconnect-root.Foreign"
d.mkdir(mode=0o700)
def safe(uid, table, name=d):
    # $$ is the shell itself; the table is a made-up process list.
    return subprocess.run(["/bin/bash", "-c", "set -u\nTESTING=1 MY_UID=$1 UNINST_TMP='' STAGE='' STALE_PS=$2\n"
                           + funcs + '\ntemp_dir_safe_to_remove "$3"', "t", str(uid), table, str(name)]).returncode == 0
quiet = "    1     0 /sbin/launchd\n"
assert safe(os.getuid(), quiet), "an unused private directory of ours must be removable"
assert not safe(os.getuid() + 1, quiet), "another user's directory must be kept"
assert not safe(os.getuid(), ""), "unreadable process list must keep everything"
r = work / "alwaysconnect-reset.Desktop"
r.mkdir(mode=0o700)
# ps escapes the Chinese file name when LANG is unset, as it is for root.
for shown in ("恢复网络", r"\M-f\M^A\M-"):
    row = quiet + f"  777     1 /bin/bash /Users/someone/Desktop/AlwaysConnect {shown}.command\n"
    assert not safe(os.getuid(), row, r), f"a running Desktop recovery must keep its directory: {shown}"
print("  PASS foreign owner, unreadable process list and Desktop recovery keep directories")
# A run that stops halfway must not exit 0, whether it crashed or merely ended early.
mark = 'echo "== AlwaysConnect 卸载 '
assert s.count(mark) == 1
root = work / "crash-root"
root.mkdir()
env = {**os.environ, "ALWAYSCONNECT_UNINSTALL_ROOT": str(root), "ALWAYSCONNECT_UNINSTALL_HOME": str(root)}
for name, stop in (("crash", ': "$NOT_SET_ANYWHERE"'), ("early", "exit 0")):
    broken = work / name / "uninstall.sh"
    broken.parent.mkdir()
    broken.write_text(s.replace(mark, stop + "\n" + mark))
    res = subprocess.run(["/bin/bash", str(broken)], capture_output=True, text=True, env=env, timeout=10)
    assert "AlwaysConnect 卸载" not in res.stdout and res.returncode != 0, f"{name}: stopped uninstall exited {res.returncode}"
print("  PASS an aborted uninstall is not reported as finished")
PY
[ $? -eq 0 ] && pass "directory ownership and abort status" || fail "directory ownership / abort status"

echo "== 8 capture_bounded timeout kills grandchildren, preserves partial output, leaves no orphan sleep/subshell (file + diskless)"
python3 - "$UNINSTALL" "$WORK" <<'PY'
from pathlib import Path
import os, signal, subprocess, sys, time

uninstall = Path(sys.argv[1]).read_text()
work = Path(sys.argv[2])
# Review2-a #7: hard_limit must stay limit + 1 (never relaxed to limit + 2).
assert 'local hard_limit=$(( limit + 1 ))' in uninstall, "uninstall.sh hard_limit must be limit + 1"
# Extract helper functions from CMD_TIMEOUT through capture_err_bounded so we test the exact production shell code.
start = uninstall.index("CMD_TIMEOUT=4")
end = uninstall.index("# A command that changes the Mac")
helpers = uninstall[start:end]

mock_reset = work / "mock-reset-hang.sh"
grand_pid_file = work / "grand.pid"
mock_reset.write_text(
    "#!/bin/bash\n"
    "echo 'STEP_1_PF_CLEARED'\n"
    "(trap '' TERM; sleep 60) </dev/null >/dev/null 2>&1 &\n"
    f"echo $! > '{grand_pid_file}'\n"
    "echo 'STEP_2_WAITING'\n"
    "sleep 60\n"
)
os.chmod(mock_reset, 0o755)

for mode in ("file", "diskless"):
    if grand_pid_file.exists():
        grand_pid_file.unlink()
    tmp_dir = work / f"tmp-{mode}"
    tmp_dir.mkdir(exist_ok=True)
    tmp_assign = f"UNINST_TMP='{tmp_dir}'" if mode == "file" else "UNINST_TMP=''"
    driver = (
        "set -u\n"
        "DRY=1; TESTING=1; FINISH=0\n"
        + helpers + "\n"
        + tmp_assign + "\n"
        + f"rc=0; capture_bounded 2 reset '' /bin/bash '{mock_reset}' || rc=$?\n"
        + "printf 'RC=%s\\nOUT=%s\\n' \"$rc\" \"$CAP_OUT\"\n"
    )
    t0 = time.monotonic()
    res = subprocess.run(["/bin/bash", "-c", driver], capture_output=True, text=True, timeout=15)
    elapsed = time.monotonic() - t0
    out = res.stdout
    gpid = int(grand_pid_file.read_text().strip()) if grand_pid_file.exists() else None
    alive = False
    if gpid:
        # In diskless mode watch_diskless_child finishes terminate_tree asynchronously;
        # poll briefly instead of a single 0.2s sleep (grandchild sleeps 60s if unkilled).
        poll_end = time.monotonic() + 3.0
        while True:
            try:
                os.kill(gpid, 0)
                alive = True
            except ProcessLookupError:
                alive = False
                break
            if time.monotonic() >= poll_end:
                break
            time.sleep(0.1)
        if alive:
            try:
                os.kill(gpid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    assert "RC=124" in out, f"{mode}: expected RC=124, got {out!r} (stderr={res.stderr!r})"
    # Mock reset sleeps 60s; 8s still distinguishes bounded timeout from hang on loaded Intel CI.
    assert elapsed < 8.0, f"{mode}: timeout took too long ({elapsed:.1f}s)"
    assert "STEP_1_PF_CLEARED" in out and "STEP_2_WAITING" in out, (
        f"{mode}: partial progress output was lost on timeout: {out!r}"
    )
    assert gpid is not None and not alive, f"{mode}: grandchild pid={gpid} survived timeout!"
    print(f"  PASS {mode} mode: rc=124, partial output preserved, grandchild {gpid} killed ({elapsed:.1f}s)")

# Review2-a #7: diskless ultra-short command leaves zero orphan sleep, and D-state child leaves zero orphan subshell.
dstate_pid_file = work / "u-dstate.pid"
dstate_ppid_file = work / "u-dstate.ppid"
dstate_driver = (
    "set -u\n"
    "DRY=1; TESTING=1; FINISH=0\n"
    + helpers + "\n"
    + "UNINST_TMP=''\n"
    + "for iter in $(seq 1 15); do\n"
    + "  capture_bounded 19 fast '' /bin/sh -c 'printf ok'\n"
    + "  [ \"$CAP_OUT\" = ok ] || { echo 'BAD_FAST'; exit 1; }\n"
    + "done\n"
    + "orphan=$(/bin/ps -axo pid=,command= 2>/dev/null | /usr/bin/awk '$2 ~ /(^|\\/)sleep$/ && $3 == \"19\" { print $1 }' || true)\n"
    + "if [ -n \"$orphan\" ]; then kill -KILL $orphan 2>/dev/null || true; echo \"ORPHAN_SLEEP=$orphan\"; exit 1; fi\n"
    + f"rm -f '{dstate_pid_file}' '{dstate_ppid_file}'\n"
    + "kill() {\n"
    + "  if [ \"${1:-}\" = \"-0\" ]; then command kill \"$@\"; return $?; fi\n"
    + f"  if [ -f '{dstate_pid_file}' ]; then local dpid; dpid=$(cat '{dstate_pid_file}' 2>/dev/null || true); case \" $* \" in *\" $dpid \"*) return 0 ;; esac; fi\n"
    + "  command kill \"$@\"\n"
    + "}\n"
    + f"rc=0; capture_bounded 1 dstate '' /bin/bash -c \"printf '%s\\n' \\$\\$ > '{dstate_pid_file}'; printf '%s\\n' \\$PPID > '{dstate_ppid_file}'; sleep 20\" || rc=$?\n"
    + f"dpid=$(cat '{dstate_pid_file}' 2>/dev/null || true)\n"
    + f"sub_pid=$(cat '{dstate_ppid_file}' 2>/dev/null || true)\n"
    + "sub_alive=0\n"
    + "if [ -n \"$sub_pid\" ]; then\n"
    + "  for _ in $(seq 1 30); do\n"
    + "    command kill -0 \"$sub_pid\" 2>/dev/null || break\n"
    + "    /bin/sleep 0.1\n"
    + "  done\n"
    + "  command kill -0 \"$sub_pid\" 2>/dev/null && sub_alive=1\n"
    + "fi\n"
    + "[ -n \"$dpid\" ] && command kill -KILL \"$dpid\" 2>/dev/null || true\n"
    + "printf 'DSTATE_RC=%s SUB_ALIVE=%s\\n' \"$rc\" \"$sub_alive\"\n"
)
t0 = time.monotonic()
res2 = subprocess.run(["/bin/bash", "-c", dstate_driver], capture_output=True, text=True, timeout=15)
elapsed2 = time.monotonic() - t0
assert res2.returncode == 0, f"diskless watchdog check failed: {res2.stdout!r} {res2.stderr!r}"
assert "DSTATE_RC=124" in res2.stdout, f"expected DSTATE_RC=124, got {res2.stdout!r}"
assert "SUB_ALIVE=0" in res2.stdout, f"D-state left orphan watch_diskless_child subshell: {res2.stdout!r}"
# 15 fast commands + D-state sleep 20s check; 12s still separates timeout from a 20s hang.
assert elapsed2 < 12.0, f"D-state check took too long ({elapsed2:.1f}s)"
print(f"  PASS diskless watchdog: zero orphan sleep, zero orphan subshell on D-state ({elapsed2:.1f}s)")

# Wall-clock ($SECONDS) ceiling under slow/loaded ticks: even when every `sleep 0.1`
# drifts to 0.5s on a loaded Mac, run_bounded / capture_bounded / capture_err_bounded /
# watch_diskless_child must still time out within wall_limit (limit+1 s) instead of 10*0.5=5s.
import re
exit_traps = [
    m.group(0) for m in re.finditer(r'(?m)^[^#\n]*\btrap[ \t]+[^\n]*\bEXIT\b', uninstall)
    if not re.search(r'\btrap[ \t]+-[ \t]+', m.group(0))
]
assert len(exit_traps) == 1 and 'on_uninstall_exit' in exit_traps[0], f"uninstall.sh must have one unified EXIT trap, found: {exit_traps}"
slow_driver = (
    "set -u\n"
    "DRY=1; TESTING=1; FINISH=0\n"
    + helpers + "\n"
    + "sleep() {\n"
    + "  case \"${1:-}\" in 0.1|0.05|0.04|0.02) /bin/sleep 0.5 ;; *) /bin/sleep \"$@\" ;; esac\n"
    + "}\n"
    + f"UNINST_TMP='{work / 'tmp-slow'}'\n"
    + f"mkdir -p '{work / 'tmp-slow'}'\n"
    + "for fn in run_bounded cap_file cap_err_file cap_diskless; do\n"
    + "  t0=$SECONDS; rc=0\n"
    + "  case $fn in\n"
    + "    run_bounded) run_bounded 1 /bin/sleep 20 || rc=$? ;;\n"
    + "    cap_file) capture_bounded 1 slow '' /bin/sleep 20 || rc=$? ;;\n"
    + "    cap_err_file) capture_err_bounded 1 slowe /bin/sleep 20 || rc=$? ;;\n"
    + "    cap_diskless) UNINST_TMP=''; capture_bounded 1 slowd '' /bin/sleep 20 || rc=$? ;;\n"
    + "  esac\n"
    + "  dt=$(( SECONDS - t0 ))\n"
    + "  printf 'SLOW %s rc=%s dt=%s\\n' \"$fn\" \"$rc\" \"$dt\"\n"
    + "  [ \"$rc\" = 124 ] || exit 1\n"
    + "  [ \"$dt\" -le 4 ] || { echo \"FAIL_SLOW_DRIFT $fn dt=$dt\"; exit 1; }\n"
    + "done\n"
)
res3 = subprocess.run(["/bin/bash", "-c", slow_driver], capture_output=True, text=True, timeout=30)
assert res3.returncode == 0, f"slow-tick wall-clock check failed: {res3.stdout!r} {res3.stderr!r}"
print("  PASS slow-tick wall-clock ($SECONDS) cap across run_bounded/capture_bounded/capture_err_bounded/diskless")
PY
[ $? -eq 0 ] && pass "timeout kills grandchildren, preserves partial output, leaves no orphan sleep/subshell (file + diskless)" || fail "timeout grandchild/output/orphan check"

echo
[ $FAILS = 0 ] && { echo "uninstall-test: all passed"; DONE=1; exit 0; }
echo "uninstall-test: $FAILS failure(s)"; exit 1
