#!/bin/bash
# Cisco engine harness (DESIGN.md §21.4): compiles Sources/App/
# CiscoEngine.swift with core/scripts/CiscoEngineHarness.swift and runs
# it against core/scripts/fake-cisco-vpn.sh. Asserts the state, kill
# switch and terminal sequence for connect, drop + re-login, manual
# disconnect, rejected login (no retry), transient failure + retry,
# and adopting an already-connected session. Touches nothing real.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# The engine is Rust (DESIGN.md §32.11); CiscoEngine.swift is its shell.
(cd "$ROOT/core" && cargo build --release --quiet) || exit 1
swiftc -O -parse-as-library -module-name CiscoHarness \
    "$ROOT/Sources/Shared/PhysicalConnectivity.swift" "$ROOT/Sources/App/CiscoEngine.swift" "$ROOT/core/scripts/CiscoEngineHarness.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" -o "$WORK/harness" 2>&1 | grep -v "built for newer"
[ -x "$WORK/harness" ] || exit 1
# Independent groups run at once, each with its own fake Cisco state
# and, through a different executable name, its own defaults domain.
mkdir -p "$WORK/a" "$WORK/b" "$WORK/c" "$WORK/d" "$WORK/e"
cp "$WORK/harness" "$WORK/harness-a"; cp "$WORK/harness" "$WORK/harness-b"
cp "$WORK/harness" "$WORK/harness-c"
cp "$WORK/harness" "$WORK/harness-d"
cp "$WORK/harness" "$WORK/harness-e"
FAKE_CISCO_DIR="$WORK/a" "$WORK/harness-a" "$ROOT/core/scripts/fake-cisco-vpn.sh" 1 > "$WORK/a.out" 2>&1 &
FAKE_CISCO_DIR="$WORK/b" "$WORK/harness-b" "$ROOT/core/scripts/fake-cisco-vpn.sh" 2 > "$WORK/b.out" 2>&1 &
FAKE_CISCO_DIR="$WORK/c" "$WORK/harness-c" "$ROOT/core/scripts/fake-cisco-vpn.sh" 3 > "$WORK/c.out" 2>&1 &
FAKE_CISCO_DIR="$WORK/d" "$WORK/harness-d" "$ROOT/core/scripts/fake-cisco-vpn.sh" 4 > "$WORK/d.out" 2>&1 &
FAKE_CISCO_DIR="$WORK/e" "$WORK/harness-e" "$ROOT/core/scripts/fake-cisco-vpn.sh" 5 > "$WORK/e.out" 2>&1 &
wait
grep -q '^ *[0-9.]* DONE$' "$WORK/a.out" || { echo "FAIL first half did not finish"; cat "$WORK/a.out"; exit 1; }
OUT=$(grep -v '^ *[0-9.]* DONE$' "$WORK/a.out"; cat "$WORK/b.out")
echo "$OUT"
FAILS=0
section() { echo "$OUT" | awk -v s="STEP $1" -v e="STEP $2" '$0 ~ s {p=1; next} $0 ~ e {p=0} p'; }
need() { echo "$2" | grep -q -- "$3" || { echo "MISSING in $1: $3"; FAILS=$((FAILS+1)); }; }
none() { ! echo "$2" | grep -q -- "$3" || { echo "UNEXPECTED in $1: $3"; FAILS=$((FAILS+1)); }; }
S=$(section connect drop)
need connect "$S" "state=authenticating"
need connect "$S" "state=awaitingApproval"
need connect "$S" "state=connected"
need connect "$S" "killswitch=1 gw=198.51.100.9"
S=$(section drop manual-disconnect)
need drop "$S" "killswitch=2"
need drop "$S" "state=reconnecting"
need drop "$S" "state=connected"
need drop "$S" "killswitch=1"
S=$(section manual-disconnect rejected)
need manual "$S" "state=disconnected manual disconnect"
need manual "$S" "terminal=1"
S=$(section rejected transient-then-good)
need rejected "$S" "terminal=2"
need rejected "$S" "账号或密码被拒绝"
none rejected "$S" "秒后重试"
S=$(section transient-then-good fast-no-approval)
need transient "$S" "秒后重试"
need transient "$S" "state=connected"
S=$(section fast-no-approval banner-username)
need fast-no-approval "$S" "state=connected"
need fast-no-approval "$S" "group-selected=Normal banner-accepted=y"
none fast-no-approval "$S" "state=awaitingApproval"
S=$(section banner-username approval-expired)
need banner-username "$S" "state=connected"
need banner-username "$S" "banner-group-selected=Normal"
none banner-username "$S" "terminal=2"
none banner-username "$S" "state=awaitingApproval"
S=$(section approval-expired quick-login-failed)
need approval-expired "$S" "手机上的批准已超时，"
need approval-expired "$S" "后重新发起批准"
none approval-expired "$S" "terminal=2"
S=$(section quick-login-failed pushed-failure)
need quick-login-failed "$S" "terminal=2"
S=$(section pushed-failure adopt-on-refresh)
# A failure after the password went in (phone pushed) backs off >= 24 s.
echo "$S" | grep -qE "；(2[4-9]|3[0-6]) 秒后重试" || { echo "MISSING in pushed: long backoff"; FAILS=$((FAILS+1)); }
S=$(section adopt-on-refresh no-adopt-foreign)
need adopt "$S" "EVENT2 state=connected"
need adopt "$S" "EVENT2 killswitch=1"
S=$(section no-adopt-foreign offline-cancel)
need foreign "$S" "EVENT3 managing=false"
if echo "$S" | grep -qE "EVENT3 (state=connected|killswitch=)"; then
    echo "UNEXPECTED in foreign: adopted a session the App did not start"; FAILS=$((FAILS+1))
fi
S=$(section offline-cancel offline-resume)
need offline "$S" "等待网络恢复"
need offline "$S" "offline owned=true"
need offline "$S" "offline cancel-issued=true"
need offline "$S" "offline daemon-state=Disconnected"
# The daemon cancel must run even though terminating -s already ended the CLI.
[ -s "$WORK/b/cancellations" ] || { echo "MISSING Cisco cancel"; FAILS=$((FAILS+1)); }
S=$(section offline-resume offline-manual-stop)
need resume "$S" "state=connected"
S=$(section restored-after-manual stop-active-login)
none manual-offline "$S" "state=authenticating"
none manual-offline "$S" "state=connected"
S=$(section stop-active-login offline-keep)
need active-stop "$S" "manual disconnect"
need active-stop "$S" "cancelled owned=false"
need active-stop "$S" "active cancel-issued=true"
none active-stop "$S" "秒后重试"
S=$(section offline-keep DONE)
need offline-keep "$S" "等待网络恢复"
need offline-keep "$S" "keep cancel-issued=false"
need offline-keep "$S" "keep relogin=false"
cat "$WORK/c.out"
S=$(cat "$WORK/c.out")
need certificate "$S" "VPN 证书校验失败.*certificateRejected=true"
need certificate "$S" "no-login-after-late-timeout=true"
need certificate "$S" "no-login-after-refusal=true"
need certificate "$S" "no-login-after-manual-stop=true"
none certificate "$S" "killswitch=1"
none certificate "$S" "killswitch=2 gw=198.51.100"
need certificate "$S" "terminal=1"
need certificate "$S" "state=disconnected manual disconnect certificateRejected=false"
need certificate "$S" "Cisco 会话尚未确认"
need certificate "$S" "DONE"
cat "$WORK/d.out"
S=$(cat "$WORK/d.out")
BEFORE=$(echo "$S" | awk '/STEP feedback-reconnect/{p=1; next} /STEP feedback-recovery/{p=0} p')
RESTART=$(echo "$S" | awk '/STEP feedback-restart/{p=1; next} /STEP feedback-recovery/{p=0} p')
STILL_STALE=$(echo "$S" | awk '/STEP feedback-still-stale/{p=1; next} /STEP feedback-recovery/{p=0} p')
RECOVERY=$(echo "$S" | awk '/STEP feedback-recovery/{p=1; next} p')
need feedback "$BEFORE" "state=reconnecting VPN 证书校验失败.*certificateRejected=true"
need feedback "$BEFORE" "certificate-feedback-before-cli-exit=true"
none feedback "$BEFORE" "state=connected"
none feedback "$BEFORE" "killswitch=1"
none feedback "$BEFORE" "terminal=2"
need restart "$RESTART" "killswitch=2"
need restart "$RESTART" "VPN 证书校验失败 certificateRejected=true"
need later-attempt "$STILL_STALE" "VPN 证书校验失败.*certificateRejected=true"
need recovery "$RECOVERY" "state=connected .*certificateRejected=false"
need feedback "$S" "DONE"
cat "$WORK/e.out"
S=$(cat "$WORK/e.out")
PROMPT=$(echo "$S" | awk '/STEP password-prompt/{p=1; next} /STEP repeat-username/{p=0} p')
REPEAT=$(echo "$S" | awk '/STEP repeat-username/{p=1; next} p')
need password-prompt "$PROMPT" "state=connected"
need password-prompt "$PROMPT" "password-order=prompted early-approval=false"
none password-prompt "$PROMPT" "terminal=2"
need repeated-prompt "$REPEAT" "terminal=2"
need repeated-prompt "$REPEAT" "state=disconnected VPN 证书校验失败 certificateRejected=true"
none repeated-prompt "$REPEAT" "repeated-input=true"
none repeated-prompt "$REPEAT" "秒后重试"
need password-prompt "$S" "DONE"
LOGINS=$(cat "$WORK/a/commands" "$WORK/b/commands" 2>/dev/null | grep -c . || true)
echo "logins attempted: $LOGINS"
echo "cisco-engine FAILS=$FAILS"
[ "$FAILS" -eq 0 ]
