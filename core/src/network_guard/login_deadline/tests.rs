use super::*;
use crate::network_guard::{reason, Settings};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const GATEWAY: &str = "198.51.100.7";
const CUTOFF: Duration = Duration::from_secs(1);

#[test]
fn a_ticket_from_another_daemon_cannot_finish_the_current_lookup() {
    let old = Fixture::new();
    let current = Fixture::new();
    let previous = old.arm_new(CUTOFF);
    let active = current.arm_new(CUTOFF);
    assert_ne!(previous, 0);
    assert_ne!(active, 0);
    assert!(current.finish(previous).is_err());
    assert_eq!(current.guard.login_deadline_status(active), LoginDeadlineStatus::Pending);
    old.guard.cancel_login_deadline(previous);
    current.guard.cancel_login_deadline(active);
}

struct Fixture {
    dir: PathBuf,
    guard: Arc<Guard>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-login-deadline-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&dir).unwrap();
        for file in ["rules", "children", "states"] {
            fs::write(dir.join(file), "").unwrap();
        }
        let tool = dir.join("pfctl");
        fs::write(&tool, r#"#!/bin/sh
D=${0%/*}
printf '%s\n' "$*" >> "$D/calls"
case "$*" in
    '-E')
        if [ -f "$D/stall-first-enable" ]; then
            rm "$D/stall-first-enable"
            exec /bin/sleep 20
        fi
        [ ! -f "$D/reject-enable" ] || exit 1
        echo 'Token : 10' >&2 ;;
    '-a com.apple/300.AlwaysConnect -o none -f -')
        if [ -f "$D/stall-load" ]; then exec /bin/sleep 20; fi
        if [ -f "$D/reject-next-load" ]; then rm "$D/reject-next-load"; exit 1; fi
        cat > "$D/rules"
        if /usr/bin/grep -q '198.51.100.7' "$D/rules"; then
            echo carrier >> "$D/calls"
        else
            echo empty >> "$D/calls"
        fi ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        if [ -f "$D/unreadable" ]; then echo 'unexpected pf error' >&2; exit 0; fi
        if [ -f "$D/reject-carrier-readback" ] && /usr/bin/grep -q '198.51.100.7' "$D/rules"; then exit 1; fi
        cat "$D/rules" ;;
    '-a com.apple/300.AlwaysConnect -s Anchors') cat "$D/children" ;;
    '-a com.apple/300.AlwaysConnect -F rules') : > "$D/rules" ;;
    '-a com.apple/300.AlwaysConnect -F Tables'|'-X 10') ;;
    '-s rules') echo 'anchor "com.apple/300.AlwaysConnect" all' ;;
    '-s info') echo 'Status: Enabled' ;;
    '-vv -s states') cat "$D/states" ;;
    '-i en0 -k 192.0.2.2 -k 203.0.113.7')
        : > "$D/states"; echo 'killed 1 states from 1 sources and 1 destinations' >&2 ;;
    '-i all -k 0.0.0.0/0'|'-i all -k ::/0')
        [ ! -f "$D/reject-flush" ] || exit 1
        : > "$D/states"; echo 'killed 1 states from 1 sources and 0 destinations' >&2 ;;
    *) exit 1 ;;
esac
"#).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(Settings {
            support_dir: dir.clone(),
            boot: Some("fixture-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(tool.into_os_string().into_string().unwrap()),
        }));
        guard.owner_attached();
        Self { dir, guard }
    }

    fn write(&self, name: &str, value: &str) {
        fs::write(self.dir.join(name), value).unwrap();
    }
    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join(name)).unwrap()
    }

    fn arm(&self, holder: &str, window: Duration) -> u64 {
        self.guard.arm_login_deadline(
            holder,
            "en0",
            443,
            uptime_ns().unwrap() + u64::try_from(window.as_nanos()).unwrap(),
        )
    }

    /// The ticket of a new engine, as each login makes one.
    fn arm_new(&self, window: Duration) -> u64 {
        self.arm(&self.guard.new_own_holder(), window)
    }

    fn finish(&self, token: u64) -> Result<(), String> {
        self.guard
            .finish_login_deadline(token, vec![GATEWAY.into()])
    }

    fn until(&self, check: impl Fn() -> bool) {
        let limit = Instant::now() + Duration::from_secs(6);
        loop {
            let ready = check();
            assert!(
                Instant::now() < limit,
                "pfctl calls: {}",
                self.read("calls")
            );
            if ready {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn assert_empty_block(&self) {
        let rules = self.read("rules");
        assert!(rules.ends_with("block drop out quick all\n"));
        assert!(!rules.contains(GATEWAY));
        let (_, inputs) = self.guard.held_locked().unwrap();
        assert!(inputs.gateway_ips.is_empty());
        assert!(inputs.tunnel_if.is_empty());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.guard.release(None, reason::USER);
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

fn state_row(interface: &str) -> String {
    format!(
        "{interface} tcp 192.0.2.2:54000 -> 203.0.113.7:443 ESTABLISHED:ESTABLISHED\n\
          age 00:00:01, expires in 00:02:00, 0:0 pkts, 0:0 bytes, rule 8\n\
          id: 0000000000000001 creatorid: 00000001\n"
    )
}

#[test]
fn finish_blocks_and_clears_old_state_before_admitting_the_candidate() {
    let fixture = Fixture::new();
    fixture.write("states", &state_row("en0"));
    let holder = fixture.guard.new_own_holder();
    let token = fixture.arm(&holder, Duration::from_secs(3));
    assert_ne!(token, 0);
    assert_eq!(
        fixture.guard.login_deadline_status(token),
        LoginDeadlineStatus::Pending
    );
    assert!(!fixture.guard.is_holding_locked());
    assert_eq!(fixture.finish(token), Ok(()));
    assert_eq!(
        fixture.guard.login_deadline_status(token),
        LoginDeadlineStatus::Finished
    );
    let calls = fixture.read("calls");
    assert!(calls.find("empty\n").unwrap() < calls.find("-i en0 -k").unwrap());
    assert!(calls.find("-i en0 -k").unwrap() < calls.find("carrier\n").unwrap());
    assert!(fixture
        .read("rules")
        .contains(&format!("proto tcp to {GATEWAY} port 443 no state")));
    assert!(fixture.finish(token).is_err());
}

#[test]
fn deadline_blocks_without_the_app_and_late_candidates_cannot_widen_it() {
    let fixture = Fixture::new();
    let token = fixture.arm_new(CUTOFF);
    assert_ne!(token, 0);
    fixture.guard.owner_lost(false);
    fixture.until(|| {
        fixture.guard.login_deadline_status(token) == LoginDeadlineStatus::TimedOutBlocked
    });
    assert!(fixture.guard.state.lock().unwrap().grace.is_some());
    fixture.assert_empty_block();
    assert_eq!(fixture.finish(token), Err(TIMEOUT.into()));
    assert!(!fixture.read("calls").contains("carrier\n"));
}

#[test]
fn failed_preparation_completes_with_verified_empty_rules() {
    let fixture = Fixture::new();
    let token = fixture.arm_new(Duration::from_secs(3));
    assert_ne!(token, 0);
    assert_eq!(
        fixture.guard.finish_login_deadline(token, Vec::new()),
        Ok(())
    );
    fixture.assert_empty_block();
}

#[test]
fn unfamiliar_old_state_is_cleared_as_a_whole_and_login_continues() {
    let fixture = Fixture::new();
    fixture.write("states", &state_row("all"));
    let holder = fixture.guard.new_own_holder();
    let token = fixture.arm(&holder, Duration::from_secs(3));
    assert_ne!(token, 0);
    assert_eq!(fixture.finish(token), Ok(()));
    assert_eq!(
        fixture.guard.login_deadline_status(token),
        LoginDeadlineStatus::Finished
    );
    let calls = fixture.read("calls");
    assert!(calls.find("-i all -k 0.0.0.0/0").unwrap() < calls.find("carrier\n").unwrap());
    assert_eq!(fixture.guard.old_state_notice(), None);
}

#[test]
fn old_state_that_cannot_be_cleared_never_stops_login() {
    let fixture = Fixture::new();
    fixture.write("states", &state_row("all"));
    fixture.write("reject-flush", "");
    let holder = fixture.guard.new_own_holder();
    let token = fixture.arm(&holder, Duration::from_secs(3));
    assert_ne!(token, 0);
    // The strict rules stay loaded; login goes ahead with a notice (§94.2).
    assert_eq!(fixture.finish(token), Ok(()));
    assert_eq!(
        fixture.guard.login_deadline_status(token),
        LoginDeadlineStatus::Finished
    );
    assert!(fixture.read("rules").contains(&format!("proto tcp to {GATEWAY} port 443 no state")));
    assert_eq!(
        fixture.guard.old_state_notice().as_deref(),
        Some(crate::network_guard::OLD_STATE_NOTICE)
    );
    fixture.guard.release(None, reason::USER);
    assert_eq!(fixture.guard.old_state_notice(), None);
}

#[test]
fn rule_install_timeout_is_bounded_and_a_later_recovery_can_rearm() {
    let fixture = Fixture::new();
    // Enabling PF can use the first attempt's entire load budget.
    fixture.write("stall-first-enable", "");
    fixture.write("stall-load", "");
    let token = fixture.arm_new(CUTOFF);
    assert_ne!(token, 0);
    fixture.until(|| !fixture.guard.has_pending_login_deadline_locked());
    assert_eq!(
        fixture.guard.login_deadline_status(token),
        LoginDeadlineStatus::ProtectionUnconfirmed
    );
    assert!(!fixture.guard.is_holding_locked());
    assert!(fixture.finish(token).is_err());
    // Count attempts in the parent. The deadline can expire before a
    // load is launched or before the child gets to log its arguments.
    let (load_attempts, child_timed_out) = {
        let state = fixture.guard.state.lock().unwrap();
        (state.pf.bounded_load_attempts, state.pf.audit_child_timed_out.get())
    };
    assert_eq!(load_attempts, 3);
    assert!(child_timed_out, "pfctl never reached the subprocess timeout");
    assert_eq!(fixture.read("rules"), "");
    assert_eq!(fixture.arm_new(Duration::from_secs(3)), 0);
    fixture.guard.release(None, reason::USER);
    fs::remove_file(fixture.dir.join("stall-load")).unwrap();
    assert_ne!(fixture.arm_new(Duration::from_secs(3)), 0);
}

#[test]
fn failed_load_can_retry_but_never_reopens_preparation() {
    let fixture = Fixture::new();
    fixture.write("reject-next-load", "");
    let token = fixture.arm_new(CUTOFF);
    assert_ne!(token, 0);
    fixture.until(|| {
        fixture.guard.login_deadline_status(token) == LoginDeadlineStatus::TimedOutBlocked
    });
    fixture.assert_empty_block();
    assert_eq!(fixture.read("calls").matches("-f -\n").count(), 2);
}

#[test]
fn candidate_readback_failure_restores_the_verified_empty_block() {
    let fixture = Fixture::new();
    fixture.write("reject-carrier-readback", "");
    let token = fixture.arm_new(Duration::from_secs(3));
    assert_ne!(token, 0);
    assert!(fixture.finish(token).unwrap_err().contains("规则未确认"));
    fixture.assert_empty_block();
    let calls: Vec<_> = fixture
        .read("calls")
        .lines()
        .filter(|line| matches!(*line, "empty" | "carrier"))
        .map(str::to_owned)
        .collect();
    assert_eq!(calls, ["empty", "carrier", "empty"]);
}

/// R4-4 (review4-a): `apply_deadline_rules` MUST persist `guard.json` BEFORE
/// invoking `pfctl -f -` (§145.3) and MUST propagate `lan_closed` into `guard.json`.
#[test]
fn r4_4_deadline_persists_guard_before_pf_load_and_preserves_lan_closed() {
    let fixture = Fixture::new();
    // Augment stub pfctl to check whether guard.json already exists on disk at `-f -` time.
    let tool = fixture.dir.join("pfctl");
    let orig = fs::read_to_string(&tool).unwrap();
    let patched = orig.replace(
        "cat > \"$D/rules\"",
        "if [ -f \"$D/guard.json\" ]; then echo guard-before-load >> \"$D/calls\"; else echo guard-missing-at-load >> \"$D/calls\"; fi\n        cat > \"$D/rules\"",
    );
    fs::write(&tool, patched).unwrap();

    fixture.guard.close_lan(true);
    let holder = fixture.guard.new_own_holder();
    let token = fixture.arm(&holder, Duration::from_secs(3));
    assert_ne!(token, 0);
    assert_eq!(fixture.finish(token), Ok(()));

    let calls = fixture.read("calls");
    assert!(
        calls.contains("guard-before-load") && !calls.contains("guard-missing-at-load"),
        "R4-4: guard.json must be written BEFORE pfctl -f - runs: {calls}"
    );
    let saved = fs::read_to_string(fixture.dir.join("guard.json")).unwrap();
    assert!(
        saved.contains("\"lanClosed\":true"),
        "R4-4: deadline guard.json must persist lanClosed=true when LAN direct is off: {saved}"
    );
    fixture.guard.release(None, reason::USER);
}

#[test]
fn only_a_current_direct_generation_can_arm() {
    let fixture = Fixture::new();
    assert_eq!(fixture.arm("own:0", CUTOFF), 0);
    let holder = fixture.guard.new_own_holder();
    assert_eq!(fixture.arm(&holder, Duration::from_secs(4)), 0);
    assert_eq!(fixture.arm(&holder, Duration::ZERO), 0);
    for stale in ["own:0", "own:9", "cisco", ""] {
        assert_eq!(fixture.arm(stale, CUTOFF), 0, "{stale}");
    }
    fixture.write("rules", "block drop out quick all\n");
    assert_eq!(fixture.arm(&holder, CUTOFF), 0);
    fixture.write("rules", "");
    fixture.write("children", "com.apple/300.AlwaysConnect/old\n");
    assert_eq!(fixture.arm(&holder, CUTOFF), 0);
    fixture.write("children", "");
    fixture.write("unreadable", "");
    assert_eq!(fixture.arm(&holder, CUTOFF), 0);
    fs::remove_file(fixture.dir.join("unreadable")).unwrap();
    fixture.write("guard.json", "corrupt record");
    assert_eq!(fixture.arm(&holder, CUTOFF), 0);
    fs::remove_file(fixture.dir.join("guard.json")).unwrap();
    fixture.guard.own_engine_started(&holder);
    assert_eq!(fixture.arm(&holder, CUTOFF), 0);
    fixture.guard.own_engine_finished(&holder);
    assert_ne!(fixture.arm(&holder, Duration::from_secs(3)), 0);
    assert_eq!(fixture.arm(&holder, CUTOFF), 0);
}

#[test]
fn restore_cancel_and_supersede_retire_only_the_matching_deadline() {
    let fixture = Fixture::new();
    let old = fixture.guard.new_own_holder();
    let first = fixture.arm(&old, CUTOFF);
    assert_ne!(first, 0);
    fixture.guard.supersede_own_holders();
    let holder = fixture.guard.new_own_holder();
    let next = fixture.arm(&holder, CUTOFF);
    assert_ne!(next, 0);
    assert_ne!(next, first);
    fixture.guard.cancel_login_deadline(first);
    fixture.guard.release(Some(&old), reason::USER);
    assert_eq!(
        fixture.guard.login_deadline_status(next),
        LoginDeadlineStatus::Pending
    );
    fixture.guard.cancel_login_deadline(next);
    let last = fixture.arm(&holder, CUTOFF);
    assert_ne!(last, 0);
    fixture.guard.release(None, reason::USER);
    let until = Instant::now() + CUTOFF;
    for token in [first, next, last] {
        assert_eq!(
            fixture.guard.login_deadline_status(token),
            LoginDeadlineStatus::Stale
        );
        assert!(fixture.finish(token).is_err());
    }
    std::thread::sleep(until.saturating_duration_since(Instant::now()));
    assert_eq!(fixture.read("rules"), "");
    assert!(!fixture.read("calls").contains("-f -\n"));
}

#[test]
fn verify_login_install_and_verify_and_deadline_accessors_cover_all_guards() {
    let fixture = Fixture::new();

    // 1. Empty physical interface rejected by arm_login_deadline.
    let h0 = fixture.guard.new_own_holder();
    assert_eq!(
        fixture.guard.arm_login_deadline(
            &h0,
            "",
            443,
            uptime_ns().unwrap() + Duration::from_secs(2).as_nanos() as u64,
        ),
        0
    );

    // 2. Snapshot pending flag, update_login_networks while armed, and login_deadline_error.
    assert!(!fixture.guard.has_pending_login_deadline_snapshot());
    let token = fixture.arm(&h0, Duration::from_secs(3));
    assert_ne!(token, 0);
    assert!(fixture.guard.has_pending_login_deadline_snapshot());
    assert_eq!(fixture.guard.login_deadline_error(token), None);
    assert_eq!(fixture.guard.login_deadline_error(token ^ 1), None);
    assert_eq!(fixture.guard.update_login_networks("directnet:198.51.100.0/24"), None);
    assert_eq!(fixture.guard.finish_login_deadline(token, Vec::new()), Ok(()));
    assert!(!fixture.guard.has_pending_login_deadline_snapshot());
    assert!(
        fixture.read("rules").contains("198.51.100.0/24"),
        "update_login_networks during armed deadline must propagate to loaded rules"
    );
    assert!(!fixture.guard.release(None, reason::USER));

    // 3. Timed-out deadline surfaces TIMEOUT via login_deadline_error(token) only for matching token.
    let h_to = fixture.guard.new_own_holder();
    let t_to = fixture.arm(&h_to, CUTOFF);
    assert_ne!(t_to, 0);
    fixture.until(|| {
        fixture.guard.login_deadline_status(t_to) == LoginDeadlineStatus::TimedOutBlocked
    });
    assert_eq!(fixture.guard.login_deadline_error(t_to).as_deref(), Some(TIMEOUT));
    assert_eq!(fixture.guard.login_deadline_error(t_to ^ 1), None);
    assert!(!fixture.guard.release(None, reason::USER));

    // 4. install_and_verify_login returns Ok(true) and verify_login checks every guard condition.
    let h1 = fixture.guard.new_own_holder();
    let login = Inputs::login("en0", vec![GATEWAY.into()], 443);
    assert!(fixture.guard.verify_login(&h1).is_err(), "no hold yet must fail verify_login");
    assert_eq!(fixture.guard.install_and_verify_login(&h1, &login), Ok(true));
    assert_eq!(fixture.guard.verify_login(&h1), Ok(()));
    assert!(fixture.guard.verify_login("cisco").is_err(), "wrong holder must fail verify_login");

    // Mutating to connected or tunnel_if non-empty or superseding holder fails verify_login with exact error.
    {
        let mut s = fixture.guard.state.lock().unwrap();
        s.record.as_mut().unwrap().connected = true;
    }
    assert_eq!(fixture.guard.verify_login(&h1).unwrap_err(), "登录保护已变化");
    {
        let mut s = fixture.guard.state.lock().unwrap();
        s.record.as_mut().unwrap().connected = false;
        s.record.as_mut().unwrap().inputs.tunnel_if = "utun5".into();
    }
    assert_eq!(fixture.guard.verify_login(&h1).unwrap_err(), "登录保护已变化");
    {
        let mut s = fixture.guard.state.lock().unwrap();
        s.record.as_mut().unwrap().inputs.tunnel_if.clear();
    }
    fixture.guard.supersede_own_holders();
    assert_eq!(fixture.guard.verify_login(&h1).unwrap_err(), "登录保护已变化");
    assert!(!fixture.guard.release(None, reason::USER));

    // 5. retry_block schedules retry after RETRY_DELAY (not immediately in the past).
    let h_retry = fixture.guard.new_own_holder();
    let t_retry = fixture.arm(&h_retry, Duration::from_secs(3));
    assert_ne!(t_retry, 0);
    fixture.write("reject-next-load", "");
    let started = Instant::now();
    let err = fixture.guard.finish_login_deadline(t_retry, Vec::new());
    assert!(err.is_err());
    // First load fails and triggers retry_block; wait until retry transitions to Done (not Retrying).
    fixture.until(|| !fixture.guard.has_pending_login_deadline_snapshot());
    assert!(
        started.elapsed() >= RETRY_DELAY / 2,
        "retry_block must wait RETRY_DELAY before retrying, elapsed={:?}",
        started.elapsed()
    );
    assert!(!fixture.guard.release(None, reason::USER));
}
