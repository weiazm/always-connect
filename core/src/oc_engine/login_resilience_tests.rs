//! Login engine resilience tests (DESIGN §136): sleep-inclusive deadlines
//! and wake re-evaluation (F-07), connect-hook timeout (F-10), repeated
//! password form refusals and busy-engine classification (F-12), and
//! gateway-initiated disconnects (F-13).
//!
//! Every scenario drives time via the injectable test clocks and waits on
//! engine state / file-marker handshakes rather than fixed wall-clock sleeps.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

struct Harness {
    engine: Engine,
    dir: PathBuf,
    states: Arc<Mutex<Vec<(i32, String)>>>,
    terminal: Receiver<i32>,
    clock_ms: Arc<AtomicU64>,
    awake_clock_ms: Arc<AtomicU64>,
}

fn wait_for(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !check() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

const WAIT: Duration = Duration::from_secs(10);

impl Harness {
    fn new(name: &str, script: &str, tune: impl FnOnce(&mut Config)) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-login-res-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cli = dir.join("openconnect");
        std::fs::write(&cli, script).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: None,
        }));
        let states = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&states);
        let (term_tx, terminal) = mpsc::channel();
        let mut config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into_owned()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into_owned(),
            cookie_store_path: dir.join("cookie.json").to_string_lossy().into_owned(),
            physical_if: "en0".into(),
            drop_protection: false,
            password: "secret-password".into(),
            username: "staff".into(),
            server: "https://vpn.example".into(),
            boot_session: "test-boot".into(),
            approval_quiet_secs: 3.0,
            approval_expiry_minimum: 20.0,
            push_backoff: vec![30.0],
            ..Config::default()
        };
        tune(&mut config);
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |s, d| seen.lock().unwrap().push((s, d.to_owned()))),
                terminal: Box::new(move |r| { let _ = term_tx.send(r); }),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(|| {}),
            },
            guard,
        );
        let clock_ms = Arc::new(AtomicU64::new(1_000_000));
        let awake_clock_ms = Arc::new(AtomicU64::new(1_000_000));
        Self { engine, dir, states, terminal, clock_ms, awake_clock_ms }
    }

    fn use_test_clock(&self) {
        let clock = Arc::clone(&self.clock_ms);
        let awake = Arc::clone(&self.awake_clock_ms);
        self.engine.set_test_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        self.engine.set_test_awake_clock(Arc::new(move || awake.load(Ordering::SeqCst)));
    }

    /// Advance real (sleep-inclusive) time only — simulates system sleep.
    fn advance_ms(&self, delta: u64) {
        self.clock_ms.fetch_add(delta, Ordering::SeqCst);
    }

    /// Advance both real and awake clocks together — simulates staying awake.
    fn advance_awake_ms(&self, delta: u64) {
        self.clock_ms.fetch_add(delta, Ordering::SeqCst);
        self.awake_clock_ms.fetch_add(delta, Ordering::SeqCst);
    }

    fn barrier(&self) {
        let (tx, rx) = mpsc::channel();
        self.engine.send(Event::Barrier(tx));
        rx.recv_timeout(WAIT).unwrap();
    }

    /// Fire a currently armed engine timer immediately on the engine thread.
    fn fire_timer(&self, timer: Timer) {
        let token = self.engine.shared.core.lock().unwrap().tokens[timer as usize];
        assert_ne!(token, 0, "timer {timer:?} must be armed before firing");
        self.engine.send(Event::Fire { timer, token });
    }

    /// Wait until the engine itself has processed the password line for `attempt`.
    fn wait_credential_sent(&self, attempt: u32) {
        assert!(wait_for(WAIT, || {
            let c = self.engine.shared.core.lock().unwrap();
            c.attempts == attempt && c.credential_sent_at_ms.is_some()
        }), "engine did not record credential_sent for attempt {attempt}");
    }

    /// Wait until CSTP negotiation armed the one-shot connect-hook deadline for `attempt`.
    fn wait_connect_hook_armed(&self, attempt: u32) {
        assert!(wait_for(WAIT, || {
            let c = self.engine.shared.core.lock().unwrap();
            c.attempts == attempt && c.connect_hook_deadline_ms.is_some()
        }), "engine did not arm connect-hook timer for attempt {attempt}");
    }

    /// Wait until the engine processed `AC_HOOK connect` for `attempt`.
    fn wait_tunnel_connected(&self, attempt: u32) {
        assert!(wait_for(WAIT, || {
            let c = self.engine.shared.core.lock().unwrap();
            c.attempts == attempt && c.hook_fired && c.tunnel_connected_at_ms.is_some()
        }), "engine did not record tunnel_connected for attempt {attempt}");
    }

    /// Wait until `attempt` exited and entered respawn backoff, returning the remaining ms.
    fn wait_respawn_waiting(&self, attempt: u32) -> u64 {
        assert!(wait_for(WAIT, || {
            let c = self.engine.shared.core.lock().unwrap();
            c.attempts == attempt && c.respawn_waiting && c.respawn_deadline_ms.is_some()
        }), "attempt {attempt} did not enter respawn backoff");
        let c = self.engine.shared.core.lock().unwrap();
        c.respawn_deadline_ms.unwrap().saturating_sub(self.engine.shared.now_ms())
    }

    /// Skip the pending respawn backoff via the test clock + wake path.
    fn wake_past_respawn(&self, attempt: u32) -> u64 {
        let left = self.wait_respawn_waiting(attempt);
        self.advance_awake_ms(left + 100);
        self.engine.system_woke();
        left
    }

    fn signal(&self, name: &str) {
        std::fs::write(self.dir.join(name), "1").unwrap();
    }

    fn saw_detail(&self, needle: &str) -> bool {
        self.states.lock().unwrap().iter().any(|(_, d)| d.contains(needle))
    }

    fn saw_state(&self, code: i32) -> bool {
        self.states.lock().unwrap().iter().any(|(s, _)| *s == code)
    }

    fn attempts(&self) -> u32 {
        self.engine.shared.core.lock().unwrap().attempts
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.engine.stop(false, false);
        let _ = self.terminal.recv_timeout(WAIT);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// F-07(a): A password that gets no gateway reply at all expires after the
/// unanswered-password limit and re-initiates instead of hanging forever.
#[test]
fn unanswered_password_expires_after_limit_and_reinitiates() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
sleep 30 &
wait $!
"#;
    let h = Harness::new("f07-unanswered", script, |c| {
        c.approval_unanswered_secs = Some(180.0);
        c.approval_unanswered_awake_secs = Some(600.0);
        c.approval_quiet_secs = 3.0;
        c.push_backoff = vec![30.0];
        c.max_attempts = Some(2);
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_credential_sent(1);
    h.advance_awake_ms(5_000);
    h.fire_timer(Timer::ApprovalProbe);
    assert!(wait_for(WAIT, || h.saw_state(3)), "enters awaiting-approval");
    h.advance_awake_ms(600_000);
    h.fire_timer(Timer::ApprovalUnanswered);
    assert!(wait_for(WAIT, || h.saw_detail("手机上的批准已超时")), "expires unanswered wait");
    h.wake_past_respawn(1);
    h.wait_credential_sent(2);
    assert!(h.terminal.try_recv().is_err(), "must not stop as auth failure");
}

/// F-07(a)+(c): Closing the lid while waiting for phone approval leaves the
/// sleeping timer paused; on wake, the engine checks the sleep-inclusive clock
/// and expires the overdue wait at once instead of waiting 180 s awake.
#[test]
fn woke_after_sleep_expires_unanswered_approval_at_once() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
sleep 30 &
wait $!
"#;
    let h = Harness::new("f07-wake-approval", script, |c| {
        c.approval_unanswered_secs = Some(180.0);
        c.approval_quiet_secs = 3.0;
        c.push_backoff = vec![30.0];
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_credential_sent(1);
    // Simulate 200 s of sleep: real clock jumped while awake clock stayed put.
    h.advance_ms(200_000);
    h.engine.system_woke();
    assert!(wait_for(WAIT, || h.saw_detail("手机上的批准已超时")),
        "wake must expire the 180 s unanswered approval immediately");
    h.wake_past_respawn(1);
    h.wait_credential_sent(2);
}

/// F-07(a): Staying continuously awake must NOT expire at 180 s (never guess a
/// real gateway's phone-approval timeout); only the 10-minute backstop ends a
/// silently dead connection.
#[test]
fn awake_unanswered_password_does_not_expire_at_180s_and_uses_10_minute_backstop() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
sleep 30 &
wait $!
"#;
    let h = Harness::new("f07-awake-backstop", script, |c| {
        c.approval_unanswered_secs = Some(180.0);
        c.approval_unanswered_awake_secs = Some(600.0);
        c.approval_quiet_secs = 3.0;
        c.push_backoff = vec![30.0];
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_credential_sent(1);
    h.advance_awake_ms(5_000);
    h.engine.network_changed();
    assert!(wait_for(WAIT, || h.saw_state(3)), "enters awaiting-approval");
    // 200 s total while awake (sleep gap = 0 < 30 s): must NOT expire at 180 s.
    h.advance_awake_ms(195_000);
    h.engine.network_changed();
    h.barrier();
    assert!(!h.saw_detail("手机上的批准已超时"),
        "continuously awake wait at 200 s must not expire on the 180 s sleep limit");
    assert_eq!(h.attempts(), 1, "still waiting on attempt 1 while awake");
    // Another 410 s awake (total 610 s >= 600 s backstop): now expires as dead connection.
    h.advance_awake_ms(410_000);
    h.engine.network_changed();
    assert!(wait_for(WAIT, || h.saw_detail("手机上的批准已超时")),
        "awake wait past 10-minute backstop must expire and re-initiate");
    h.wake_past_respawn(1);
    h.wait_credential_sent(2);
}

/// F-07(a): Pure sleep-vs-awake threshold check (gap >= 30 s -> 180 s, else 600 s).
#[test]
fn approval_wait_remaining_distinguishes_sleep_gap_from_awake_wait() {
    // Continuously awake at 200 s -> 400 s left on 600 s backstop.
    assert_eq!(approval_wait_remaining(200_000, 200_000, 180.0, 600.0), Some(400.0));
    // Minor 20 s gap (< 30 s) at 200 s -> still uses 600 s backstop.
    assert_eq!(approval_wait_remaining(200_000, 180_000, 180.0, 600.0), Some(400.0));
    // Slept 40 s (>= 30 s) and real time is 160 s -> 20 s left on 180 s sleep limit.
    assert_eq!(approval_wait_remaining(160_000, 120_000, 180.0, 600.0), Some(20.0));
    // Slept 40 s (>= 30 s) and real time reached 180 s -> expired immediately.
    assert_eq!(approval_wait_remaining(180_000, 140_000, 180.0, 600.0), None);
    // Continuously awake reached 600 s -> expired on backstop.
    assert_eq!(approval_wait_remaining(600_000, 600_000, 180.0, 600.0), None);
}

/// F-07(b): A late "Login failed." arriving right after waking from sleep
/// (real time >= 20 s, awake Instant < 1 s) must be classified as an expired
/// approval, NEVER as a wrong password or declined confirmation.
#[test]
fn sleep_before_late_login_failed_is_expired_not_wrong_password() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r password
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
if [ "$count" -eq 1 ]; then
    while [ ! -f "$root/fail-1" ]; do sleep 0.01; done
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf 'Login failed.\n' >&2
    exit 1
fi
sleep 30 &
wait $!
"#;
    let h = Harness::new("f07-sleep-late-fail", script, |c| {
        c.approval_quiet_secs = 10.0;
        c.approval_expiry_minimum = 20.0;
        c.approval_unanswered_secs = Some(180.0);
        c.push_backoff = vec![30.0];
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_credential_sent(1);
    // 60 s passed during sleep, while awake clock stayed at 0.
    h.advance_ms(60_000);
    h.signal("fail-1");
    assert!(wait_for(WAIT, || h.saw_detail("手机上的批准已超时")),
        "60 s of sleep before Login failed. must count as expired approval");
    h.wake_past_respawn(1);
    h.wait_credential_sent(2);
    assert!(h.terminal.try_recv().is_err(),
        "must never terminate as AuthFailure or ApprovalDeclined");
}

/// F-07(c): Backoff sleep pauses during macOS sleep; waking past the real-time
/// deadline spawns the next attempt immediately instead of waiting out the
/// remaining 300 s.
#[test]
fn woke_after_sleep_runs_overdue_respawn_backoff_immediately() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r password
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
if [ "$count" -eq 1 ]; then
    while [ ! -f "$root/fail-1" ]; do sleep 0.01; done
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf 'Login failed.\n' >&2
    exit 1
fi
touch "$root/attempt2"
sleep 30 &
wait $!
"#;
    let h = Harness::new("f07-wake-backoff", script, |c| {
        c.approval_quiet_secs = 10.0;
        c.approval_expiry_minimum = 20.0;
        c.push_backoff = vec![300.0];
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_credential_sent(1);
    h.advance_ms(60_000);
    h.signal("fail-1");
    h.wait_respawn_waiting(1);
    // Sleep 400 s: backoff deadline (300 s * 1.2 max jitter = 360 s) has passed.
    h.advance_ms(400_000);
    h.engine.system_woke();
    h.wait_credential_sent(2);
    assert!(wait_for(WAIT, || h.dir.join("attempt2").exists()),
        "wake past backoff deadline must spawn attempt 2 immediately");
}

/// F-10: After CSTP negotiation completes, if the connect script fails and
/// openconnect keeps running without emitting AC_HOOK connect, the engine
/// sends SIGHUP after the one-shot limit and retries on the saved cookie
/// without falling back to password/phone approval.
#[test]
fn missing_connect_hook_retries_with_saved_cookie_without_password() {
    let script = r#"#!/bin/sh
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '%s %s\n' "$count" "$*" >> "$root/args"
printf '%s %s\n' "$count" "$cred" >> "$root/creds"
trap 'echo HUP > "$root/sig-$count"; exit 0' HUP
trap 'echo TERM > "$root/sig-$count"; exit 0' TERM
printf '> CONNECT /CSCOSSLC/tunnel HTTP/1.1\n'
printf '> Cookie: webvpn=savedcookie99\n'
printf 'Got CONNECT response: HTTP/1.1 200 OK\n'
printf 'CSTP connected. DPD 30, Keepalive 20\n'
if [ "$count" -eq 1 ]; then
    # Simulate vpnc-script exiting 1 while openconnect keeps running.
    sleep 30 &
    wait $!
    exit 0
fi
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$root/done" ]; do sleep 0.01; done
"#;
    let h = Harness::new("f10-connect-hook", script, |c| {
        c.connect_hook_timeout_secs = Some(30.0);
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_connect_hook_armed(1);
    h.advance_awake_ms(31_000);
    h.engine.system_woke();
    h.wake_past_respawn(1);
    h.wait_tunnel_connected(2);
    assert!(wait_for(WAIT, || h.saw_state(4)),
        "attempt 2 must recover and connect after attempt 1's missing connect hook");
    assert_eq!(std::fs::read_to_string(h.dir.join("sig-1")).unwrap().trim(), "HUP",
        "must send SIGHUP to preserve the gateway session");
    let args = std::fs::read_to_string(h.dir.join("args")).unwrap();
    assert!(args.lines().any(|l| l.starts_with("2 ") && l.contains("--cookie-on-stdin")),
        "attempt 2 must reuse the saved cookie without phone approval: {args}");
    let creds = std::fs::read_to_string(h.dir.join("creds")).unwrap();
    assert!(creds.lines().any(|l| l == "2 savedcookie99"),
        "attempt 2 must receive the saved cookie: {creds}");
    h.signal("done");
}

/// F-10: Repeated missing connect hooks preserve the cookie and surface a clear
/// reason naming repeated configuration failure.
#[test]
fn repeated_missing_connect_hook_reports_configuration_failure() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '> CONNECT /CSCOSSLC/tunnel HTTP/1.1\n'
printf '> Cookie: webvpn=savedcookie99\n'
printf 'Got CONNECT response: HTTP/1.1 200 OK\n'
printf 'CSTP connected. DPD 30, Keepalive 20\n'
sleep 30 &
wait $!
"#;
    let h = Harness::new("f10-repeated", script, |c| {
        c.connect_hook_timeout_secs = Some(30.0);
    });
    h.use_test_clock();
    h.engine.start();
    h.wait_connect_hook_armed(1);
    h.advance_awake_ms(31_000);
    h.engine.system_woke();
    assert!(wait_for(WAIT, || h.saw_detail(LOGIN_CONFIG_TIMEOUT)),
        "first connect-hook timeout must report the initial config failure reason");
    h.wake_past_respawn(1);
    h.wait_connect_hook_armed(2);
    h.advance_awake_ms(31_000);
    h.engine.system_woke();
    assert!(wait_for(WAIT, || h.saw_detail(LOGIN_CONFIG_REPEATED)),
        "consecutive connect-hook timeouts must report the repeated failure reason");
    assert!(login_failure_detail(LOGIN_CONFIG_REPEATED).is_some(),
        "repeated config failure must pass through own_login_failure allowlist");
    assert!(h.dir.join("cookie.json").exists(),
        "saved cookie must not be deleted on connect-hook timeout");
}

/// F-12(a): A slow refusal (after the quiet approval window) that re-sends the
/// password form WITHOUT the words "Login failed." must follow §43's
/// one-more-try rule and stop as ApprovalDeclined instead of retrying forever.
#[test]
fn repeated_password_form_after_silence_follows_declined_rule_and_stops() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r password
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
while [ ! -f "$root/reply-$count" ]; do sleep 0.01; done
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
printf '< <auth id="main"><message>Access denied.</message><form><input type="password" name="password" label="Password:"/></form></auth>\n'
printf 'Password:' >&2
if ! read -r again; then
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
fi
exit 1
"#;
    let h = Harness::new("f12-slow-bare-refusal", script, |c| {
        c.approval_quiet_secs = 3.0;
        c.approval_expiry_minimum = 60.0;
        c.push_backoff = vec![30.0];
        c.max_attempts = Some(4);
    });
    h.use_test_clock();
    h.engine.start();

    h.wait_credential_sent(1);
    h.advance_awake_ms(5_000);
    h.engine.system_woke();
    assert!(wait_for(WAIT, || h.saw_state(3)), "attempt 1 enters awaiting-approval");
    h.signal("reply-1");
    h.wake_past_respawn(1);

    h.wait_credential_sent(2);
    h.advance_awake_ms(5_000);
    h.engine.system_woke();
    h.signal("reply-2");

    assert_eq!(h.terminal.recv_timeout(WAIT).ok(), Some(Terminal::ApprovalDeclined as i32),
        "repeated password form after approval wait must stop as ApprovalDeclined");
    assert_eq!(h.attempts(), 2, "must try once more (§43) and never a third time");
    assert!(h.saw_detail("手机上的登录确认没有通过，"), "must report declined confirmation");
}

/// F-12 product race regression: If the gateway held the password past the
/// quiet approval window and then declined, the reply may arrive before
/// Timer::ApprovalProbe fires on a busy machine. The engine must judge from
/// the elapsed wait (read timestamps) and still treat it as ApprovalDeclined,
/// NEVER misclassifying it as CredentialsRejected (which would pause auto-connect).
#[test]
fn approval_probe_timer_race_still_treats_slow_refusal_as_declined() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r password
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
while [ ! -f "$root/reply-$count" ]; do sleep 0.01; done
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
printf 'Login failed.\n' >&2
exit 1
"#;
    let h = Harness::new("f12-probe-race", script, |c| {
        c.approval_quiet_secs = 3.0;
        c.approval_expiry_minimum = 60.0;
        c.push_backoff = vec![30.0];
        c.max_attempts = Some(4);
    });
    h.use_test_clock();
    h.engine.start();

    for attempt in 1..=2 {
        h.wait_credential_sent(attempt);
        // Advance past the 3 s quiet window WITHOUT letting Timer::ApprovalProbe fire.
        h.advance_awake_ms(4_000);
        assert!(!h.engine.shared.core.lock().unwrap().approval_waited,
            "Timer::ApprovalProbe has not fired yet before the reply arrives");
        h.signal(&format!("reply-{attempt}"));
        if attempt == 1 {
            h.wake_past_respawn(1);
        }
    }

    assert_eq!(h.terminal.recv_timeout(WAIT).ok(), Some(Terminal::ApprovalDeclined as i32),
        "slow refusal arriving ahead of Timer::ApprovalProbe must stay ApprovalDeclined, never CredentialsRejected");
    assert_eq!(h.attempts(), 2);
}

/// F-12 product race regression: When the engine's main loop is blocked for
/// seconds while pipe output events queue up in the inbox, classification must
/// use the read timestamps carried on Event::Output:
/// - a 4 s phone decline queued behind a busy loop stays ApprovalDeclined;
/// - a 50 ms wrong password queued behind a busy loop stays CredentialsRejected.
#[test]
fn busy_engine_loop_uses_read_timestamps_for_refusal_classification() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r password
while [ ! -f "$root/exit" ]; do sleep 0.01; done
exit 1
"#;

    // Direction A: 4 s phone decline queued while the main loop was busy for 5 s.
    let slow = Harness::new("f12-busy-slow", script, |c| {
        c.approval_quiet_secs = 3.0;
        c.approval_expiry_minimum = 60.0;
        c.push_backoff = vec![30.0];
        c.max_attempts = Some(2);
    });
    slow.use_test_clock();
    slow.engine.start();
    assert!(wait_for(WAIT, || {
        let c = slow.engine.shared.core.lock().unwrap();
        c.attempts == 1 && c.child.is_some()
    }));
    let gen = slow.engine.shared.core.lock().unwrap().generation;
    slow.advance_awake_ms(5_000);
    slow.engine.send(Event::Output {
        generation: gen,
        stdout: true,
        bytes: b"> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><password>x</password></auth></config-auth>\n".to_vec(),
        read_at_ms: 1_000_000,
        read_at_awake_ms: 1_000_000,
    });
    slow.engine.send(Event::Output {
        generation: gen,
        stdout: true,
        bytes: b"Got HTTP response: HTTP/1.1 200 OK\n".to_vec(),
        read_at_ms: 1_004_000,
        read_at_awake_ms: 1_004_000,
    });
    slow.engine.send(Event::Output {
        generation: gen,
        stdout: false,
        bytes: b"Login failed.\n".to_vec(),
        read_at_ms: 1_004_000,
        read_at_awake_ms: 1_004_000,
    });
    slow.barrier();
    {
        let c = slow.engine.shared.core.lock().unwrap();
        assert!(c.approval_waited, "4 s gap between read timestamps must set approval_waited");
        assert!((c.last_credential_wait - 4.0).abs() < 0.01, "expected 4.0 s wait, got {}", c.last_credential_wait);
    }
    slow.signal("exit");
    slow.wait_respawn_waiting(1);
    assert!(slow.terminal.try_recv().is_err(), "first slow decline must retry once instead of emitting CredentialsRejected");

    // Direction B: 50 ms wrong password queued while the main loop was busy for 5 s.
    let fast = Harness::new("f12-busy-fast", script, |c| {
        c.approval_quiet_secs = 3.0;
        c.approval_expiry_minimum = 60.0;
        c.push_backoff = vec![30.0];
        c.max_attempts = Some(2);
    });
    fast.use_test_clock();
    fast.engine.start();
    assert!(wait_for(WAIT, || {
        let c = fast.engine.shared.core.lock().unwrap();
        c.attempts == 1 && c.child.is_some()
    }));
    let gen = fast.engine.shared.core.lock().unwrap().generation;
    fast.advance_awake_ms(5_000);
    fast.engine.send(Event::Output {
        generation: gen,
        stdout: true,
        bytes: b"> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><password>x</password></auth></config-auth>\n".to_vec(),
        read_at_ms: 1_000_000,
        read_at_awake_ms: 1_000_000,
    });
    fast.engine.send(Event::Output {
        generation: gen,
        stdout: true,
        bytes: b"Got HTTP response: HTTP/1.1 200 OK\n".to_vec(),
        read_at_ms: 1_000_050,
        read_at_awake_ms: 1_000_050,
    });
    fast.engine.send(Event::Output {
        generation: gen,
        stdout: false,
        bytes: b"Login failed.\n".to_vec(),
        read_at_ms: 1_000_050,
        read_at_awake_ms: 1_000_050,
    });
    fast.barrier();
    {
        let c = fast.engine.shared.core.lock().unwrap();
        assert!(!c.approval_waited, "50 ms gap between read timestamps must NOT set approval_waited");
        assert!((c.last_credential_wait - 0.05).abs() < 0.01, "expected 0.05 s wait, got {}", c.last_credential_wait);
    }
    fast.signal("exit");
    assert_eq!(fast.terminal.recv_timeout(WAIT).ok(), Some(Terminal::CredentialsRejected as i32),
        "50 ms wrong password queued during busy loop must still stop as CredentialsRejected");
}

/// F-12: Only explicit gateway username/password refusal emits
/// Terminal::CredentialsRejected (pausing future auto-connects); bad group
/// and other non-password stops emit Terminal::AuthFailure instead.
#[test]
fn only_explicit_password_refusal_emits_credentials_rejected() {
    let wrong_pass = r#"#!/bin/sh
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
printf 'Login failed.\n' >&2
exit 1
"#;
    let h1 = Harness::new("f12-cred-rejected", wrong_pass, |c| {
        c.approval_quiet_secs = 30.0;
        c.approval_expiry_minimum = 60.0;
    });
    h1.use_test_clock();
    h1.engine.start();
    assert_eq!(
        h1.terminal.recv_timeout(WAIT).ok(),
        Some(Terminal::CredentialsRejected as i32),
        "immediate Login failed. must emit CredentialsRejected"
    );

    let bad_group = r#"#!/bin/sh
read -r password
printf 'Auth choice "WrongGroup" not available\n' >&2
exit 1
"#;
    let h2 = Harness::new("f12-bad-group", bad_group, |c| {
        c.group = "WrongGroup".into();
    });
    h2.engine.start();
    assert_eq!(
        h2.terminal.recv_timeout(WAIT).ok(),
        Some(Terminal::AuthFailure as i32),
        "bad group must emit AuthFailure, not CredentialsRejected"
    );
}

/// F-13: Repeated server-initiated disconnects on short-lived tunnels must
/// log and report the gateway's reason, keep growing backoff (not reset on
/// brief tunnels), and stop after SERVER_DISCONNECT_LIMIT kicks in a row.
#[test]
fn server_disconnect_records_reason_backs_off_and_stops_after_consecutive_kicks() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$root/kick-$count" ]; do sleep 0.01; done
printf "Received server disconnect: b0 'User disconnected'\n" >&2
printf 'Session terminated by server; exiting.\n' >&2
exit 1
"#;
    let h = Harness::new("f13-kicked", script, |c| {
        c.stable_tunnel_secs = Some(60.0);
        c.max_attempts = Some(10);
    });
    h.use_test_clock();
    h.engine.start();
    let mut delays = Vec::new();
    for attempt in 1..=SERVER_DISCONNECT_LIMIT {
        h.wait_tunnel_connected(attempt);
        // Tunnel lives 5 s (< 60 s stability window) before being kicked.
        h.advance_awake_ms(5_000);
        h.signal(&format!("kick-{attempt}"));
        if attempt < SERVER_DISCONNECT_LIMIT {
            delays.push(h.wake_past_respawn(attempt));
        }
    }
    assert_eq!(
        h.terminal.recv_timeout(WAIT).ok(),
        Some(Terminal::ServerDisconnected as i32),
        "must stop with Terminal::ServerDisconnected after {} consecutive kicks",
        SERVER_DISCONNECT_LIMIT
    );
    assert_eq!(h.attempts(), SERVER_DISCONNECT_LIMIT);
    assert!(
        delays[1] > delays[0],
        "backoff must grow when tunnel lived < 60 s: first={}ms second={}ms",
        delays[0], delays[1]
    );
    assert!(h.saw_detail("VPN 网关主动断开连接（原因：User disconnected）"),
        "intermediate kicks must report the gateway's reason");
    let last_error = h.engine.shared.core.lock().unwrap().last_error.clone().unwrap_or_default();
    assert!(last_error.contains("VPN 网关连续断开连接（原因：User disconnected）"),
        "terminal message must name the gateway disconnect reason: {last_error}");
    assert_eq!(
        crate::diagnostics::detail(&serde_json::Value::from(last_error)),
        "VPN 网关连续断开连接，已停止重连",
        "exported diagnostics must classify without leaking raw gateway text"
    );
}

/// F-13: A tunnel that survives >= 60 s resets both backoff and the
/// consecutive server-disconnect counter, so an occasional session limit
/// after hours of normal use reconnects cleanly.
#[test]
fn long_lived_tunnel_resets_backoff_and_server_disconnect_counter() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$root/kick-$count" ]; do sleep 0.01; done
if [ "$count" -le 3 ]; then
    printf "Received server disconnect: b3 'Session timeout'\n" >&2
    printf 'Session terminated by server; exiting.\n' >&2
    exit 1
fi
sleep 30 &
wait $!
"#;
    let h = Harness::new("f13-stable-reset", script, |c| {
        c.stable_tunnel_secs = Some(60.0);
        c.max_attempts = Some(6);
    });
    h.use_test_clock();
    h.engine.start();

    // Attempts 1 and 2: short-lived (5 s < 60 s) kicks -> consecutive = 1, 2.
    for n in 1..=2 {
        h.wait_tunnel_connected(n);
        h.advance_awake_ms(5_000);
        h.signal(&format!("kick-{n}"));
        h.wake_past_respawn(n);
    }

    // Attempt 3: lives 90 s (>= 60 s!) before being kicked -> resets counter and backoff.
    h.wait_tunnel_connected(3);
    h.advance_awake_ms(90_000);
    h.signal("kick-3");
    let delay_ms = h.wait_respawn_waiting(3);
    let consecutive = h.engine.shared.core.lock().unwrap().consecutive_server_disconnects;
    assert_eq!(consecutive, 1, "counter reset before counting the post-stable kick as #1");
    assert!(delay_ms <= 2_000, "backoff reset after 90 s uptime, got {delay_ms} ms");

    // Advance past ~1 s backoff and verify attempt 4 comes up.
    h.advance_awake_ms(delay_ms + 100);
    h.engine.system_woke();
    h.wait_tunnel_connected(4);
    assert!(h.terminal.try_recv().is_err(), "must not have terminated");
}

/// F-13: Stopping after consecutive server disconnects keeps the blocking pf
/// hold in force when drop protection is on, and releases pf + stops split when
/// drop protection is off.
#[test]
fn server_disconnect_stop_holds_when_drop_protection_on_and_releases_when_off() {
    let script = r#"#!/bin/sh
trap 'exit 0' HUP TERM
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$root/kick-$count" ]; do sleep 0.01; done
printf "Received server disconnect: b0 'User disconnected'\n" >&2
printf 'Session terminated by server; exiting.\n' >&2
exit 1
"#;
    for drop_protection in [true, false] {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-f13-dp-{drop_protection}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cli = dir.join("openconnect");
        let pfctl = dir.join("pfctl");
        std::fs::write(&cli, script).unwrap();
        std::fs::write(&pfctl, "#!/bin/sh\ncase \"$*\" in\n  *\"-s info\"*) echo 'Status: Enabled' ;;\n  *\"-s rules\"*) echo 'block drop out quick all' ;;\n  *) cat >/dev/null; echo 'Token : 123' >&2 ;;\nesac\n").unwrap();
        for f in [&cli, &pfctl] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        let (term_tx, terminal) = mpsc::channel();
        let engine = Engine::new(
            Config {
                no_routes: true,
                test_active: true,
                test_openconnect: Some(cli.to_string_lossy().into_owned()),
                script_path: "/usr/bin/true".into(),
                support_dir: dir.to_string_lossy().into_owned(),
                cookie_store_path: dir.join("cookie.json").to_string_lossy().into_owned(),
                physical_if: "en0".into(),
                drop_protection,
                password: "secret".into(),
                username: "staff".into(),
                server: "https://vpn.example".into(),
                boot_session: "test-boot".into(),
                stable_tunnel_secs: Some(60.0),
                direct_domains: Some(vec!["direct.example".into()]),
                ..Config::default()
            },
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(move |r| { let _ = term_tx.send(r); }),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(|| {}),
            },
            Arc::clone(&guard),
        );
        let clock = Arc::new(AtomicU64::new(1_000_000));
        let awake = Arc::new(AtomicU64::new(1_000_000));
        let (c1, a1) = (Arc::clone(&clock), Arc::clone(&awake));
        engine.set_test_clock(Arc::new(move || c1.load(Ordering::SeqCst)));
        engine.set_test_awake_clock(Arc::new(move || a1.load(Ordering::SeqCst)));
        engine.start();
        for attempt in 1..=SERVER_DISCONNECT_LIMIT {
            assert!(wait_for(WAIT, || {
                let c = engine.shared.core.lock().unwrap();
                c.attempts == attempt && c.hook_fired && c.tunnel_connected_at_ms.is_some()
            }));
            clock.fetch_add(5_000, Ordering::SeqCst);
            awake.fetch_add(5_000, Ordering::SeqCst);
            std::fs::write(dir.join(format!("kick-{attempt}")), "1").unwrap();
            if attempt < SERVER_DISCONNECT_LIMIT {
                assert!(wait_for(WAIT, || {
                    let c = engine.shared.core.lock().unwrap();
                    c.attempts > attempt
                        || (c.attempts == attempt && c.respawn_waiting && c.respawn_deadline_ms.is_some())
                }));
                let left = {
                    let c = engine.shared.core.lock().unwrap();
                    if c.attempts == attempt {
                        c.respawn_deadline_ms.map(|d| d.saturating_sub(engine.shared.now_ms()))
                    } else {
                        None
                    }
                };
                if let Some(left) = left {
                    clock.fetch_add(left + 100, Ordering::SeqCst);
                    awake.fetch_add(left + 100, Ordering::SeqCst);
                    engine.system_woke();
                }
            }
        }
        assert_eq!(terminal.recv_timeout(WAIT).ok(), Some(Terminal::ServerDisconnected as i32));
        if drop_protection {
            assert!(guard.is_holding_locked() && guard.is_blocking_own_snapshot(),
                "drop protection ON must keep pf blocking after ServerDisconnected");
        } else {
            assert!(!guard.is_holding_locked(),
                "drop protection OFF must release pf to direct network after ServerDisconnected");
            assert!(engine.shared.core.lock().unwrap().forwarder.is_none(),
                "drop protection OFF must stop split forwarder on ServerDisconnected");
        }
        engine.stop(false, false);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
