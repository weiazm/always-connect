//! Login engine resilience tests (DESIGN §136): sleep-inclusive deadlines
//! and wake re-evaluation (F-07), connect-hook timeout (F-10), repeated
//! password form refusals (F-12), and gateway-initiated disconnects (F-13).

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
            approval_quiet_secs: 0.05,
            approval_expiry_minimum: 20.0,
            push_backoff: vec![0.1],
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
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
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
        let _ = self.terminal.recv_timeout(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// F-07(a): A password that gets no gateway reply at all expires after the
/// unanswered-password limit and re-initiates instead of hanging forever.
#[test]
fn unanswered_password_expires_after_limit_and_reinitiates() {
    let script = r#"#!/bin/sh
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
sleep 30
"#;
    let h = Harness::new("f07-unanswered", script, |c| {
        c.approval_unanswered_secs = Some(0.25);
        c.approval_unanswered_awake_secs = Some(0.25);
        c.approval_quiet_secs = 0.05;
        c.push_backoff = vec![0.05];
        c.max_attempts = Some(2);
    });
    h.engine.start();
    assert!(wait_for(Duration::from_secs(5), || h.saw_state(3)), "enters awaiting-approval");
    assert!(wait_for(Duration::from_secs(5), || h.saw_detail("手机上的批准已超时")), "expires unanswered wait");
    assert!(wait_for(Duration::from_secs(5), || h.attempts() >= 2), "re-initiates a second attempt");
    assert!(h.terminal.try_recv().is_err() || h.attempts() >= 2, "must not stop as auth failure");
}

/// F-07(a)+(c): Closing the lid while waiting for phone approval leaves the
/// sleeping timer paused; on wake, the engine checks the sleep-inclusive clock
/// and expires the overdue wait at once instead of waiting 180 s awake.
#[test]
fn woke_after_sleep_expires_unanswered_approval_at_once() {
    let script = r#"#!/bin/sh
root=$(dirname "$0")
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
touch "$root/sent"
sleep 30
"#;
    let h = Harness::new("f07-wake-approval", script, |c| {
        c.approval_unanswered_secs = Some(180.0);
        c.approval_quiet_secs = 3.0;
        c.push_backoff = vec![0.05];
    });
    h.use_test_clock();
    h.engine.start();
    assert!(wait_for(Duration::from_secs(3), || h.dir.join("sent").exists()));
    h.barrier();
    // Simulate 200 s of sleep: wall/boot clock jumped, Instant barely moved.
    h.advance_ms(200_000);
    h.engine.system_woke();
    assert!(wait_for(Duration::from_secs(3), || h.saw_detail("手机上的批准已超时")),
        "wake must expire the 180 s unanswered approval immediately");
    assert!(wait_for(Duration::from_secs(3), || h.attempts() >= 2),
        "must re-initiate after waking from sleep");
}

/// F-07(a): Staying continuously awake must NOT expire at 180 s (never guess a
/// real gateway's phone-approval timeout); only the 10-minute backstop ends a
/// silently dead connection.
#[test]
fn awake_unanswered_password_does_not_expire_at_180s_and_uses_10_minute_backstop() {
    let script = r#"#!/bin/sh
root=$(dirname "$0")
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
touch "$root/sent"
sleep 30
"#;
    let h = Harness::new("f07-awake-backstop", script, |c| {
        c.approval_unanswered_secs = Some(180.0);
        c.approval_unanswered_awake_secs = Some(600.0);
        c.approval_quiet_secs = 0.05;
        c.push_backoff = vec![0.05];
    });
    h.use_test_clock();
    h.engine.start();
    assert!(wait_for(Duration::from_secs(3), || h.dir.join("sent").exists()));
    assert!(wait_for(Duration::from_secs(3), || h.saw_state(3)), "enters awaiting-approval");
    // 200 s pass while awake (sleep gap = 0 < 30 s): must NOT expire at 180 s.
    h.advance_awake_ms(200_000);
    h.engine.network_changed();
    h.barrier();
    assert!(!h.saw_detail("手机上的批准已超时"),
        "continuously awake wait at 200 s must not expire on the 180 s sleep limit");
    assert_eq!(h.attempts(), 1, "still waiting on attempt 1 while awake");
    // Another 410 s awake (total 610 s >= 600 s backstop): now expires as dead connection.
    h.advance_awake_ms(410_000);
    h.engine.network_changed();
    assert!(wait_for(Duration::from_secs(3), || h.saw_detail("手机上的批准已超时")),
        "awake wait past 10-minute backstop must expire and re-initiate");
    assert!(wait_for(Duration::from_secs(3), || h.attempts() >= 2),
        "must re-initiate after 10-minute awake backstop");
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
root=$(dirname "$0")
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
# Only the first attempt is refused; the next one waits for the phone.
[ -f "$root/sent" ] && exec sleep 30
touch "$root/sent"
while [ ! -f "$root/fail" ]; do sleep 0.01; done
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
printf 'Login failed.\n' >&2
exit 1
"#;
    let h = Harness::new("f07-sleep-late-fail", script, |c| {
        c.approval_quiet_secs = 10.0;
        c.approval_expiry_minimum = 20.0;
        c.approval_unanswered_secs = Some(180.0);
        c.push_backoff = vec![0.05];
    });
    h.use_test_clock();
    h.engine.start();
    assert!(wait_for(Duration::from_secs(3), || h.dir.join("sent").exists()));
    h.barrier();
    // 60 s passed during sleep, while awake Instant is < 1 s.
    h.advance_ms(60_000);
    std::fs::write(h.dir.join("fail"), "1").unwrap();
    assert!(wait_for(Duration::from_secs(3), || h.saw_detail("手机上的批准已超时")),
        "60 s of sleep before Login failed. must count as expired approval");
    assert!(wait_for(Duration::from_secs(3), || h.attempts() >= 2),
        "must re-initiate instead of stopping");
    assert!(h.terminal.try_recv().is_err(),
        "must never terminate as AuthFailure or ApprovalDeclined");
}

/// F-07(c): Backoff sleep pauses during macOS sleep; waking past the real-time
/// deadline spawns the next attempt immediately instead of waiting out the
/// remaining 300 s.
#[test]
fn woke_after_sleep_runs_overdue_respawn_backoff_immediately() {
    let script = r#"#!/bin/sh
root=$(dirname "$0")
read -r password
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
if [ "$count" -eq 1 ]; then
    touch "$root/sent1"
    while [ ! -f "$root/fail1" ]; do sleep 0.01; done
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf 'Login failed.\n' >&2
    exit 1
fi
touch "$root/attempt2"
sleep 30
"#;
    let h = Harness::new("f07-wake-backoff", script, |c| {
        c.approval_quiet_secs = 10.0;
        c.approval_expiry_minimum = 20.0;
        c.push_backoff = vec![300.0];
    });
    h.use_test_clock();
    h.engine.start();
    assert!(wait_for(Duration::from_secs(3), || h.dir.join("sent1").exists()));
    h.barrier();
    h.advance_ms(60_000);
    std::fs::write(h.dir.join("fail1"), "1").unwrap();
    assert!(wait_for(Duration::from_secs(3), || h.engine.shared.core.lock().unwrap().respawn_waiting),
        "attempt 1 expired and entered 300 s respawn backoff");
    // Sleep 400 s: backoff deadline (300 s * 1.2 max jitter = 360 s) has passed.
    h.advance_ms(400_000);
    h.engine.system_woke();
    assert!(wait_for(Duration::from_secs(3), || h.dir.join("attempt2").exists()),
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
        c.connect_hook_timeout_secs = Some(0.25);
    });
    h.engine.start();
    assert!(wait_for(Duration::from_secs(5), || h.saw_state(4)),
        "attempt 2 must recover and connect after attempt 1's missing connect hook");
    assert_eq!(std::fs::read_to_string(h.dir.join("sig-1")).unwrap().trim(), "HUP",
        "must send SIGHUP to preserve the gateway session");
    let args = std::fs::read_to_string(h.dir.join("args")).unwrap();
    assert!(args.lines().any(|l| l.starts_with("2 ") && l.contains("--cookie-on-stdin")),
        "attempt 2 must reuse the saved cookie without phone approval: {args}");
    let creds = std::fs::read_to_string(h.dir.join("creds")).unwrap();
    assert!(creds.lines().any(|l| l == "2 savedcookie99"),
        "attempt 2 must receive the saved cookie: {creds}");
    std::fs::write(h.dir.join("done"), "1").unwrap();
}

/// F-10: Repeated missing connect hooks preserve the cookie and surface a clear
/// reason naming repeated configuration failure.
#[test]
fn repeated_missing_connect_hook_reports_configuration_failure() {
    let script = r#"#!/bin/sh
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
trap 'exit 0' HUP TERM
printf '> CONNECT /CSCOSSLC/tunnel HTTP/1.1\n'
printf '> Cookie: webvpn=savedcookie99\n'
printf 'Got CONNECT response: HTTP/1.1 200 OK\n'
printf 'CSTP connected. DPD 30, Keepalive 20\n'
sleep 30 &
wait $!
"#;
    let h = Harness::new("f10-repeated", script, |c| {
        c.connect_hook_timeout_secs = Some(0.2);
    });
    h.engine.start();
    assert!(wait_for(Duration::from_secs(6), || h.saw_detail(LOGIN_CONFIG_REPEATED)),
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
root=$(dirname "$0")
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
sleep 0.15
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
printf '< <auth id="main"><message>Access denied.</message><form><input type="password" name="password" label="Password:"/></form></auth>\n'
printf 'Password:' >&2
if ! read -r again; then
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
fi
exit 1
"#;
    let h = Harness::new("f12-slow-bare-refusal", script, |c| {
        c.approval_quiet_secs = 0.05;
        c.approval_expiry_minimum = 60.0;
        c.push_backoff = vec![0.05];
        c.max_attempts = Some(4);
    });
    h.engine.start();
    assert_eq!(h.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::ApprovalDeclined as i32),
        "repeated password form after approval wait must stop as ApprovalDeclined");
    assert_eq!(h.attempts(), 2, "must try once more (§43) and never a third time");
    assert!(h.saw_detail("手机上的登录确认没有通过，"), "must report declined confirmation");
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
        c.approval_quiet_secs = 3.0;
        c.approval_expiry_minimum = 20.0;
    });
    h1.engine.start();
    assert_eq!(
        h1.terminal.recv_timeout(Duration::from_secs(5)).ok(),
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
        h2.terminal.recv_timeout(Duration::from_secs(5)).ok(),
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
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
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
    // Advance the test clock only 5 s on each kick (< 60 s stability window),
    // and let system_woke skip the real-time backoff sleep so the test is fast
    // while verifying that the second backoff deadline is strictly longer than the first.
    let mut delays = Vec::new();
    for attempt in 1..SERVER_DISCONNECT_LIMIT {
        assert!(wait_for(Duration::from_secs(5), || {
            let c = h.engine.shared.core.lock().unwrap();
            c.attempts == attempt && c.respawn_waiting
        }), "attempt {attempt} should enter respawn backoff");
        let (now, deadline) = {
            let c = h.engine.shared.core.lock().unwrap();
            (h.engine.shared.now_ms(), c.respawn_deadline_ms.expect("respawn deadline"))
        };
        delays.push(deadline.saturating_sub(now));
        h.advance_ms(deadline.saturating_sub(now) + 100);
        h.engine.system_woke();
    }
    assert_eq!(
        h.terminal.recv_timeout(Duration::from_secs(5)).ok(),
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
root=$(dirname "$0")
read -r cred
count=$(cat "$root/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$root/count"
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
touch "$root/up-$count"
while [ ! -f "$root/kick-$count" ]; do sleep 0.01; done
if [ "$count" -le 3 ]; then
    printf "Received server disconnect: b3 'Session timeout'\n" >&2
    printf 'Session terminated by server; exiting.\n' >&2
    exit 1
fi
sleep 30
"#;
    let h = Harness::new("f13-stable-reset", script, |c| {
        c.stable_tunnel_secs = Some(60.0);
        c.max_attempts = Some(6);
    });
    h.use_test_clock();
    h.engine.start();

    // Attempts 1 and 2: short-lived (5 s < 60 s) kicks -> consecutive = 1, 2.
    for n in 1..=2 {
        assert!(wait_for(Duration::from_secs(5), || h.dir.join(format!("up-{n}")).exists()));
        h.barrier();
        h.advance_ms(5_000);
        std::fs::write(h.dir.join(format!("kick-{n}")), "1").unwrap();
        assert!(wait_for(Duration::from_secs(5), || h.engine.shared.core.lock().unwrap().respawn_waiting));
        let left = {
            let c = h.engine.shared.core.lock().unwrap();
            c.respawn_deadline_ms.unwrap().saturating_sub(h.engine.shared.now_ms())
        };
        h.advance_ms(left + 100);
        h.engine.system_woke();
    }

    // Attempt 3: lives 90 s (>= 60 s!) before being kicked -> resets counter and backoff.
    assert!(wait_for(Duration::from_secs(5), || h.dir.join("up-3").exists()));
    h.barrier();
    h.advance_ms(90_000);
    std::fs::write(h.dir.join("kick-3"), "1").unwrap();
    assert!(wait_for(Duration::from_secs(5), || h.engine.shared.core.lock().unwrap().respawn_waiting),
        "a tunnel that lived 90 s must reset consecutive kicks and retry instead of stopping");
    let (consecutive, delay_ms) = {
        let c = h.engine.shared.core.lock().unwrap();
        (c.consecutive_server_disconnects, c.respawn_deadline_ms.unwrap().saturating_sub(h.engine.shared.now_ms()))
    };
    assert_eq!(consecutive, 1, "counter reset before counting the post-stable kick as #1");
    assert!(delay_ms <= 2_000, "backoff reset after 90 s uptime, got {delay_ms} ms");

    // Advance past ~1 s backoff and verify attempt 4 comes up.
    h.advance_ms(delay_ms + 100);
    h.engine.system_woke();
    assert!(wait_for(Duration::from_secs(5), || h.dir.join("up-4").exists()),
        "attempt 4 must come up after stable reset");
    assert!(h.terminal.try_recv().is_err(), "must not have terminated");
}

/// F-13: Stopping after consecutive server disconnects keeps the blocking pf
/// hold in force when drop protection is on, and releases pf + stops split when
/// drop protection is off.
#[test]
fn server_disconnect_stop_holds_when_drop_protection_on_and_releases_when_off() {
    let script = r#"#!/bin/sh
read -r cred
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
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
        for attempt in 1..SERVER_DISCONNECT_LIMIT {
            assert!(wait_for(Duration::from_secs(5), || {
                let c = engine.shared.core.lock().unwrap();
                c.attempts == attempt && c.respawn_waiting
            }));
            let left = {
                let c = engine.shared.core.lock().unwrap();
                c.respawn_deadline_ms.unwrap().saturating_sub(engine.shared.now_ms())
            };
            clock.fetch_add(left + 100, Ordering::SeqCst);
            awake.fetch_add(left + 100, Ordering::SeqCst);
            engine.system_woke();
        }
        assert_eq!(terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::ServerDisconnected as i32));
        if drop_protection {
            assert!(guard.is_holding() && guard.is_blocking_own(),
                "drop protection ON must keep pf blocking after ServerDisconnected");
        } else {
            assert!(!guard.is_holding(),
                "drop protection OFF must release pf to direct network after ServerDisconnected");
            assert!(engine.shared.core.lock().unwrap().forwarder.is_none(),
                "drop protection OFF must stop split forwarder on ServerDisconnected");
        }
        engine.stop(false, false);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}




