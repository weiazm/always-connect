//! Regression tests for keeping the saved session on transient HTTP errors
//! (503/502/504/429/500/unknown) while still invalidating on explicit 401/403
//! and respecting Retry-After + bounded fallback caps (DESIGN §151, DROP-22).

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

struct ProbeHarness {
    engine: Engine,
    guard: Arc<Guard>,
    dir: PathBuf,
    details: Arc<Mutex<Vec<(i32, String)>>>,
    stopped: Receiver<()>,
}

const WAIT: Duration = Duration::from_secs(45);

fn wait_for(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !cond() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

impl ProbeHarness {
    fn new(tag: &str, script: &str, tune: impl FnOnce(&mut Config)) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-t503-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cli = dir.join("openconnect");
        std::fs::write(&cli, script).unwrap();
        let pfctl = dir.join("pfctl");
        std::fs::write(
            &pfctl,
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo \"$*\" >> \"$D/pfctl.log\"\n\
             case \"$*\" in\n\
               -E) echo 'Token : 1001' >&2 ;;\n\
               '-s info') echo 'Status: Enabled' ;;\n\
               '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n\
               '-s Interfaces -v') echo 'en0' ;;\n\
               '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n\
               *'-s rules') cat \"$D/current.rules\" 2>/dev/null || echo 'block drop out quick all' ;;\n\
               *'-F rules') : > \"$D/current.rules\" ;;\n\
               *'-f -') cat > \"$D/current.rules\" ;;\n\
             esac\n",
        )
        .unwrap();
        for f in [&cli, &pfctl] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let details = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&details);
        let approval_marker = dir.join("entered-approval");
        let (stopped_tx, stopped) = mpsc::channel();
        let mut config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into_owned()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into_owned(),
            cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
            physical_if: "en0".into(),
            login_port: Some(443),
            login_gateways: vec!["198.51.100.7".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            drop_protection: true,
            password: "secret-password".into(),
            username: "staff".into(),
            server: "https://vpn.example".into(),
            boot_session: "test-boot".into(),
            ..Config::default()
        };
        tune(&mut config);
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |code, detail| {
                    seen.lock().unwrap().push((code, detail.to_owned()));
                    if code == 3 {
                        let _ = std::fs::write(&approval_marker, "1");
                    }
                }),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(move || {
                    let _ = stopped_tx.send(());
                }),
            },
            Arc::clone(&guard),
        );
        Self { engine, guard, dir, details, stopped }
    }

    fn seed_session(&self, cookie: &str) {
        let json = format!(
            r#"{{"cookie":"{cookie}","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1}}"#
        );
        std::fs::write(self.dir.join("session.json"), json).unwrap();
    }

    fn arm_login_hold(&self) {
        let inputs = Inputs {
            physical_if: "en0".into(),
            gateway_ips: vec!["198.51.100.7".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            login_port: Some(443),
            ..Inputs::default()
        };
        self.guard.install_login(&self.engine.holder(), &inputs).unwrap();
    }

    fn starts(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("starts.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn pf_flushes(&self) -> usize {
        std::fs::read_to_string(self.dir.join("pfctl.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("-F rules"))
            .count()
    }

    fn saw_detail(&self, text: &str) -> bool {
        self.details.lock().unwrap().iter().any(|(_, d)| d == text)
    }

    fn stop_and_cleanup(self) {
        self.engine.stop(false, true);
        let _ = self.stopped.recv_timeout(Duration::from_secs(5));
        drop(self.engine);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 1. Three transient 503 responses ("VPN service unavailable; reason: <unknown>",
/// what real openconnect 9.21 prints on HTTP 503) followed by recovery MUST keep
/// the saved session with ZERO password logins, keep drop protection held, and
/// show "VPN 服务器暂时不可用，正在重试".
#[test]
fn transient_503_recovers_without_password_relogin() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -le 3 ]; then
    echo 'VPN service unavailable; reason: <unknown>' >&2
    echo 'Creating SSL connection failed' >&2
    exit 1
fi
echo 'Got CONNECT response: HTTP/1.1 200 CONNECTED'
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h = ProbeHarness::new("503-recover", script, |_| {});
    h.seed_session("SESSION1");
    h.arm_login_hold();
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "expected recovery after 3 transient 503s; starts={:?} details={:?}",
        h.starts(),
        h.details.lock().unwrap()
    );
    let starts = h.starts();
    let password_logins = starts.iter().filter(|s| s.starts_with("password ")).count();
    assert_eq!(password_logins, 0, "transient 503 must NOT trigger password login: {starts:?}");
    assert_eq!(
        starts,
        vec!["cookie SESSION1", "cookie SESSION1", "cookie SESSION1", "cookie SESSION1"]
    );
    assert!(
        h.saw_detail(LOGIN_SERVER_UNAVAILABLE),
        "expected transient server-unavailable UI message; details={:?}",
        h.details.lock().unwrap()
    );
    assert_eq!(h.pf_flushes(), 0, "drop protection must never flush during 503 recovery");
    assert!(h.guard.is_holding_locked(), "pf must remain active while connected");
    h.stop_and_cleanup();
}

/// 2. All transient HTTP status codes (500, 502, 503 both forms, 504, 429, and
/// unrecognized 520) keep the saved session and report LOGIN_SERVER_UNAVAILABLE.
#[test]
fn transient_status_codes_500_502_503_504_429_and_unknown_keep_session() {
    let cases = [
        ("500", "Got inappropriate HTTP CONNECT response: HTTP/1.1 500 Internal Server Error"),
        ("502", "Got inappropriate HTTP CONNECT response: HTTP/1.1 502 Bad Gateway"),
        ("503-oc", "VPN service unavailable; reason: <unknown>"),
        ("503-http", "Got inappropriate HTTP CONNECT response: HTTP/1.1 503 Service Unavailable"),
        ("504", "Got inappropriate HTTP CONNECT response: HTTP/1.1 504 Gateway Timeout"),
        ("429", "Got inappropriate HTTP CONNECT response: HTTP/1.1 429 Too Many Requests"),
        ("520-unknown", "Got inappropriate HTTP CONNECT response: HTTP/1.1 520 Unknown Error"),
    ];
    for (tag, err_line) in cases {
        let script = format!(
            r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -le 2 ]; then
    echo '{err_line}' >&2
    exit 1
fi
echo 'Got CONNECT response: HTTP/1.1 200 CONNECTED'
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#
        );
        let h = ProbeHarness::new(tag, &script, |_| {});
        h.seed_session("SESSION1");
        h.arm_login_hold();
        h.engine.start();
        assert!(
            wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
            "[{tag}] expected recovery with saved session; starts={:?}",
            h.starts()
        );
        assert_eq!(
            h.starts(),
            vec!["cookie SESSION1", "cookie SESSION1", "cookie SESSION1"],
            "[{tag}] must keep cookie without password re-login"
        );
        assert!(
            h.saw_detail(LOGIN_SERVER_UNAVAILABLE),
            "[{tag}] must surface server-unavailable notice"
        );
        assert_eq!(h.pf_flushes(), 0, "[{tag}] drop protection must stay held");
        h.stop_and_cleanup();
    }
}

/// 3. 503 with `Retry-After` respects the requested delay AND clamps huge values to cap.
#[test]
fn transient_503_with_retry_after_respects_delay_and_cap() {
    // Part A: Retry-After: 1 delays attempt 2 by ~1s instead of immediate retry.
    let script_1s = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -eq 1 ]; then
    echo '< Retry-After: 1'
    echo 'VPN service unavailable; reason: busy' >&2
    exit 1
fi
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h1 = ProbeHarness::new("ra-1s", script_1s, |_| {});
    h1.seed_session("SESSION1");
    let t0 = Instant::now();
    h1.engine.start();
    assert!(wait_for(WAIT, || h1.details.lock().unwrap().iter().any(|(c, _)| *c == 4)));
    let elapsed_1s = t0.elapsed();
    assert!(
        elapsed_1s >= Duration::from_millis(800),
        "Retry-After: 1 must delay reconnect (~1s), got {elapsed_1s:?}"
    );
    assert_eq!(h1.starts(), vec!["cookie SESSION1", "cookie SESSION1"]);
    h1.stop_and_cleanup();

    // Part B: Huge Retry-After (86400s) is clamped to cap (configured to 0.25s in test).
    let script_cap = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -eq 1 ]; then
    echo '< Retry-After: 86400'
    echo 'VPN service unavailable; reason: maintenance' >&2
    exit 1
fi
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h2 = ProbeHarness::new("ra-cap", script_cap, |c| {
        c.test_retry_after_cap = Some(0.25);
        c.test_backoff_cap = Some(0.25);
    });
    h2.seed_session("SESSION1");
    let t1 = Instant::now();
    h2.engine.start();
    assert!(wait_for(WAIT, || h2.details.lock().unwrap().iter().any(|(c, _)| *c == 4)));
    let elapsed_cap = t1.elapsed();
    assert!(
        elapsed_cap < Duration::from_secs(15),
        "huge Retry-After (86400s) must be capped (not sleeping 86400s), got {elapsed_cap:?}"
    );
    assert_eq!(h2.starts(), vec!["cookie SESSION1", "cookie SESSION1"]);
    h2.stop_and_cleanup();
}

/// 4. Persistent 503 hits the 5-attempt cap, re-logs in with password ONCE
/// (saving SESSION2), and NEVER triggers a second password login even if 503
/// continues; drop protection stays held and user disconnect works anytime.
#[test]
fn persistent_503_hits_attempt_cap_and_relogins_only_once() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
if [ "$fed" = "password" ]; then
    # Auth POST succeeds and issues SESSION2, then CONNECT still returns 503.
    echo 'Cookie: webvpn=SESSION2; webvpncontext=ok'
fi
echo 'VPN service unavailable; reason: <unknown>' >&2
exit 1
"#;
    let h = ProbeHarness::new("503-cap-count", script, |c| {
        c.test_transient_max_attempts = Some(5);
        c.test_retry_after_cap = Some(0.05);
        c.test_backoff_cap = Some(0.05);
    });
    h.seed_session("SESSION1");
    h.arm_login_hold();
    // Drive fast deterministic retries by also emitting Retry-After: 1 clamped to 0.05s?
    // Even simpler: override script with Retry-After: 1 + cap 0.05s so 12 attempts run in ~1s!
    let fast_script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
if [ "$fed" = "password" ]; then
    echo 'Cookie: webvpn=SESSION2; webvpncontext=ok'
fi
echo '< Retry-After: 1'
echo 'VPN service unavailable; reason: <unknown>' >&2
exit 1
"#;
    std::fs::write(h.dir.join("openconnect"), fast_script).unwrap();
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.starts().len() >= 12),
        "expected >=12 attempts under persistent 503; starts={:?}",
        h.starts()
    );
    let starts = h.starts();
    let pw_indices: Vec<usize> = starts
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.starts_with("password ").then_some(i))
        .collect();
    assert_eq!(
        pw_indices,
        vec![5],
        "503 cap=5 must keep SESSION1 for attempts 0..5, re-login ONCE at index 5, then keep SESSION2 forever: {starts:?}"
    );
    assert!(starts[..5].iter().all(|s| s == "cookie SESSION1"), "{starts:?}");
    assert!(starts[6..].iter().all(|s| s == "cookie SESSION2"), "{starts:?}");
    assert!(h.saw_detail(LOGIN_SERVER_UNAVAILABLE));
    assert_eq!(h.pf_flushes(), 0, "drop protection must stay held throughout persistent 503");
    assert!(h.guard.is_holding_locked(), "pf must remain held before user disconnects");

    // User can disconnect at any time and immediately release pf.
    let stop_t0 = Instant::now();
    h.engine.stop(false, true);
    assert!(
        h.stopped.recv_timeout(Duration::from_secs(3)).is_ok(),
        "manual disconnect during persistent 503 must complete promptly"
    );
    assert!(stop_t0.elapsed() < Duration::from_secs(3));
    assert!(!h.guard.is_holding_locked(), "manual disconnect must release pf");
    drop(h.engine);
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// 5. Persistent 503 hitting the time window cap (3 min in prod, 150ms in test)
/// before reaching the attempt count cap falls back to password ONCE.
#[test]
fn persistent_503_hits_time_window_cap_before_attempt_cap() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
if [ "$fed" = "password" ]; then
    echo 'Cookie: webvpn=SESSION2; webvpncontext=ok'
fi
echo '< Retry-After: 1'
echo 'VPN service unavailable; reason: <unknown>' >&2
exit 1
"#;
    let h = ProbeHarness::new("503-cap-window", script, |c| {
        c.test_transient_max_attempts = Some(100);
        c.test_transient_window = Some(Duration::from_millis(120));
        c.test_retry_after_cap = Some(0.08);
        c.test_backoff_cap = Some(0.05);
    });
    h.seed_session("SESSION1");
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.starts().len() >= 6),
        "expected time-window fallback + continued cookie retries; starts={:?}",
        h.starts()
    );
    let starts = h.starts();
    let pw_count = starts.iter().filter(|s| s.starts_with("password ")).count();
    assert_eq!(pw_count, 1, "time window cap must trigger password re-login exactly once: {starts:?}");
    assert_eq!(starts[0], "cookie SESSION1");
    assert!(h.saw_detail(LOGIN_SERVER_UNAVAILABLE));
    h.stop_and_cleanup();
}

/// 6. Explicit 401, 403, and repo-verified cookie rejection lines immediately
/// invalidate session.json and fall back to password on attempt 2.
#[test]
fn explicit_401_403_and_verified_cookie_rejections_invalidate_immediately() {
    let cases = [
        ("401", "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized"),
        ("403", "Got inappropriate HTTP CONNECT response: HTTP/1.1 403 Forbidden"),
        ("cookie-invalid", "Cookie is no longer valid, ending session"),
        ("ocserv-503-cookie", "VPN service unavailable; reason: Cookie is not acceptable"),
    ];
    for (tag, err_line) in cases {
        let script = format!(
            r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
if [ "$fed" = "cookie" ]; then
    echo '{err_line}' >&2
    exit 1
fi
echo 'Cookie: webvpn=FRESH; webvpncontext=ok'
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#
        );
        let h = ProbeHarness::new(tag, &script, |_| {});
        h.seed_session("OLD_SESSION");
        h.engine.start();
        assert!(
            wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
            "[{tag}] expected immediate password fallback and connect; starts={:?}",
            h.starts()
        );
        assert_eq!(
            h.starts(),
            vec!["cookie OLD_SESSION", "password secret-password"],
            "[{tag}] explicit session rejection must fall back to password immediately"
        );
        h.stop_and_cleanup();
    }
}

/// 7. Gateway disconnect with NO HTTP response keeps the saved session without
/// emitting LOGIN_SERVER_UNAVAILABLE and without falling back to password.
#[test]
fn silent_no_response_disconnect_keeps_session_without_unavailable_notice() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -le 2 ]; then
    echo 'SSL connection failure: Error in the pull function.' >&2
    exit 1
fi
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h = ProbeHarness::new("silent-eof", script, |_| {});
    h.seed_session("SESSION1");
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "expected recovery after silent disconnects; starts={:?}",
        h.starts()
    );
    assert_eq!(
        h.starts(),
        vec!["cookie SESSION1", "cookie SESSION1", "cookie SESSION1"]
    );
    assert!(
        !h.saw_detail(LOGIN_SERVER_UNAVAILABLE),
        "silent disconnect must not misreport server unavailable"
    );
    h.stop_and_cleanup();
}

/// 8. Manual re-login (fresh Engine without session.json after stopping a 503
/// retry loop) is completely unaffected and uses password on attempt 1.
#[test]
fn manual_relogin_after_503_stop_is_unaffected() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
if [ "$fed" = "cookie" ]; then
    echo 'VPN service unavailable; reason: <unknown>' >&2
    exit 1
fi
echo 'Cookie: webvpn=MANUAL_FRESH; webvpncontext=ok'
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h = ProbeHarness::new("manual-relogin", script, |_| {});
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "manual login without cookie must connect on attempt 1; starts={:?}",
        h.starts()
    );
    assert_eq!(h.starts(), vec!["password secret-password"]);
    h.stop_and_cleanup();
}

/// Disconnecting a live tunnel: openconnect is gone before the engine takes the
/// stop (§181). That is no drop, so nothing is blocked once more and no new
/// login begins. The same exit without a stop still blocks the network.
#[test]
fn only_an_exit_nobody_asked_for_is_a_drop() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
echo "$cred" >> "$D/starts.log"
trap 'exit 1' TERM HUP
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while [ ! -f "$D/drop" ]; do sleep 0.02; done
exit 1
"#;
    for (stop, keep_session) in [(true, false), (true, true), (false, false)] {
        let h = ProbeHarness::new("stop-or-drop", script, |c| c.test_backoff_cap = Some(30.0));
        h.arm_login_hold();
        h.engine.start();
        assert!(wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(code, _)| *code == 4)));
        let loads = || std::fs::read_to_string(h.dir.join("pfctl.log")).unwrap().lines().filter(|l| l.contains("-f -")).count();
        // The rules for the tunnel are in place before the drop or the stop.
        assert!(wait_for(WAIT, || h.engine.info().tunnel_if.is_some()));
        let (loaded, reported) = (loads(), h.details.lock().unwrap().len());
        if stop {
            h.engine.hold_stops_until_the_exit_is_handled();
            h.engine.stop(keep_session, true);
            assert!(h.stopped.recv_timeout(Duration::from_secs(5)).is_ok());
            assert_eq!(loads(), loaded, "nothing is blocked again on the way out");
            assert_eq!(h.details.lock().unwrap()[reported..], [(0, String::new())]);
            assert_eq!(h.starts().len(), 1);
            assert_eq!(h.engine.info().last_terminal, Some(Terminal::StoppedManual as i32));
            drop(h.engine);
            let _ = std::fs::remove_dir_all(&h.dir);
        } else {
            std::fs::write(h.dir.join("drop"), "").unwrap();
            assert!(wait_for(WAIT, || h.details.lock().unwrap().len() > reported));
            assert!(loads() > loaded, "a real drop blocks the network");
            assert_eq!(h.pf_flushes(), 0);
            assert_eq!(h.engine.info().last_terminal, None);
            h.stop_and_cleanup();
        }
    }
}

/// 9. Cap reached -> single fallback login asks phone ONCE and succeeds (saving
/// SESSION2 from `> Cookie: webvpn=SESSION2`), then tunnel CONNECT hits 503
/// again for 7+ more attempts before recovering: MUST reuse SESSION2 without
/// asking for a second phone confirmation or sending password again.
#[test]
fn fallback_login_succeeds_then_tunnel_503_never_asks_phone_again() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$fed" = "password" ]; then
    # Simulate phone confirmation wait (enters state 3 AwaitingApproval once),
    # then auth POST succeeds issuing SESSION2, then CSTP CONNECT gets 503.
    printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$cred"
    w=0
    while [ ! -f "$D/entered-approval" ] && [ "$w" -lt 250 ]; do
        sleep 0.02
        w=$((w + 1))
    done
    echo 'Got HTTP response: HTTP/1.1 200 OK'
    echo '> CONNECT /CSCOSSLC/tunnel HTTP/1.1'
    echo '> Cookie: webvpn=SESSION2'
    echo '< Retry-After: 1'
    echo 'VPN service unavailable; reason: <unknown>' >&2
    exit 1
fi
if [ "$n" -le 13 ]; then
    echo '< Retry-After: 1'
    echo 'VPN service unavailable; reason: <unknown>' >&2
    exit 1
fi
echo 'Got CONNECT response: HTTP/1.1 200 CONNECTED'
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h = ProbeHarness::new("503-after-fallback-login", script, |c| {
        c.approval_quiet_secs = 0.04;
        c.test_transient_max_attempts = Some(5);
        c.test_retry_after_cap = Some(0.05);
        c.test_backoff_cap = Some(0.05);
    });
    h.seed_session("SESSION1");
    h.arm_login_hold();
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "expected recovery on SESSION2 after post-login 503 burst; starts={:?} details={:?}",
        h.starts(),
        h.details.lock().unwrap()
    );
    let starts = h.starts();
    let pw_indices: Vec<usize> = starts
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.starts_with("password ").then_some(i))
        .collect();
    assert_eq!(
        pw_indices,
        vec![5],
        "must re-login with password exactly ONCE at cap=5 and NEVER again when post-login CONNECT hits 503: {starts:?}"
    );
    assert!(starts[..5].iter().all(|s| s == "cookie SESSION1"), "{starts:?}");
    assert!(starts[6..].iter().all(|s| s == "cookie SESSION2"), "{starts:?}");
    let mut prev_code = -1;
    let phone_episodes = h
        .details
        .lock()
        .unwrap()
        .iter()
        .filter(|(code, _)| {
            let entered = *code == 3 && prev_code != 3;
            prev_code = *code;
            entered
        })
        .count();
    assert_eq!(
        phone_episodes, 1,
        "must ask for phone confirmation at most ONCE even when post-login CONNECT hits 503 repeatedly"
    );
    assert!(h.saw_detail(LOGIN_SERVER_UNAVAILABLE));
    assert_eq!(h.pf_flushes(), 0, "drop protection must never flush");
    h.stop_and_cleanup();
}

/// 10. When the login endpoint ITSELF returns 503 (no new cookie issued), the
/// old `session.json` must NOT be deleted ahead of time; retries keep using the
/// old session under backoff, password login is attempted at most once per 10
/// minutes (never every retry), UI keeps showing LOGIN_SERVER_UNAVAILABLE, and
/// manual disconnect works anytime (review-a #1).
#[test]
fn persistent_503_on_login_endpoint_keeps_old_session_and_caps_password_retries() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -le 11 ]; then
    echo '< Retry-After: 1'
    if [ "$fed" = "password" ]; then
        echo 'Got HTTP response: HTTP/1.1 503 Service Unavailable' >&2
    else
        echo 'VPN service unavailable; reason: <unknown>' >&2
    fi
    exit 1
fi
# Server recovers on attempt 12: old SESSION1 must still be intact and connect!
if [ "$fed" = "cookie" ] && [ "$cred" = "SESSION1" ]; then
    echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
    while :; do sleep 0.05; done
fi
echo 'Got HTTP response: HTTP/1.1 503 Service Unavailable' >&2
exit 1
"#;
    let h = ProbeHarness::new("503-login-endpoint", script, |c| {
        c.test_transient_max_attempts = Some(5);
        c.test_retry_after_cap = Some(0.05);
        c.test_backoff_cap = Some(0.05);
    });
    h.seed_session("SESSION1");
    h.arm_login_hold();
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.starts().len() >= 12),
        "expected >=12 attempts under persistent login-endpoint 503; starts={:?}",
        h.starts()
    );
    let starts = h.starts();
    let pw_indices: Vec<usize> = starts
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.starts_with("password ").then_some(i))
        .collect();
    assert_eq!(
        pw_indices,
        vec![5],
        "login-endpoint 503 must NOT delete old session or re-send password on every retry: {starts:?}"
    );
    assert!(starts[..5].iter().all(|s| s == "cookie SESSION1"), "{starts:?}");
    assert!(
        starts[6..12].iter().all(|s| s == "cookie SESSION1"),
        "retries after login-endpoint 503 must keep reusing old SESSION1: {starts:?}"
    );
    assert!(
        wait_for(Duration::from_secs(5), || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "old SESSION1 must recover immediately once server is back; starts={:?}",
        h.starts()
    );
    assert!(h.saw_detail(LOGIN_SERVER_UNAVAILABLE));
    assert_eq!(h.pf_flushes(), 0, "drop protection must never flush");
    h.stop_and_cleanup();
}

/// 11. After the 10-minute password cooldown elapses (shortened in test), one
/// more password probe is allowed while keeping old SESSION1 intact in between,
/// and manual disconnect still works anytime; if a password probe rang the
/// phone, it NEVER rings the phone a second time even after cooldown.
#[test]
fn persistent_503_cooldown_allows_bounded_reprobe_but_never_repeats_phone_approval() {
    // Part A: login endpoint returns immediate 503 (no phone ring); once cooldown
    // elapses and attempt cap is hit again, a second bounded password probe runs,
    // all intermediate attempts reuse SESSION1, and manual disconnect works anytime.
    let script_a = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
echo '< Retry-After: 1'
if [ "$fed" = "password" ]; then
    echo 'Got HTTP response: HTTP/1.1 503 Service Unavailable' >&2
else
    echo 'VPN service unavailable; reason: <unknown>' >&2
fi
exit 1
"#;
    let ha = ProbeHarness::new("503-cooldown-reprobe", script_a, |c| {
        c.test_transient_max_attempts = Some(3);
        c.test_transient_password_cooldown = Some(Duration::from_millis(180));
        c.test_retry_after_cap = Some(0.05);
        c.test_backoff_cap = Some(0.05);
    });
    ha.seed_session("SESSION1");
    ha.arm_login_hold();
    ha.engine.start();
    assert!(
        wait_for(WAIT, || ha.starts().iter().filter(|s| s.starts_with("password ")).count() >= 2),
        "expected second password probe after cooldown; starts={:?}",
        ha.starts()
    );
    let starts_a = ha.starts();
    let pw_a: Vec<usize> = starts_a
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.starts_with("password ").then_some(i))
        .collect();
    assert_eq!(pw_a[0], 3, "first password probe at cap=3: {starts_a:?}");
    assert!(
        pw_a[1] >= pw_a[0] + 4,
        "between two password probes, at least 3 cookie retries + cooldown must elapse: {starts_a:?}"
    );
    assert!(
        starts_a[pw_a[0] + 1..pw_a[1]].iter().all(|s| s == "cookie SESSION1"),
        "retries between password probes must reuse old SESSION1: {starts_a:?}"
    );
    assert!(ha.saw_detail(LOGIN_SERVER_UNAVAILABLE));
    assert_eq!(ha.pf_flushes(), 0);
    let stop_t0 = Instant::now();
    ha.engine.stop(false, true);
    assert!(ha.stopped.recv_timeout(Duration::from_secs(3)).is_ok());
    assert!(stop_t0.elapsed() < Duration::from_secs(3));
    assert!(!ha.guard.is_holding_locked());
    drop(ha.engine);
    let _ = std::fs::remove_dir_all(&ha.dir);

    // Part B: password probe triggers phone confirmation (state 3) and THEN
    // fails with 503 without issuing a new cookie -> MUST NOT ring phone a
    // second time even after cooldown expires; keeps retrying SESSION1.
    let script_b = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
if [ "$fed" = "password" ]; then
    printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$cred"
    w=0
    while [ ! -f "$D/entered-approval" ] && [ "$w" -lt 250 ]; do
        sleep 0.02
        w=$((w + 1))
    done
    echo '< Retry-After: 1'
    echo 'Got HTTP response: HTTP/1.1 503 Service Unavailable' >&2
    exit 1
fi
echo '< Retry-After: 1'
echo 'VPN service unavailable; reason: <unknown>' >&2
exit 1
"#;
    let hb = ProbeHarness::new("503-no-repeat-phone", script_b, |c| {
        c.approval_quiet_secs = 0.04;
        c.test_transient_max_attempts = Some(3);
        c.test_transient_password_cooldown = Some(Duration::from_millis(50));
        c.test_retry_after_cap = Some(0.05);
        c.test_backoff_cap = Some(0.05);
    });
    hb.seed_session("SESSION1");
    hb.arm_login_hold();
    hb.engine.start();
    assert!(
        wait_for(WAIT, || hb.starts().len() >= 11),
        "expected >=11 attempts; starts={:?}",
        hb.starts()
    );
    let starts_b = hb.starts();
    let pw_b: Vec<usize> = starts_b
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.starts_with("password ").then_some(i))
        .collect();
    assert_eq!(
        pw_b,
        vec![3],
        "once a password probe rang the phone, must NEVER run password/phone again even after cooldown: {starts_b:?}"
    );
    assert!(starts_b[4..].iter().all(|s| s == "cookie SESSION1"), "{starts_b:?}");
    let mut prev_code = -1;
    let phone_episodes = hb
        .details
        .lock()
        .unwrap()
        .iter()
        .filter(|(code, _)| {
            let entered = *code == 3 && prev_code != 3;
            prev_code = *code;
            entered
        })
        .count();
    assert_eq!(phone_episodes, 1, "phone confirmation must be requested at most once");
    hb.stop_and_cleanup();
}

/// 12. `Retry-After` takes max(backoff, retry_after) and preserves the 60s cap:
/// a small `Retry-After: 1` must NEVER shorten exponential backoff, while a
/// large `Retry-After: 120` extends delay up to the 60s cap (review-a #3).
#[test]
fn retry_after_never_shortens_exponential_backoff_and_keeps_60s_cap() {
    let wait_respawn_ms = |h: &ProbeHarness, attempt: u32| -> u64 {
        assert!(
            wait_for(WAIT, || {
                let c = h.engine.shared.core.lock().unwrap();
                c.attempts == attempt && c.respawn_waiting && c.respawn_deadline_ms.is_some()
            }),
            "attempt {attempt} did not enter respawn backoff"
        );
        let c = h.engine.shared.core.lock().unwrap();
        c.respawn_deadline_ms.unwrap().saturating_sub(h.engine.shared.now_ms())
    };

    // Part A: repeated 503 with tiny `Retry-After: 1` must STILL grow with
    // SessionDriver's exponential backoff (attempt 3+ backoff >= 4s, >= 3000ms).
    let script_small = r#"#!/bin/sh
read -r _
echo '< Retry-After: 1'
echo 'VPN service unavailable; reason: busy' >&2
exit 1
"#;
    let h1 = ProbeHarness::new("ra-no-shorten", script_small, |c| {
        c.test_transient_max_attempts = Some(10);
    });
    h1.seed_session("SESSION1");
    h1.engine.start();
    // Drive attempts 1 and 2 forward via retry_now() without failing if a loaded
    // runner already let a 1s/2s backoff fire before we observed the intermediate state.
    assert!(
        wait_for(WAIT, || {
            let (attempts, waiting) = {
                let c = h1.engine.shared.core.lock().unwrap();
                (c.attempts, c.respawn_waiting && c.respawn_deadline_ms.is_some())
            };
            if attempts < 3 && waiting {
                let _ = h1.engine.retry_now();
                false
            } else {
                attempts >= 3 && waiting
            }
        }),
        "engine did not reach attempt 3+ respawn backoff"
    );
    let d3 = {
        let c = h1.engine.shared.core.lock().unwrap();
        c.respawn_deadline_ms.unwrap().saturating_sub(h1.engine.shared.now_ms())
    };
    assert!(
        d3 >= 3_000,
        "Retry-After: 1 must NOT shorten 3rd+ exponential backoff (>=4s), got {d3} ms"
    );
    h1.stop_and_cleanup();

    // Part B: large `Retry-After: 120` extends delay over ~1s backoff, capped at 60s.
    let script_large = r#"#!/bin/sh
read -r _
echo '< Retry-After: 120'
echo 'VPN service unavailable; reason: maintenance' >&2
exit 1
"#;
    let h2 = ProbeHarness::new("ra-60s-cap", script_large, |c| {
        c.test_transient_max_attempts = Some(10);
    });
    h2.seed_session("SESSION1");
    h2.engine.start();
    let d_large = wait_respawn_ms(&h2, 1);
    assert!(
        (55_000..=61_000).contains(&d_large),
        "Retry-After: 120 must take max with backoff and clamp at 60s cap, got {d_large} ms"
    );
    h2.stop_and_cleanup();
}

/// 13. Low item 2 (DESIGN §154.3): When the transient 503 retry cap is reached
/// and the gateway returned `Retry-After`, the one-shot password fallback must
/// wait for `Retry-After` instead of immediately calling `spawn_next`.
#[test]
fn transient_cap_password_fallback_respects_retry_after() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
count=$(cat "$D/count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$D/count"
case "$*" in
  *--cookie-on-stdin*) kind=cookie ;;
  *) kind=password ;;
esac
echo "$kind $cred" >> "$D/starts.log"
if [ "$count" -eq 1 ]; then
  echo 'VPN service unavailable; reason: busy' >&2
  exit 1
fi
if [ "$count" -eq 2 ]; then
  echo '< Retry-After: 45'
  echo 'VPN service unavailable; reason: busy' >&2
  exit 1
fi
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$D/done" ]; do sleep 0.01; done
"#;
    let h = ProbeHarness::new("cap-retry-after", script, |c| {
        c.test_transient_max_attempts = Some(2);
        // Keep attempt 1's backoff long (30s) so loaded CI runners never miss the
        // intermediate `attempts == 1 && respawn_waiting` state before retry_now()
        // drives attempt 2; Retry-After: 45 on attempt 2 is larger and unaffected.
        c.test_backoff_cap = Some(30.0);
    });
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let c_read = Arc::clone(&clock);
    h.engine.set_test_clock(Arc::new(move || c_read.load(Ordering::SeqCst)));
    h.seed_session("SESSION1");
    h.engine.start();

    // Attempt 1 fails with 503 -> wait for backoff, then advance to attempt 2.
    assert!(wait_for(WAIT, || {
        let c = h.engine.shared.core.lock().unwrap();
        c.attempts == 1 && c.respawn_waiting
    }));
    assert!(h.engine.retry_now());

    // Attempt 2 hits the transient cap with `Retry-After: 45`: must schedule
    // respawn after 45 s with `force_password_once = true`, NOT spawn attempt 3 at once.
    assert!(
        wait_for(WAIT, || {
            let c = h.engine.shared.core.lock().unwrap();
            c.attempts >= 3 || (c.attempts == 2 && c.respawn_waiting)
        }),
        "attempt 2 did not settle"
    );
    let (attempts, waiting, force_pw, delay_ms) = {
        let c = h.engine.shared.core.lock().unwrap();
        let delay = c.respawn_deadline_ms.map(|d| d.saturating_sub(h.engine.shared.now_ms()));
        (c.attempts, c.respawn_waiting, c.force_password_once, delay)
    };
    assert_eq!(attempts, 2, "must not immediately spawn attempt 3 before Retry-After elapses");
    assert!(waiting && force_pw, "must enter respawn_waiting with force_password_once armed");
    assert!(
        matches!(delay_ms, Some(d) if (44_000..=46_000).contains(&d)),
        "expected ~45000 ms Retry-After wait before password fallback, got {delay_ms:?}"
    );

    // Advance test clock past 45 s and wake -> attempt 3 runs with password.
    clock.fetch_add(45_100, Ordering::SeqCst);
    h.engine.system_woke();
    assert!(wait_for(WAIT, || h.starts().len() >= 3), "attempt 3 did not spawn after Retry-After");
    let starts = h.starts();
    assert_eq!(starts[2], "password secret-password", "attempt 3 must use password fallback: {starts:?}");
    std::fs::write(h.dir.join("done"), "1").unwrap();
    h.stop_and_cleanup();
}
