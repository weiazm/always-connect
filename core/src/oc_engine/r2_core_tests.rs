use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::{Command, Stdio};

fn make_engine(dir: &Path, net_avail: Arc<AtomicBool>) -> Engine {
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: None,
    }));
    Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            support_dir: dir.to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(move || net_avail.load(Ordering::SeqCst)),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard,
    )
}

#[test]
fn round2_oc_engine_and_hand_back_mutants_killed() {
    // 1. private_file_under (kills oc_engine.rs 435..441) & should_kill_process_group (1140:16).
    let dir = tempfile::tempdir().unwrap();
    let uid = unsafe { libc::geteuid() };
    let root = dir.path().join("trusted");
    let bin_dir = root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let exe = bin_dir.join("openconnect");
    std::fs::write(&exe, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(private_file_under(&exe, &root, uid, false));
    assert!(!private_file_under(Path::new("relative/openconnect"), &root, uid, false));
    assert!(!private_file_under(&dir.path().join("outside"), &root, uid, false));
    assert!(!private_file_under(&bin_dir, &root, uid, false), "leaf dir must fail");
    assert!(!private_file_under(&exe, &root, uid.wrapping_add(1), false), "wrong uid must fail");
    let link = bin_dir.join("link");
    symlink(&exe, &link).unwrap();
    assert!(!private_file_under(&link, &root, uid, false), "symlink leaf must fail");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o720)).unwrap();
    assert!(!private_file_under(&exe, &root, uid, false), "group-writable leaf must fail");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o702)).unwrap();
    assert!(!private_file_under(&exe, &root, uid, false), "world-writable leaf must fail");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o720)).unwrap();
    assert!(!private_file_under(&exe, &root, uid, false), "group-writable parent dir must fail");
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(!Engine::should_kill_process_group(1));
    assert!(!Engine::should_kill_process_group(0));
    assert!(Engine::should_kill_process_group(2));

    // 2. Engine public API guards: set_egress_probe, recheck_egress, allow_egress_country,
    // reject_gateway_certificate, kill_child.
    let net_avail = Arc::new(AtomicBool::new(true));
    let engine = make_engine(dir.path(), net_avail.clone());
    engine.set_egress_probe(Arc::new(|_, _| None));
    assert!(engine.shared.egress_probe.lock().unwrap().is_some());

    // recheck_egress & allow_egress_country require BOTH tunnel_ready AND child_alive.
    let cfg = crate::egress_control::EgressConfig::default();
    let obs = crate::egress_control::Observation::default();
    {
        let mut info = engine.shared.info.lock().unwrap();
        info.tunnel_ready = false;
        info.child_alive = true;
    }
    assert!(!engine.recheck_egress(1));
    assert!(engine.allow_egress_country(&cfg, 1, 0.0, "US", &obs).is_none());
    {
        let mut info = engine.shared.info.lock().unwrap();
        info.tunnel_ready = true;
        info.child_alive = false;
    }
    assert!(!engine.recheck_egress(1));
    assert!(engine.allow_egress_country(&cfg, 1, 0.0, "US", &obs).is_none());

    // reject_gateway_certificate returns false when no active login/cert incident is pending.
    assert!(!engine.reject_gateway_certificate());

    // kill_child: dead child is no-op; live child receives SIGHUP and terminates cleanly.
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut sleeper = crate::child_io::spawn(&mut cmd).unwrap();
    let pid = sleeper.id() as i32;
    let alive = Arc::new(AtomicBool::new(false));
    *engine.shared.child_pid.lock().unwrap() = Some(LiveChild {
        pid,
        generation: 1,
        alive: alive.clone(),
        has_tunnel: false,
        stop_signaled: false,
        kill_unarmed: false,
    });
    engine.kill_child();
    assert!(sleeper.try_wait().unwrap().is_none(), "alive=false must not signal child");

    alive.store(true, Ordering::SeqCst);
    let alive_waiter = alive.clone();
    let waiter = std::thread::spawn(move || {
        let status = sleeper.wait().unwrap();
        alive_waiter.store(false, Ordering::SeqCst);
        status
    });
    engine.kill_child();
    let _ = waiter.join().unwrap();
    assert!(!alive.load(Ordering::SeqCst), "kill_child must terminate live child");
    *engine.shared.child_pid.lock().unwrap() = None;

    // 3. hand_back.rs: still_signing_in, evaluate_cookie_failure, hand_back, lost_routes_in_login.
    {
        let mut c = engine.shared.core.lock().unwrap();
        let alive_flag = Arc::new(AtomicBool::new(true));
        c.child = Some(Child { pid: 999_999, generation: 1, alive: alive_flag.clone() });
        c.hook_fired = false;
        c.tunnel_retrying = false;
        c.cstp_dns = cstp_dns::CstpDns::default();
        assert!(c.still_signing_in());
        alive_flag.store(false, Ordering::SeqCst);
        assert!(!c.still_signing_in());
        alive_flag.store(true, Ordering::SeqCst);
        c.hook_fired = true;
        assert!(!c.still_signing_in());
        c.hook_fired = false;
        c.tunnel_retrying = true;
        assert!(!c.still_signing_in());
        c.tunnel_retrying = false;
        c.cstp_dns.observe(cstp_dns::CONNECT_REQUEST);
        c.cstp_dns.observe("Got CONNECT response: HTTP/1.1 200 CONNECTED");
        assert!(!c.still_signing_in());
        c.cstp_dns = cstp_dns::CstpDns::default();

        // evaluate_cookie_failure: key_permission_waiting, SessionRejected, Transient cap & one-shot, None silent timeout.
        c.key_permission_waiting.store(true, Ordering::SeqCst);
        c.gateway_reply = hand_back::GatewayReply::SessionRejected;
        assert_eq!(c.evaluate_cookie_failure(), hand_back::CookieOutcome::KeepSilent);
        c.key_permission_waiting.store(false, Ordering::SeqCst);
        assert_eq!(
            c.evaluate_cookie_failure(),
            hand_back::CookieOutcome::DropForRelogin { server_unavailable: false }
        );
        c.gateway_reply = hand_back::GatewayReply::Transient;
        c.config.test_transient_max_attempts = Some(2);
        c.cookie_fallback_used = false;
        assert_eq!(c.evaluate_cookie_failure(), hand_back::CookieOutcome::KeepTransient);
        assert_eq!(
            c.evaluate_cookie_failure(),
            hand_back::CookieOutcome::DropForRelogin { server_unavailable: true }
        );
        c.cookie_fallback_used = true;
        assert_eq!(c.evaluate_cookie_failure(), hand_back::CookieOutcome::KeepTransient);
        assert_eq!(c.evaluate_cookie_failure(), hand_back::CookieOutcome::KeepTransient);
        c.gateway_reply = hand_back::GatewayReply::None;
        c.silent_since = Some(Instant::now());
        assert_eq!(c.evaluate_cookie_failure(), hand_back::CookieOutcome::KeepSilent);
        c.silent_since = Some(Instant::now() - Duration::from_secs(301));
        assert_eq!(
            c.evaluate_cookie_failure(),
            hand_back::CookieOutcome::DropForRelogin { server_unavailable: false }
        );

        // hand_back guards in isolation (when network_available=false, reaching body re-arms Timer::HandBack).
        net_avail.store(false, Ordering::SeqCst);
        c.config.drop_protection = false;
        c.tunnel_retrying = true;
        c.stop_requested = false;
        c.resume_after_exit = false;
        c.gate_lost = false;
        c.tokens[Timer::HandBack as usize] = 0;

        c.config.drop_protection = true;
        engine.shared.hand_back(&mut c);
        assert_eq!(c.tokens[Timer::HandBack as usize], 0, "drop_protection=true must skip hand_back");
        c.config.drop_protection = false;

        c.tunnel_retrying = false;
        engine.shared.hand_back(&mut c);
        assert_eq!(c.tokens[Timer::HandBack as usize], 0, "tunnel_retrying=false must skip hand_back");
        c.tunnel_retrying = true;

        c.stop_requested = true;
        engine.shared.hand_back(&mut c);
        assert_eq!(c.tokens[Timer::HandBack as usize], 0, "stop_requested=true must skip hand_back");
        c.stop_requested = false;

        c.gate_lost = true;
        engine.shared.hand_back(&mut c);
        assert_eq!(c.tokens[Timer::HandBack as usize], 0, "recovery_suspended must skip hand_back");
        c.gate_lost = false;

        // All guards clear + network unavailable => re-arms Timer::HandBack!
        engine.shared.hand_back(&mut c);
        assert_ne!(c.tokens[Timer::HandBack as usize], 0, "hand_back with network unavailable must re-arm");

        // lost_routes_in_login guards in isolation + positive path killing real sleeper.
        c.gave_back_in_login = false;
        c.config.no_routes = false;
        c.config.test_active = false;
        assert!(!engine.shared.lost_routes_in_login(&mut c));

        c.gave_back_in_login = true;
        c.config.no_routes = true;
        assert!(!engine.shared.lost_routes_in_login(&mut c));
        c.config.no_routes = false;

        c.gave_back_in_login = true;
        c.config.test_active = true;
        assert!(!engine.shared.lost_routes_in_login(&mut c));
        c.config.test_active = false;

        // route_owner::held returns true when route-state exists -> must return false.
        std::fs::write(dir.path().join("route-state"), "AC_BOOT=B1\n").unwrap();
        c.gave_back_in_login = true;
        assert!(!engine.shared.lost_routes_in_login(&mut c));
        std::fs::remove_file(dir.path().join("route-state")).unwrap();

        let mut cmd2 = Command::new("/bin/sleep");
        cmd2.arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut sleeper2 = crate::child_io::spawn(&mut cmd2).unwrap();
        c.child = Some(Child { pid: sleeper2.id() as i32, generation: 2, alive: Arc::new(AtomicBool::new(true)) });
        c.gave_back_in_login = true;
        c.resume_after_exit = false;
        assert!(engine.shared.lost_routes_in_login(&mut c));
        assert!(c.resume_after_exit);
        let _ = sleeper2.wait();
        c.child = None;
    }
    engine.stop(false, false);
}

#[test]
fn round2_lifecycle_mutants_killed() {
    let dir = tempfile::tempdir().unwrap();
    let net_avail = Arc::new(AtomicBool::new(true));
    let engine = make_engine(dir.path(), net_avail);
    let clock_ms = Arc::new(std::sync::atomic::AtomicU64::new(100_000));
    let awake_ms = Arc::new(std::sync::atomic::AtomicU64::new(100_000));
    let cm = clock_ms.clone();
    let am = awake_ms.clone();
    engine.set_test_clock(Arc::new(move || cm.load(Ordering::SeqCst)));
    engine.set_test_awake_clock(Arc::new(move || am.load(Ordering::SeqCst)));

    let flow = crate::relay::DatagramFlow {
        listener: 45020,
        source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 54325),
        peer: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 443),
        interface: "en0".into(),
    };

    {
        let mut c = engine.shared.core.lock().unwrap();
        // 1. manual_flag_path (24:9) & approval_unanswered_after_sleep_secs (32:9, 32:60).
        assert_eq!(c.manual_flag_path(), dir.path().join("manual-disconnect"));
        c.config.approval_unanswered_secs = None;
        assert_eq!(c.approval_unanswered_after_sleep_secs(), APPROVAL_UNANSWERED_AFTER_SLEEP_SECS);
        c.config.approval_unanswered_secs = Some(0.0);
        assert_eq!(c.approval_unanswered_after_sleep_secs(), APPROVAL_UNANSWERED_AFTER_SLEEP_SECS);
        c.config.approval_unanswered_secs = Some(-5.0);
        assert_eq!(c.approval_unanswered_after_sleep_secs(), APPROVAL_UNANSWERED_AFTER_SLEEP_SECS);
        c.config.approval_unanswered_secs = Some(42.0);
        assert_eq!(c.approval_unanswered_after_sleep_secs(), 42.0);

        // 2. timer (150:67): first token must be 1 (non-zero, not 0 * 1 = 0).
        engine.shared.timer(&mut c, Timer::HandBack, 30.0);
        assert_eq!(c.tokens[Timer::HandBack as usize], 1);
        engine.shared.cancel(&mut c, Timer::HandBack);

        // 3. publish verified_incident (132:93): drop_protection=false & pf_needs_load=true still publishes verified_incident.
        let alive = Arc::new(AtomicBool::new(true));
        c.child = Some(Child { pid: 999_998, generation: 1, alive: alive.clone() });
        c.tunnel_if = Some("utun5".into());
        c.hook_fired = true;
        c.finished = false;
        c.direct_certificate_error = None;
        c.driver.state = SessionStatus::Connected;
        c.config.drop_protection = false;
        c.pf_needs_load = true;
        c.certificate_incident = 77;
        engine.shared.publish(&c);
        assert_eq!(engine.info().verified_incident, Some(77));

        // 4. handle Event::NetWatch (221:39 |= -> &=) & Event::Datagram guards (247..248).
        c.route_audit_pending = false;
        c.watching = false;
        engine.shared.handle(&mut c, Event::NetWatch { gateway_routes: true });
        assert!(c.route_audit_pending, "NetWatch gateway_routes=true must set route_audit_pending");

        // Event::Datagram guards in isolation.
        c.datagram = None;
        c.datagram_started = false;
        c.stop_requested = false;
        c.gate_lost = false;
        c.hook_fired = true;
        engine.shared.handle(&mut c, Event::Datagram(flow.clone()));
        assert!(c.datagram.is_none(), "hook_fired must ignore Datagram");
        c.hook_fired = false;

        alive.store(false, Ordering::SeqCst);
        engine.shared.handle(&mut c, Event::Datagram(flow.clone()));
        assert!(c.datagram.is_none(), "dead child must ignore Datagram");
        alive.store(true, Ordering::SeqCst);

        c.stop_requested = true;
        engine.shared.handle(&mut c, Event::Datagram(flow.clone()));
        assert!(c.datagram.is_none(), "stop_requested must ignore Datagram");
        c.stop_requested = false;

        c.gate_lost = true;
        engine.shared.handle(&mut c, Event::Datagram(flow.clone()));
        assert!(c.datagram.is_none(), "recovery_suspended must ignore Datagram");
        c.gate_lost = false;

        c.datagram_started = true;
        engine.shared.handle(&mut c, Event::Datagram(flow.clone()));
        assert!(c.datagram.is_none(), "datagram_started=true must ignore Datagram");
        c.datagram_started = false;

        // With all guards clear, Datagram is recorded.
        engine.shared.handle(&mut c, Event::Datagram(flow.clone()));
        assert_eq!(c.datagram.as_ref(), Some(&flow));

        // 5. fire(Timer::ApprovalProbe) guards in isolation (660:54, 660:75).
        c.driver.state = SessionStatus::Connecting;
        c.credential_sent_at_ms = None;
        engine.shared.fire(&mut c, Timer::ApprovalProbe);
        assert_eq!(c.driver.state, SessionStatus::Connecting);
        c.credential_sent_at_ms = Some(90_000);
        c.stop_requested = true;
        engine.shared.fire(&mut c, Timer::ApprovalProbe);
        assert_eq!(c.driver.state, SessionStatus::Connecting);
        c.stop_requested = false;
        alive.store(false, Ordering::SeqCst);
        engine.shared.fire(&mut c, Timer::ApprovalProbe);
        assert_eq!(c.driver.state, SessionStatus::Connecting);
        alive.store(true, Ordering::SeqCst);

        // 6. check_approval_unanswered (687, 702) & expire_unanswered_approval (708).
        c.approval_unanswered_armed = true;
        c.approval_unanswered_expired = false;
        c.credential_sent_at_ms = Some(100_000);
        c.credential_sent_awake_ms = Some(100_000);
        c.tokens[Timer::ApprovalUnanswered as usize] = 0;
        // rearm=false leaves timer token 0; rearm=true arms timer token != 0.
        engine.shared.check_approval_unanswered(&mut c, false);
        assert_eq!(c.tokens[Timer::ApprovalUnanswered as usize], 0);
        engine.shared.check_approval_unanswered(&mut c, true);
        assert_ne!(c.tokens[Timer::ApprovalUnanswered as usize], 0);
        // Guard checks when armed/stop/alive/expired fail.
        c.tokens[Timer::ApprovalUnanswered as usize] = 0;
        c.approval_unanswered_armed = false;
        engine.shared.check_approval_unanswered(&mut c, true);
        assert_eq!(c.tokens[Timer::ApprovalUnanswered as usize], 0);
        c.approval_unanswered_armed = true;
        c.stop_requested = true;
        engine.shared.check_approval_unanswered(&mut c, true);
        assert_eq!(c.tokens[Timer::ApprovalUnanswered as usize], 0);
        c.stop_requested = false;
        alive.store(false, Ordering::SeqCst);
        engine.shared.check_approval_unanswered(&mut c, true);
        assert_eq!(c.tokens[Timer::ApprovalUnanswered as usize], 0);
        alive.store(true, Ordering::SeqCst);

        // expire_unanswered_approval guards in isolation.
        c.credential_sent_at_ms = None;
        engine.shared.expire_unanswered_approval(&mut c);
        assert!(!c.approval_unanswered_expired);
        c.credential_sent_at_ms = Some(100_000);
        c.stop_requested = true;
        engine.shared.expire_unanswered_approval(&mut c);
        assert!(!c.approval_unanswered_expired);
        c.stop_requested = false;
        alive.store(false, Ordering::SeqCst);
        engine.shared.expire_unanswered_approval(&mut c);
        assert!(!c.approval_unanswered_expired);
        alive.store(true, Ordering::SeqCst);

        // 7. connect_hook_timed_out guards in isolation (738) & 1st vs 2nd detail (745:49 >= -> <).
        c.connect_hook_timed_out = false;
        c.connect_hook_timeouts = 0;
        c.hook_fired = true;
        engine.shared.connect_hook_timed_out(&mut c);
        assert_eq!(c.connect_hook_timeouts, 0);
        c.hook_fired = false;

        c.stop_requested = true;
        engine.shared.connect_hook_timed_out(&mut c);
        assert_eq!(c.connect_hook_timeouts, 0);
        c.stop_requested = false;

        c.gate_lost = true;
        engine.shared.connect_hook_timed_out(&mut c);
        assert_eq!(c.connect_hook_timeouts, 0);
        c.gate_lost = false;

        alive.store(false, Ordering::SeqCst);
        engine.shared.connect_hook_timed_out(&mut c);
        assert_eq!(c.connect_hook_timeouts, 0);
        alive.store(true, Ordering::SeqCst);

        // Real sleeper child for 1st timeout (LOGIN_CONFIG_TIMEOUT) & 2nd timeout (LOGIN_CONFIG_REPEATED).
        for (expected_count, expected_detail) in [
            (1u32, LOGIN_CONFIG_TIMEOUT),
            (2u32, LOGIN_CONFIG_REPEATED),
        ] {
            let mut cmd_s = Command::new("/bin/sleep");
            cmd_s.arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut s = crate::child_io::spawn(&mut cmd_s).unwrap();
            c.child = Some(Child { pid: s.id() as i32, generation: expected_count as u64, alive: Arc::new(AtomicBool::new(true)) });
            c.connect_hook_timed_out = false;
            engine.shared.connect_hook_timed_out(&mut c);
            assert_eq!(c.connect_hook_timeouts, expected_count);
            assert_eq!(c.last_error.as_deref(), Some(expected_detail));
            let _ = s.wait();
        }
        c.child = None;
    }
    engine.stop(false, false);
}

/// R2-7C (DESIGN §154.1): In-process `--script-tun` reconnect must settle
/// tunnel stability when the old transport drops, clear stale server-disconnect
/// flags, refresh `tunnel_connected_at_ms`, and request `reroute::CONNECTION`
/// once the tunnel is reconfirmed.
#[test]
fn script_tun_reconnect_settles_stability_refreshes_connected_time_and_reroutes() {
    let dir = tempfile::tempdir().unwrap();
    let engine = make_engine(dir.path(), Arc::new(AtomicBool::new(true)));
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let c_read = Arc::clone(&clock);
    engine.set_test_clock(Arc::new(move || c_read.load(Ordering::SeqCst)));

    let lo_name = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
    let lo_index = interface_index(lo_name).expect("loopback must exist");
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.drop_protection = false;
        c.config.stable_tunnel_secs = Some(60.0);
        c.generation = 1;
        c.hook_fired = true;
        c.script_tun = true;
        c.child = Some(Child { pid: 12345, generation: 1, alive: Arc::new(AtomicBool::new(true)) });
        c.tunnel_if = Some(lo_name.into());
        c.tunnel_lease = Some(TunnelLease { name: lo_name.into(), index: lo_index, generation: 1, confirmed_at: Instant::now() });
        c.last_pf = Some((lo_name.into(), vec!["198.51.100.1".into()]));
        c.tunnel_connected_at_ms = Some(1_000_000);
        c.consecutive_server_disconnects = 2;
        c.driver.start();
        c.driver.on_authenticated();
        c.driver.on_connected_keeping_backoff();
        let _ = c.driver.on_drop(false);
        c.driver.on_authenticated();
        c.driver.on_connected_keeping_backoff();

        // Part A: tunnel lived 90 s (>= 60 s) before in-process reconnect.
        clock.store(1_090_000, Ordering::SeqCst);
        engine.shared.begin_script_tun_reconnect(&mut c);
        assert_eq!(c.consecutive_server_disconnects, 0,
            "90 s stable tunnel must reset consecutive server disconnects on begin_script_tun_reconnect");
        assert_eq!(c.tunnel_connected_at_ms, None,
            "begin_script_tun_reconnect must clear prior tunnel_connected_at_ms after settling");

        // Reconnect succeeds 10 s later at 1_100_000.
        clock.store(1_100_000, Ordering::SeqCst);
        c.server_disconnected = true;
        c.server_disconnect_reason = Some("stale".into());
        c.transient_attempts = 3;
        c.transient_since = Some(Instant::now());
        c.cookie_fallback_used = true;
        c.force_password_once = true;
        c.transient_password_in_flight = true;
        c.transient_password_attempted_at = Some(Instant::now());
        c.silent_since = Some(Instant::now());
        c.reroute_log.lock().unwrap().clear();
        engine.shared.finish_script_tun_reconnect(&mut c);
        assert_eq!(c.tunnel_if.as_deref(), Some(lo_name));
        assert_eq!(c.tunnel_connected_at_ms, Some(1_100_000),
            "finish_script_tun_reconnect must refresh tunnel_connected_at_ms to the reconnect timestamp");
        assert!(!c.server_disconnected && c.server_disconnect_reason.is_none(),
            "finish_script_tun_reconnect must clear stale server_disconnected flags");
        assert_eq!(c.transient_attempts, 0,
            "finish_script_tun_reconnect must reset transient_attempts");
        assert!(c.transient_since.is_none() && !c.cookie_fallback_used
            && !c.force_password_once && !c.transient_password_in_flight
            && c.transient_password_attempted_at.is_none() && c.silent_since.is_none(),
            "finish_script_tun_reconnect must reset transient gateway fallback state like handle_hook(connect)");
        assert!(c.reroute_log.lock().unwrap().contains(&crate::reroute::CONNECTION),
            "finish_script_tun_reconnect must request reroute::CONNECTION so apps reconnect on the new tunnel");

        // Part B: short-lived (10 s < 60 s) tunnel must NOT reset consecutive kicks,
        // and reconnect at 1_115_000 must still refresh tunnel_connected_at_ms.
        c.consecutive_server_disconnects = 2;
        clock.store(1_110_000, Ordering::SeqCst);
        engine.shared.begin_script_tun_reconnect(&mut c);
        assert_eq!(c.consecutive_server_disconnects, 2,
            "10 s short-lived tunnel must keep consecutive_server_disconnects");
        clock.store(1_115_000, Ordering::SeqCst);
        engine.shared.finish_script_tun_reconnect(&mut c);
        assert_eq!(c.tunnel_connected_at_ms, Some(1_115_000));
        c.child = None;
    }
    engine.stop(false, false);
}

/// R2-7D (DESIGN §154.2): When `require_login_hold` fails during an in-process
/// reconnect (`attempt-reconnect` / `reconnect` / `connect`), it must set
/// `c.pf_needs_load = true` so `schedule_repair` retries in 1 s instead of
/// waiting up to 60 s for the minute PF audit.
#[test]
fn require_login_hold_failure_marks_pf_needs_load_and_schedules_repair() {
    let dir = tempfile::tempdir().unwrap();
    let fail_flag = dir.path().join("fail-pf");
    let pfctl = dir.path().join("pfctl");
    std::fs::write(
        &pfctl,
        format!(
            "#!/bin/sh\nif [ -f '{}' ]; then exit 1; fi\ncase \"$*\" in\n  -E) echo 'Token : 77' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n  '-s Interfaces -v') echo 'en0' ;;\n  '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n  *'-s rules') cat '{}' 2>/dev/null || true ;;\n  *'-F rules') : > '{}' ;;\n  *'-f -') cat > '{}' ;;\n  *) cat >/dev/null ;;\nesac\n",
            fail_flag.display(),
            dir.path().join("rules").display(),
            dir.path().join("rules").display(),
            dir.path().join("rules").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: Some(pfctl.to_string_lossy().into_owned()),
    }));
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            drop_protection: true,
            login_port: Some(443),
            login_gateways: vec!["198.51.100.7".into()],
            physical_if: "en0".into(),
            support_dir: dir.path().to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        Arc::clone(&guard),
    );

    // Prime physical facts so later NetWatch events see unchanged facts and
    // must rely on `schedule_repair` (not a fact diff or 60 s audit).
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.watching = true;
        c.physical_gateway = Some("192.0.2.1".into());
        c.last_pf_audit = Instant::now();
        c.last_route_audit = Instant::now();
        engine.shared.refresh_network(&mut c);
    }

    // Fail pfctl during `attempt-reconnect`: `pf_needs_load` MUST become true
    // and `schedule_repair` MUST arm the 1 s repair retry immediately.
    std::fs::write(&fail_flag, "1").unwrap();
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.hook_fired = true;
        c.last_pf = Some(("utun99".into(), vec!["198.51.100.7".into()]));
        engine.shared.handle_hook(&mut c, "attempt-reconnect");
        assert!(
            c.pf_needs_load,
            "failed require_login_hold during attempt-reconnect must set pf_needs_load = true"
        );
        assert!(c.pf_error.is_some());
        engine.shared.schedule_repair(&mut c);
        assert!(
            c.repair.next.is_some(),
            "schedule_repair must arm immediate 1 s retry when pf_needs_load is true"
        );
    }

    // Clear the pfctl fault and confirm the scheduled repair recovers well
    // before the 60 s minute audit without any network fact change.
    std::fs::remove_file(&fail_flag).unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let done = {
            let c = engine.shared.core.lock().unwrap();
            !c.pf_needs_load && c.pf_error.is_none()
        };
        if done {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "scheduled repair must reload login PF within seconds instead of waiting 60 s"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(guard.is_holding_locked());
    engine.stop(false, false);
}

#[test]
fn round2_lifecycle_child_exited_reinitiate_and_flags_killed() {
    let dir = tempfile::tempdir().unwrap();
    let net_avail = Arc::new(AtomicBool::new(true));
    let reports: Arc<Mutex<Vec<(i32, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let reports_cb = Arc::clone(&reports);
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: None,
    }));
    let cookie_path = dir.path().join("cookie.json");
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            support_dir: dir.path().to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            server: "https://vpn.example".into(),
            username: "alice".into(),
            password: "pw".into(),
            cookie_store_path: cookie_path.to_string_lossy().into_owned(),
            approval_expiry_minimum: 20.0,
            push_backoff: vec![0.0],
            ..Config::default()
        },
        Hooks {
            state: Box::new(move |code, detail| {
                reports_cb.lock().unwrap().push((code, detail.to_owned()));
            }),
            terminal: Box::new(|_| {}),
            network_available: Box::new(move || net_avail.load(Ordering::SeqCst)),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard,
    );
    engine.set_test_clock(Arc::new(|| 10_000_000));
    engine.set_test_awake_clock(Arc::new(|| 10_000_000));

    {
        let mut c = engine.shared.core.lock().unwrap();
        c.driver.start();

        // 1. report deduplication (lifecycle.rs:518 ==): identical report suppressed, changed detail delivered.
        reports.lock().unwrap().clear();
        engine.shared.report(&c, "dup-detail");
        engine.shared.report(&c, "dup-detail");
        assert_eq!(reports.lock().unwrap().len(), 1);
        engine.shared.report(&c, "new-detail");
        assert_eq!(reports.lock().unwrap().len(), 2);

        // 2. child_exited stdin EOF password guard (lifecycle.rs:1043 && -> || and < -> <=).
        // approval_waited=true must NOT terminate as LOGIN_REJECTED_OR_EXTRA.
        c.saw_stdin_eof = true;
        c.fed = Credential::Password;
        c.hook_fired = false;
        c.gate_lost = false;
        c.credential_sent_in_attempt = true;
        c.approval_waited = true;
        c.last_credential_wait = 0.0;
        c.last_terminal = None;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_ne!(c.last_terminal, Some(Terminal::AuthFailure));

        // approval_waited=false with wait == approval_expiry_minimum must NOT terminate (kills < -> <=).
        c.driver.start();
        c.saw_stdin_eof = true;
        c.fed = Credential::Password;
        c.hook_fired = false;
        c.gate_lost = false;
        c.credential_sent_in_attempt = true;
        c.approval_waited = false;
        c.last_credential_wait = 20.0;
        c.last_terminal = None;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_ne!(c.last_terminal, Some(Terminal::AuthFailure));

        // approval_waited=false with wait < approval_expiry_minimum terminates as LOGIN_REJECTED_OR_EXTRA.
        c.driver.start();
        c.saw_stdin_eof = true;
        c.fed = Credential::Password;
        c.hook_fired = false;
        c.gate_lost = false;
        c.credential_sent_in_attempt = true;
        c.approval_waited = false;
        c.last_credential_wait = 5.0;
        c.last_terminal = None;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_terminal, Some(Terminal::AuthFailure));
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_REJECTED_OR_EXTRA));

        // 3. child_exited cookie fallback once (lifecycle.rs:1054 delete !).
        std::fs::write(&cookie_path, r#"{"cookie":"tok","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1}"#).unwrap();
        c.finished = false;
        c.driver.start();
        c.saw_stdin_eof = false;
        c.fed = Credential::Cookie;
        c.hook_fired = false;
        c.gate_lost = false;
        c.connect_hook_timed_out = false;
        c.gateway_reply = hand_back::GatewayReply::SessionRejected;
        c.cookie_fallback_used = false;
        c.config.max_attempts = Some(0);
        c.attempts = 0;
        c.unhooked_attempts = 0;
        c.last_terminal = None;
        engine.shared.child_exited(&mut c);
        assert!(c.cookie_fallback_used, "first cookie rejection must set cookie_fallback_used");
        assert!(!cookie_path.exists(), "cookie file must be removed on rejection");
        assert_eq!(c.last_terminal, Some(Terminal::AttemptsExhausted), "first rejection immediately calls spawn_next");
        assert_eq!(c.unhooked_attempts, 0);

        // With cookie_fallback_used already true, child_exited falls through instead of calling spawn_next immediately.
        std::fs::write(&cookie_path, r#"{"cookie":"tok2","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1}"#).unwrap();
        c.finished = false;
        c.driver.start();
        c.fed = Credential::Cookie;
        c.hook_fired = false;
        c.gate_lost = false;
        c.connect_hook_timed_out = false;
        c.gateway_reply = hand_back::GatewayReply::SessionRejected;
        c.config.max_attempts = Some(10);
        c.attempts = 0;
        c.unhooked_attempts = 0;
        c.last_terminal = None;
        engine.shared.child_exited(&mut c);
        assert!(!cookie_path.exists(), "cookie file still removed on subsequent rejection");
        assert_eq!(c.attempts, 0, "must not immediately respawn when fallback already used");
        assert_eq!(c.unhooked_attempts, 1);

        // 4. child_exited connect_hook_timed_out (1124 >= -> <) & login_exit_detail guards (1126).
        c.driver.start();
        c.fed = Credential::Password;
        c.hook_fired = false;
        c.gate_lost = false;
        c.connect_hook_timed_out = true;
        c.connect_hook_timeouts = 1;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_CONFIG_TIMEOUT));

        c.driver.start();
        c.connect_hook_timed_out = true;
        c.connect_hook_timeouts = 2;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_CONFIG_REPEATED));

        // direct_certificate_error=Some suppresses login_exit_detail overwrite (kills 1126:33 && -> ||).
        c.driver.start();
        c.connect_hook_timed_out = false;
        c.gateway_reply = hand_back::GatewayReply::None;
        c.hook_fired = false;
        c.gate_lost = false;
        c.router_lost = true;
        c.direct_certificate_error = Some(true);
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_error, None);

        // gate_lost=true suppresses login_exit_detail overwrite (kills 1126:73 && -> || and 1126:76 delete !).
        c.driver.start();
        c.direct_certificate_error = None;
        c.gate_lost = true;
        c.router_lost = true;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_error, None);

        // All clear sets login_exit_detail (kills 1126:19 delete !).
        c.driver.start();
        c.direct_certificate_error = None;
        c.gate_lost = false;
        c.router_lost = true;
        c.last_error = None;
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_NO_ROUTER));

        // 5. reinitiate_expired_approval (1157 / -> *, 1161 *= -> +=).
        reports.lock().unwrap().clear();
        c.driver.start();
        c.unanswered_since_ms = Some(10_000_000 - 5_000);
        c.expired_approvals = 0;
        engine.shared.reinitiate_expired_approval(&mut c);
        let msg_short = reports.lock().unwrap().last().map(|(_, d)| d.clone()).unwrap_or_default();
        assert!(
            msg_short.contains("0 秒"),
            "5s elapsed with push_backoff=[0.0] must report 0 秒 (not QUIET_INTERVAL or 0+jitter): {msg_short}"
        );

        // Quiet interval reached after QUIET_AFTER seconds.
        reports.lock().unwrap().clear();
        c.unanswered_since_ms = Some(10_000_000 - (QUIET_AFTER as u64 + 60) * 1000);
        engine.shared.reinitiate_expired_approval(&mut c);
        let msg_quiet = reports.lock().unwrap().last().map(|(_, d)| d.clone()).unwrap_or_default();
        assert!(msg_quiet.contains("分钟"), "past QUIET_AFTER must report 分钟: {msg_quiet}");

        // 6. install_manual_flag / remove_manual_flag (1185, 1190).
        engine.shared.install_manual_flag(&mut c);
        assert!(c.manual_flag_installed);
        assert!(c.manual_flag_path().exists());
        engine.shared.remove_manual_flag(&mut c);
        assert!(!c.manual_flag_installed);
        assert!(!c.manual_flag_path().exists());
    }
    engine.stop(false, false);
}

#[test]
fn round2_process_spawn_next_and_handle_line_killed() {
    let dir = tempfile::tempdir().unwrap();
    let args_out = dir.path().join("args.txt");
    let fake_oc = dir.path().join("fake-oc.sh");
    let fake_pfctl = dir.path().join("pfctl");
    let pf_rules = dir.path().join("pf-rules.txt");
    let roots_pem = dir.path().join("roots.pem");
    let custom_ca = dir.path().join("custom-ca.pem");
    let cookie_path = dir.path().join("cookie.json");
    std::fs::write(&roots_pem, "").unwrap();
    std::fs::write(&custom_ca, "").unwrap();
    let script = format!(
        "#!/bin/sh\nIFS= read -r _cred\nprintf '%s\\n' \"$@\" > '{0}.tmp.$$' && mv '{0}.tmp.$$' '{0}'\nsleep 0.2\n",
        args_out.display()
    );
    let pf_script = format!(
        "#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n  '-s Interfaces -v') echo 'en0' ;;\n  '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n  *'-s rules') cat '{}' 2>/dev/null || true ;;\n  *'-f -') cat > '{}' ;;\nesac\n",
        pf_rules.display(),
        pf_rules.display()
    );
    std::fs::write(&fake_oc, script).unwrap();
    std::fs::write(&fake_pfctl, pf_script).unwrap();
    std::fs::set_permissions(&fake_oc, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&fake_pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();

    let net_avail = Arc::new(AtomicBool::new(true));
    let roots_str = roots_pem.to_string_lossy().into_owned();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: Some(fake_pfctl.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: false,
            drop_protection: true,
            physical_if: "en0".into(),
            support_dir: dir.path().to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            openconnect_path: Some(fake_oc.to_string_lossy().into_owned()),
            server: "https://vpn.example".into(),
            username: "alice".into(),
            password: "pw".into(),
            group: "Staff".into(),
            login_port: Some(443),
            login_host: "vpn.example".into(),
            login_gateways: vec!["198.51.100.1".into()],
            cookie_store_path: cookie_path.to_string_lossy().into_owned(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(move || net_avail.load(Ordering::SeqCst)),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(move || Some(roots_str.clone())),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard,
    );

    // 1. handle_line_at guards (process.rs:449 && -> || and 456 || -> &&).
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.hook_fired = false;
        c.stop_requested = false;
        c.transport_error = None;
        engine.shared.handle_line(&mut c, "No route to host", true);
        assert_eq!(c.transport_error, None, "stdout must not set transport_error");
        c.hook_fired = true;
        engine.shared.handle_line(&mut c, "No route to host", false);
        assert_eq!(c.transport_error, None, "hook_fired must not set transport_error");
        c.hook_fired = false;
        c.stop_requested = true;
        engine.shared.handle_line(&mut c, "No route to host", false);
        assert_eq!(c.transport_error, None, "stop_requested must not set transport_error");
        c.stop_requested = false;
        engine.shared.handle_line(&mut c, "Operation timed out", false);
        assert_eq!(c.transport_error, Some(LOGIN_TIMEOUT));
        c.transport_error = None;
        engine.shared.handle_line(&mut c, "Connection timed out", false);
        assert_eq!(c.transport_error, Some(LOGIN_TIMEOUT));

        // 2. spawn_next with password, group, system_roots, login_gateways, in_drop_episode.
        c.driver.start();
        c.in_drop_episode = true;
        c.episode_retries = 0;
        engine.shared.spawn_next(&mut c);
        assert_eq!(c.episode_retries, 1, "episode_retries must increment from 0 to 1");
        assert!(c.fed == Credential::Password);
        assert!(c.challenge.stdin.is_some(), "password login must keep challenge stdin open");
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while !args_out.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let args1 = std::fs::read_to_string(&args_out).unwrap_or_default();
    assert!(args1.contains("--authgroup=Staff"), "missing --authgroup: {args1}");
    assert!(args1.contains(&format!("--cafile={}", roots_pem.display())), "missing system_roots --cafile: {args1}");
    assert!(args1.contains("--resolve=vpn.example:198.51.100.1"), "missing --resolve: {args1}");
    assert!(args1.contains("--passwd-on-stdin"), "missing --passwd-on-stdin: {args1}");

    // 3. spawn_next with cookie, empty group, explicit cafile: closes stdin immediately.
    let _ = std::fs::remove_file(&args_out);
    std::fs::write(&cookie_path, r#"{"cookie":"tok-abc","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1}"#).unwrap();
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.group.clear();
        c.config.cafile = Some(custom_ca.to_string_lossy().into_owned());
        c.child = None;
        engine.shared.spawn_next(&mut c);
        assert!(c.fed == Credential::Cookie);
        assert!(c.challenge.stdin.is_none(), "cookie login must close stdin immediately");
    }
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while !args_out.exists() && Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(20));
    }
    let args2 = std::fs::read_to_string(&args_out).unwrap_or_default();
    assert!(!args2.contains("--authgroup="), "empty group must omit --authgroup: {args2}");
    assert!(args2.contains(&format!("--cafile={}", custom_ca.display())), "must use explicit cafile: {args2}");
    assert!(args2.contains("--cookie-on-stdin"), "missing --cookie-on-stdin: {args2}");

    engine.stop(false, false);
}

/// R4-6 (review4-a): Re-enabling drop protection on an active pre-tunnel engine
/// (`last_pf == None`, e.g. during phone approval wait after an off->on toggle)
/// MUST re-install the pre-login PF hold instead of leaving PF open until the
/// tunnel connects.
#[test]
fn r4_6_drop_protection_re_enabled_during_pre_tunnel_login_reinstalls_login_hold() {
    let dir = tempfile::tempdir().unwrap();
    let pfctl = dir.path().join("pfctl");
    let rules_file = dir.path().join("rules");
    std::fs::write(
        &pfctl,
        format!(
            "#!/bin/sh\ncase \"$*\" in\n  '-E') echo 'Token : 88' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n  '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n  '-a com.apple/300.AlwaysConnect -o none -f -') cat > '{}' ;;\n  '-a com.apple/300.AlwaysConnect -s rules') cat '{}' 2>/dev/null || true ;;\n  '-a com.apple/300.AlwaysConnect -F rules') : > '{}' ;;\n  '-vv -s states') ;;\n  *) ;;\nesac\nexit 0\n",
            rules_file.display(),
            rules_file.display(),
            rules_file.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o755)).unwrap();

    let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
        support_dir: dir.path().to_path_buf(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(pfctl.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();

    let cfg = Config {
        no_routes: true,
        test_active: true,
        support_dir: dir.path().to_string_lossy().into_owned(),
        boot_session: "B1".into(),
        physical_if: "en0".into(),
        drop_protection: true,
        login_port: Some(443),
        login_gateways: vec!["198.51.100.7".into()],
        script_path: "/usr/bin/true".into(),
        ..Config::default()
    };
    let engine = Engine::new(
        cfg,
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        Arc::clone(&guard),
    );
    {
        let mut c = engine.shared.core.lock().unwrap();
        assert!(c.last_pf.is_none(), "pre-tunnel engine has no tunnel last_pf yet");
        assert!(engine.shared.require_login_hold(&mut c), "initial pre-login hold installed");
        assert!(guard.is_holding_locked());

        // Simulate drop protection toggled OFF then ON during pre-tunnel approval wait.
        guard.disable_drop_protection_and_release(network_guard::reason::USER);
        engine.shared.update_drop_protection(&mut c, false);
        assert!(!guard.is_holding_locked(), "PF released when drop protection turned off");

        guard.enable_drop_protection();
        engine.shared.update_drop_protection(&mut c, true);
        assert!(
            guard.is_holding_locked(),
            "R4-6: re-enabling drop protection pre-tunnel MUST immediately re-install login PF hold"
        );
    }
    guard.release(None, network_guard::reason::USER);
    engine.stop(false, false);
}
