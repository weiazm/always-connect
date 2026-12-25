//! Real listener, rule matching, managed engine, reference server and origin.
//! Only delivery of the original destination by the virtual interface is mocked.
use super::*;

fn start(lines: &[String], expected: usize) -> Rig {
    let relay = rig(lines);
    let specs = relay.routing.table().active_managed_specs();
    assert_eq!(specs.len(), expected, "managed rules lost during parsing");
    let manager = managed::shared();
    manager.stop_all();
    manager.sync_on_path(specs, relay.routing.clone(), None, Some(("wifi", "router")), false);
    // Cold start with zero traffic must stay in zero-child Standby.
    assert_eq!(manager.running_process_count(), 0, "unused managed proxy must not eagerly spawn");
    relay
}

fn assert_closed(relay: &Rig, name: &str, origin: &Origin) {
    let before = origin.accepted.load(Ordering::SeqCst);
    let mut stream = relay.open(name, origin.address.port());
    let _ = stream.write_all(b"must not reach origin");
    match stream.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
        _ => panic!("{name} must be rejected, not forwarded or left to time out"),
    }
    assert_eq!(origin.accepted.load(Ordering::SeqCst), before);
}

#[cfg(target_os = "macos")]
fn app_rules(manifest: &str, origin: &Origin) -> Vec<String> {
    let file = std::path::Path::new(manifest).with_file_name("app-rules.json");
    let mut sets: HashMap<String, Vec<String>> =
        serde_json::from_slice(&std::fs::read(file).expect("Swift fixture missing")).unwrap();
    let missing = sets.remove("missing").unwrap();
    let relay = start(&missing, 8);
    // The missing WSS path keeps its rule but has no dialable endpoint.
    assert_eq!(relay.routing.table().route_name("node8.interop.example"), Some(8));
    assert!(relay.routing.acquire_stream_endpoint(8).is_err());
    assert_closed(&relay, "node8.interop.example", origin);
    round_trip(&mut relay.open("node7.interop.example", origin.address.port()), "");
    assert_eq!(managed::shared().running_process_count(), 1);
    managed::shared().stop_all();
    eprintln!("PASS SGP-03 missing WSS credential refuses the node and leaves WS usable");
    let lines = sets.remove("saved").unwrap();
    let specs = Table::parse(&lines).managed_specs();
    let managed::ManagedSpec::Vless(vless) = &specs[&3] else { panic!("VLESS route missing") };
    assert_eq!(vless.short_id.as_deref(), Some("a1b2c3d4"), "VLESS shortID lost across Swift/Rust");
    let managed::ManagedSpec::Vmess(wss) = &specs[&8] else { panic!("WSS route missing") };
    assert!(wss.tls && wss.ws_path == "/interop-ws?ticket=fixture-only&sig=a%2Fb%3Dc");
    lines
}

struct ResetTestTimeouts;
impl Drop for ResetTestTimeouts {
    fn drop(&mut self) {
        managed::shared().set_idle_release_for_test(Duration::from_secs(35));
        super::relay::set_udp_timeouts_for_test(None, None);
    }
}

pub(super) fn check_routes(_manifest: &str, _wire: Vec<String>, origin: &Origin, udp_port: u16) {
    let _reset = ResetTestTimeouts;
    // macOS sends the actual App output. Linux covers the same relay path
    // with the reference server's rules and has no dependency on Swift.
    #[cfg(target_os = "macos")]
    let lines = app_rules(_manifest, origin);
    #[cfg(not(target_os = "macos"))]
    let lines = {
        let mut lines = _wire;
        lines.extend(["fallback:0:2".to_string(), "via:0:full:switch.interop.example".to_string()]);
        lines
    };
    let manager = managed::shared();
    let port = origin.address.port();
    let relay = start(&lines, 9);
    let table = relay.routing.table();
    assert_eq!(table.fallback(0), Some(2));
    // First matching request starts the single shared process on demand.
    let first_t0 = Instant::now();
    let mut first_stream = relay.open("node0.interop.example", port);
    exchange(&mut first_stream, "").unwrap_or_else(|e| panic!("wrong or unavailable entrance 0: {e}"));
    let cold_ms = first_t0.elapsed().as_millis();
    assert!(cold_ms < 2500, "cold on-demand start took too long: {cold_ms}ms");
    drop(first_stream);
    assert_eq!(manager.running_process_count(), 1);
    let pid = manager.running_pid().expect("no engine");
    for n in 1..9 {
        let name = format!("node{n}.interop.example");
        assert_eq!(table.route_name(&name), Some(n));
        let mut stream = relay.open(&name, port);
        exchange(&mut stream, "").unwrap_or_else(|e| panic!("wrong or unavailable entrance {n}: {e}"));
        assert_eq!(manager.running_pid(), Some(pid));
    }
    eprintln!("PASS SGP-02 nine site rules reached their own reference inbounds through one process (cold_start={cold_ms}ms)");
    manager.stop_all();
    drop(relay);

    // SGP-06A: Pure TCP lifecycle from 0 child -> cold start -> long-lived TCP
    // survives >2x idle window alone (no manual guards / no UDP) -> close ->
    // idle retire to 0 -> transparent TCP resume.
    {
        manager.set_idle_release_for_test(Duration::from_millis(350));
        let tcp_relay = start(&lines, 9);
        assert_eq!(manager.running_process_count(), 0);
        let mut long_tcp = tcp_relay.open("node2.interop.example", port);
        round_trip(&mut long_tcp, "");
        assert_eq!(manager.running_process_count(), 1);
        let tcp_pid = manager.running_pid().expect("tcp pid");
        std::thread::sleep(Duration::from_millis(800));
        assert_eq!(
            manager.running_pid(),
            Some(tcp_pid),
            "pure TCP long-lived stream must prevent idle retirement"
        );
        round_trip(&mut long_tcp, "");
        drop(long_tcp);
        let retire_deadline = Instant::now() + Duration::from_secs(4);
        while manager.running_process_count() != 0 {
            assert!(Instant::now() < retire_deadline, "engine did not retire after pure TCP closed");
            std::thread::sleep(Duration::from_millis(25));
        }
        let resume_t0 = Instant::now();
        let mut resumed_tcp = tcp_relay.open("node2.interop.example", port);
        round_trip(&mut resumed_tcp, "");
        let tcp_resume_ms = resume_t0.elapsed().as_millis();
        assert!(tcp_resume_ms < 2500, "pure TCP resume took too long: {tcp_resume_ms}ms");
        let resumed_pid = manager.running_pid().expect("resumed tcp pid");
        assert_ne!(resumed_pid, tcp_pid);
        drop(resumed_tcp);
        manager.stop_all();
        drop(tcp_relay);
        eprintln!("PASS SGP-06A pure TCP cold->keepalive->retire->resume ({tcp_resume_ms}ms)");
    }

    // SGP-06B: Pure UDP lifecycle through REAL relay/Flow (no TCP, no manual
    // acquire_stream_endpoint), using test-only short UDP_IDLE so production
    // 120s UDP_IDLE is untouched.
    {
        manager.set_idle_release_for_test(Duration::from_millis(350));
        super::relay::set_udp_timeouts_for_test(
            Some(Duration::from_millis(1200)),
            Some(Duration::from_millis(100)),
        );
        let udp_relay = start(&lines, 9);
        assert_eq!(manager.running_process_count(), 0);
        let hy2_ip = udp_relay.routing.answer("node0.interop.example").expect("hy2 fake ip");
        let udp_sock = udp_relay.udp(SocketAddrV4::new(hy2_ip, udp_port));
        assert_eq!(
            udp_exchange(&udp_sock, b"sgp06-udp-first").as_deref(),
            Some(b"sgp06-udp-first".as_slice()),
            "real relay UDP cold start via HY2 failed"
        );
        assert_eq!(manager.running_process_count(), 1);
        let udp_pid = manager.running_pid().expect("udp pid");
        // Stay quiet for >2x engine idle timeout (750ms > 700ms) while < UDP_IDLE (1200ms):
        // real Flow._guard alone must keep the engine alive on the same PID.
        std::thread::sleep(Duration::from_millis(750));
        assert_eq!(
            manager.running_pid(),
            Some(udp_pid),
            "real relay UDP Flow must prevent idle retirement"
        );
        assert_eq!(
            udp_exchange(&udp_sock, b"sgp06-udp-keep").as_deref(),
            Some(b"sgp06-udp-keep".as_slice()),
            "real relay UDP Flow stopped answering before UDP_IDLE"
        );
        // Stop sending and let real Flow expire after UDP_IDLE (1200ms) + engine idle (350ms).
        let retire_deadline = Instant::now() + Duration::from_secs(6);
        while manager.running_process_count() != 0 {
            assert!(Instant::now() < retire_deadline, "engine did not retire after real UDP Flow expired");
            std::thread::sleep(Duration::from_millis(30));
        }
        // Resume pure UDP from 0 child processes via real relay/Flow.
        let resume_t0 = Instant::now();
        let udp_sock2 = udp_relay.udp(SocketAddrV4::new(hy2_ip, udp_port));
        assert_eq!(
            udp_exchange(&udp_sock2, b"sgp06-udp-resumed").as_deref(),
            Some(b"sgp06-udp-resumed".as_slice()),
            "real relay UDP post-idle resume failed"
        );
        let udp_resume_ms = resume_t0.elapsed().as_millis();
        let udp_pid2 = manager.running_pid().expect("resumed udp pid");
        assert_ne!(udp_pid2, udp_pid);
        super::relay::set_udp_timeouts_for_test(None, None);
        manager.stop_all();
        drop(udp_relay);
        eprintln!("PASS SGP-06B pure real-relay UDP cold->keepalive->retire->resume ({udp_resume_ms}ms)");
    }

    // SGP-06C: Concurrent cold start (8 simultaneous TCP+UDP callers coalesce on 1 child)
    // and same-index node/credential swap anti-regression (old stream cut, unchanged stream
    // survives, cold Standby swap honors new config with zero cross-wiring).
    {
        manager.set_idle_release_for_test(Duration::from_secs(35));
        let conc_relay = start(&lines, 9);
        assert_eq!(manager.running_process_count(), 0);
        let hy2_ip = conc_relay.routing.answer("node0.interop.example").expect("hy2 fake ip");
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for n in 0..7 {
                let r = &conc_relay;
                handles.push(s.spawn(move || {
                    let mut st = r.open(&format!("node{n}.interop.example"), port);
                    round_trip(&mut st, "");
                }));
            }
            let r = &conc_relay;
            handles.push(s.spawn(move || {
                let sock = r.udp(SocketAddrV4::new(hy2_ip, udp_port));
                assert_eq!(
                    udp_exchange(&sock, b"sgp06-concurrent-udp").as_deref(),
                    Some(b"sgp06-concurrent-udp".as_slice())
                );
            }));
            for h in handles {
                h.join().unwrap();
            }
        });
        assert_eq!(manager.running_process_count(), 1, "concurrent cold start must spawn exactly 1 engine");
        manager.stop_all();
        drop(conc_relay);

        // Same-index replacement while active: proxy:0 rotated to bad credential,
        // proxy:2 (Trojan) untouched. Old proxy:0 stream MUST be cut by reroute,
        // proxy:2 stream MUST keep working, and new proxy:0 stream MUST fail closed.
        let swap_relay = start(&lines, 9);
        let mut target_old = swap_relay.open("node0.interop.example", port);
        round_trip(&mut target_old, "");
        let mut control_stream = swap_relay.open("node2.interop.example", port);
        round_trip(&mut control_stream, "");

        let mut rotated = lines.clone();
        let mut bad0 = swap_relay.routing.table().managed_specs().remove(&0).unwrap();
        let managed::ManagedSpec::Hysteria2(hy) = &mut bad0 else { panic!("expected HY2 at 0") };
        hy.auth = "rotated-wrong-credential".into();
        let line0 = rotated.iter_mut().find(|s| s.starts_with("proxy:0 ")).unwrap();
        *line0 = format!("proxy:0 {}", bad0.to_rule_line());
        let new_table = Table::parse(&rotated);
        let new_specs = new_table.active_managed_specs();
        swap_relay.routing.set_table(new_table);
        manager.sync_on_path(new_specs, swap_relay.routing.clone(), None, Some(("wifi", "router")), false);
        let cut = swap_relay.listener.reroute(&swap_relay.routing, false);
        assert!(cut >= 1, "reroute must cut established stream when same index changes credentials");
        let _ = target_old.write_all(b"after-rotate");
        match target_old.read(&mut [0u8; 8]) {
            Ok(0) => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe) => {}
            other => panic!("old stream at replaced index 0 must be closed, got {other:?}"),
        }
        // Unchanged node2 stream must survive the swap intact.
        round_trip(&mut control_stream, "");
        // Wait for replacement generation and confirm new request on index 0 uses new (bad) cred.
        let wait_rot = Instant::now() + Duration::from_secs(8);
        while manager.running_socks_for(&bad0).is_none() {
            assert!(Instant::now() < wait_rot, "rotated generation did not start");
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_closed(&swap_relay, "node0.interop.example", origin);
        round_trip(&mut control_stream, "");
        drop(control_stream);
        manager.stop_all();
        drop(swap_relay);

        // Cold Standby same-index swap: replace proxy:0 while still at 0 child processes ->
        // first cold stream must follow the NEW config (fail closed for bad cred, then pass after restore).
        let cold_swap = start(&lines, 9);
        assert_eq!(manager.running_process_count(), 0);
        let new_table = Table::parse(&rotated);
        let new_specs = new_table.active_managed_specs();
        cold_swap.routing.set_table(new_table);
        manager.sync_on_path(new_specs, cold_swap.routing.clone(), None, Some(("wifi", "router")), false);
        assert_eq!(manager.running_process_count(), 0);
        assert_closed(&cold_swap, "node0.interop.example", origin);
        manager.stop_all();
        let restored_table = Table::parse(&lines);
        let restored_specs = restored_table.active_managed_specs();
        cold_swap.routing.set_table(restored_table);
        manager.sync_on_path(restored_specs, cold_swap.routing.clone(), None, Some(("wifi", "router")), false);
        assert_eq!(manager.running_process_count(), 0);
        round_trip(&mut cold_swap.open("node0.interop.example", port), "");
        manager.stop_all();
        drop(cold_swap);
        eprintln!("PASS SGP-06 concurrent cold start, same-index credential swap, pure TCP and real-relay UDP idle release");
    }

    // Break only the primary's authentication. The reference server accepts
    // the switch name exclusively via Trojan, not via any other live node.
    let mut broken = lines.clone();
    let mut primary = table.managed_specs().remove(&0).unwrap();
    let managed::ManagedSpec::Hysteria2(hy) = &mut primary else { panic!("expected HY2") };
    hy.auth = "rejected-test-credential".into();
    let line = broken.iter_mut().find(|s| s.starts_with("proxy:0 ")).unwrap();
    *line = format!("proxy:0 {}", primary.to_rule_line());
    let relay = start(&broken, 9);
    let table = relay.routing.table();
    assert_eq!(relay.routing.using_fallback(&table, 0), None);
    let mut first = relay.open("switch.interop.example", port);
    round_trip(&mut first, "");
    assert_eq!(relay.routing.using_fallback(&table, 0), Some(2));
    let until = relay.routing.failover.lock().unwrap().cooldown_until(0, super::super::failover::Road::Direct).unwrap();
    assert_eq!(super::super::failover::COOLDOWN_STEPS[0], Duration::from_secs(60));
    round_trip(&mut relay.open("switch.interop.example", port), "");
    assert_eq!(
        relay.routing.failover.lock().unwrap().cooldown_until(0, super::super::failover::Road::Direct),
        Some(until),
        "second request retried the failed primary"
    );
    // A new request must fail when both are down, without killing other
    // nodes or an already established stream on the backup.
    relay.routing.set_managed_unavailable(0, "fixture offline".into());
    relay.routing.set_managed_unavailable(2, "fixture offline".into());
    assert_closed(&relay, "switch.interop.example", origin);
    round_trip(&mut first, "");
    round_trip(&mut relay.open("node4.interop.example", port), "");
    manager.stop_all();
    assert_eq!(manager.running_process_count(), 0);
    eprintln!("PASS TRJ-02 same-request HY2 to Trojan failover, stickiness and dual failure");
}
