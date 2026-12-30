//! Regression tests for foresight F-26 (long connections survive list updates
//! and unrelated rule edits) and F-30 (proxy upstream keepalive and dead local
//! address reset).

use super::*;
use crate::egress_control::{Controller, EgressConfig, Group, ProbeHook, Unverified};

#[test]
fn f26_existing_stream_survives_dns_ip_rotation_and_pin_expiry_but_cuts_on_policy_change() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let dns_one = r#"proxydns:0 {"primary":"https://dns-one.example/dns-query","doh":true}"#;
    let dns_two = r#"proxydns:0 {"primary":"https://dns-two.example/dns-query","doh":true}"#;
    let rig = rig(&list(&[&server, dns_one, "via:0:full:cdn.example"]));
    let (_, policy) = rig.routing.dns_for_name("cdn.example").unwrap();
    let fake = rig.routing.answer_with_dns("cdn.example", &policy, Some(Ipv4Addr::new(198, 51, 100, 1)), 60).unwrap();

    let mut stream = rig.open_address(SocketAddrV4::new(fake, 443));
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    round_trip(&mut stream, "");

    // 1. Same name re-resolves to a different CDN IP (e.g. next DNS query):
    // an unrelated rule update triggers reroute; the open connection must stay.
    rig.routing.answer_with_dns("cdn.example", &policy, Some(Ipv4Addr::new(198, 51, 100, 2)), 60);
    rig.routing.set_table(Table::parse(&list(&[&server, dns_one, "via:0:full:cdn.example", "via:0:full:other.example"])));
    assert_eq!(rig.listener.reroute(&rig.routing, false), 0, "CDN IP rotation must not cut an open stream");
    round_trip(&mut stream, "");

    // 2. Pin expired more than 30 minutes ago (long-lived SSH/WebSocket/call):
    // an unrelated rule update must still keep the open connection alive.
    {
        let mut pool = rig.routing.pool.lock().unwrap();
        let entry = pool.by_offset.get_mut(&(u32::from(fake) - FAKE_BASE)).unwrap();
        let pin = entry.pin.as_mut().unwrap();
        pin.expires = Instant::now() - STALE_PIN_FOR - Duration::from_secs(60);
    }
    assert_eq!(rig.listener.reroute(&rig.routing, false), 0, "expired pin must not cut an open stream");
    round_trip(&mut stream, "");

    // 3. The proxy's custom DNS server itself changes: the route really changed, so cut immediately.
    rig.routing.set_table(Table::parse(&list(&[&server, dns_two, "via:0:full:cdn.example"])));
    assert_eq!(rig.listener.reroute(&rig.routing, false), 1, "changing proxy DNS config must cut the stream");
    match stream.read(&mut [0; 1]) {
        Ok(0) => (),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("stream survived proxy DNS config change: {other:?}"),
    }
}

#[test]
fn f26_egress_reroute_cuts_only_streams_whose_protection_rule_changed() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let rig = rig(&list(&[
        &server,
        "via:0:full:a.example",
        "via:0:full:b.example",
        "via:0:full:c.example",
    ]));

    let hook: ProbeHook = Arc::new(|req, peer| {
        *peer = req.connect_ip;
        let loc = if req.host == "a.example" { "ZZ" } else { "YY" };
        Some(format!("HTTP/1.1 200 OK\r\n\r\nloc={loc}\n").into_bytes())
    });

    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![
            Group {
                id: 1, name: "Rule1".into(), enabled: true,
                sites: vec!["geosite:set1".into()],
                matches: Some(Arc::new(vec!["a.example".into()])),
                expect: vec!["ZZ".into()],
                unverified: Unverified::WhenWrong,
                ..Default::default()
            },
            Group {
                id: 2, name: "Rule2".into(), enabled: true,
                sites: vec!["b.example".into()],
                expect: vec!["YY".into()],
                unverified: Unverified::WhenWrong,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let ctl = Controller::in_process(cfg.clone(), hook).unwrap();
    rig.routing.set_egress(Some(ctl.relay_gate()), false);

    let mut stream_a = rig.open("a.example", 443);
    let mut stream_b = rig.open("b.example", 443);
    let mut stream_c = rig.open("c.example", 443);
    for s in [&mut stream_a, &mut stream_b, &mut stream_c] {
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        round_trip(s, "");
    }

    // 1. Geosite auto-update adds c.example to Rule 1's matches.
    // Rule 1's policy (expect/unverified/dns) did not change:
    // - stream_a (already in Rule 1) MUST stay open
    // - stream_b (in untouched Rule 2) MUST stay open
    // - stream_c (was unprotected, now newly protected by Rule 1) MUST be cut!
    let mut list_updated = cfg.clone();
    list_updated.groups[0].matches = Some(Arc::new(vec!["a.example".into(), "c.example".into()]));
    ctl.update(list_updated.clone());
    assert_eq!(rig.listener.reroute(&rig.routing, true), 1, "only newly protected stream_c should be cut");
    round_trip(&mut stream_a, "");
    round_trip(&mut stream_b, "");
    match stream_c.read(&mut [0; 1]) {
        Ok(0) => (),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("newly protected stream_c still open: {other:?}"),
    }

    // 2. User edits Rule 2's allowed country (YY -> XX):
    // - stream_b (Rule 2) MUST be cut immediately
    // - stream_a (Rule 1, unchanged) MUST stay open!
    let mut rule2_edited = list_updated;
    rule2_edited.groups[1].expect = vec!["XX".into()];
    ctl.update(rule2_edited);
    assert_eq!(rig.listener.reroute(&rig.routing, true), 1, "only stream_b in changed Rule 2 should be cut");
    round_trip(&mut stream_a, "");
    match stream_b.read(&mut [0; 1]) {
        Ok(0) => (),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("stream_b in edited Rule 2 still open: {other:?}"),
    }
}

#[test]
fn f27_disabling_deleting_or_replacing_a_proxy_clears_its_stale_egress_failure() {
    let site = origin();
    let p0 = socks_proxy(site.address, Behaviour::default());
    let p1 = socks_proxy(site.address, Behaviour::default());
    let p2 = socks_proxy(site.address, Behaviour::default());
    let line0 = format!("proxy:0 socks5 127.0.0.1 {}", p0.port);
    let line1 = format!("proxy:1 socks5 127.0.0.1 {}", p1.port);
    let line1_replaced = format!("proxy:1 socks5 127.0.0.1 {}", p2.port);
    let rig = rig(&list(&[&line0, &line1, "via:0:full:ok.example", "via:1:full:bad.example"]));

    let hook: ProbeHook = Arc::new(|req, peer| {
        *peer = req.connect_ip;
        if req.host == "bad.example" {
            Some(b"HTTP/1.1 200 OK\r\n\r\nloc=YY\n".to_vec())
        } else {
            Some(b"HTTP/1.1 200 OK\r\n\r\nloc=ZZ\n".to_vec())
        }
    });
    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1, name: "Rule1".into(), enabled: true,
            sites: vec!["ok.example".into(), "bad.example".into()],
            expect: vec!["ZZ".into()],
            unverified: Unverified::WhenWrong,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ctl = Controller::in_process(cfg, hook).unwrap();
    rig.routing.set_egress(Some(ctl.relay_gate()), false);

    // Trigger wrong-exit failure on Proxy(1).
    refused(rig.try_open("bad.example", 443));
    let st: serde_json::Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["groups"][0]["state"], "blocked");

    // 1. Replace proxy:1 with a different server -> old failure for Proxy(1) must be cleared.
    rig.routing.set_table(Table::parse(&list(&[&line0, &line1_replaced, "via:0:full:ok.example", "via:1:full:bad.example"])));
    let st: serde_json::Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["groups"][0]["state"], "ok", "replacing proxy:1 must clear its stale failure");

    // Trigger wrong-exit failure on Proxy(1) again, then delete/disable proxy:1.
    refused(rig.try_open("bad.example", 443));
    let st: serde_json::Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["groups"][0]["state"], "blocked");

    rig.routing.set_table(Table::parse(&list(&[&line0, "via:0:full:ok.example"])));
    let st: serde_json::Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["groups"][0]["state"], "ok", "deleting proxy:1 must clear its stale failure");

    // 2. Also verify when ALL proxies are disabled (table becomes empty via redirect::sync_with_egress).
    let rig2 = rig_empty_after_failure();
    let _ = rig2;
}

fn rig_empty_after_failure() {
    let site = origin();
    let p0 = socks_proxy(site.address, Behaviour::default());
    let line0 = format!("proxy:0 socks5 127.0.0.1 {}", p0.port);
    let rig = rig(&list(&[&line0, "via:0:full:bad.example"]));
    let hook: ProbeHook = Arc::new(|req, peer| {
        *peer = req.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\n\r\nloc=YY\n".to_vec())
    });
    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1, name: "Rule1".into(), enabled: true,
            sites: vec!["bad.example".into()],
            expect: vec!["ZZ".into()],
            unverified: Unverified::WhenWrong,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ctl = Controller::in_process(cfg, hook).unwrap();
    rig.routing.set_egress(Some(ctl.relay_gate()), false);
    refused(rig.try_open("bad.example", 443));
    let st: serde_json::Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["groups"][0]["state"], "blocked");

    // Disabling the last proxy makes the table empty.
    rig.routing.set_table(Table::default());
    let st: serde_json::Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["groups"][0]["state"], "ok", "disabling the last proxy must clear its stale failure");
}

#[test]
fn f30_upstream_proxy_connections_enable_tcp_keepalive() {
    let site = origin();
    let socks = socks_proxy(site.address, Behaviour::default());
    let http = http_proxy(site.address, Behaviour::default());
    for (kind, port) in [(Kind::Socks5, socks.port), (Kind::Http, http.port)] {
        let server = Server { kind, host: "127.0.0.1".into(), port, auth: None, via_cisco: false, bind_interface: None };
        let (stream, _) = open_through(&server, &Target::Name("idle.example".into()), 443).unwrap();
        let enabled = socket2::SockRef::from(&stream).keepalive().unwrap();
        assert!(enabled, "{kind:?} upstream socket must enable SO_KEEPALIVE");
    }
}

#[test]
fn f30_dead_local_address_resets_idle_proxied_streams_immediately() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let rig = rig(&list(&[&server, "via:0:full:idle.example"]));
    let mut s1 = rig.open("idle.example", 443);
    let mut s2 = rig.open("idle.example", 443);
    s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    round_trip(&mut s1, "");
    round_trip(&mut s2, "");

    // Live local address stays open.
    assert_eq!(rig.listener.reset_dead_upstreams_with(|_| true), 0);
    round_trip(&mut s1, "");
    round_trip(&mut s2, "");

    // Once the upstream's local address vanishes (network changed), both idle
    // streams are immediately reset so the apps reconnect instead of hanging.
    assert_eq!(rig.listener.reset_dead_upstreams_with(|_| false), 2);
    for mut s in [s1, s2] {
        match s.read(&mut [0; 1]) {
            Ok(0) => (),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("idle stream survived vanished upstream local address: {other:?}"),
        }
    }

    // Real interface check: loopback exists, documentation IP does not.
    assert!(super::super::reroute_eval::local_address_exists(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!super::super::reroute_eval::local_address_exists(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254))));
}

#[test]
fn proxy_only_noop_and_unrelated_rule_updates_do_not_abort_inflight_egress_probe() {
    use crate::egress_control::{EgressPath, RelayVerdict};
    use crate::proxy_only::{Network, ProxyOnly};

    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let initial_lines = list(&[&server, "via:0:full:protected.example"]);

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *peer = req.connect_ip;
        let _ = entered_tx.send(());
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
        Some(b"HTTP/1.1 200 OK\r\n\r\nloc=CA\nip=198.51.100.1\n".to_vec())
    });
    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1,
            name: "Allowed".into(),
            enabled: true,
            sites: vec!["full:protected.example".into()],
            expect: vec!["CA".into()],
            unverified: Unverified::Block,
            ..Default::default()
        }],
        ..Default::default()
    };

    let dir = tempfile::tempdir().unwrap();
    let net = Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: None,
    };
    let mut session = ProxyOnly::start_with_egress(
        initial_lines.clone(),
        net,
        dir.path(),
        "B1".into(),
        0,
        true,
        Some(cfg),
        Some(hook),
    )
    .expect("proxy-only with egress started");

    let routing = session.routing().expect("routing");
    let gate = routing.egress.read().unwrap().clone().expect("relay gate");
    let probe_thread = std::thread::spawn(move || {
        gate.check_connection("protected.example", &[], EgressPath::Proxy(0), None)
    });

    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("egress probe started");

    // 1. Re-pushing identical rules (what App's async syncProxyOnly sends right
    // after enabling exit protection) must not invalidate the in-flight probe.
    session.update_rules(initial_lines.clone());
    // 2. Adding an unrelated direct rule while egress config is unchanged must
    // not invalidate the in-flight egress probe either.
    let mut with_direct = initial_lines;
    with_direct.push("full:unrelated.example".into());
    session.update_rules(with_direct);

    let _ = release_tx.send(());
    let verdict = probe_thread.join().unwrap();
    session.stop();
    assert_eq!(
        verdict,
        Some(RelayVerdict::Allow),
        "in-flight egress probe must not be aborted by identical or unrelated rule sync"
    );
}

#[test]
fn set_egress_reattaching_same_controller_never_drops_relay_opener() {
    use crate::egress_control::{EgressPath, RelayVerdict};

    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let rig = rig(&list(&[&server, "via:0:full:protected.example"]));

    let hook: ProbeHook = Arc::new(|req, peer| {
        *peer = req.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\n\r\nloc=CA\nip=198.51.100.1\n".to_vec())
    });
    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1,
            name: "Allowed".into(),
            enabled: true,
            sites: vec!["protected.example".into()],
            expect: vec!["CA".into()],
            unverified: Unverified::Block,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ctl = Controller::in_process(cfg, hook).unwrap();
    let gate = ctl.relay_gate();
    rig.routing.set_egress(Some(gate.clone()), false);

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = stop.clone();
    let routing_bg = rig.routing.clone();
    let gate_bg = gate.clone();
    let writer = std::thread::spawn(move || {
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            routing_bg.set_egress(Some(gate_bg.clone()), false);
        }
    });

    let mut blocked = 0usize;
    for i in 0..80 {
        let host = format!("sub-{i}.protected.example");
        let status_before = ctl.status_json();
        let running = serde_json::from_str::<serde_json::Value>(&status_before)
            .ok()
            .and_then(|v| v["running"].as_bool())
            .unwrap_or(false);
        if !running {
            blocked += 1;
            break;
        }
        // Unique subdomain bypasses cache so check_connection must read state.relay_opener.
        if gate.check_connection(&host, &[], EgressPath::Proxy(0), None)
            == Some(RelayVerdict::Block)
        {
            blocked += 1;
            break;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    assert_eq!(blocked, 0, "reattaching the same egress controller must never clear relay_opener");
}
