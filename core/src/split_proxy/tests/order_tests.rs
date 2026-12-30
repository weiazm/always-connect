//! Proxies are tried in the App's order when one cannot be reached
//! (DESIGN §一百二十二): a site goes to the first proxy whose rules take it,
//! then that proxy's backup, then each later proxy whose rules also match.
use super::*;
use std::thread;

fn closed_port() -> u16 {
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    port
}

fn resolved(routing: &Routing, name: &str) -> ResolvedTarget {
    let table = routing.table();
    let chain = table.name_chain(name, &[], true).expect("a proxied name");
    let via = routing.resolve_chain_via(&table, &chain).unwrap();
    ResolvedTarget {
        target: Target::Name(name.into()),
        via,
        pin: None, dns_policy: None, resolved_ips: Vec::new(), chain,
    }
}

fn index(target: &ResolvedTarget) -> usize {
    match target.via {
        RouteVia::Proxy { index, .. } | RouteVia::ManagedStandby { index, .. } => index,
        RouteVia::Local => panic!("not a proxy"),
    }
}

/// `confirm_hop_succeeded` runs on the relay worker right after forwarding
/// response bytes to the client socket (`relay.rs:1035`). Wait briefly for
/// the worker thread to record `last_ok_at` (matters under TSan / slow CI).
fn wait_using_tunnel(routing: &Routing, proxy: usize, msg: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !routing.using_tunnel(proxy) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(routing.using_tunnel(proxy), "{msg}");
}

#[test]
fn the_chain_is_every_matching_proxy_in_order_with_backups_after_their_proxy() {
    let table = Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:full:www.example.test", "fallback:1:3",
        "proxy:2 socks5 127.0.0.1 3", "via:2:domain:other.test",
        // Only a backup: no rules of its own.
        "proxy:3 socks5 127.0.0.1 4",
        // A later proxy whose exception leaves the site out is not tried.
        "proxy:4 socks5 127.0.0.1 5", "via:4:domain:example.test", "via:4:except:full:www.example.test",
    ]);
    assert_eq!(table.name_chain("www.example.test", &[], true), Some(vec![0, 1, 3]));
    assert_eq!(table.name_chain("api.example.test", &[], true), Some(vec![0, 4]));
    assert_eq!(table.name_chain("other.test", &[], true), Some(vec![2]));
    assert_eq!(table.name_chain("nothing.test", &[], true), None);
}

#[test]
fn networks_written_by_several_proxies_chain_in_order() {
    let table = Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "vianet:0:198.51.100.0/24",
        "proxy:1 socks5 127.0.0.1 2", "vianet:1:198.51.100.0/25",
        "proxy:2 socks5 127.0.0.1 3", "vianet:2:203.0.113.0/24",
    ]);
    assert_eq!(table.ip_chain("198.51.100.9".parse().unwrap()), Some(vec![0, 1]));
    assert_eq!(table.ip_chain("198.51.100.200".parse().unwrap()), Some(vec![0]));
    assert_eq!(table.ip_chain("192.0.2.1".parse().unwrap()), None);
}

#[test]
fn a_failed_proxy_hands_the_site_to_the_next_one_and_is_skipped_for_a_minute() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
        "proxy:2 socks5 127.0.0.1 3", "via:2:domain:example.test",
    ]));
    let first = resolved(&routing, "www.example.test");
    assert_eq!(index(&first), 0);
    let second = routing.fail_over(&first).unwrap();
    assert_eq!(index(&second), 1);
    // New connections skip the failed proxy; the panel says so.
    assert_eq!(index(&resolved(&routing, "www.example.test")), 1);
    assert!(routing.skipped(0) && !routing.skipped(1));
    let third = routing.fail_over(&second).unwrap();
    assert_eq!(index(&third), 2);
    // The last one has nothing after it: refused, never direct or the VPN.
    assert!(routing.fail_over(&third).is_none());
    assert_eq!(index(&resolved(&routing, "www.example.test")), 2);
}

#[test]
fn with_every_proxy_down_the_first_is_tried_again() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
    ]));
    let first = resolved(&routing, "a.example.test");
    let second = routing.fail_over(&first).unwrap();
    assert!(routing.fail_over(&second).is_none());
    // 0 is marked down, 1 was the last: 1 is still usable and goes first.
    assert_eq!(index(&resolved(&routing, "a.example.test")), 1);
    routing.mark_hop_failed(1, super::super::failover::Road::Direct);
    assert_eq!(index(&resolved(&routing, "a.example.test")), 0);
}

#[test]
fn a_managed_proxy_that_is_not_ready_is_passed_over() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
    ]));
    routing.set_managed_unavailable(0, "UDP 出不去".into());
    assert_eq!(index(&resolved(&routing, "a.example.test")), 1);
    assert!(routing.skipped(0));
}

#[test]
fn a_connection_whose_first_two_proxies_do_not_answer_opens_through_the_third() {
    let site = origin();
    let third = socks_proxy(site.address, Behaviour::default());
    let (dead_a, dead_b) = (closed_port(), closed_port());
    let r = rig(&list(&[
        &format!("proxy:0 socks5 127.0.0.1 {dead_a}"), "via:0:domain:site.example",
        &format!("proxy:1 socks5 127.0.0.1 {dead_b}"), "via:1:domain:site.example",
        &format!("proxy:2 socks5 127.0.0.1 {}", third.port), "via:2:domain:site.example",
    ]));
    round_trip(&mut r.open("www.site.example", 443), "");
    assert_eq!(third.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "www.site.example:443");
    // The next connection goes straight to the third for the next minute.
    round_trip(&mut r.open("api.site.example", 443), "");
    assert_eq!(third.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "api.site.example:443");
    assert!(r.routing.skipped(0) && r.routing.skipped(1));
}

#[test]
fn a_site_only_one_proxy_takes_is_still_refused_when_it_is_down() {
    let site = origin();
    let other = socks_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[
        &format!("proxy:0 socks5 127.0.0.1 {}", closed_port()), "via:0:domain:only.example",
        &format!("proxy:1 socks5 127.0.0.1 {}", other.port), "via:1:domain:else.example",
    ]));
    refused(r.try_open("www.only.example", 443));
    assert!(other.asked.try_recv().is_err(), "a proxy whose rules do not take the site is never used");
    assert_eq!(site.accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn advancing_past_an_egress_refusal_does_not_mark_that_proxy_down() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
        "proxy:2 socks5 127.0.0.1 3", "via:2:domain:example.test",
    ]));
    let first = resolved(&routing, "a.example.test");
    let second = routing.advance_chain(&first, true).unwrap();
    assert_eq!(index(&second), 1);
    assert!(routing.skipped(0));
    let third = routing.advance_chain(&second, false).unwrap();
    assert_eq!(index(&third), 2);
    assert!(!routing.skipped(1), "a proxy skipped only for one site's egress stays usable for others");
}

#[test]
fn a_standby_managed_proxy_is_still_selected_in_order() {
    let routing = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1", "via:0:domain:example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:domain:example.test",
    ]));
    routing.set_managed_unavailable(0, "UDP 出不去".into());
    routing.set_managed_standby(1);
    let picked = resolved(&routing, "a.example.test");
    assert_eq!(index(&picked), 1);
    assert!(matches!(picked.via, RouteVia::ManagedStandby { index: 1, .. }));
}

#[test]
fn ordered_direct_then_vpn_tunnel_then_next_proxy_e2e() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Build a 3-proxy priority chain for one site:
    //   0: Hysteria2 (QUIC, direct only — local entrance returns 0x83 unreachable)
    //   1: VLESS-Reality (TCP, cisco=1 — local entrance returns 0x83, tunnel succeeds first then fails)
    //   2: SS2022 (TCP, cisco=1 — local entrance returns 0x83, tunnel succeeds)
    let site = origin();
    let p1_tunnel = socks_proxy(site.address, Behaviour::default());
    let p2_tunnel = socks_proxy(site.address, Behaviour::default());

    let fail_socks = |code: u8| -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut s = stream;
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 256];
                if s.read(&mut buf).unwrap_or(0) < 2 { continue; }
                let _ = s.write_all(&[5, 0]);
                if s.read(&mut buf).unwrap_or(0) < 4 { continue; }
                let _ = s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
            }
        });
        (port, hits)
    };

    let (p0_local, p0_hits) = fail_socks(0x83);
    let (p1_local, p1_hits) = fail_socks(0x83);
    let (p2_local, p2_hits) = fail_socks(0x83);

    let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let lines = list(&[
        "proxy:0 hysteria2 203.0.113.10 443 auth=pw",
        "via:0:domain:hop.example",
        &format!("proxy:1 vless 203.0.113.10 8443 uuid=11111111-2222-3333-4444-555555555555 sni=www.example.com pbk={pbk} fp=chrome cisco=1"),
        "via:1:domain:hop.example",
        "proxy:2 ss2022 203.0.113.10 8388 method=2022-blake3-aes-128-gcm auth=AAAAAAAAAAAAAAAAAAAAAA%3D%3D cisco=1",
        "via:2:domain:hop.example",
    ]);
    let r = rig(&lines);
    super::super::managed::shared().clear_tunnel_preference(1);
    super::super::managed::shared().clear_tunnel_preference(2);
    let mk = |local: u16, tunnel: Option<u16>| super::super::managed::NodeEntrance {
        local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: local, auth: None, via_cisco: false, bind_interface: None },
        tunnel: tunnel.map(|p| Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p, auth: None, via_cisco: false, bind_interface: None }),
        server_ip: Ipv4Addr::new(203, 0, 113, 10),
        ports: "443".into(),
        lease: super::super::managed::process::GenerationLease::dummy_for_test(),
    };
    r.routing.set_managed_ready_entrance(0, mk(p0_local, None));
    r.routing.set_managed_ready_entrance(1, mk(p1_local, Some(p1_tunnel.port)));
    r.routing.set_managed_ready_entrance(2, mk(p2_local, Some(p2_tunnel.port)));

    // 1. Request 1: proxy 0 direct fails -> proxy 1 direct fails -> proxy 1 tunnel succeeds!
    round_trip(&mut r.open("a.hop.example", 443), "");
    assert_eq!(p1_tunnel.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "a.hop.example:443");
    assert!(p0_hits.load(Ordering::SeqCst) >= 1, "proxy 0 direct must be tried first");
    assert!(p1_hits.load(Ordering::SeqCst) >= 1, "proxy 1 direct must be tried before proxy 1 tunnel");
    assert_eq!(p2_hits.load(Ordering::SeqCst), 0, "proxy 2 must not be touched while proxy 1 tunnel works");
    wait_using_tunnel(&r.routing, 1, "proxy 1 should report using_tunnel");

    // 2. Request 2 within cooldown: goes straight to proxy 1 tunnel (zero hits on p0/p1 local).
    let p0_before = p0_hits.load(Ordering::SeqCst);
    let p1_before = p1_hits.load(Ordering::SeqCst);
    round_trip(&mut r.open("b.hop.example", 443), "");
    assert_eq!(p1_tunnel.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "b.hop.example:443");
    assert_eq!(p0_hits.load(Ordering::SeqCst), p0_before);
    assert_eq!(p1_hits.load(Ordering::SeqCst), p1_before);

    // 3. Now break proxy 1 tunnel too -> Request 3 fails over to proxy 2 direct -> proxy 2 tunnel!
    let (p1_tun_dead, _) = fail_socks(0x83);
    r.routing.set_managed_ready_entrance(1, mk(p1_local, Some(p1_tun_dead)));
    round_trip(&mut r.open("c.hop.example", 443), "");
    assert_eq!(p2_tunnel.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "c.hop.example:443");
    assert!(p2_hits.load(Ordering::SeqCst) >= 1, "proxy 2 direct tried before proxy 2 tunnel");
    wait_using_tunnel(&r.routing, 2, "proxy 2 should report using_tunnel");
}

#[test]
fn non_retryable_auth_error_skips_own_tunnel_and_advances_to_next_proxy() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let site = origin();
    let p0_tunnel = socks_proxy(site.address, Behaviour::default());
    let p1_local = socks_proxy(site.address, Behaviour::default());

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let p0_auth_err = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut s = stream;
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 256];
            if s.read(&mut buf).unwrap_or(0) < 2 { continue; }
            let _ = s.write_all(&[5, 0]);
            if s.read(&mut buf).unwrap_or(0) < 4 { continue; }
            // 0x82 auth error: MUST NOT retry p0_tunnel!
            let _ = s.write_all(&[5, 0x82, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    });

    let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let lines = list(&[
        &format!("proxy:0 vless 203.0.113.10 8443 uuid=11111111-2222-3333-4444-555555555555 sni=www.example.com pbk={pbk} fp=chrome cisco=1"),
        "via:0:domain:authfail.example",
        &format!("proxy:1 socks5 127.0.0.1 {}", p1_local.port),
        "via:1:domain:authfail.example",
    ]);
    let r = rig(&lines);
    super::super::managed::shared().clear_tunnel_preference(0);
    r.routing.set_managed_ready_entrance(0, super::super::managed::NodeEntrance {
        local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_auth_err, auth: None, via_cisco: false, bind_interface: None },
        tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_tunnel.port, auth: None, via_cisco: false, bind_interface: None }),
        server_ip: Ipv4Addr::new(203, 0, 113, 10),
        ports: "8443".into(),
        lease: super::super::managed::process::GenerationLease::dummy_for_test(),
    });

    round_trip(&mut r.open("a.authfail.example", 443), "");
    assert_eq!(p1_local.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "a.authfail.example:443");
    assert!(p0_tunnel.asked.recv_timeout(Duration::from_millis(120)).is_err(), "0x82 auth error MUST NOT touch proxy 0 tunnel");
    assert!(hits.load(Ordering::SeqCst) >= 1);
}

#[test]
fn native_socks5_and_http_parse_optional_cisco_flag() {
    let s1 = Server::parse("socks5 203.0.113.10 1080 cisco=1").expect("socks5 cisco=1");
    assert!(s1.via_cisco);
    assert_eq!(s1.auth, None);
    let s2 = Server::parse("http 203.0.113.10 8080 alice secret cisco=1").expect("http auth cisco=1");
    assert!(s2.via_cisco);
    assert_eq!(s2.auth, Some(("alice".into(), "secret".into())));
    let s3 = Server::parse("socks5 203.0.113.10 1080").expect("plain socks5");
    assert!(!s3.via_cisco);
}

#[test]
fn doh_two_consecutive_timeouts_demote_direct_and_fail_over_to_tunnel() {
    // 2 consecutive DoH timeouts on (proxy 0, Direct) demote Direct so subsequent
    // requests prefer (proxy 0, Tunnel), without affecting unrelated proxies.
    let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let lines = list(&[
        &format!("proxy:0 vless 203.0.113.10 8443 uuid=11111111-2222-3333-4444-555555555555 sni=www.example.com pbk={pbk} fp=chrome cisco=1"),
        "via:0:domain:doh.example",
    ]);
    let r = rig(&lines);
    let site = origin();
    let p0_tunnel = socks_proxy(site.address, Behaviour::default());
    let dead_port = closed_port();
    r.routing.set_managed_ready_entrance(0, super::super::managed::NodeEntrance {
        local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: dead_port, auth: None, via_cisco: false, bind_interface: None },
        tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_tunnel.port, auth: None, via_cisco: false, bind_interface: None }),
        server_ip: Ipv4Addr::new(203, 0, 113, 10),
        ports: "8443".into(),
        lease: super::super::managed::process::GenerationLease::dummy_for_test(),
    });

    assert!(!r.routing.should_prefer_tunnel(0), "initially prefers direct");
    // 1st DoH timeout does not demote yet.
    assert!(!r.routing.failover.lock().unwrap().note_doh_outcome(0, super::super::failover::Road::Direct, true, Instant::now()));
    assert!(!r.routing.should_prefer_tunnel(0), "one timeout should not demote");
    // 2nd consecutive DoH timeout demotes Direct -> prefers Tunnel immediately.
    assert!(r.routing.failover.lock().unwrap().note_doh_outcome(0, super::super::failover::Road::Direct, true, Instant::now()));
    assert!(r.routing.should_prefer_tunnel(0), "two consecutive timeouts must demote direct");

    round_trip(&mut r.open("a.doh.example", 443), "");
    assert_eq!(p0_tunnel.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "a.doh.example:443");
    wait_using_tunnel(&r.routing, 0, "proxy 0 should report using_tunnel after DoH demotion");
}

#[test]
fn zero_rtt_direct_eof_replays_tls_client_hello_via_tunnel() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // DESIGN §131: simulates a 0-RTT proxy (e.g. SS2022) whose direct path
    // completes TCP + SOCKS5 0x00 and immediately drops after receiving the
    // client's TLS ClientHello, while the Cisco tunnel entrance delivers the
    // TLS ServerHello cleanly.
    let tls_origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tls_addr = tls_origin.local_addr().unwrap();
    let tls_reply = b"\x16\x03\x03\x00\x05hello";
    let reply_bytes = tls_reply.to_vec();
    thread::spawn(move || {
        for mut s in tls_origin.incoming().flatten() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            if n >= 6 && buf[0] == 0x16 && buf[5] == 0x01 {
                let _ = s.write_all(&reply_bytes);
            }
        }
    });

    // Local entrance: succeeds SOCKS5 CONNECT (0x00), reads ClientHello, closes with 0 bytes.
    let drop_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let drop_port = drop_listener.local_addr().unwrap().port();
    let local_hits = Arc::new(AtomicUsize::new(0));
    let local_hits_bg = local_hits.clone();
    thread::spawn(move || {
        for mut s in drop_listener.incoming().flatten() {
            local_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            if s.read(&mut buf).unwrap_or(0) < 2 { continue; }
            let _ = s.write_all(&[5, 0]);
            if s.read(&mut buf).unwrap_or(0) < 4 { continue; }
            let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            // Read the forwarded TLS ClientHello then immediately close (EOF, 0 reply bytes).
            let _ = s.read(&mut buf);
        }
    });

    let p0_tunnel = socks_proxy(tls_addr, Behaviour::default());
    let lines = list(&[
        "proxy:0 ss2022 203.0.113.10 8388 method=2022-blake3-aes-128-gcm auth=AAAAAAAAAAAAAAAAAAAAAA%3D%3D cisco=1",
        "via:0:domain:ssdrop.example",
    ]);
    let r = rig(&lines);
    super::super::managed::shared().clear_tunnel_preference(0);
    r.routing.set_managed_ready_entrance(0, super::super::managed::NodeEntrance {
        local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: drop_port, auth: None, via_cisco: false, bind_interface: None },
        tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_tunnel.port, auth: None, via_cisco: false, bind_interface: None }),
        server_ip: Ipv4Addr::new(203, 0, 113, 10),
        ports: "8388".into(),
        lease: super::super::managed::process::GenerationLease::dummy_for_test(),
    });

    // Connection 1: sends TLS ClientHello; direct drops after 0x00 -> replayed transparently via tunnel!
    let hello = super::super::probe::client_hello("a.ssdrop.example");
    let mut c1 = r.open("a.ssdrop.example", 443);
    c1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c1.write_all(&hello).unwrap();
    let mut got = vec![0u8; tls_reply.len()];
    c1.read_exact(&mut got).unwrap();
    assert_eq!(got, tls_reply);
    assert_eq!(p0_tunnel.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "a.ssdrop.example:443");
    assert_eq!(local_hits.load(Ordering::SeqCst), 1, "direct tried once then demoted");
    wait_using_tunnel(&r.routing, 0, "proxy 0 must switch to using_tunnel immediately");

    // Connection 2 within cooldown: goes straight to tunnel without hitting broken direct again.
    let mut c2 = r.open("b.ssdrop.example", 443);
    c2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c2.write_all(&hello).unwrap();
    let mut got2 = vec![0u8; tls_reply.len()];
    c2.read_exact(&mut got2).unwrap();
    assert_eq!(got2, tls_reply);
    assert_eq!(p0_tunnel.asked.recv_timeout(Duration::from_secs(3)).unwrap(), "b.ssdrop.example:443");
    assert_eq!(local_hits.load(Ordering::SeqCst), 1, "broken direct must stay skipped during cooldown");
}

#[test]
fn zero_rtt_dead_site_on_all_hops_requires_two_streaks_before_demotion() {
    // When both Direct and Tunnel close after TLS ClientHello (e.g. target website is dead),
    // a single failure must not demote the proxy; two consecutive streaks demote it.
    let drop_socks = || -> u16 {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                if s.read(&mut buf).unwrap_or(0) < 2 { continue; }
                let _ = s.write_all(&[5, 0]);
                if s.read(&mut buf).unwrap_or(0) < 4 { continue; }
                let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let _ = s.read(&mut buf);
            }
        });
        port
    };
    let p0_local = drop_socks();
    let p0_tunnel = drop_socks();
    let lines = list(&[
        "proxy:0 ss2022 203.0.113.10 8388 method=2022-blake3-aes-128-gcm auth=AAAAAAAAAAAAAAAAAAAAAA%3D%3D cisco=1",
        "via:0:domain:deadsite.example",
    ]);
    let r = rig(&lines);
    super::super::managed::shared().clear_tunnel_preference(0);
    r.routing.set_managed_ready_entrance(0, super::super::managed::NodeEntrance {
        local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_local, auth: None, via_cisco: false, bind_interface: None },
        tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_tunnel, auth: None, via_cisco: false, bind_interface: None }),
        server_ip: Ipv4Addr::new(203, 0, 113, 10),
        ports: "8388".into(),
        lease: super::super::managed::process::GenerationLease::dummy_for_test(),
    });
    let hello = super::super::probe::client_hello("a.deadsite.example");
    // 1st failure: client gets reset/EOF, but proxy hops are NOT yet demoted.
    let mut c1 = r.open("a.deadsite.example", 443);
    c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = c1.write_all(&hello);
    let mut b = [0u8; 8];
    assert!(matches!(c1.read(&mut b), Ok(0) | Err(_)));
    thread::sleep(Duration::from_millis(80));
    assert!(!r.routing.skipped(0), "single dead-site failure must not demote proxy");

    // 2nd consecutive zero-reply failure reaches ZERO_REPLY_THRESHOLD -> demoted.
    let mut c2 = r.open("b.deadsite.example", 443);
    c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = c2.write_all(&hello);
    assert!(matches!(c2.read(&mut b), Ok(0) | Err(_)));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !r.routing.skipped(0) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(r.routing.skipped(0), "two consecutive zero-reply failures should demote");
}

#[test]
fn zero_rtt_reprobe_on_443_does_not_falsely_recover_post_connect_drop() {
    use super::super::failover::Road;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Direct entrance accepts SOCKS5 0x00 and drops after ClientHello; background
    // reprobe on port 443 must verify TLS answer and keep Direct demoted!
    let drop_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let drop_port = drop_listener.local_addr().unwrap().port();
    let reprobe_hits = Arc::new(AtomicUsize::new(0));
    let reprobe_hits_bg = reprobe_hits.clone();
    thread::spawn(move || {
        for mut s in drop_listener.incoming().flatten() {
            reprobe_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            if s.read(&mut buf).unwrap_or(0) < 2 { continue; }
            let _ = s.write_all(&[5, 0]);
            if s.read(&mut buf).unwrap_or(0) < 4 { continue; }
            let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            let _ = s.read(&mut buf);
        }
    });

    let tls_origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tls_addr = tls_origin.local_addr().unwrap();
    thread::spawn(move || {
        for mut s in tls_origin.incoming().flatten() {
            let mut buf = [0u8; 2048];
            if s.read(&mut buf).unwrap_or(0) > 0 {
                let _ = s.write_all(b"\x16\x03\x03\x00\x02ok");
            }
        }
    });
    let p0_tunnel = socks_proxy(tls_addr, Behaviour::default());

    let lines = list(&[
        "proxy:0 ss2022 203.0.113.10 8388 method=2022-blake3-aes-128-gcm auth=AAAAAAAAAAAAAAAAAAAAAA%3D%3D cisco=1",
        "via:0:domain:reprobe443.example",
    ]);
    let r = rig(&lines);
    super::super::managed::shared().clear_tunnel_preference(0);
    r.routing.set_managed_ready_entrance(0, super::super::managed::NodeEntrance {
        local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: drop_port, auth: None, via_cisco: false, bind_interface: None },
        tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: p0_tunnel.port, auth: None, via_cisco: false, bind_interface: None }),
        server_ip: Ipv4Addr::new(203, 0, 113, 10),
        ports: "8388".into(),
        lease: super::super::managed::process::GenerationLease::dummy_for_test(),
    });
    // Simulate Direct already expired (failed 61s ago) while Tunnel is healthy.
    let past = Instant::now() - Duration::from_secs(61);
    {
        let mut fo = r.routing.failover.lock().unwrap();
        fo.mark_failed(0, Road::Direct, past);
        fo.mark_succeeded(0, Road::Tunnel, past);
    }
    assert!(r.routing.should_prefer_tunnel(0));

    // Traffic goes through Tunnel and spawns async reprobe on Direct (port 443).
    let hello = super::super::probe::client_hello("a.reprobe443.example");
    let mut c = r.open("a.reprobe443.example", 443);
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(&hello).unwrap();
    let mut got = [0u8; 7];
    c.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"\x16\x03\x03\x00\x02ok");

    // Wait for async reprobe to hit drop_port and finish: Direct must stay demoted!
    let deadline = Instant::now() + Duration::from_secs(3);
    while reprobe_hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(reprobe_hits.load(Ordering::SeqCst) >= 1, "expired direct hop must be reprobed");
    thread::sleep(Duration::from_millis(120));
    assert!(r.routing.should_prefer_tunnel(0), "0-RTT direct that drops after ClientHello must stay demoted");
    let next_cooldown = r.routing.failover.lock().unwrap().cooldown_until(0, Road::Direct).unwrap();
    assert!(next_cooldown > Instant::now() + Duration::from_secs(100), "failed reprobe should escalate to 120s backoff");
}

#[test]
fn managed_probe_alternate_road_classification_covers_0rtt_post_connect_errors() {
    use super::super::managed::probe::should_try_alternate_road;
    // Post-connect 0-RTT failures MUST try alternate Cisco tunnel road.
    assert!(should_try_alternate_road("连不上服务器（超时）"));
    assert!(should_try_alternate_road("TLS 握手中断（服务器关闭或重置连接）"));
    assert!(should_try_alternate_road("代理可用，但经它的自定义 DNS 查不到 site.example：DNS 没有回应"));
    assert!(should_try_alternate_road("代理可用，但它打不开 site.example：网站没有回应（连接被关闭）"));
    assert!(should_try_alternate_road("服务器没认这个密码或凭据（返回了非预期回应）"));
    // Definite cert, auth, policy, and NXDOMAIN failures MUST NOT retry tunnel.
    assert!(!should_try_alternate_road("证书对不上"));
    assert!(!should_try_alternate_road("认证失败"));
    assert!(!should_try_alternate_road("代理可用，但经它的自定义 DNS 查不到 site.example：域名不存在"));
    assert!(!should_try_alternate_road("代理拒绝了这个目标"));
    assert!(!should_try_alternate_road("自定义 DNS 设置无效"));
}
