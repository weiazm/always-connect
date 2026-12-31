use super::packet::{read_labels, strict_answer_addresses, TYPE_CNAME, TYPE_MX, TYPE_SOA};
use super::upstream::{udp_exchange, MAX_GATEWAY_INFLIGHT};
use std::io::{Read, Write};
use std::net::TcpStream;

#[test]
fn remembered_names_keep_proxy_intent_for_a_shared_real_address() {
    let ip = Ipv4Addr::new(192, 0, 2, 7);
    let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
        Duration::from_millis(10), Vec::new(),
        Upstreams { tunnel: Vec::new(), local: Vec::new(), physical_if: None, tunnel_if: None }, None);
    forwarder.inner().remember(&[ip], "proxied.example");
    forwarder.inner().remember(&[ip], "other.example");
    assert_eq!(forwarder.name_for(ip).as_deref(), Some("other.example"));
    assert!(!forwarder.inner().reroute_intent(ip).relay);

    let table = crate::split_proxy::Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "via:0:full:proxied.example",
    ]);
    forwarder.set_proxy(Some(crate::split_proxy::Routing::new(table)));
    assert!(forwarder.inner().reroute_intent(ip).relay);

    forwarder.inner().remember(&[ip], "proxied.example");
    assert_eq!(forwarder.name_for(ip).as_deref(), Some("proxied.example"));
    for name in ["one.example", "two.example", "three.example", "four.example"] {
        forwarder.inner().remember(&[ip], name);
    }
    assert!(!forwarder.inner().reroute_intent(ip).relay, "four recent names per address");
}
use super::*;
use std::sync::mpsc;
static GATEWAY_TEST_LOCK: Mutex<()> = Mutex::new(());

fn loopback_interface() -> &'static str {
    if cfg!(target_os = "macos") { "lo0" } else { "lo" }
}

#[test]
fn the_first_answer_after_a_failure_refreshes_the_system_cache_once() {
    let start = Instant::now();
    let mut flush = RecoveryFlush::default();
    assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start), "no failure, nothing to refresh");
    assert!(!flush.on_outcome(RecoveryPath::Tunnel, false, start));
    assert!(!flush.on_outcome(RecoveryPath::Local, true, start), "another path succeeding must not clear tunnel failure");
    assert!(flush.on_outcome(RecoveryPath::Tunnel, true, start), "first answer after a failure");
    assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start), "only once");
    assert!(!flush.on_outcome(RecoveryPath::Tunnel, false, start + Duration::from_secs(5)));
    assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start + Duration::from_secs(10)), "spaced by 30 seconds");
    assert!(flush.on_outcome(RecoveryPath::Tunnel, true, start + Duration::from_secs(31)), "the earlier failure still counts");
    assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start + Duration::from_secs(70)));
}

#[test]
fn custom_dns_failure_and_epoch_change_return_no_answer_instead_of_servfail() {
    // 1. Tunnel custom DoH failing in the current epoch returns None (never
    //    a synthesized SERVFAIL that mDNSResponder negatively caches),
    //    records the failure notice, and marks RecoveryPath::Tunnel failed.
    let bootstrap = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bootstrap_port = bootstrap.local_addr().unwrap().port();
    let bootstrap_worker = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = bootstrap.recv_from(&mut buf) {
            let mut nx = empty_answer(&buf[..n]).unwrap();
            nx[3] |= 3; // NXDOMAIN on DoH host bootstrap -> fast custom DNS failure
            let _ = bootstrap.send_to(&nx, peer);
        }
    });
    let fwd = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        bootstrap_port,
        Duration::from_millis(200),
        vec![r#"tunneldns:{"dns":{"primary":"https://doh.example/dns-query","doh":true}}"#.into()],
        Upstreams {
            tunnel: vec!["127.0.0.1".into()],
            local: vec![],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        None,
    );
    assert!(fwd.inner().resolve(&query("api.example", TYPE_A, 10)).is_none(),
        "custom DNS failure must not synthesize SERVFAIL");
    bootstrap_worker.join().unwrap();
    assert!(fwd.inner().recent_dns_notice().unwrap().contains("自定义 DNS 未返回有效应答"));
    assert_ne!(fwd.inner().recovery.lock().unwrap().failed & (RecoveryPath::Tunnel as u8), 0);

    // 2. An in-flight custom DNS query crossing an epoch change returns None
    //    and does not record a failure or touch RecoveryFlush.
    let hold = UdpSocket::bind("127.0.0.1:0").unwrap();
    let hold_port = hold.local_addr().unwrap().port();
    let (seen_tx, seen_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let hold_worker = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, peer) = hold.recv_from(&mut buf).unwrap();
        seen_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        let mut nx = empty_answer(&buf[..n]).unwrap();
        nx[3] |= 3;
        let _ = hold.send_to(&nx, peer);
    });
    let stale_fwd = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        hold_port,
        Duration::from_millis(500),
        vec![r#"tunneldns:{"dns":{"primary":"https://doh.example/dns-query","doh":true}}"#.into()],
        Upstreams {
            tunnel: vec!["127.0.0.1".into()],
            local: vec![],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        None,
    );
    let inner = stale_fwd.inner().clone();
    let pending = std::thread::spawn(move || inner.resolve(&query("api.example", TYPE_A, 11)));
    seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    stale_fwd.set_upstreams(Upstreams {
        tunnel: vec!["127.0.0.1".into()],
        local: vec![],
        physical_if: None,
        tunnel_if: Some(loopback_interface().into()),
    });
    release_tx.send(()).unwrap();
    assert!(pending.join().unwrap().is_none(), "stale custom DNS query must return None");
    hold_worker.join().unwrap();
    assert!(stale_fwd.inner().recent_dns_notice().is_none(), "stale query must not record a notice");
    assert_eq!(stale_fwd.inner().recovery.lock().unwrap().failed, 0, "stale query must not arm recovery");

    // 3. Proxy custom DNS failure also returns None and marks RecoveryPath::Proxy.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_worker = std::thread::spawn(move || {
        let _ = proxy.accept(); // drop immediately -> fast connection failure
    });
    let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
        format!("proxy:0 socks5 127.0.0.1 {proxy_port}"),
        r#"proxydns:0 {"primary":"203.0.113.53"}"#.into(),
        "via:0:full:proxied.example".into(),
    ]));
    let proxy_fwd = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        53,
        Duration::from_millis(200),
        vec![],
        Upstreams {
            tunnel: vec![],
            local: vec![],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        None,
    );
    proxy_fwd.set_proxy(Some(routing));
    assert!(proxy_fwd.inner().resolve(&query("proxied.example", TYPE_A, 12)).is_none(),
        "proxy custom DNS failure must not synthesize SERVFAIL");
    proxy_worker.join().unwrap();
    assert!(proxy_fwd.inner().recent_dns_notice().unwrap().contains("代理 DNS 未返回有效应答"));
    assert_ne!(proxy_fwd.inner().recovery.lock().unwrap().failed & (RecoveryPath::Proxy as u8), 0);
}

#[test]
fn recovery_flush_ignores_ptr_aaaa_and_counts_upstream_servfail_as_failure() {
    let (local_port, _) = fake_udp([192, 0, 2, 10], false);
    let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tunnel_port = tunnel.local_addr().unwrap().port();
    let tunnel_worker = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        // 1. PTR query: intentionally ignored (timeout -> unanswered)
        let _ = tunnel.recv_from(&mut buf);
        // 2. First A query: upstream returns SERVFAIL (rcode = 2)
        let (n, peer) = tunnel.recv_from(&mut buf).unwrap();
        let mut servfail = empty_answer(&buf[..n]).unwrap();
        servfail[3] |= 2;
        let _ = tunnel.send_to(&servfail, peer);
        // 3. Second A query: upstream recovers with NOERROR + A record
        let (n, peer) = tunnel.recv_from(&mut buf).unwrap();
        let _ = tunnel.send_to(&answer(&buf[..n], [198, 51, 100, 20], false), peer);
    });
    let fwd = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        53,
        Duration::from_millis(120),
        vec!["direct.example".into()],
        Upstreams {
            tunnel: vec![format!("127.0.0.1:{tunnel_port}")],
            local: vec![format!("127.0.0.1:{local_port}")],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        None,
    );
    // Unanswered PTR must not arm RecoveryFlush.
    const TYPE_PTR: u16 = 12;
    assert!(fwd.inner().resolve(&query("1.0.0.127.in-addr.arpa", TYPE_PTR, 20)).is_none());
    assert_eq!(fwd.inner().recovery.lock().unwrap().failed, 0, "PTR timeout must not arm recovery");

    // Upstream SERVFAIL on TYPE_A must arm RecoveryPath::Tunnel (not count as answered).
    let sf = fwd.inner().resolve(&query("vpn.example", TYPE_A, 21)).unwrap();
    assert_eq!(sf[3] & 0x0f, 2);
    assert_eq!(fwd.inner().recovery.lock().unwrap().failed, RecoveryPath::Tunnel as u8);
    assert!(fwd.inner().recovery.lock().unwrap().last.is_none());

    // Synthetic AAAA reply must not clear the tunnel failure or spend the cooldown.
    assert!(fwd.inner().resolve(&query("vpn.example", TYPE_AAAA, 22)).is_some());
    assert_eq!(fwd.inner().recovery.lock().unwrap().failed, RecoveryPath::Tunnel as u8);
    assert!(fwd.inner().recovery.lock().unwrap().last.is_none());

    // A healthy direct lookup on the local path must not clear the tunnel failure.
    assert!(fwd.inner().resolve(&query("direct.example", TYPE_A, 23)).is_some());
    assert_eq!(fwd.inner().recovery.lock().unwrap().failed, RecoveryPath::Tunnel as u8);
    assert!(fwd.inner().recovery.lock().unwrap().last.is_none());

    // The first valid tunnel A reply clears the failure and triggers the recovery flush.
    let ok = fwd.inner().resolve(&query("vpn.example", TYPE_A, 24)).unwrap();
    assert_eq!(ipv4_answers(&ok), vec![Ipv4Addr::new(198, 51, 100, 20)]);
    assert_eq!(fwd.inner().recovery.lock().unwrap().failed, 0);
    assert!(fwd.inner().recovery.lock().unwrap().last.is_some());
    tunnel_worker.join().unwrap();
}

#[test]
fn every_settings_change_keeps_the_doh_pool_on_the_current_epoch() {
    // 2026-12-04: set_proxy moved the epoch without the pool, so every
    // custom DNS (DoH) query failed before connecting and protected
    // names stayed unresolvable after exit protection was turned on.
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), vec![],
        Upstreams { tunnel: vec!["127.0.0.1:53".into()], local: vec![], physical_if: None, tunnel_if: None }, None);
    let aligned = |forwarder: &Forwarder| {
        let inner = forwarder.inner();
        assert_eq!(inner.tunnel_https.epoch(), inner.settings.read().unwrap().epoch);
    };
    aligned(&forwarder);
    forwarder.set_rules(&["direct.example".into()]);
    aligned(&forwarder);
    let table = crate::split_proxy::Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "via:0:full:proxied.example",
    ]);
    forwarder.set_proxy(Some(crate::split_proxy::Routing::new(table)));
    aligned(&forwarder);
    forwarder.set_proxy(None);
    aligned(&forwarder);
    forwarder.set_upstreams(Upstreams { tunnel: vec!["127.0.0.1:53".into()], local: vec![], physical_if: None, tunnel_if: None });
    aligned(&forwarder);
}

#[test]
fn checkup_queries_the_configured_proxy_without_allocating_a_site_address() {
    // Both the configured health check and an unsaved candidate must pass
    // their query through this proxy. No application address is allocated.
    fn serve(expected_tail: u8) -> (u16, std::thread::JoinHandle<()>) {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        proxy.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let limit = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match proxy.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < limit =>
                        std::thread::sleep(Duration::from_millis(1)),
                    Err(error) => panic!("missing proxy handshake: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, expected_tail, 0, 53]);
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let query = read_framed(&mut stream).unwrap();
            assert_eq!(question(&query).unwrap().name, "example.com");
            write_framed(&mut stream, &answer(&query, [192, 0, 2, 62], false)).unwrap();
        });
        (port, worker)
    }
    let (port, worker) = serve(53);
    let rules = [
        format!("proxy:0 socks5 127.0.0.1 {port}"),
        r#"proxydns:0 {"primary":"203.0.113.53"}"#.into(),
        "via:0:full:site.example".into(),
    ];
    let proxy = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&rules));
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700),
                                  vec![], Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None);
    forwarder.set_proxy(Some(proxy.clone()));
    let rows = crate::network_check::run_dns(forwarder.dns_check_jobs(false));
    worker.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "dns.custom");
    assert!(rows[0].passed);
    assert!(!proxy.knows("example.com"));
    let key = "12345678-1234-4234-8234-123456789abc";
    let (port, worker) = serve(54);
    // No DNS policy has been saved for this proxy yet.
    proxy.set_table(crate::split_proxy::Table::parse(&[
        format!("proxy:0 socks5 127.0.0.1 {port}"),
        format!("proxyhealth:0 {key}"), "via:0:full:site.example".into()
    ]));
    let prepare = |identity: &str| {
        let request = serde_json::from_value(serde_json::json!({
            "address":"203.0.113.54", "doh":false, "proxy":identity
        })).unwrap();
        candidate::CandidateJob::prepare(forwarder.inner().clone(), false, request)
    };
    assert!(prepare("00000000-0000-4000-8000-000000000000").is_none());
    let stale = prepare(key).unwrap();
    forwarder.set_rules(&[]);
    let stale: serde_json::Value = serde_json::from_str(&stale.run()).unwrap();
    assert_eq!(stale["status"], "waiting");
    let measured: serde_json::Value = serde_json::from_str(&prepare(key).unwrap().run()).unwrap();
    worker.join().unwrap();
    assert_eq!(measured["status"], "ok");
    assert_eq!(measured["epoch"], forwarder.epoch());
    assert!(measured["millis"].is_u64());
    assert!(!proxy.knows("example.com"));
}

#[test]
fn a_proxy_dns_negative_reply_falls_back_only_to_the_selected_target() {
    use crate::split_proxy::{Routing, Table, Target};
    #[derive(Clone, Copy, PartialEq)]
    enum Expected { Negative, Tunnel, Proxy, Custom }
    for (config, company, expected) in [
        ("", true, Expected::Negative),
        (r#","companyFallback":true"#, true, Expected::Tunnel),
        (r#","fallback":{"target":"tunnel"}"#, false, Expected::Negative),
        (r#","fallback":{"target":"routeDefault"}"#, true, Expected::Proxy),
        (r#","fallback":{"target":"custom","server":"203.0.113.54"}"#, true, Expected::Custom),
    ] {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        proxy.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let serve = |server_suffix, custom| {
                let start = Instant::now();
                let mut stream = loop {
                    match proxy.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < Duration::from_secs(3) =>
                            std::thread::sleep(Duration::from_millis(1)),
                        Err(e) => panic!("missing DNS query: {e}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut hello = [0; 3];
                stream.read_exact(&mut hello).unwrap();
                assert_eq!(hello, [5, 1, 0]);
                stream.write_all(&[5, 0]).unwrap();
                let mut connect = [0; 10];
                stream.read_exact(&mut connect).unwrap();
                assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, server_suffix, 0, 53]);
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let query = read_framed(&mut stream).unwrap();
                assert_eq!(question(&query).unwrap().name, "site.example");
                let reply = if custom {
                    answer(&query, [192, 0, 2, 62], false)
                } else {
                    let mut negative = empty_answer(&query).unwrap();
                    negative[3] |= 3;
                    negative
                };
                write_framed(&mut stream, &reply).unwrap();
            };
            serve(53, false);
            if expected == Expected::Custom { serve(54, true); }
        });
        let (port, seen) = fake_udp([192, 0, 2, 31], false);
        let rules = [
            format!("proxy:0 socks5 127.0.0.1 {proxy_port}"),
            format!("proxydns:0 {{\"primary\":\"203.0.113.53\"{config}}}"),
            "via:0:full:site.example".to_owned(),
        ];
        let routing = Routing::new(Table::parse(&rules));
        let fwd = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), vec![],
            Upstreams { tunnel: vec![format!("127.0.0.1:{port}")], local: vec![],
                physical_if: (!company).then(|| loopback_interface().into()), tunnel_if: Some(loopback_interface().into()) }, None);
        fwd.set_proxy(Some(routing.clone()));
        let reply = fwd.inner().resolve(&query("site.example", TYPE_A, 3)).unwrap();
        worker.join().unwrap();
        let health = serde_json::to_value(fwd.inner().dns_health(Some(&routing), company)).unwrap();
        assert_eq!(health[0]["route"], "proxy:0");
        assert_eq!(health[0]["protocol"], "plain");
        assert_eq!(health[0]["primaryOk"], 1, "NXDOMAIN is a valid DNS reply");
        assert_eq!(health[0]["fallbackUsed"], usize::from(!config.is_empty()));
        assert_eq!(health[0]["allFailing"], false);
        let wire = health.to_string();
        for private in ["site.example", "203.0.113.53", "203.0.113.54"] {
            assert!(!wire.contains(private));
        }
        if expected != Expected::Negative {
            let fake = ipv4_answers(&reply)[0];
            let target = routing.target(fake).unwrap();
            let dial = match expected {
                Expected::Tunnel => Target::Ip(Ipv4Addr::new(192, 0, 2, 31)),
                Expected::Custom => Target::Ip(Ipv4Addr::new(192, 0, 2, 62)),
                Expected::Proxy => Target::Name("site.example".into()),
                Expected::Negative => unreachable!(),
            };
            assert_eq!(*target.dial_target(), dial);
            assert_eq!(target.target, Target::Name("site.example".into()));
            routing.set_table(Table::parse(&rules[..1]));
            assert!(routing.target(fake).is_err());
        } else {
            assert_eq!(reply[3] & 15, 3);
        }
        assert_eq!(seen.load(Ordering::Acquire), usize::from(expected == Expected::Tunnel));
    }
}

#[test]
fn gateway_and_manual_private_suffixes_keep_the_company_dns() {
    let (port, seen) = fake_udp([192, 0, 2, 31], false);
    let lines = vec![r#"tunneldns:{"dns":{"primary":"203.0.113.53"},"companyDomains":["manual.example"]}"#.into()];
    let upstreams = Upstreams { tunnel: vec![format!("127.0.0.1:{port}")], local: vec![],
        physical_if: None, tunnel_if: Some(loopback_interface().into()) };
    let fwd = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), lines, upstreams.clone(), None);
    fwd.update_upstreams(upstreams, None, false, &["gateway.example".into()]);
    for name in ["host.gateway.example", "host.manual.example", "single"] {
        let answer = fwd.inner().resolve(&query(name, TYPE_A, 7)).unwrap();
        assert_eq!(ipv4_answers(&answer), [Ipv4Addr::new(192, 0, 2, 31)]);
    }
    assert_eq!(seen.load(Ordering::Acquire), 3);
}

#[test]
fn company_dns_rules_reach_the_bound_tunnel_resolver() {
    let (port, seen) = fake_udp([192, 0, 2, 31], false);
    let lines = vec![r#"tunneldns:{"dns":{"primary":"203.0.113.53"},
        "rules":["full:host.example","domain:intranet","s0.example","geosite:sample"],
        "expandedSites":"keyword:private"}"#.into()];
    let upstreams = Upstreams { tunnel: vec![format!("127.0.0.1:{port}")], local: vec![],
        physical_if: None, tunnel_if: Some(loopback_interface().into()) };
    let fwd = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), lines, upstreams, None);
    assert_eq!(fwd.company_dns_rules_status(), CompanyDnsRulesStatus { rule_count: 4, site_lists_pending: false });
    for name in ["host.example", "nested.intranet", "www.s0.example", "a.private.example"] {
        let reply = fwd.inner().resolve(&query(name, TYPE_A, 1)).unwrap();
        assert_eq!(ipv4_answers(&reply), [Ipv4Addr::new(192, 0, 2, 31)], "{name}");
    }
    assert_eq!(seen.load(Ordering::Acquire), 4);
    fwd.set_rules(&[r#"tunneldns:{"dns":{"primary":"203.0.113.53"},"rules":["geosite:sample"]}"#.into()]);
    assert_eq!(fwd.company_dns_rules_status(), CompanyDnsRulesStatus { rule_count: 1, site_lists_pending: true });
}

#[test]
fn company_dns_rules_match_names_and_keep_gateway_suffixes() {
    let rules = SplitRules::new(&[r#"tunneldns:{"dns":{"primary":"203.0.113.53"},
        "rules":["team.example","full:one.example","keyword:private","regexp:^svc[0-9]{2}\\.example$","geosite:sample"],
        "expandedSites":"full:from-list.example\nipcidr:192.0.2.0/24"}"#]);
    let gateway = ["gateway.example".into()];
    for query in ["host.gateway.example", "single", "host.team.example", "one.example", "a.private.test",
                  "svc23.example", "from-list.example"] {
        assert!(rules.uses_company_dns(query, &gateway), "{query}");
    }
    for query in ["notteam.example", "sub.one.example", "svc2.example", "public.example", "192.0.2.4"] {
        assert!(!rules.uses_company_dns(query, &gateway), "{query}");
    }
    let pending = SplitRules::new(&[r#"tunneldns:{"dns":{"primary":"203.0.113.53"},"rules":["geosite:sample"]}"#]);
    assert!(pending.uses_company_dns("potentially-private.example", &[]));
    assert!(pending.tunnel_policy.is_some(), "the DNS policy is retained for when the list arrives");
}

#[test]
fn silent_primary_does_not_consume_the_clients_deadline() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary = silent.local_addr().unwrap();
    let _silent_tcp = TcpListener::bind(primary).unwrap();
    let (port, _) = fake_udp([192, 0, 2, 5], false);
    let servers = vec![primary.to_string(), format!("127.0.0.1:{port}")];
    let q = query("intranet.example", TYPE_A, 13);
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
        vec![], Upstreams { tunnel: servers, local: vec![], physical_if: None,
            tunnel_if: Some(loopback_interface().into()) }, None);
    let start = Instant::now();
    let result = forwarder.inner().resolve(&q).unwrap();
    assert_eq!(ipv4_answers(&result), vec![Ipv4Addr::new(192, 0, 2, 5)]);
    assert!(start.elapsed() < Duration::from_millis(1500), "backup answered too late");
    let mut buf = [0; 512];
    silent.set_nonblocking(true).unwrap();
    assert!(silent.recv(&mut buf).is_ok());
    assert!(forwarder.inner().resolve(&q).is_some());
    assert_eq!(silent.recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn complete_negative_answer_does_not_switch_dns_views_or_servers() {
    let primary = UdpSocket::bind("127.0.0.1:0").unwrap();
    primary.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let addr = primary.local_addr().unwrap().to_string();
    let (backup, seen) = fake_udp([192, 0, 2, 8], false);
    let worker = std::thread::spawn(move || {
        let mut buf = [0; 512];
        let (len, peer) = primary.recv_from(&mut buf).unwrap();
        let mut negative = empty_answer(&buf[..len]).unwrap();
        negative[3] |= 3;
        primary.send_to(&negative, peer).unwrap();
    });
    let servers = vec![addr, format!("127.0.0.1:{backup}")];
    let reply = exchange(&query("missing.example", TYPE_A, 14), &servers, 53,
        Some(loopback_interface()), Duration::from_secs(1)).unwrap();
    assert_eq!(reply[3] & 15, 3);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    worker.join().unwrap();
}

#[test]
fn servfail_or_refused_primary_falls_through_and_keeps_first_error_when_all_fail() {
    fn error_udp(rcode: u8) -> (String, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let mut buf = [0; 512];
            if let Ok((len, peer)) = socket.recv_from(&mut buf) {
                if let Some(mut reply) = empty_answer(&buf[..len]) {
                    reply[3] = (reply[3] & 0xf0) | (rcode & 0x0f);
                    let _ = socket.send_to(&reply, peer);
                }
            }
        });
        (addr, handle)
    }

    // Primary returns SERVFAIL (2), backup returns a real answer.
    let (primary, h1) = error_udp(2);
    let (backup, seen) = fake_udp([192, 0, 2, 11], false);
    let servers = vec![primary, format!("127.0.0.1:{backup}")];
    let reply = exchange(&query("servfail.example", TYPE_A, 15), &servers, 53,
        Some(loopback_interface()), Duration::from_secs(1)).unwrap();
    assert_eq!(reply[3] & 15, 0);
    assert_eq!(ipv4_answers(&reply), vec![Ipv4Addr::new(192, 0, 2, 11)]);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    h1.join().unwrap();

    // Primary returns REFUSED (5), backup returns NXDOMAIN (3) which is final.
    let (primary, h2) = error_udp(5);
    let (backup, h3) = error_udp(3);
    let reply = exchange(&query("refused.example", TYPE_A, 16), &[primary, backup], 53,
        Some(loopback_interface()), Duration::from_secs(1)).unwrap();
    assert_eq!(reply[3] & 15, 3);
    h2.join().unwrap();
    h3.join().unwrap();

    // Primary returns SERVFAIL (2), backup returns REFUSED (5): return the first error (SERVFAIL).
    let (primary, h4) = error_udp(2);
    let (backup, h5) = error_udp(5);
    let reply = exchange(&query("both-bad.example", TYPE_A, 17), &[primary, backup], 53,
        Some(loopback_interface()), Duration::from_secs(1)).unwrap();
    assert_eq!(reply[3] & 15, 2, "must return the initial error reply when all servers fail");
    h4.join().unwrap();
    h5.join().unwrap();
}

#[test]
fn vpn_dns_notice_distinguishes_missing_upstream_and_negative_answer() {
    let query = query("intranet.example", TYPE_A, 901);
    let up = Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None };
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53,
        Duration::from_millis(50), vec![], up.clone(), None);
    assert!(forwarder.inner().resolve(&query).is_none());
    assert!(forwarder.inner().recent_dns_notice().unwrap().contains("尚未就绪"));
    let previous = forwarder.epoch();
    forwarder.set_upstreams(up);
    forwarder.inner().record_dns_failure(previous, "old.example", "域名不存在");
    assert!(forwarder.inner().recent_dns_notice().is_none());

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let port = socket.local_addr().unwrap().port();
    let reply = std::thread::spawn(move || {
        let mut buf = [0; 512];
        let (len, peer) = socket.recv_from(&mut buf).unwrap();
        let mut response = empty_answer(&buf[..len]).unwrap();
        response[3] |= 3;
        socket.send_to(&response, peer).unwrap();
    });
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), port,
        Duration::from_millis(500), vec![], Upstreams { tunnel: vec!["127.0.0.1".into()],
            local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
    assert_eq!(forwarder.inner().resolve(&query).unwrap()[3] & 15, 3);
    reply.join().unwrap();
    let notice = forwarder.inner().recent_dns_notice().unwrap();
    assert!(notice.contains("intranet.example") && notice.contains("域名不存在"));
    forwarder.inner().recent_failure.lock().unwrap().as_mut().unwrap().observed -= Duration::from_secs(61);
    assert!(forwarder.inner().recent_dns_notice().is_none());
}

/// Proxies running by themselves (§167): their ordinary names go to the local
/// network's DNS, so the panel must not blame the VPN's, nor call a name that
/// does not exist a failure. The VPN's own answers read as before.
#[test]
fn proxy_only_dns_notice_names_the_local_dns_and_skips_missing_names() {
    fn notice(rcode: Option<u8>, vpn: bool) -> Option<String> {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
        let port = socket.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut buf = [0; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                let Some(rcode) = rcode else { continue };
                let mut response = empty_answer(&buf[..len]).unwrap();
                response[3] |= rcode;
                socket.send_to(&response, peer).unwrap();
            }
        });
        let mut up = crate::proxy_only::upstreams(Some(loopback_interface()), vec!["127.0.0.1".into()]);
        if vpn { up.physical_if = None; }
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), port, Duration::from_millis(100), vec![], up, None);
        let answer = forwarder.inner().resolve(&query("missing.example", TYPE_A, 902));
        assert_eq!(answer.map(|a| a[3] & 15), rcode, "the program gets the server's own answer");
        let notice = forwarder.inner().recent_dns_notice();
        server.join().unwrap();
        notice
    }
    let line = |reason: &str| Some(format!("最近一分钟，missing.example 查询失败：{reason}"));
    assert_eq!(notice(Some(3), false), None, "a name that does not exist is no failure");
    assert_eq!(notice(Some(2), false), line("本地 DNS 解析失败（SERVFAIL）"));
    assert_eq!(notice(Some(5), false), line("本地 DNS 拒绝查询（REFUSED）"));
    assert_eq!(notice(None, false), line("本地 DNS 未返回有效应答"));
    assert_eq!(notice(Some(3), true), line("VPN DNS 返回域名不存在（NXDOMAIN）"));
    assert_eq!(notice(Some(2), true), line("VPN DNS 解析失败（SERVFAIL）"));
    let offline = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(50), vec![],
        crate::proxy_only::upstreams(None, vec![]), None);
    assert!(offline.inner().resolve(&query("missing.example", TYPE_A, 903)).is_none());
    assert_eq!(offline.inner().recent_dns_notice(), line("DNS 尚未就绪"), "no network yet: whose DNS is not known");
}

#[test]
fn vpn_name_resolving_into_attached_lan_reports_overlap_notice_without_routing() {
    let (vpn_port, _) = fake_udp([10, 20, 30, 42], false);
    let (local_port, _) = fake_udp([10, 20, 30, 99], false);
    let direct_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let called = direct_calls.clone();
    let forwarder = Forwarder::new(
        "127.0.0.1:0".parse().unwrap(),
        53,
        Duration::from_secs(1),
        vec!["direct.example".into()],
        Upstreams {
            tunnel: vec![format!("127.0.0.1:{vpn_port}")],
            local: vec![format!("127.0.0.1:{local_port}")],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        Some(Box::new(move |_, _| { called.fetch_add(1, Ordering::SeqCst); })),
    );
    let lan = cidr_range("10.20.30.0/24").unwrap();
    forwarder.set_attached_lans(vec![lan]);

    // Direct name in the local LAN must not trigger the VPN overlap warning.
    assert!(forwarder.inner().resolve(&query("direct.example", TYPE_A, 31)).is_some());
    assert_eq!(forwarder.inner().lan_overlap_notice(), None);
    let before_direct = direct_calls.load(Ordering::SeqCst);

    // VPN name resolves into the Mac's own attached subnet: report overlap, do not alter routes.
    let reply = forwarder.inner().resolve(&query("intranet.example", TYPE_A, 32)).unwrap();
    assert_eq!(ipv4_answers(&reply), vec![Ipv4Addr::new(10, 20, 30, 42)]);
    assert_eq!(direct_calls.load(Ordering::SeqCst), before_direct, "must not add direct routes");
    let notice = forwarder.inner().lan_overlap_notice().expect("overlap notice expected");
    assert!(notice.contains("网段重合") && notice.contains("intranet.example"), "{notice}");

    // Network/epoch change clears the old overlap notice.
    forwarder.set_upstreams(Upstreams {
        tunnel: vec![format!("127.0.0.1:{vpn_port}")],
        local: vec![format!("127.0.0.1:{local_port}")],
        physical_if: None,
        tunnel_if: Some(loopback_interface().into()),
    });
    assert_eq!(forwarder.inner().lan_overlap_notice(), None);
}

fn query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut m = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
    m
}

fn wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn param(key: u16, value: &[u8]) -> Vec<u8> {
    let mut p = vec![(key >> 8) as u8, key as u8, (value.len() >> 8) as u8, value.len() as u8];
    p.extend_from_slice(value);
    p
}

/// alpn h3,h2 + ipv4hint (two) + ech + ipv6hint, the shape a CDN serves.
fn hinted_params() -> Vec<u8> {
    let mut v6 = vec![0x20, 0x01, 0x0d, 0xb8];
    v6.extend_from_slice(&[0; 11]);
    v6.push(1);
    [
        param(1, b"\x02h3\x02h2"),
        param(4, &[192, 0, 2, 1, 192, 0, 2, 2]),
        param(5, b"ech-config-bytes"),
        param(6, &v6),
    ]
    .concat()
}

/// One resource record: `owner` already in wire form (or a pointer).
fn rr(owner: &[u8], rtype: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut r = owner.to_vec();
    r.extend_from_slice(&[(rtype >> 8) as u8, rtype as u8, 0, 1]);
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&[(data.len() >> 8) as u8, data.len() as u8]);
    r.extend_from_slice(data);
    r
}

fn svcb_data(priority: u16, target: &str, params: &[u8]) -> Vec<u8> {
    [vec![(priority >> 8) as u8, priority as u8], wire(target), params.to_vec()].concat()
}

/// `q` answered with `records` in the three sections.
fn reply(q: &[u8], an: &[Vec<u8>], ns: &[Vec<u8>], ar: &[Vec<u8>]) -> Vec<u8> {
    let mut m = q.to_vec();
    m[2] = 0x81;
    m[3] = 0x80;
    for (i, n) in [an.len(), ns.len(), ar.len()].into_iter().enumerate() {
        m[6 + 2 * i] = 0;
        m[7 + 2 * i] = n as u8;
    }
    for r in an.iter().chain(ns).chain(ar) {
        m.extend_from_slice(r);
    }
    m
}

/// Every record as (owner, type, ttl, data with names expanded for
/// CNAME/SOA, SvcParamKeys for SVCB/HTTPS), section by section.
fn records(m: &[u8]) -> Vec<(String, u16, u32, String)> {
    let count = |i: usize| (m[i] as usize) << 8 | m[i + 1] as usize;
    let (_, mut at) = read_name(m, 12).unwrap();
    at += 4;
    let mut out = Vec::new();
    for _ in 0..count(6) + count(8) + count(10) {
        let (owner, end) = read_name(m, at).unwrap();
        let rtype = (m[end] as u16) << 8 | m[end + 1] as u16;
        let ttl = u32::from_be_bytes(m[end + 4..end + 8].try_into().unwrap());
        let data = end + 10;
        let stop = data + ((m[end + 8] as usize) << 8 | m[end + 9] as usize);
        let shown = match rtype {
            TYPE_CNAME => read_name(m, data).unwrap().0,
            TYPE_SOA => {
                let (a, e) = read_name(m, data).unwrap();
                let (b, e) = read_name(m, e).unwrap();
                assert_eq!(e + 20, stop);
                format!("{a} {b} {:?}", &m[e..e + 4])
            }
            TYPE_HTTPS | TYPE_SVCB => {
                let (target, mut p) = read_name(m, data + 2).unwrap();
                let mut keys = vec![format!("prio={} target={target}", (m[data] as u16) << 8 | m[data + 1] as u16)];
                while p < stop {
                    let key = (m[p] as u16) << 8 | m[p + 1] as u16;
                    let len = (m[p + 2] as usize) << 8 | m[p + 3] as usize;
                    keys.push(format!("{key}:{}", String::from_utf8_lossy(&m[p + 4..p + 4 + len])));
                    p += 4 + len;
                }
                assert_eq!(p, stop);
                keys.join(" ")
            }
            _ => format!("{:?}", &m[data..stop]),
        };
        out.push((owner, rtype, ttl, shown));
        at = stop;
    }
    assert_eq!(at, m.len());
    out
}

fn answer(q: &[u8], ip: [u8; 4], truncated: bool) -> Vec<u8> {
    if !truncated && question(q).map(|q| q.qtype) == Some(TYPE_HTTPS) {
        return reply(q, &[rr(&[0xC0, 0x0C], TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[]);
    }
    let mut m = q.to_vec();
    m[2] = 0x81 | if truncated { 0x02 } else { 0 };
    m[3] = 0x80;
    m[6] = 0;
    m[7] = if truncated { 0 } else { 1 };
    if !truncated {
        m.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend_from_slice(&ip);
    }
    m
}

#[test]
fn rule_kinds() {
    let r = SplitRules::new(&[
        "domain:siteb.com", "full:only.example.org", "keyword:taobao",
        "regexp:^cdn[0-9]+\\.example\\.net$", "ipcidr:198.51.100.0/24",
        "ipcidr:203.0.113.128/25", "junk:x", "domain:sitea", "SiteA.com", "*.sitea-cdn.com",
        ".siteb.tv", "nodot",
    ]);
    assert_eq!(r.matches("api.siteb.com").as_deref(), Some("siteb.com"));
    assert_eq!(r.matches("only.example.org").as_deref(), Some("only.example.org"));
    assert_eq!(r.matches("x.only.example.org"), None);
    assert_eq!(r.matches("img.taobaocdn.com").as_deref(), Some("taobaocdn.com"));
    assert_eq!(r.matches("cdn12.example.net").as_deref(), Some("example.net"));
    assert_eq!(r.matches("cdnx.example.net"), None);
    assert_eq!(r.matches("music.sitea").as_deref(), Some("sitea"));
    assert_eq!(r.matches("WWW.SITEA.COM.").as_deref(), Some("sitea.com"));
    assert_eq!(r.matches("notsitea.com"), None);
    assert_eq!(r.matches("r1.sitea-cdn.com").as_deref(), Some("sitea-cdn.com"));
    assert_eq!(r.matches("www.siteb.tv").as_deref(), Some("siteb.tv"));
    assert_eq!(r.matches("nodot"), None);
    assert!(r.contains("198.51.100.77".parse().unwrap()));
    assert!(r.contains("203.0.113.200".parse().unwrap()));
    assert!(!r.contains("203.0.113.5".parse().unwrap()));
    assert!(!r.contains("8.8.8.8".parse().unwrap()));
}

#[test]
fn wire_format() {
    let q = query("www.example.com", TYPE_AAAA, 0x1234);
    assert_eq!(question(&q), Some(Question { name: "www.example.com".into(), qtype: TYPE_AAAA }));
    let e = empty_answer(&q).unwrap();
    assert_eq!((e[0], e[1], e[2] & 0x80, e[3] & 0x0F, e[7]), (0x12, 0x34, 0x80, 0, 0));
    let a = answer(&query("x.example", TYPE_A, 7), [203, 0, 113, 9], false);
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(203, 0, 113, 9)]);
    assert!(is_truncated(&answer(&q, [0; 4], true)));
    assert_eq!(cidr_range("10.1.2.3/8"), Some((0x0A00_0000, 0x0AFF_FFFF)));
    assert_eq!(cidr_range("10.0.0.0/33"), None);
    assert_eq!(site_name("WWW.SiteB.com."), "siteb.com");
    // A pointer loop is cut off, not followed forever.
    let mut bad = q.clone();
    bad[12] = 0xC0;
    bad[13] = 12;
    assert_eq!(question(&bad), None);
}

#[test]
fn exceptions_apply_after_rule_updates_in_the_dns_and_relay_paths() {
    use crate::split_proxy::{Routing, Table};
    let (local, local_seen) = fake_udp([203, 0, 113, 7], false);
    let (tunnel, tunnel_seen) = fake_udp([198, 51, 100, 9], false);
    let forwarder = Forwarder::with_answer_hook(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(250),
        vec!["example.test".into()],
        Upstreams { local: vec![format!("127.0.0.1:{local}")], tunnel: vec![format!("127.0.0.1:{tunnel}")],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) },
        None, Some(Box::new(|observation: Observation, _| {
            if observation.name == "login.example.test" && observation.addresses == ["198.51.100.9".parse::<Ipv4Addr>().unwrap()] {
                assert!(observation.direct.is_empty());
            }
            true
        })),
    );
    let resolve = |name| ipv4_answers(&forwarder.inner.resolve(&query(name, TYPE_A, 7)).unwrap());
    assert_eq!(resolve("login.example.test"), [Ipv4Addr::new(203, 0, 113, 7)]);
    forwarder.set_parsed_rules(SplitRules::new(&[
        "example.test", "ipcidr:198.51.100.0/24", "except:full:login.example.test",
    ]));
    assert_eq!(resolve("login.example.test"), [Ipv4Addr::new(198, 51, 100, 9)]);
    assert_eq!(resolve("child.login.example.test"), [Ipv4Addr::new(203, 0, 113, 7)]);
    assert_eq!(local_seen.load(Ordering::Acquire), 2);
    let proxy = Routing::new(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "via:0:example.test", "via:0:except:full:login.example.test",
        "proxy:1 socks5 127.0.0.1 1081", "via:1:full:login.example.test",
    ]));
    forwarder.set_proxy(Some(proxy.clone()));
    let cached = resolve("login.example.test")[0];
    assert_eq!(proxy.proxy_for(cached), Some(1));
    assert!(proxy.target(cached).is_ok());
    proxy.set_table(Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "via:0:example.test", "via:0:except:ipcidr:198.51.100.0/24",
    ]));
    assert_eq!(proxy.proxy_for(cached), None, "an old synthetic answer cannot bypass an IP exception");
    assert_eq!(resolve("login.example.test"), [Ipv4Addr::new(198, 51, 100, 9)]);
    assert_eq!(tunnel_seen.load(Ordering::Acquire), 2);
}

#[test]
fn network_exceptions_cut_only_overlapping_addresses_from_static_routes() {
    let rules = SplitRules::new(&["except:ipcidr:198.51.100.8/29", "except:ipcidr:198.51.100.9/32",
        "except:ipcidr:255.255.255.255/32"]);
    let nets = rules.effective_networks(["198.51.100.0/27", "203.0.113.0/24", "255.255.255.252/30"].into_iter());
    assert_eq!(nets, ["198.51.100.0/29", "198.51.100.16/28", "203.0.113.0/24",
        "255.255.255.252/31", "255.255.255.254/32"]);
}

#[test]
fn protected_dns_strips_ech_and_preserves_other_parameters() {
    let here = [0xC0, 0x0C];
    for kind in [TYPE_HTTPS, TYPE_SVCB] {
        let q = query("site.example", kind, 23);
        let params = [param(0, &[0, 1, 0, 5]), param(1, b"\x02h2"), param(5, b"test-ech")].concat();
        let answer = reply(&q, &[rr(&here, kind, 300, &svcb_data(1, ".", &params))], &[], &[]);
        assert_eq!(sanitize_service_answer(&answer, false, false).unwrap(), answer);
        let stripped = sanitize_service_answer(&answer, false, true).unwrap();
        assert_eq!(records(&stripped)[0].3, "prio=1 target= 0:\0\u{1} 1:\u{2}h2");
    }
}

#[test]
fn ech_rewrite_is_scoped_to_unsigned_protected_names() {
    let mut q=query("secure.example",TYPE_HTTPS,7);
    let rrdata=svcb_data(1,"",&param(5,b"fixture-ech"));
    let record=rr(&[0xc0,12],TYPE_HTTPS,60,&rrdata);
    let response=reply(&q,std::slice::from_ref(&record),&[],&[]);
    assert_eq!(service_reply(&q,response.clone(),false,false),Some(response.clone()));
    assert_ne!(service_reply(&q,response.clone(),false,true),Some(response.clone()));
    let signed=reply(&q,std::slice::from_ref(&record),&[],&[rr(&[0xc0,12],46,60,b"signature")]);
    assert_eq!(service_reply(&q,signed.clone(),false,true),Some(signed));
    let mut authenticated=response.clone();
    authenticated[3]|=0x20;
    assert_eq!(service_reply(&q,authenticated.clone(),false,true),Some(authenticated));
    q[11]=1;
    q.extend(rr(&[0],41,0x8000,&[]));
    assert_eq!(service_reply(&q,response.clone(),false,true),Some(response));
}

#[test]
fn service_answers_lose_only_their_addresses() {
    let q = query("www.example.com", TYPE_HTTPS, 9);
    let here = [0xC0u8, 0x0C];
    // The usual shape: hints in the record, an OPT and an A in the
    // additional section.
    let opt = rr(&[0], 41, 0, &[]);
    let a = rr(&here, TYPE_A, 60, &[192, 0, 2, 9]);
    let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[a, opt.clone()]);
    for direct in [false, true] {
        let out = without_addresses(&m, direct).unwrap();
        assert!(out.len() < m.len());
        assert_eq!(&out[..6], &m[..6], "id, flags and question count kept");
        assert_eq!(question(&out), question(&m));
        assert_eq!(
            records(&out),
            vec![
                ("www.example.com".into(), TYPE_HTTPS, 300, "prio=1 target= 1:\u{2}h3\u{2}h2 5:ech-config-bytes".into()),
                ("".into(), 41, 0, "[]".into()),
            ]
        );
    }

    // "mandatory" naming a hint loses that key; empty, it goes.
    let params = [param(0, &[0, 1, 0, 4]), param(1, b"\x02h2"), param(4, &[192, 0, 2, 1])].concat();
    let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &params))], &[], &[]);
    assert_eq!(records(&without_addresses(&m, true).unwrap())[0].3, "prio=1 target= 0:\0\u{1} 1:\u{2}h2");
    let params = [param(0, &[0, 6]), param(6, &[0; 16])].concat();
    let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &params))], &[], &[]);
    assert_eq!(records(&without_addresses(&m, true).unwrap())[0].3, "prio=1 target=");

    // Nothing to take out: the very same bytes.
    let soa = [wire("ns.example.com"), vec![0xC0, 16], vec![0, 0, 0, 7], vec![0; 16]].concat();
    let nodata = reply(&q, &[], &[rr(&[0xC0, 16], TYPE_SOA, 900, &soa)], &[]);
    assert_eq!(without_addresses(&nodata, true).unwrap(), nodata);
    let plain = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &param(1, b"\x02h3")))], &[], &[]);
    assert_eq!(without_addresses(&plain, true).unwrap(), plain);

    // A CNAME to another name, or a TargetName other than ".": fine
    // through the tunnel, not for a direct name.
    let cname = rr(&here, TYPE_CNAME, 60, &wire("edge.example.net"));
    let at_target = rr(&wire("edge.example.net"), TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()));
    let soa_rr = rr(&[0xC0, 16], TYPE_SOA, 900, &soa);
    let m = reply(&q, &[cname, at_target], &[soa_rr], &[]);
    assert_eq!(without_addresses(&m, true), None);
    let out = records(&without_addresses(&m, false).unwrap());
    assert_eq!(out[0], ("www.example.com".into(), TYPE_CNAME, 60, "edge.example.net".into()));
    assert_eq!(out[1].3, "prio=1 target= 1:\u{2}h3\u{2}h2 5:ech-config-bytes");
    assert_eq!(out[2], ("example.com".into(), TYPE_SOA, 900, "ns.example.com example.com [0, 0, 0, 7]".into()));
    let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, "pool.example.net", &hinted_params()))], &[], &[]);
    assert_eq!(without_addresses(&m, true), None);
    assert_eq!(records(&without_addresses(&m, false).unwrap())[0].3, "prio=1 target=pool.example.net 1:\u{2}h3\u{2}h2 5:ech-config-bytes");

    // Broken messages are not rewritten.
    let mut short = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[]);
    short.truncate(short.len() - 3);
    assert_eq!(without_addresses(&short, false), None);
    let mut lying = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[]);
    let last = lying.len() - 1;
    lying[last - 17] = 0xFF; // ipv6hint's length runs past the record
    assert_eq!(without_addresses(&lying, false), None);
    let mut looped = m.clone();
    looped[12] = 0xC0;
    looped[13] = 12;
    assert_eq!(without_addresses(&looped, false), None);
}

/// A fake upstream on loopback answering every query with `ip`.
#[test]
fn proxied_names_answer_from_their_range_before_the_direct_list() {
    let (local, local_seen) = fake_udp([192, 0, 2, 7], false);
    let (tunnel, tunnel_seen) = fake_udp([10, 9, 9, 9], false);
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
        vec!["shared.example".into(), "direct.example".into()],
        Upstreams { tunnel: vec![format!("127.0.0.1:{tunnel}")], local: vec![format!("127.0.0.1:{local}")],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
    let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "via:0:shared.example", "via:0:full:only.example"]));
    forwarder.set_proxy(Some(routing.clone()));
    let inner = forwarder.inner();
    // In both lists: the proxy wins, and no DNS server hears the name.
    let a = inner.resolve(&query("www.shared.example", TYPE_A, 1)).unwrap();
    let ips = ipv4_answers(&a);
    assert_eq!(ips.len(), 1);
    assert!(crate::split_proxy::is_fake(ips[0]));
    assert_eq!(forwarder.name_for(ips[0]).as_deref(), Some("www.shared.example"));
    for qtype in [TYPE_AAAA, TYPE_HTTPS, TYPE_MX] {
        let other = inner.resolve(&query("only.example", qtype, 2)).unwrap();
        assert_eq!(u16::from_be_bytes([other[6], other[7]]), 0, "type {qtype}: empty answer");
        assert_eq!(other[3] & 0x0f, 0);
    }
    assert_eq!(local_seen.load(Ordering::SeqCst) + tunnel_seen.load(Ordering::SeqCst), 0);
    // The direct list and the VPN keep working for everything else.
    assert_eq!(ipv4_answers(&inner.resolve(&query("direct.example", TYPE_A, 3)).unwrap()), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    assert_eq!(ipv4_answers(&inner.resolve(&query("vpn.example", TYPE_A, 4)).unwrap()), vec![Ipv4Addr::new(10, 9, 9, 9)]);
    // Without proxy rules (an older App, or none set) nothing changes.
    forwarder.set_proxy(None);
    assert_eq!(ipv4_answers(&inner.resolve(&query("www.shared.example", TYPE_A, 5)).unwrap()), vec![Ipv4Addr::new(192, 0, 2, 7)]);
}

#[test]
fn proxy_server_name_stays_on_local_dns_when_its_own_rules_match() {
    let upstream = Ipv4Addr::new(192, 0, 2, 7);
    let (local, local_seen) = fake_udp(upstream.octets(), false);
    let (tunnel, tunnel_seen) = fake_udp([198, 51, 100, 9], false);
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
        vec!["directserver:Proxy.Shared.Example.".into(), "shared.example".into(), "except:ipcidr:192.0.2.0/24".into()],
        Upstreams { tunnel: vec![format!("127.0.0.1:{tunnel}")], local: vec![format!("127.0.0.1:{local}")],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
    let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
        "proxy:0 socks5 proxy.shared.example 1080",
        "via:0:shared.example", "via:0:ipcidr:192.0.2.0/24",
    ]));
    forwarder.set_proxy(Some(routing.clone()));
    let inner = forwarder.inner();
    let resolve = |name| ipv4_answers(&inner.resolve(&query(name, TYPE_A, 1)).unwrap());

    assert_eq!(resolve("proxy.shared.example"), [upstream]);
    assert_eq!(inner.resolve_plain("proxy.shared.example"), [upstream]);
    let sibling = resolve("www.shared.example");
    assert_eq!(routing.proxy_for(sibling[0]), Some(0));
    assert_eq!(local_seen.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel_seen.load(Ordering::SeqCst), 0);
}

#[test]
fn proxy_address_rules_follow_direct_names_and_precede_direct_addresses() {
    // Both upstreams answer 1.2.3.4, inside the proxy's geoip-style range
    // and inside the direct list's range.
    let (local, _) = fake_udp([1, 2, 3, 4], false);
    let (tunnel, tunnel_seen) = fake_udp([1, 2, 3, 4], false);
    let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
        vec!["named-direct.example".into(), "ipcidr:1.2.3.0/24".into()],
        Upstreams { tunnel: vec![format!("127.0.0.1:{tunnel}")], local: vec![format!("127.0.0.1:{local}")],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
    let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "via:0:ipcidr:1.2.3.0/24"]));
    forwarder.set_proxy(Some(routing.clone()));
    let inner = forwarder.inner();
    // A direct name rule beats the proxy's address rule.
    assert_eq!(ipv4_answers(&inner.resolve(&query("named-direct.example", TYPE_A, 1)).unwrap()), vec![Ipv4Addr::new(1, 2, 3, 4)]);
    // The proxy's address rule beats the direct list's address rule:
    // asked through the VPN's DNS, answered with our address.
    let seen = tunnel_seen.load(Ordering::SeqCst);
    let ips = ipv4_answers(&inner.resolve(&query("cdn.example", TYPE_A, 2)).unwrap());
    assert_eq!(tunnel_seen.load(Ordering::SeqCst), seen + 1);
    assert!(ips.len() == 1 && crate::split_proxy::is_fake(ips[0]), "{ips:?}");
    // Its HTTPS record cannot carry address hints around the proxy.
    let https = inner.resolve(&query("cdn.example", TYPE_HTTPS, 3)).unwrap();
    assert_eq!(u16::from_be_bytes([https[6], https[7]]), 0);
}

fn fake_udp(ip: [u8; 4], truncate: bool) -> (u16, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            c.fetch_add(1, Ordering::SeqCst);
            let _ = s.send_to(&answer(&buf[..n], ip, truncate), from);
        }
    });
    (port, count)
}

fn fake_tcp_on(port: u16, ip: [u8; 4]) -> Arc<AtomicUsize> {
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            if let Some(q) = read_framed(&mut s) {
                c.fetch_add(1, Ordering::SeqCst);
                let _ = write_framed(&mut s, &answer(&q, ip, false));
            }
        }
    });
    count
}

fn ask(q: &[u8], port: u16) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("127.0.0.1:0").ok()?;
    s.set_read_timeout(Some(Duration::from_secs(6))).ok()?;
    s.send_to(q, ("127.0.0.1", port)).ok()?;
    let mut buf = [0u8; 4096];
    let n = s.recv(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

/// DESIGN §54.7: right after a stop the old port can stay taken for a few
/// milliseconds. A restart waits that out; a port in real use is an error.
#[test]
fn a_restart_waits_out_a_port_that_is_about_to_be_free() {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_port());
    let forwarder = Forwarder::new(address, 53, Duration::from_secs(1), Vec::new(),
        Upstreams { tunnel: Vec::new(), local: Vec::new(), physical_if: None, tunnel_if: None }, None);
    let lingering = crate::child_io::udp_bind(address).unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(lingering);
    });
    let started = forwarder.start();
    release.join().unwrap();
    assert!(started.is_ok(), "a port released after 20 ms must be taken: {started:?}");
    forwarder.stop();

    let _other = crate::child_io::udp_bind(address).unwrap();
    assert_eq!(forwarder.start().unwrap_err().kind(), io::ErrorKind::AddrInUse);
}

fn free_port() -> u16 {
    // Keep listener fixtures away from ordinary clients' default ephemeral
    // range. Register the temporary reservations with the same exec fence.
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..10000 {
        let port=(20000+(std::process::id() as usize+NEXT.fetch_add(1,Ordering::Relaxed))%10000) as u16;
        let address=SocketAddrV4::new(Ipv4Addr::LOCALHOST,port);
        let Ok(udp)=crate::child_io::udp_bind(address) else {continue};
        if crate::child_io::creation(||TcpListener::bind(address)).is_ok() {drop(udp);return port;}
    }
    panic!("no available loopback test listener port");
}
mod forwarding_tests;
mod warm_tests;

fn pool_forwarder() -> Forwarder {
    Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(10), Vec::new(),
        Upstreams { tunnel: Vec::new(), local: Vec::new(), physical_if: None, tunnel_if: None }, None)
}

fn pool_counts(inner: &Inner) -> (usize, usize, usize) {
    let state = inner.pool.state.lock().unwrap();
    (state.workers, state.idle, inner.inflight.load(Ordering::Acquire))
}

fn await_pool(inner: &Inner, what: &str, wanted: (usize, usize, usize)) {
    let limit = Instant::now() + Duration::from_secs(5); // well under WORKER_IDLE
    while pool_counts(inner) != wanted {
        assert!(Instant::now() < limit, "{what}: (workers, idle, inflight) is {:?}, wanted {wanted:?}", pool_counts(inner));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `count` workers busy at once; they go on when the sender is dropped.
fn busy_workers(inner: &Arc<Inner>, count: usize, done: &Arc<AtomicUsize>) -> mpsc::Sender<()> {
    let (release, gate) = mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(gate));
    for _ in 0..count {
        let (gate, done) = (Arc::clone(&gate), Arc::clone(done));
        inner.spawn(move |_| {
            let _ = gate.lock().unwrap().recv();
            done.fetch_add(1, Ordering::AcqRel);
        });
    }
    release
}

/// §172: reconnecting or changing proxies again and again left 30 s worth of
/// idle `ac-dns` threads behind each time.
#[test]
fn stopping_sends_idle_workers_home_at_once() {
    let forwarder = pool_forwarder();
    forwarder.start().unwrap();
    let inner = Arc::clone(&forwarder.inner);
    let done = Arc::new(AtomicUsize::new(0));
    drop(busy_workers(&inner, 4, &done));
    await_pool(&inner, "idle after the queries", (4, 4, 0));
    forwarder.stop();
    await_pool(&inner, "after the stop", (0, 0, 0));
    assert_eq!(done.load(Ordering::Acquire), 4);
}

#[test]
fn stopping_lets_running_and_queued_work_finish_first() {
    let forwarder = pool_forwarder();
    forwarder.start().unwrap();
    let inner = Arc::clone(&forwarder.inner);
    let done = Arc::new(AtomicUsize::new(0));
    let release = busy_workers(&inner, 3, &done);
    forwarder.stop();
    assert_eq!(pool_counts(&inner), (3, 0, 3), "running work is left alone");
    drop(release);
    await_pool(&inner, "work finished after the stop", (0, 0, 0));
    assert_eq!(done.load(Ordering::Acquire), 3);
}

#[test]
fn workers_serve_on_after_an_immediate_restart() {
    let forwarder = pool_forwarder();
    let inner = Arc::clone(&forwarder.inner);
    let done = Arc::new(AtomicUsize::new(0));
    for round in 1..=20 {
        forwarder.start().unwrap(); // stops the previous listener first
        drop(busy_workers(&inner, 3, &done));
        let limit = Instant::now() + Duration::from_secs(5);
        while done.load(Ordering::Acquire) < 3 * round {
            assert!(Instant::now() < limit, "round {round}: a query was lost");
            std::thread::sleep(Duration::from_millis(1));
        }
        let (workers, idle, _) = pool_counts(&inner);
        assert!(idle <= workers && workers <= 6, "round {round}: threads pile up ({workers} workers, {idle} idle)");
    }
    // Started: a worker stays for the next query.
    drop(busy_workers(&inner, 1, &done));
    std::thread::sleep(Duration::from_millis(50));
    assert!(pool_counts(&inner).0 >= 1);
    forwarder.stop();
    await_pool(&inner, "after the last stop", (0, 0, 0));
}

#[test]
fn dropping_the_forwarder_frees_it_without_the_idle_wait() {
    let forwarder = pool_forwarder();
    forwarder.start().unwrap();
    let inner = Arc::downgrade(&forwarder.inner);
    let done = Arc::new(AtomicUsize::new(0));
    drop(busy_workers(&forwarder.inner, 2, &done));
    await_pool(&forwarder.inner, "idle", (2, 2, 0));
    drop(forwarder);
    let limit = Instant::now() + Duration::from_secs(5);
    while inner.upgrade().is_some() {
        assert!(Instant::now() < limit, "idle workers keep the stopped forwarder in memory");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_worker_that_cannot_start_leaves_the_counts_right() {
    let forwarder = pool_forwarder();
    let inner = Arc::clone(&forwarder.inner);
    let done = Arc::new(AtomicUsize::new(0));
    crate::threads::fail_next("ac-dns", 1);
    let count = Arc::clone(&done);
    inner.spawn(move |_| { count.fetch_add(1, Ordering::AcqRel); });
    assert_eq!(pool_counts(&inner), (0, 0, 0), "nobody could take the query: dropped, not counted");
    let release = busy_workers(&inner, 1, &done);
    crate::threads::fail_next("ac-dns", 1);
    let count = Arc::clone(&done);
    inner.spawn(move |_| { count.fetch_add(1, Ordering::AcqRel); });
    forwarder.stop();
    drop(release);
    await_pool(&inner, "the running worker took the waiting query and left", (0, 0, 0));
    assert_eq!(done.load(Ordering::Acquire), 2);
}
