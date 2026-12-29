use super::*;

#[test]
fn malformed_upstream_answer_cannot_publish_a_route_or_poison_the_next_query() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let server = socket.local_addr().unwrap().to_string();
    let upstream = std::thread::spawn(move || {
        let mut request = [0; 512];
        for valid in [false, true] {
            let (size, peer) = socket.recv_from(&mut request).unwrap();
            let mut response = answer(&request[..size], [192, 0, 2, 32], false);
            if !valid { response.pop(); }
            socket.send_to(&response, peer).unwrap();
        }
    });
    let (observed, routes) = mpsc::channel();
    let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
        Duration::from_millis(150), vec!["example.test".into()],
        Upstreams { tunnel: vec![], local: vec![server], physical_if: None, tunnel_if: None },
        Some(Box::new(move |_, addresses| { observed.send(addresses.to_vec()).unwrap(); })));
    let inner = forwarder.inner();
    let bad = inner.resolve(&query("example.test", TYPE_A, 1));
    assert!(bad.as_ref().is_none_or(|reply| ipv4_answers(reply).is_empty()));
    assert!(routes.try_recv().is_err());
    let good = inner.resolve(&query("example.test", TYPE_A, 2)).unwrap();
    let expected = [Ipv4Addr::new(192, 0, 2, 32)];
    assert_eq!(ipv4_answers(&good), expected);
    assert_eq!(routes.recv_timeout(Duration::from_secs(1)).unwrap(), expected);
    upstream.join().unwrap();
}

#[test]
fn protected_group_dns_tries_backup_after_primary_failure() {
    use crate::egress_control::{EgressConfig, Group};
    use crate::rule_dns::{Config, Endpoint};

    let protection = EgressConfig { enabled: true, groups: vec![Group {
        enabled: true, sites: vec!["full:protected.example.test".into()], expect: vec!["ZZ".into()],
        dns: Some(Config { primary: "192.0.2.53".into(), backup: Some("192.0.2.54".into()),
                           doh: false, fallback: None }), ..Group::default()
    }], ..EgressConfig::default() };
    let sites = protection.protected_sites();
    let policy = sites.dns_for_name("protected.example.test").unwrap();
    let request = query("protected.example.test", TYPE_A, 21);
    let response = answer(&request, [192, 0, 2, 11], false);
    let mut attempts = Vec::new();
    let result = policy.exchange(&request, 1, Duration::from_millis(200), |endpoint, _| {
        attempts.push(endpoint.clone());
        if attempts.len() == 1 { Err(QueryError::ConnectionRefused) } else { Ok(response.clone()) }
    });
    assert_eq!(result, Some(response));
    assert_eq!(attempts, [Endpoint::Plain(Ipv4Addr::new(192, 0, 2, 53)), Endpoint::Plain(Ipv4Addr::new(192, 0, 2, 54))]);
    assert!(policy.check_endpoints(1).2);
}
#[test]
fn rule_change_rejects_late_direct_answer() {
  for change in ["rules", "network", "stop"] {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = socket.local_addr().unwrap().to_string();
    let (seen_tx, seen_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let upstream = std::thread::spawn(move || {
        let mut buf = [0; 512];
        let (n, from) = socket.recv_from(&mut buf).unwrap();
        seen_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        socket.send_to(&answer(&buf[..n], [203, 0, 113, 1], false), from).unwrap();
    });
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let fwd = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
        Duration::from_secs(1), vec!["example.com".into()],
        Upstreams { tunnel: vec![], local: vec![server], physical_if: None, tunnel_if: Some(loopback_interface().into()) },
        Some(Box::new(move |_, _| { h.fetch_add(1, Ordering::SeqCst); })));
    let inner = fwd.inner().clone();
    let pending = std::thread::spawn(move || inner.resolve(&query("example.com", TYPE_A, 33)));
    seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    match change {
        "rules" => fwd.set_rules(&[]),
        "network" => fwd.set_upstreams(Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }),
        _ => fwd.stop(),
    }
    release_tx.send(()).unwrap();
    assert!(pending.join().unwrap().is_none(), "old rules must not publish a late answer");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "old reply must not add a route");
    upstream.join().unwrap();
  }
}

#[test]
fn protected_names_answer_with_verified_entries_and_a_short_ttl() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = socket.local_addr().unwrap().to_string();
    let upstream = std::thread::spawn(move || {
        let mut buf = [0; 512];
        for _ in 0..2 {
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            socket.send_to(&answer(&buf[..n], [203, 0, 113, 1], false), from).unwrap();
        }
    });
    let fwd = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_secs(1), vec![],
        Upstreams { tunnel: vec![server], local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()) },
        None);
    let sites = crate::egress_gate::ProtectedSites::new(&[crate::egress_gate::SiteGroup { id: 1, sites: vec!["protected.example".into()] }]);
    fwd.set_parsed_rules(SplitRules::new(&Vec::<String>::new()).with_protection(Some(Arc::new(sites))));
    fwd.set_protected_answer_hook(Some(Box::new(|name, answer| {
        (name == "protected.example" && answer == [Ipv4Addr::new(203, 0, 113, 1)]).then(|| vec![Ipv4Addr::new(198, 51, 100, 7)])
    })));
    let reply = fwd.inner().resolve(&query("Protected.example", TYPE_A, 7)).unwrap();
    assert_eq!(ipv4_answers(&reply), vec![Ipv4Addr::new(198, 51, 100, 7)], "the verified entry replaces the answer");
    assert_eq!(&reply[..2], &[0, 7]);
    assert_eq!(u32::from_be_bytes(reply[reply.len() - 10..reply.len() - 6].try_into().unwrap()), 60, "a short TTL");
    let other = fwd.inner().resolve(&query("other.example", TYPE_A, 8)).unwrap();
    assert_eq!(ipv4_answers(&other), vec![Ipv4Addr::new(203, 0, 113, 1)], "unprotected names keep the resolver's answer");
    upstream.join().unwrap();
    assert_eq!(a_answer(&query("x.example", TYPE_AAAA, 1), &[Ipv4Addr::LOCALHOST], 60), None, "only IN A questions");
}

#[test]
fn proxy_updates_leave_both_egress_doh_groups_able_to_connect() {
    use crate::egress_control::{EgressConfig, Group};
    use crate::rule_dns::{Config, Endpoint};

    let names = ["first.example", "second.example"];
    let dns = Config {
        primary: "https://192.0.2.53/dns-query".into(),
        backup: None,
        doh: true,
        fallback: None,
    };
    let protection = EgressConfig {
        enabled: true,
        groups: names.iter().enumerate().map(|(index, name)| Group {
            id: index as u32 + 1,
            enabled: true,
            sites: vec![format!("full:{name}")],
            expect: vec!["ZZ".into()],
            dns: Some(dns.clone()),
            ..Group::default()
        }).collect(),
        ..EgressConfig::default()
    };
    let forwarder = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        53,
        Duration::from_secs(1),
        vec![],
        Upstreams {
            tunnel: vec![], local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()),
        },
        None,
    );
    forwarder.set_parsed_rules(SplitRules::default().with_protection(Some(Arc::new(protection.protected_sites()))));
    let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::default());
    for routing in [Some(routing), None] {
        forwarder.set_proxy(routing);
        let settings = forwarder.inner.settings.read().unwrap();
        let sites = settings.rules.protected.as_ref().unwrap();
        let epoch = settings.epoch;
        for (index, name) in names.iter().enumerate() {
            let policy = sites.dns_for_name(name).expect("the protected group has its own DoH policy");
            let request = query(name, TYPE_A, index as u16);
            let mut connects = 0;
            policy.exchange(&request, epoch, Duration::from_secs(1), |endpoint, deadline| {
                assert!(matches!(endpoint, Endpoint::Https { host, .. } if host == "192.0.2.53"));
                forwarder.inner.tunnel_https.query(epoch, endpoint, &request, deadline, || {
                    connects += 1;
                    Err(QueryError::ConnectionRefused)
                })
            });
            assert_eq!(connects, 1, "{name} must try its DoH endpoint before reporting a connection failure");
        }
    }
}

#[test]
fn single_address_fast_path_matches_the_strict_decoder_for_mutations() {
    for name in ["vpn.example", "V_Pn.Example", "xn--example.example"] {
        let q=query(name,TYPE_A,42); let good=answer(&q,[198,51,100,9],false);
        assert_eq!(answer_addresses(&good,&q),strict_answer_addresses(&good,&q));
        for index in 0..good.len() { for value in [0,1,2,0x3f,0x40,0x80,0xc0,0xff] {
            let mut mutated=good.clone(); mutated[index]=value;
            assert_eq!(answer_addresses(&mutated,&q),strict_answer_addresses(&mutated,&q),"{name} at {index}={value}");
        }}
        for length in 0..good.len() {assert_eq!(answer_addresses(&good[..length],&q),strict_answer_addresses(&good[..length],&q));}
    }
}

#[test]
fn same_id_is_not_enough_to_accept_dns_answer() {
    let q = query("vpn.example", TYPE_A, 42);
    let wrong = answer(&query("direct.example", TYPE_A, 42), [203, 0, 113, 9], false);
    assert!(!same_id(&wrong, &q), "a different question must be rejected");
}

#[test]
fn vpn_queries_require_a_current_interface_for_udp_and_tcp() {
    let (port, seen) = fake_udp([198, 51, 100, 2], false);
    let fwd = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), port,
        Duration::from_millis(100), vec!["direct.example".into()],
        Upstreams { tunnel: vec!["127.0.0.1".into()], local: vec!["127.0.0.1".into()],
            physical_if: Some(loopback_interface().into()), tunnel_if: None }, None);
    let q = query("vpn.example", TYPE_A, 1);
    assert!(fwd.inner.resolve(&q).is_none());
    assert!(fwd.bound_tunnel_interface().is_none());
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    // Direct DNS remains on the physical interface while VPN DNS waits.
    assert!(fwd.inner.resolve(&query("direct.example", TYPE_A, 2)).is_some());
    for interface in ["ac-missing-interface", loopback_interface()] {
        fwd.set_upstreams(Upstreams { tunnel: vec!["127.0.0.1".into()], local: vec![],
            physical_if: None, tunnel_if: Some(interface.into()) });
        assert_eq!(fwd.inner.resolve(&q).is_some(), interface == loopback_interface());
        assert_eq!(fwd.bound_tunnel_interface().is_some(), interface == loopback_interface());
        assert_eq!(exchange(&q, &["127.0.0.1".into()], port, Some("ac-missing-interface"), Duration::from_millis(50)), None);
    }
    assert_eq!(seen.load(Ordering::SeqCst), 2, "invalid binding never falls back to an unbound socket");
}

#[test]
fn udp_rejects_a_reply_from_another_source_and_wrong_question() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let mut buf = [0; 512];
        let (n, peer) = server.recv_from(&mut buf).unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other.send_to(&answer(&buf[..n], [203, 0, 113, 66], false), peer).unwrap();
        let wrong = query("wrong.example", TYPE_A, 77);
        server.send_to(&answer(&wrong, [203, 0, 113, 77], false), peer).unwrap();
        server.send_to(&answer(&buf[..n], [198, 51, 100, 2], false), peer).unwrap();
    });
    let a = udp_exchange(&query("vpn.example", TYPE_A, 77), "127.0.0.1", port,
        InterfaceBinding::new(loopback_interface()).as_ref(), Duration::from_secs(1)).unwrap();
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 2)]);
    t.join().unwrap();
}

#[test]
fn only_related_cname_addresses_can_change_routes() {
    let q = query("direct.example", TYPE_A, 10);
    let here = [0xc0, 12];
    let records = [rr(&here, TYPE_CNAME, 60, &wire("edge.example")),
        rr(&wire("edge.example"), TYPE_A, 60, &[198, 51, 100, 2]),
        rr(&wire("unrelated.example"), TYPE_A, 60, &[203, 0, 113, 9])];
    let a = reply(&q, &records, &[], &[]);
    assert_eq!(answer_addresses(&a, &q), Some(vec![Ipv4Addr::new(198, 51, 100, 2)]));
    let mut bad_class = a.clone();
    let (_, end) = read_labels(&bad_class, q.len()).unwrap();
    bad_class[end + 3] = 3;
    assert_eq!(answer_addresses(&bad_class, &q), None);
}

#[test]
fn every_answer_is_committed_and_none_after_the_stop() {
    let (port, queries) = fake_udp([198, 51, 100, 2], false);
    let commits = Arc::new(AtomicUsize::new(0)); let count = commits.clone();
    let fwd = Forwarder::with_answer_hook(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), port,
        Duration::from_millis(100), vec![], Upstreams { tunnel: vec!["127.0.0.1".into()], local: vec![],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None,
        Some(Box::new(move |_, _| { count.fetch_add(1, Ordering::SeqCst); true })));
    let q = query("vpn.example", TYPE_A, 1);
    assert!(fwd.inner.resolve(&q).is_some()); assert!(fwd.inner.resolve(&q).is_some());
    assert_eq!(queries.load(Ordering::SeqCst), 2); assert_eq!(commits.load(Ordering::SeqCst), 2);
    fwd.set_rules(&["another.example".into()]);
    assert!(fwd.inner.resolve(&q).is_some());
    assert_eq!(commits.load(Ordering::SeqCst), 3);
    fwd.stop(); assert!(fwd.inner.resolve(&q).is_none());
    assert_eq!(fwd.inner.names.lock().unwrap().capacity(), 0);
}

#[test]
fn gateway_permits_cap_inflight_work_and_expired_work_does_not_query() {
    let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
    let permits: Vec<_>=(0..MAX_GATEWAY_INFLIGHT).map(|_|GatewayPermit::claim().unwrap()).collect();
    assert!(GatewayPermit::claim().is_none()); drop(permits);
    let mut permit=GatewayPermit::claim().unwrap(); permit.deadline=Instant::now()-Duration::from_millis(1);
    assert!(!permit.active());
    assert!(resolve_gateway_with(&permit,"203.0.113.1",&[],"lo0").is_empty());
}

#[test]
fn slow_tcp_dns_cannot_extend_gateway_budget_or_keep_permits() {
    let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
    let server=TcpListener::bind("127.0.0.1:0").unwrap(); let port=server.local_addr().unwrap().port();
    let udp=UdpSocket::bind(("127.0.0.1",port)).unwrap();
    let u=std::thread::spawn(move || { let mut b=[0;512]; let (n,peer)=udp.recv_from(&mut b).unwrap(); udp.send_to(&answer(&b[..n],[198,51,100,1],true),peer).unwrap(); });
    let t=std::thread::spawn(move || {
        let (mut peer,_)=server.accept().unwrap();
        #[cfg(target_os="macos")] socket2::SockRef::from(&peer).set_nosigpipe(true).unwrap();
        let q=read_framed(&mut peer).unwrap(); let a=answer(&q,[198,51,100,1],false);
        if peer.write_all(&(a.len() as u16).to_be_bytes()).is_ok() { for byte in a { if peer.write_all(&[byte]).is_err(){break;} std::thread::sleep(Duration::from_millis(120)); } }
    });
    let start=Instant::now();
    assert!(resolve_gateway("gw.example",&[format!("127.0.0.1:{port}")],loopback_interface()).is_empty());
    assert!(start.elapsed()<Duration::from_millis(1400));
    u.join().unwrap(); t.join().unwrap();
    assert_eq!(dhcp_dns(&[192,168,1,1,192,168,1,2]),vec!["192.168.1.1","192.168.1.2"]);
    assert!(dhcp_dns(&[1,2,3]).is_empty());
}

#[test]
fn gateway_bootstrap_is_bounded_validated_and_interface_bound() {
    let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
    let (port, seen) = fake_udp([198, 51, 100, 2], false);
    let servers = vec![format!("127.0.0.1:{port}")];
    assert_eq!(resolve_gateway("gw.example", &servers, loopback_interface()), vec!["198.51.100.2"]);
    assert!(resolve_gateway("gw.example", &servers, "ac-no-interface").is_empty());
    assert!(resolve_gateway("not a name;command", &servers, loopback_interface()).is_empty());
    assert_eq!(resolve_gateway("203.0.113.1", &[], "ac-no-interface"), vec!["203.0.113.1"]);
    assert_eq!(seen.load(Ordering::SeqCst), 1, "invalid bindings/hosts never fall back to another resolver");
}

#[test]
fn forwards_and_routes_before_answering() {
    let (local, local_count) = fake_udp([203, 0, 113, 1], false);
    let (tunnel, tunnel_count) = fake_udp([198, 51, 100, 2], false);
    let (trunc, _) = fake_udp([198, 51, 100, 4], true);
    let trunc_tcp = fake_tcp_on(trunc, [198, 51, 100, 4]);
    let dead = free_port();
    let (tx, rx) = mpsc::channel::<String>();
    let hook_tx = Mutex::new(tx.clone());
    let hook: DirectHook = Box::new(move |entry, ips| {
        std::thread::sleep(Duration::from_millis(100));
        let ips: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
        hook_tx.lock().unwrap().send(format!("direct {} {}", entry, ips.join(","))).unwrap();
    });
    let port = free_port();
    let fwd = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(500),
        vec!["sitea.com".into()],
        Upstreams {
            tunnel: vec![format!("127.0.0.1:{dead}"), format!("127.0.0.1:{tunnel}")],
            local: vec![format!("127.0.0.1:{local}")],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        Some(hook),
    );
    fwd.start().unwrap();

    let a = ask(&query("www.sitea.com", TYPE_A, 1), port).unwrap();
    tx.send("answer".into()).unwrap();
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(203, 0, 113, 1)]);
    assert_eq!(rx.recv().unwrap(), "direct sitea.com 203.0.113.1");
    assert_eq!(rx.recv().unwrap(), "answer", "routed before the answer came back");
    assert_eq!(fwd.name_for(Ipv4Addr::new(203, 0, 113, 1)).as_deref(), Some("www.sitea.com"));

    let a = ask(&query("www.sitea.com", TYPE_AAAA, 2), port).unwrap();
    assert_eq!(a[7], 0);
    // HTTPS: asked of the local DNS, passed on without its hints.
    let a = ask(&query("www.sitea.com", TYPE_HTTPS, 3), port).unwrap();
    let shown = "prio=1 target= 1:\u{2}h3\u{2}h2 5:ech-config-bytes";
    assert_eq!(records(&a), vec![("www.sitea.com".into(), TYPE_HTTPS, 300, shown.into())]);
    assert_eq!(local_count.load(Ordering::SeqCst), 2);

    let a = ask(&query("intranet.example", TYPE_A, 4), port).unwrap();
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 2)]);
    let before = tunnel_count.load(Ordering::SeqCst);
    let a = ask(&query("intranet.example", TYPE_AAAA, 5), port).unwrap();
    assert_eq!((a[7], a[3] & 0x0F), (0, 0));
    assert_eq!(tunnel_count.load(Ordering::SeqCst), before);
    let a = ask(&query("intranet.example", TYPE_HTTPS, 9), port).unwrap();
    assert_eq!(records(&a), vec![("intranet.example".into(), TYPE_HTTPS, 300, shown.into())]);

    fwd.set_upstreams(Upstreams {
        tunnel: vec![format!("127.0.0.1:{trunc}")],
        local: vec![format!("127.0.0.1:{local}")],
        physical_if: None,
        tunnel_if: Some(loopback_interface().into()),
    });
    let a = ask(&query("big.example", TYPE_A, 6), port).unwrap();
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 4)]);
    assert_eq!(trunc_tcp.load(Ordering::SeqCst), 1);

    // TCP clients.
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write_framed(&mut s, &query("m.sitea.com", TYPE_A, 0x4321)).unwrap();
    let a = read_framed(&mut s).unwrap();
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(203, 0, 113, 1)]);
    assert_eq!(rx.recv().unwrap(), "direct sitea.com 203.0.113.1");

    // geoip: through the tunnel, routed direct when in range.
    fwd.set_rules(&["ipcidr:198.51.100.0/24".to_string()]);
    let a = ask(&query("www.siteb.com", TYPE_A, 7), port).unwrap();
    tx.send("answer".into()).unwrap();
    assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 4)]);
    assert_eq!(rx.recv().unwrap(), "direct siteb.com 198.51.100.4");
    assert_eq!(rx.recv().unwrap(), "answer");

    // Stop frees the port at once; start again works.
    fwd.stop();
    assert!(UdpSocket::bind(("127.0.0.1", port)).is_ok());
    fwd.start().unwrap();
    fwd.set_rules(&[]);
    let _ = ask(&query("www.sitea.com", TYPE_A, 8), port).unwrap();
    assert!(rx.try_recv().is_err(), "a removed rule routes nothing");
    fwd.stop();
}
#[test]
fn stopped_forwarder_releases_listener_while_answer_ack_is_pending() {
    let (upstream,_)=fake_udp([203,0,113,9],false);
    let (entered,ready)=mpsc::channel();let (release,wait)=mpsc::channel();let wait=Mutex::new(wait);
    let hook:AnswerHook=Box::new(move |_, _|{entered.send(()).unwrap();wait.lock().unwrap().recv_timeout(Duration::from_secs(3)).unwrap();true});
    let port=free_port();
    let forwarder=Forwarder::with_answer_hook(SocketAddrV4::new(Ipv4Addr::LOCALHOST,port),53,Duration::from_millis(500),vec!["direct.example".into()],Upstreams{tunnel:vec![],local:vec![format!("127.0.0.1:{upstream}")],physical_if:None,tunnel_if:None},None,Some(hook));
    forwarder.start().unwrap();
    let client=UdpSocket::bind("127.0.0.1:0").unwrap();client.send_to(&query("direct.example",TYPE_A,1),("127.0.0.1",port)).unwrap();
    ready.recv_timeout(Duration::from_secs(2)).unwrap();
    forwarder.stop();
    let rebound=UdpSocket::bind(("127.0.0.1",port));
    release.send(()).unwrap();
    assert!(rebound.is_ok(),"stop retained the UDP listener through an outstanding policy acknowledgement: {:?}",rebound.err());
}

#[test]
fn a_hung_path_cannot_take_the_other_paths_worker_slots() {
    // Direct (local) DNS exchanges already fill their per-path budget, as
    // when the local DNS hangs or is blocked: further direct queries are
    // dropped at once, company DNS still resolves (and vice versa).
    assert!(PATH_INFLIGHT < MAX_INFLIGHT, "each path must leave worker slots to the other");
    let (vpn_port, vpn_seen) = fake_udp([198, 51, 100, 4], false);
    let (local_port, local_seen) = fake_udp([203, 0, 113, 4], false);
    let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(500),
        vec!["direct.example".into()],
        Upstreams { tunnel: vec![format!("127.0.0.1:{vpn_port}")], local: vec![format!("127.0.0.1:{local_port}")],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
    let inner = forwarder.inner();
    inner.path_inflight[1].store(PATH_INFLIGHT, Ordering::SeqCst);
    assert!(inner.resolve(&query("a.direct.example", TYPE_A, 1)).is_none());
    assert_eq!(local_seen.load(Ordering::SeqCst), 0, "a full path does not query its upstream");
    assert!(inner.resolve(&query("company.example", TYPE_A, 2)).is_some());
    assert_eq!(inner.path_inflight[0].load(Ordering::SeqCst), 0, "the slot is returned after the exchange");
    inner.path_inflight[1].store(0, Ordering::SeqCst);
    inner.path_inflight[0].store(PATH_INFLIGHT, Ordering::SeqCst);
    assert!(inner.resolve(&query("company2.example", TYPE_A, 3)).is_none());
    assert!(inner.resolve(&query("b.direct.example", TYPE_A, 4)).is_some());
    assert_eq!((vpn_seen.load(Ordering::SeqCst), local_seen.load(Ordering::SeqCst)), (1, 1));
    assert_eq!(inner.path_inflight[1].load(Ordering::SeqCst), 0);
}

#[test]
fn worker_forwards_large_udp_answers_without_truncation() {
    let message = query("large.example", 16, 7);
    let mut answer = message.clone();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[6..8].copy_from_slice(&[0, 1]);
    let mut text = Vec::new();
    // Stay below Darwin's default UDP send limit; still exceed the old
    // 4096-byte listener buffer while exercising the 128 KiB worker stack.
    for _ in 0..32 { text.push(255); text.extend([b'x'; 255]); }
    answer.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
    answer.extend((text.len() as u16).to_be_bytes()); answer.extend(text);
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let address = server.local_addr().unwrap().to_string();
    let expected = answer.clone();
    let upstream = std::thread::spawn(move || {
        let mut bytes = [0; 512];
        let (n, peer) = server.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], message.as_slice());
        server.send_to(&answer, peer).unwrap();
    });
    let port = free_port();
    let forwarder = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_secs(1), vec!["large.example".into()],
        Upstreams { tunnel: vec![], local: vec![address], physical_if: None, tunnel_if: None }, None,
    );
    forwarder.start().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client.send_to(&query("large.example", 16, 7), ("127.0.0.1", port)).unwrap();
    let mut bytes = vec![0; 65535];
    let (n, _) = client.recv_from(&mut bytes).unwrap();
    assert!(n > 8192);
    assert_eq!(&bytes[..n], expected.as_slice());
    forwarder.stop(); upstream.join().unwrap();
}

#[test]
fn restart_works_before_old_dns_ack_finishes_and_discards_its_answer() {
    let (upstream, _) = fake_udp([203, 0, 113, 9], false);
    let (entered, ready) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let (finished, done) = mpsc::channel();
    let wait = Mutex::new(wait);
    let first = std::sync::atomic::AtomicBool::new(true);
    let hook: AnswerHook = Box::new(move |_, _| {
        if first.swap(false, Ordering::AcqRel) {
            entered.send(()).unwrap();
            wait.lock().unwrap().recv_timeout(Duration::from_secs(3)).unwrap();
            finished.send(()).unwrap();
        }
        true
    });
    let port = free_port();
    let forwarder = Forwarder::with_answer_hook(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(200),
        vec!["direct.example".into()],
        Upstreams { tunnel: vec![], local: vec![format!("127.0.0.1:{upstream}")], physical_if: None, tunnel_if: None },
        None, Some(hook),
    );
    forwarder.start().unwrap();
    let old = UdpSocket::bind("127.0.0.1:0").unwrap();
    old.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    old.send_to(&query("direct.example", TYPE_A, 1), ("127.0.0.1", port)).unwrap();
    ready.recv_timeout(Duration::from_secs(2)).unwrap();
    let old_session = forwarder.listening.lock().unwrap().as_ref().unwrap().replies.clone();
    let began = Instant::now();
    forwarder.stop();
    assert!(began.elapsed() < Duration::from_secs(1), "stop must not wait for an engine acknowledgement");
    forwarder.start().unwrap();
    let new_answer = ask(&query("new.direct.example", TYPE_A, 2), port).unwrap();
    assert_eq!(ipv4_answers(&new_answer), vec![Ipv4Addr::new(203, 0, 113, 9)]);
    // Even a job not yet started when stop ran cannot enter the new
    // session or query its upstream using old work.
    assert!(forwarder.inner.resolve_in_session(&query("direct.example", TYPE_A, 3), Some(&old_session.active)).is_none());
    release.send(()).unwrap();
    done.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(old.recv_from(&mut [0; 512]).is_err(), "old listener must never publish through its successor");
    forwarder.stop();
    assert!(UdpSocket::bind(("127.0.0.1", port)).is_ok());
}

#[test]
fn old_tcp_client_cannot_query_the_restarted_forwarder() {
    let (upstream, queries) = fake_udp([203, 0, 113, 9], false);
    let port = free_port();
    let forwarder = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(200),
        vec!["direct.example".into()],
        Upstreams { tunnel: vec![], local: vec![format!("127.0.0.1:{upstream}")], physical_if: None, tunnel_if: None }, None,
    );
    forwarder.start().unwrap();
    let mut old = TcpStream::connect(("127.0.0.1", port)).unwrap();
    old.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while forwarder.inner.inflight.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < deadline, "TCP client was not accepted");
        std::thread::yield_now();
    }
    forwarder.stop();
    forwarder.start().unwrap();
    write_framed(&mut old, &query("direct.example", TYPE_A, 1)).unwrap();
    assert!(read_framed(&mut old).is_none());
    assert_eq!(queries.load(Ordering::Acquire), 0, "old TCP client must not use the new session's upstream");
    assert!(ask(&query("direct.example", TYPE_A, 2), port).is_some());
    assert_eq!(queries.load(Ordering::Acquire), 1);
    forwarder.stop();
}

#[test]
fn concurrent_start_stop_and_failed_start_leave_no_listener() {
    let port = free_port();
    let forwarder = Arc::new(Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(50), vec![],
        Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None,
    ));
    let users: Vec<_> = (0..4).map(|_| {
        let forwarder = forwarder.clone();
        std::thread::spawn(move || for _ in 0..10 { forwarder.start().unwrap(); forwarder.stop(); })
    }).collect();
    for user in users { user.join().unwrap(); }
    forwarder.stop();
    let occupied = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    assert!(forwarder.start().is_err());
    assert!(!forwarder.inner.settings.read().unwrap().enabled);
    assert!(forwarder.listening.lock().unwrap().is_none());
    drop(occupied);
    forwarder.start().unwrap();
    forwarder.stop();
    assert!(UdpSocket::bind(("127.0.0.1", port)).is_ok());
    assert!(TcpListener::bind(("127.0.0.1", port)).is_ok());
}

#[test]
fn gateway_bootstrap_accepts_an_ordinary_slow_physical_resolver() {
    let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
    let server=UdpSocket::bind("127.0.0.1:0").unwrap();let address=server.local_addr().unwrap().to_string();
    server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let responder=std::thread::spawn(move || {let mut bytes=[0;512];let (n,peer)=server.recv_from(&mut bytes).unwrap();
        std::thread::sleep(Duration::from_millis(350));let mut response=bytes[..n].to_vec();response[2..4].copy_from_slice(&[0x81,0x80]);response[6..8].copy_from_slice(&[0,1]);response.extend([0xc0,12,0,1,0,1,0,0,0,60,0,4,198,51,100,9]);let _=server.send_to(&response,peer);});
    let result=resolve_gateway("gateway.example",&[address],loopback_interface());responder.join().unwrap();
    assert_eq!(result,vec!["198.51.100.9"],"normal mobile RTT must fit within the bootstrap budget");
}

#[test]
fn system_gateway_bootstrap_requires_a_fresh_unheld_verdict() {
    assert!(gateway_system_bootstrap(Some(false)));
    assert!(!gateway_system_bootstrap(Some(true)));
    assert!(!gateway_system_bootstrap(None));
}

#[test]
fn local_dns_conflict_probe_uses_its_private_socket_and_short_budget() {
    let server=crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0)).unwrap();
    server.set_read_timeout(Some(Duration::from_millis(300))).unwrap();let port=server.local_addr().unwrap().port();
    let (tx,rx)=mpsc::channel();
    let worker=std::thread::spawn(move||{let mut bytes=[0;512];if let Ok((n,peer))=server.recv_from(&mut bytes){tx.send(bytes[..n].to_vec()).unwrap();server.send_to(b"busy",peer).unwrap();}});
    let busy=loopback_dns_busy(port,Duration::from_millis(200));worker.join().unwrap();
    assert!(busy,"a local responder must still be classified as port busy");
    assert_eq!(rx.recv().unwrap(),vec![0x41,0x43,1,0,0,1,0,0,0,0,0,0,9,b'l',b'o',b'c',b'a',b'l',b'h',b'o',b's',b't',0,0,1,0,1]);
    let silent=crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0)).unwrap();let start=Instant::now();
    assert!(!loopback_dns_busy(silent.local_addr().unwrap().port(),Duration::from_millis(40)));
    assert!(start.elapsed()<Duration::from_secs(1));
    assert!(!loopback_dns_busy(0,Duration::from_millis(40)));
}

#[test]
fn protected_sites_follow_proxy_rules_and_local_egress_in_proxy_only() {
    let (tunnel_port, tunnel_seen) = fake_udp([198, 51, 100, 40], false);
    let (local_port, _) = fake_udp([203, 0, 113, 9], false);
    let protected = Arc::new(crate::egress_gate::ProtectedSites::new(&[
        crate::egress_gate::SiteGroup { id: 1, sites: vec!["prot.example".into(), "ipcidr:198.51.100.40/32".into()] },
    ]));
    let rules = SplitRules::new(&["prot.example", "direct.example"]).with_protection(Some(protected));
    let forwarder = Forwarder::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        53,
        Duration::from_secs(1),
        vec!["prot.example".into(), "direct.example".into()],
        Upstreams {
            tunnel: vec![format!("127.0.0.1:{tunnel_port}")],
            local: vec![format!("127.0.0.1:{local_port}")],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        },
        None,
    );
    forwarder.set_parsed_rules(rules);
    let inner = forwarder.inner();
    inner.settings.write().unwrap().enabled = true;
    let table = crate::split_proxy::Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080",
        "via:0:domain:via-proxy.prot.example",
        "via:0:ipcidr:198.51.100.40/32",
    ]);
    let routing = crate::split_proxy::Routing::new(table);
    *inner.proxy.write().unwrap() = Some(routing.clone());

    // D1-A: protected name matching a proxy name rule gets our fake IP (no DNS sent).
    let before = tunnel_seen.load(Ordering::SeqCst);
    let ips = ipv4_answers(&inner.resolve(&query("via-proxy.prot.example", TYPE_A, 1)).unwrap());
    assert_eq!(ips.len(), 1);
    assert!(crate::split_proxy::is_fake(ips[0]), "proxy wins for protected name");
    assert_eq!(tunnel_seen.load(Ordering::SeqCst), before);

    // Protected site whose resolved address hits proxy ipcidr rule -> handed to proxy too (D1-A).
    let ips_addr = ipv4_answers(&inner.resolve(&query("only-cisco.prot.example", TYPE_A, 2)).unwrap());
    assert_eq!(ips_addr.len(), 1);
    assert!(crate::split_proxy::is_fake(ips_addr[0]), "proxy address rule also takes protected site");

    // Non-matching proxy table: with Cisco on (local_egress = false), stays on Cisco;
    // with proxy-only (local_egress = true), routed through local relay for exit checking (D2-A).
    let empty_routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::default());
    *inner.proxy.write().unwrap() = Some(empty_routing.clone());
    let ips_vpn = ipv4_answers(&inner.resolve(&query("only-cisco.prot.example", TYPE_A, 3)).unwrap());
    assert_eq!(ips_vpn, vec![Ipv4Addr::new(198, 51, 100, 40)], "Cisco connected: tunnel DNS answers normally");

    let ctl = crate::egress_control::Controller::in_process(
        crate::egress_control::EgressConfig {
            enabled: true,
            prefetch: Some(0),
            groups: vec![crate::egress_control::Group {
                id: 1, name: "P".into(), enabled: true,
                sites: vec!["prot.example".into()], expect: vec!["ZZ".into()], ..Default::default()
            }],
            ..Default::default()
        },
        Arc::new(|_, _| None),
    ).unwrap();
    empty_routing.set_egress(Some(ctl.relay_gate()), true);
    let ips_local = ipv4_answers(&inner.resolve(&query("only-cisco.prot.example", TYPE_A, 4)).unwrap());
    assert_eq!(ips_local.len(), 1);
    assert!(crate::split_proxy::is_fake(ips_local[0]), "proxy-only D2-A routes protected name through local relay");
    let aaaa = inner.resolve(&query("only-cisco.prot.example", TYPE_AAAA, 5)).unwrap();
    assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0, "no IPv6 bypass");
}

/// DESIGN §134.5, over real sockets: programs ask, the company's resolver
/// says nothing, the service notices by itself and is told once; the first
/// answer ends it. No lookup of our own is ever sent for this.
#[test]
fn names_that_get_no_answer_are_noticed_without_asking_anything() {
    static TOLD: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn told(_: std::ffi::c_int) { TOLD.fetch_add(1, Ordering::SeqCst); }
    super::super::unanswered::ac_names_unanswered_listener(told);
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    let _no_tcp = TcpListener::bind(upstream.local_addr().unwrap()).unwrap();
    let server = upstream.local_addr().unwrap().to_string();
    let (answering, asked) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let (says, count) = (Arc::clone(&answering), Arc::clone(&asked));
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = upstream.recv_from(&mut buf) {
            count.fetch_add(1, Ordering::SeqCst);
            if says.load(Ordering::SeqCst) { let _ = upstream.send_to(&answer(&buf[..n], [203, 0, 113, 5], false), from); }
        }
    });
    let port = free_port();
    let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(100), vec![],
        Upstreams { tunnel: vec![server], local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
    forwarder.start().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_millis(600))).unwrap();
    let ask = |name: &str, qtype: u16| {
        client.send_to(&query(name, qtype, 9), ("127.0.0.1", port)).unwrap();
        client.recv(&mut [0u8; 2048]).is_ok()
    };
    for name in ["one.example", "two.example"] { assert!(!ask(name, TYPE_A)); }
    assert!(!ask("one.example", TYPE_A) && !forwarder.inner().names_unanswered(), "the same two names again");
    assert_eq!(TOLD.load(Ordering::SeqCst), 0);
    let before = asked.load(Ordering::SeqCst);
    assert!(!ask("three.example", TYPE_A));
    assert!(forwarder.inner().names_unanswered());
    assert_eq!(TOLD.load(Ordering::SeqCst), 1);
    assert!(!ask("four.example", TYPE_A));
    assert_eq!(TOLD.load(Ordering::SeqCst), 1, "one word per incident, not one per lookup");
    std::thread::sleep(Duration::from_millis(200));
    assert!(asked.load(Ordering::SeqCst) - before <= 4, "only the programs' own lookups go out");
    answering.store(true, Ordering::SeqCst);
    assert!(ask("five.example", TYPE_A));
    assert!(!forwarder.inner().names_unanswered());
    forwarder.stop();
}
