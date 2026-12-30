use super::*;
use std::sync::atomic::AtomicUsize;

fn split_engine(name: &str) -> (Engine, PathBuf) {
    split_engine_with_hooks(name, Hooks {
        state: Box::new(|_, _| {}), terminal: Box::new(|_| {}),
        network_available: Box::new(|| true), physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    })
}
fn split_engine_with_hooks(name: &str, hooks: Hooks) -> (Engine, PathBuf) {
    let support = std::env::temp_dir().join(format!("ac-split-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&support);
    std::fs::create_dir_all(&support).unwrap();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(), boot: Some("test-boot".into()),
        grace: Duration::from_secs(120), pfctl: None,
    }));
    let engine = Engine::new(Config { no_routes: true, test_active: true,
        support_dir: support.to_string_lossy().into_owned(), boot_session: "test-boot".into(),
        script_path: "/usr/bin/true".into(), ..Config::default() }, hooks, guard);
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.physical_gateway = Some("192.168.1.1".into());
        c.forwarder = Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
            Duration::from_millis(50), vec!["direct.example".into()],
            Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None));
    }
    (engine, support)
}
#[test]
fn a_direct_network_another_owner_holds_does_not_hold_the_proxies_back() {
    let (engine,support)=split_engine("proxy-readiness");
    // Every add is refused and the table shows another owner's route.
    engine.shared.routes.test_commands(Box::new(|args| if args.contains(&"add") {1} else {0}),
        crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n198.51.100/24 192.0.2.1 UGSc en0\n".into()});
    {
        let mut c=engine.shared.core.lock().unwrap();
        c.config.allow_networks=vec!["198.51.100.0/24".into()];c.hook_fired=true;
        engine.shared.route_networks_direct(&mut c);
        assert!(c.network_routes_error.is_some());
        assert!(c.proxy_routes_ready,"the physical path is ready although one direct network is not (§80)");
        // The move to a new router is what the proxies do wait for.
        c.routes_need_repoint=true;c.physical_gateway=None;
        engine.shared.route_networks_direct(&mut c);
        assert!(!c.proxy_routes_ready);
    }
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn the_router_is_asked_when_no_gateway_address_is_known() {
    let gateway = Ipv4Addr::new(203, 0, 113, 10);
    let router = Ipv4Addr::new(192, 0, 2, 1);
    assert_eq!(path_probe_target(Some(gateway), Some(router)), Some((gateway, true)));
    assert_eq!(path_probe_target(Some(gateway), None), Some((gateway, true)));
    assert_eq!(path_probe_target(None, Some(router)), Some((router, false)));
    assert_eq!(path_probe_target(None, None), None);
}

#[test]
fn a_failed_gateway_probe_with_the_router_unresolved_says_the_router_is_lost() {
    // 2026-12-18 (§116): the router stopped answering ARP, every relay
    // handshake timed out and the panel only said the connection ended
    // before the tunnel, so the user waited for a phone prompt that could
    // not come. The probe's ARP reading now reaches the panel at once.
    let details = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = details.clone();
    let (engine, support) = split_engine_with_hooks("router-lost", Hooks {
        state: Box::new(move |_, detail| seen.lock().unwrap().push(detail.to_owned())), terminal: Box::new(|_| {}),
        network_available: Box::new(|| true), physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.path_probe = Some(7);
        engine.shared.path_probed(&mut c, 7, Some(false), true, false);
        assert!(c.router_lost);
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_NO_ROUTER));
        assert_eq!(details.lock().unwrap().last().map(String::as_str), Some(LOGIN_NO_ROUTER));
        assert_eq!(login_failure_detail(LOGIN_NO_ROUTER), Some(LOGIN_NO_ROUTER), "the panel and the diagnostics must show it");
        assert_eq!(login_exit_detail(c.router_lost, false, Some(LOGIN_UNREACHABLE)), LOGIN_NO_ROUTER);
        // A gateway that is silent behind a working router stays as before.
        c.path_probe = Some(8);
        engine.shared.path_probed(&mut c, 8, Some(false), false, false);
        assert!(!c.router_lost);
        assert_eq!(login_exit_detail(c.router_lost, false, None), LOGIN_NO_TUNNEL);
        assert_eq!(login_exit_detail(c.router_lost, false, Some(LOGIN_UNREACHABLE)), LOGIN_UNREACHABLE);
        // No gateway address was known, so only the router was asked: a lost
        // one is named just the same, and nothing is claimed about the gateway.
        c.path_probe = Some(10);
        engine.shared.path_probed(&mut c, 10, None, true, false);
        assert_eq!(login_exit_detail(c.router_lost, false, None), LOGIN_NO_ROUTER);
        assert_eq!(c.last_probe_reachable, Some(false), "the gateway's last answer stands");
        c.path_probe = Some(11);
        engine.shared.path_probed(&mut c, 11, None, false, false);
        assert_eq!(login_exit_detail(c.router_lost, false, None), LOGIN_NO_TUNNEL);
        // Once the tunnel exists, an old probe result says nothing.
        c.hook_fired = true;
        c.path_probe = Some(9);
        engine.shared.path_probed(&mut c, 9, Some(false), true, false);
        assert!(!c.router_lost);
    }
    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn a_stop_request_after_the_engine_finished_is_answered_at_once() {
    let stopped=Arc::new(std::sync::atomic::AtomicUsize::new(0));let count=stopped.clone();
    let (engine,support)=split_engine_with_hooks("late-stop",Hooks {
        state:Box::new(|_,_|{}),terminal:Box::new(|_|{}),network_available: Box::new(|| true), physical_network:Box::new(|_|None),
        local_dns:Box::new(|_|vec![]),system_roots:Box::new(||None), verify_bundled_code: Box::new(|_| false),stopped:Box::new(move ||{count.fetch_add(1,Ordering::SeqCst);}),
    });
    let barrier=|engine:&Engine|{let (done,rx)=mpsc::channel();engine.send(Event::Barrier(done));rx.recv_timeout(Duration::from_secs(5)).unwrap();};
    engine.stop(false,true);barrier(&engine);
    assert_eq!(stopped.load(Ordering::SeqCst),1);
    assert!(engine.shared.core.lock().unwrap().finished);
    // The replacement's own stop request, queued behind the first stop.
    engine.stop(true,true);barrier(&engine);
    assert_eq!(stopped.load(Ordering::SeqCst),2,"a late request must not wait for a notice that will never come");
    drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn stop_grace_depends_on_the_current_child_having_reached_a_tunnel() {
    let (engine, support) = split_engine("stop-grace");
    let mut core = engine.shared.core.lock().unwrap();
    assert_eq!(Shared::stop_kill_grace(&core), 1.0);
    core.hook_fired = true;
    assert_eq!(Shared::stop_kill_grace(&core), 3.0);
    core.hook_fired = false;
    core.tunnel_if = Some("utun99".into());
    assert_eq!(Shared::stop_kill_grace(&core), 3.0);
    drop(core);
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

/// A routing table behind the fake route(8) and netstat (§81 tests).
fn fake_kernel(engine: &Engine, rows: &[(&str, &str, &'static str)]) -> Arc<Mutex<std::collections::BTreeMap<String, (String, &'static str)>>> {
    let kernel = Arc::new(Mutex::new(rows.iter().map(|(d, g, f)| (d.to_string(), (g.to_string(), *f))).collect::<std::collections::BTreeMap<_, _>>()));
    let (run, read) = (kernel.clone(), kernel.clone());
    engine.shared.routes.test_route_table(Box::new(move |args| {
        let mut k = run.lock().unwrap();
        match args {
            ["-n", "change", "default", gw] => match k.get_mut("default") { Some(r) => { r.0 = gw.to_string(); 0 } None => 1 },
            ["-n", "change", _, dst, gw] => match k.get_mut(*dst) { Some(r) => { r.0 = gw.to_string(); 0 } None => 1 },
            ["-n", "delete", _, dst] => if k.remove(*dst).is_some() { 0 } else { 1 },
            ["-n", "add", _, dst, gw] => if k.contains_key(*dst) { 1 } else { k.insert(dst.to_string(), (gw.to_string(), "UGHS")); 0 },
            _ => 1,
        }
    }), Box::new(move || {
        let mut text = "Destination Gateway Flags Netif Expire\n".to_string();
        for (d, (g, f)) in read.lock().unwrap().iter() {
            let netif = if g.starts_with("link#") { "utun4" } else { "en0" };
            let shown = d.strip_suffix(".0.0.0/8").map(|a| format!("{a}/8")).unwrap_or_else(|| d.clone());
            text.push_str(&format!("{shown} {g} {f} {netif}\n"));
        }
        crate::network_check::Output { ok: true, text }
    }));
    engine.shared.routes.test_attached_networks(vec![(0xC633_6400, 0xC633_64FF)]); // 198.51.100.0/24
    kernel
}

#[test]
fn routes_a_previous_network_left_in_front_of_the_gateway_and_dns_are_repaired() {
    let (engine, support) = split_engine("path-check");
    // The Mac woke on 198.51.100.0/24; the previous network's router was 192.0.2.1.
    let kernel = fake_kernel(&engine, &[("default", "192.0.2.1", "UGScg"), ("203.0.113.10", "192.0.2.1", "UGHS"),
        ("10.0.0.0/8", "192.0.2.1", "UGSc"), ("203.0.113.77", "192.0.2.1", "UGHS"), ("203.0.113.78", "198.51.100.1", "UGHS")]);
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.physical_gateway = Some("198.51.100.1".into());
        c.config.login_gateways = vec!["203.0.113.10".into()];
        c.local_dns = vec!["10.1.2.3".into()];
        engine.shared.check_paths(&mut c, "换网", false);
    }
    {
        let k = kernel.lock().unwrap();
        assert_eq!(k["default"].0, "198.51.100.1", "a dead default moves to the live router");
        assert_eq!(k["203.0.113.10"].0, "198.51.100.1", "the gateway's host route moves");
        assert!(!k.contains_key("10.0.0.0/8"), "a dead network in front of DNS is removed");
        assert_eq!(k["203.0.113.77"].0, "192.0.2.1", "a dead route nothing depends on is only reported");
    }
    // Escalation: the gateway does not answer over the physical interface.
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.path_probe = Some(7);
        engine.shared.path_probed(&mut c, 6, Some(false), false, false);
        assert!(kernel.lock().unwrap().contains_key("203.0.113.77"), "a stale probe result is ignored");
        engine.shared.path_probed(&mut c, 7, Some(false), false, false);
        assert!(!kernel.lock().unwrap().contains_key("203.0.113.77"), "an unreachable gateway sweeps every dead route");
        assert_eq!(kernel.lock().unwrap()["203.0.113.78"].0, "198.51.100.1", "live routes stay");
        kernel.lock().unwrap().insert("203.0.113.79".into(), ("192.0.2.1".into(), "UGHS"));
        c.path_probe = Some(8);
        engine.shared.path_probed(&mut c, 8, Some(false), false, false);
        assert!(kernel.lock().unwrap().contains_key("203.0.113.79"), "at most one sweep a minute");
        c.path_probe = Some(9);
        engine.shared.path_probed(&mut c, 9, Some(true), false, false);
        assert!(c.path_probe.is_none());
    }
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn an_unchanged_state_is_handed_to_the_service_once() {
    let notices=Arc::new(Mutex::new(Vec::<String>::new()));let output=notices.clone();
    let (engine,support)=split_engine_with_hooks("report-dedupe",Hooks {
        state:Box::new(move |_,detail|output.lock().unwrap().push(detail.into())),
        terminal:Box::new(|_|{}),network_available: Box::new(|| true), physical_network:Box::new(|_|None),local_dns:Box::new(|_|vec![]),
        system_roots:Box::new(||None), verify_bundled_code: Box::new(|_| false),stopped:Box::new(||{}),
    });
    {
        let c=engine.shared.core.lock().unwrap();
        for _ in 0..50 {engine.shared.report(&c,"部分直连路由安装失败");}
        engine.shared.report(&c,"tunnel up");engine.shared.report(&c,"部分直连路由安装失败");
    }
    assert_eq!(*notices.lock().unwrap(),vec!["部分直连路由安装失败","tunnel up","部分直连路由安装失败"]);
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn successful_split_recovery_replaces_a_stale_warning_without_repeated_pushes() {
    let notices=Arc::new(Mutex::new(Vec::<String>::new()));let output=notices.clone();
    let (engine,support)=split_engine_with_hooks("warning-recovery",Hooks {
        state:Box::new(move |_,detail|output.lock().unwrap().push(detail.into())),
        terminal:Box::new(|_|{}),network_available: Box::new(|| true), physical_network:Box::new(|_|None),local_dns:Box::new(|_|vec![]),
        system_roots:Box::new(||None), verify_bundled_code: Box::new(|_| false),stopped:Box::new(||{}),
    });
    let (message,quiet,preserved)={let mut c=engine.shared.core.lock().unwrap();
        c.pf_error=Some("直连例外清理失败，网络保护状态未确认".into());
        engine.shared.report(&c,c.pf_error.as_deref().unwrap());
        assert!(engine.shared.sync_split_routes(&mut c));assert!(c.pf_error.is_none());
        let message=notices.lock().unwrap().last().cloned().unwrap();
        let before=notices.lock().unwrap().len();
        for _ in 0..4 {assert!(engine.shared.sync_split_routes(&mut c));}
        let quiet=notices.lock().unwrap().len()==before;
        c.pf_error=Some("prior split error".into());c.network_routes_error=Some("直连网段仍待核验".into());
        assert!(engine.shared.sync_split_routes(&mut c));
        let preserved=notices.lock().unwrap().last().is_some_and(|detail|detail=="直连网段仍待核验");
        (message,quiet,preserved)
    };
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
    assert!(!message.contains("失败")&&!message.contains("未确认"),"a recovered structured error must not leave the old status detail visible");
    assert!(quiet,"healthy synchronizations must not add state pushes or wakeups");
    assert!(preserved,"successful host-route recovery cannot hide another pending network error");
}
/// Everything sent so far has been handled and published.
fn barrier(engine: &Engine) {
    let (done, rx) = mpsc::channel();
    engine.send(Event::Barrier(done));
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
}
/// A DNS worker with an answer of its own.
fn commit(engine: &Engine, answer: dns_forwarder::Observation) -> bool {
    barrier(engine);
    let source = engine.info().dns_source.upgrade();
    let epoch = answer.epoch;
    engine.shared.gate.commit(answer, &|| source.as_ref().is_some_and(|inner| inner.current(epoch, None)), || engine.send(Event::Converge))
}
fn dns_event(engine: &Engine, epoch: u64, name: &str, direct: bool) -> bool {
    let ip = Ipv4Addr::new(203, 0, 113, 9);
    commit(engine, dns_forwarder::Observation {
        epoch, name: name.into(), entry: direct.then(|| name.into()),
        addresses: vec![ip], direct: if direct { vec![ip] } else { vec![] },
    })
}
#[test]
fn queued_rule_removal_revokes_route_pf_and_rejects_late_reply() {
    let (engine, support) = split_engine("remove");
    let epoch = engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(dns_event(&engine, epoch, "direct.example", true));
    assert_eq!(engine.shared.routes.addresses(), vec!["203.0.113.9"]);
    assert_eq!(engine.shared.guard.direct_addresses_locked(), vec!["203.0.113.9"]);
    engine.update_direct_domains(vec![]);
    assert!(!dns_event(&engine, epoch, "direct.example", true), "old query must stay invalid after removal");
    assert!(engine.shared.routes.addresses().is_empty());
    assert!(engine.shared.guard.direct_addresses_locked().is_empty());
    assert!(!std::fs::read_to_string(support.join(crate::route_owner::LEDGER)).unwrap().contains("203.0.113.9"));
    engine.stop(false, false);
    assert!(!dns_event(&engine, epoch, "direct.example", true));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn socket_late_answers_cannot_restore_revoked_routes_or_cross_dns_sessions() {
    use std::net::{TcpListener, TcpStream};

    fn reply(query: &[u8], last: u8) -> Vec<u8> {
        let mut answer = query.to_vec();
        answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, last]);
        answer
    }
    fn request(tcp: bool, query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 15353);
        if tcp {
            let socket = crate::child_io::socket(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).ok()?;
            socket.connect_timeout(&socket2::SockAddr::from(address), Duration::from_secs(1)).ok()?;
            let mut peer: TcpStream = socket.into();
            peer.set_read_timeout(Some(timeout)).ok()?;
            peer.set_write_timeout(Some(Duration::from_secs(1))).ok()?;
            dns_forwarder::write_framed(&mut peer, query).ok()?;
            dns_forwarder::read_framed(&mut peer)
        } else {
            let peer = crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).ok()?;
            peer.set_read_timeout(Some(timeout)).ok()?;
            peer.send_to(query, address).ok()?;
            let mut bytes = [0; 512];
            let n = peer.recv(&mut bytes).ok()?;
            Some(bytes[..n].to_vec())
        }
    }
    // The production engine listener uses this test-only high port. No
    // real resolver, routing command or PF command is used by this test.
    let reservation = crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 15353)).unwrap();
    let tcp_reservation = crate::child_io::creation(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 15353))).unwrap();
    drop((reservation, tcp_reservation));
    for client_tcp in [false, true] {
        for upstream_tcp in [false, true] {
            for change in ["rules", "upstreams", "listener"] {
                // A random UDP port may already carry another test's TCP
                // socket; pick again until both protocols bind.
                let (udp, tcp) = (0..200).find_map(|_| {
                    let udp = crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).ok()?;
                    let address = udp.local_addr().ok()?;
                    let tcp = crate::child_io::creation(|| TcpListener::bind(address)).ok()?;
                    Some((udp, tcp))
                }).expect("a loopback port free for both UDP and TCP");
                udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let server = udp.local_addr().unwrap();
                tcp.set_nonblocking(true).unwrap();
                let (seen_tx, seen_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let upstream = std::thread::spawn(move || {
                    for round in 0..3 {
                        let mut bytes = [0; 512];
                        let (n, from) = udp.recv_from(&mut bytes).unwrap();
                        let mut query = bytes[..n].to_vec();
                        let mut stream = if upstream_tcp {
                            let mut truncated = query.clone();
                            truncated[2..12].copy_from_slice(&[0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
                            udp.send_to(&truncated, from).unwrap();
                            let deadline = Instant::now() + Duration::from_secs(2);
                            let mut peer = loop {
                                match crate::child_io::accept(&tcp) {
                                    Ok((peer, _)) => break peer,
                                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                        assert!(Instant::now() < deadline, "TCP fallback did not arrive");
                                        std::thread::sleep(Duration::from_millis(5));
                                    }
                                    Err(error) => panic!("TCP fallback: {error}"),
                                }
                            };
                            peer.set_nonblocking(false).unwrap();
                            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                            peer.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                            query = dns_forwarder::read_framed(&mut peer).unwrap();
                            Some(peer)
                        } else { None };
                        if round == 1 {
                            seen_tx.send(()).unwrap();
                            release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                        }
                        let answer = reply(&query, [9, 19, 29][round]);
                        if let Some(peer) = &mut stream {
                            dns_forwarder::write_framed(peer, &answer).unwrap();
                        } else {
                            udp.send_to(&answer, from).unwrap();
                        }
                    }
                });
                let (engine, support) = split_engine(&format!("wire-{client_tcp}-{upstream_tcp}-{change}"));
                let upstreams = || Upstreams {
                    tunnel: vec![server.to_string()], local: vec![server.to_string()],
                    physical_if: None,
                    tunnel_if: Some(if cfg!(target_os = "macos") { "lo0" } else { "lo" }.into()),
                };
                {
                    let mut c = engine.shared.core.lock().unwrap();
                    c.config.direct_domains = Some(vec!["full:direct.example".into()]);
                    c.config.test_dns_port = 15353;
                    engine.shared.start_forwarder(&mut c);
                    c.forwarder.as_ref().unwrap().set_upstreams(upstreams());
                }
                let query = crate::on_demand::dns_query("direct.example").unwrap();
                assert_eq!(dns_forwarder::ipv4_answers(&request(client_tcp, &query, Duration::from_secs(3)).unwrap()),
                    vec![Ipv4Addr::new(203, 0, 113, 9)]);
                assert_eq!(engine.shared.routes.addresses(), vec!["203.0.113.9"]);
                assert_eq!(engine.shared.guard.direct_addresses_locked(), vec!["203.0.113.9"]);
                let pending_query = query.clone();
                let pending = std::thread::spawn(move || request(client_tcp, &pending_query, Duration::from_millis(400)));
                seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                if change == "rules" {
                    engine.update_direct_domains(vec![]);
                    assert!(!dns_event(&engine, 0, "barrier.example", false));
                } else {
                    let c = engine.shared.core.lock().unwrap();
                    let forwarder = c.forwarder.as_ref().unwrap();
                    if change == "upstreams" { forwarder.set_upstreams(upstreams()); }
                    else { forwarder.stop(); forwarder.start().unwrap(); }
                }
                release_tx.send(()).unwrap();
                let late = pending.join().unwrap();
                let stale_route = engine.shared.routes.addresses().contains(&"203.0.113.19".into());
                let stale_permit = engine.shared.guard.direct_addresses_locked().contains(&"203.0.113.19".into());
                let journal = std::fs::read_to_string(support.join(crate::route_owner::LEDGER)).unwrap();
                let withdrawn = !engine.shared.routes.addresses().contains(&"203.0.113.9".into());
                let fresh = request(client_tcp, &query, Duration::from_secs(3));
                upstream.join().unwrap();
                engine.stop(false, false);
                assert!(!dns_event(&engine, 0, "barrier.example", false));
                drop(engine);
                std::fs::remove_dir_all(support).unwrap();
                assert!(late.is_none(), "old DNS answer reached {client_tcp}/{upstream_tcp}/{change} client");
                assert!(!stale_route && !stale_permit && !journal.contains("203.0.113.19"),
                    "late answer recreated a route, PF permission or journal entry");
                assert!(change != "rules" || withdrawn, "rule removal did not retire the original route");
                let fresh = fresh.unwrap_or_else(|| panic!("no fresh DNS answer for {client_tcp}/{upstream_tcp}/{change}"));
                assert_eq!(dns_forwarder::ipv4_answers(&fresh), vec![Ipv4Addr::new(203, 0, 113, 29)],
                    "a fresh query must still work after the transition");
            }
        }
    }
}
#[test]
fn vpn_observation_revokes_shared_ip_before_ack_and_protection_rearm() {
    let (engine, support) = split_engine("shared");
    let epoch = engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(dns_event(&engine, epoch, "direct.example", true));
    assert!(dns_event(&engine, epoch, "vpn.example", false));
    assert!(engine.shared.routes.addresses().is_empty());
    assert!(engine.shared.guard.direct_addresses_locked().is_empty());
    // Reconciliation after a guard release cannot resurrect stale IPs.
    engine.shared.guard.release(Some(&engine.holder()), network_guard::reason::USER);
    {
        let mut c = engine.shared.core.lock().unwrap();
        assert!(engine.shared.sync_split_routes(&mut c));
        assert!(c.split_addresses.is_empty());
    }
    engine.stop(false, false);
    assert!(!dns_event(&engine, epoch, "direct.example", true));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}
#[test]
fn login_progress_distinguishes_http_reply_and_cstp_from_tunnel_readiness() {
    let reports = Arc::new(Mutex::new(Vec::new()));
    let sink = reports.clone();
    let (engine, support) = split_engine_with_hooks("login-progress", Hooks {
        state: Box::new(move |state, detail| sink.lock().unwrap().push((state, detail.to_owned()))),
        terminal: Box::new(|_| {}), network_available: Box::new(|| true),
        physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.driver.start();
        c.driver.on_authenticated();
        c.driver.on_auth_outcome(AuthOutcome::NeedsApproval);
        c.credential_sent_at_ms = Some(engine.shared.now_ms());
        engine.shared.handle_line(&mut c, "Got HTTP response: HTTP/1.1 200 OK", true);
        let auth = state_code(SessionStatus::Authenticating);
        assert_eq!(*reports.lock().unwrap(), [(auth, "approval answered".to_owned())]);
        let request = "> CONNECT /CSCOSSLC/tunnel HTTP/1.1";
        let ok = "Got CONNECT response: HTTP/1.1 200 OK";
        let complete = "CSTP connected. DPD 30, Keepalive 20";
        for line in [request, "Got CONNECT response: HTTP/1.1 403 Forbidden", complete, request, ok] {
            engine.shared.handle_line(&mut c, line, true);
        }
        assert_eq!(reports.lock().unwrap().len(), 1, "an incomplete negotiation cannot advance progress");
        engine.shared.handle_line(&mut c, complete, true);
        engine.shared.handle_line(&mut c, complete, true);
        assert_eq!(*reports.lock().unwrap(), [(auth, "approval answered".to_owned()), (auth, TUNNEL_NEGOTIATED.to_owned())]);
        assert!(!c.hook_fired);
        assert_eq!(c.driver.state, SessionStatus::Authenticating);
        c.stop_requested = true;
        for line in [request, ok, complete] { engine.shared.handle_line(&mut c, line, true); }
        assert_eq!(reports.lock().unwrap().len(), 2, "a stopping session cannot re-show the card");
    }
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn script_tun_reconnect_requires_new_transport_before_reusing_the_device() {
    let reports = Arc::new(Mutex::new(Vec::new()));
    let sink = reports.clone();
    let (engine, support) = split_engine_with_hooks("script-tun-reconnect", Hooks {
        state: Box::new(move |state, detail| sink.lock().unwrap().push((state, detail.to_owned()))),
        terminal: Box::new(|_| {}),
        network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))),
        local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None),
        verify_bundled_code: Box::new(|_| false),
        stopped: Box::new(|| {}),
    });
    let iface = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
    let connected = state_code(SessionStatus::Connected);
    let reconnecting = state_code(SessionStatus::Reconnecting);
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.script_tun = true;
        c.child = Some(Child { pid: i32::MAX, generation: c.generation, alive: Arc::new(AtomicBool::new(true)) });
        c.driver.start();
        c.driver.on_authenticated();
        engine.shared.handle_hook(&mut c, &format!("connect tun={iface} gateway=198.51.100.7 phys=en0 physgw=192.0.2.1"));
        assert_eq!(reports.lock().unwrap().last().unwrap().0, connected);

        engine.shared.handle_line(&mut c, "sleep 10s, remaining timeout 300s", true);
        assert!(c.tunnel_retrying);
        assert!(c.tunnel_if.is_none());
        assert_eq!(reports.lock().unwrap().last().unwrap().0, reconnecting);
        engine.shared.refresh_network(&mut c);
        assert!(c.tunnel_if.is_none(), "physical network alone cannot recover the transport");

        for line in [cstp_dns::CONNECT_REQUEST, "Got CONNECT response: HTTP/1.1 401 Unauthorized",
                     "CSTP connected. DPD 30, Keepalive 20"] {
            engine.shared.handle_line(&mut c, line, true);
        }
        assert!(c.tunnel_retrying);
        assert!(c.tunnel_if.is_none());

        for line in [cstp_dns::CONNECT_REQUEST, "Got CONNECT response: HTTP/1.1 200 OK", "X-CSTP-DNS: 192.0.2.9"] {
            engine.shared.handle_line(&mut c, line, true);
        }
        assert!(c.tunnel_if.is_none(), "response headers alone cannot recover the transport");
        engine.shared.handle_line(&mut c, "CSTP connected. DPD 30, Keepalive 20", true);
        assert_eq!(c.tunnel_if.as_deref(), Some(iface));
        assert_eq!(c.tunnel_dns, ["192.0.2.9"]);
        assert!(!c.tunnel_retrying);
        assert_eq!(reports.lock().unwrap().last().unwrap().0, connected);
        c.stop_requested = true;
        engine.shared.handle_line(&mut c, "sleep 10s, remaining timeout 300s", true);
        assert!(!c.tunnel_retrying, "stopped children cannot start a reconnect");
        c.child.take();
    }
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn reconnect_uses_current_cstp_dns_even_if_the_script_reports_the_initial_servers() {
    let (engine, support) = split_engine("cstp-dns");
    let mut c = engine.shared.core.lock().unwrap();
    let upstream = crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let iface = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
    c.forwarder = Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), port,
        Duration::from_millis(400), vec![],
        Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None));
    let dns = c.forwarder.as_ref().unwrap().inner().clone();
    let receive = |c: &mut Core, dns: Option<&str>| {
        for line in ["> CONNECT /CSCOSSLC/tunnel HTTP/1.1", "Got CONNECT response: HTTP/1.1 200 OK"] {
            engine.shared.handle_line(c, line, true);
        }
        if let Some(server) = dns {
            engine.shared.handle_line(c, &format!("X-CSTP-DNS: {server}"), true);
        }
        engine.shared.handle_line(c, "CSTP connected. DPD 30, Keepalive 20", true);
    };
    receive(&mut c, Some("192.0.2.11"));
    engine.shared.handle_hook(&mut c, &format!("connect tun={iface} gateway=198.51.100.1 dns=192.0.2.11"));
    engine.shared.handle_hook(&mut c, "attempt-reconnect");
    receive(&mut c, Some("127.0.0.1"));
    engine.shared.handle_hook(&mut c, &format!("reconnect tun={iface} dns=192.0.2.11"));
    let refreshed = c.tunnel_dns.clone();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 512];
        let (len, peer) = upstream.recv_from(&mut bytes).unwrap();
        let mut answer = bytes[..len].to_vec();
        answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 29]);
        upstream.send_to(&answer, peer).unwrap();
    });
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04site\x07example\x00\x00\x01\x00\x01";
    let answer = dns.resolve(query);
    // In script-tun mode the still-running gate gets no second hook.
    receive(&mut c, Some("192.0.2.33"));
    let without_hook = c.tunnel_dns.clone();
    engine.shared.handle_hook(&mut c, "attempt-reconnect");
    receive(&mut c, None);
    engine.shared.handle_hook(&mut c, &format!("reconnect tun={iface} dns=192.0.2.11"));
    let withdrawn = c.tunnel_dns.clone();
    let after_withdrawal = dns.resolve(query);
    drop(c);
    engine.stop(false, false);
    let (done, stopped) = mpsc::channel();
    engine.send(Event::Barrier(done));
    stopped.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
    assert_eq!(refreshed, ["127.0.0.1"], "old hook env replaced the newly negotiated upstream");
    server.join().unwrap();
    assert_eq!(dns_forwarder::ipv4_answers(&answer.expect("the new upstream answered")),
               [Ipv4Addr::new(203, 0, 113, 29)]);
    assert!(withdrawn.is_empty(), "an explicitly withdrawn upstream was reinstated");
    assert!(after_withdrawal.is_none());
    assert_eq!(without_hook, ["192.0.2.33"]);
}

#[test]
fn reconnect_and_network_change_invalidate_vpn_dns_interface() {
    let (engine, support) = split_engine("reconnect");
    let mut c = engine.shared.core.lock().unwrap();
    c.last_pf = Some(("utun5".into(), vec!["198.51.100.1".into()]));
    c.tunnel_if = Some("utun5".into());
    engine.shared.update_forwarder(&c);
    let epoch = c.forwarder.as_ref().unwrap().epoch();
    engine.shared.handle_hook(&mut c, "attempt-reconnect");
    assert_eq!(c.tunnel_if, None);
    assert!(!c.forwarder.as_ref().unwrap().is_current(epoch));
    engine.shared.handle_hook(&mut c, "reconnect");
    assert_eq!(c.tunnel_if.as_deref(), Some("utun5"));
    engine.shared.handle_hook(&mut c, "reconnect tun=utun6 dns=10.2.2.2");
    assert_eq!(c.tunnel_if.as_deref(), Some("utun6"));
    assert_eq!(c.tunnel_dns, vec!["10.2.2.2"]);
    let epoch = c.forwarder.as_ref().unwrap().epoch();
    engine.shared.follow_network(&mut c, "192.168.2.1", "en5", false);
    assert_eq!(c.tunnel_if, None, "new physical path cannot silently reuse an unconfirmed VPN interface");
    assert!(!c.forwarder.as_ref().unwrap().is_current(epoch));
    drop(c);
    engine.stop(false, false);
    assert!(!dns_event(&engine, epoch, "direct.example", true));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn unchanged_interface_and_gateway_still_refresh_changed_dns_and_invalidate_old_answers() {
    let facts = Arc::new(Mutex::new(Some(("192.168.1.1".into(), "en0".into()))));
    let dns = Arc::new(Mutex::new(vec!["192.168.1.2".into(), "192.168.1.3".into()]));
    let f = facts.clone(); let d = dns.clone();
    let (engine, support) = split_engine_with_hooks("dns-only", Hooks {
        state: Box::new(|_, _| {}), terminal: Box::new(|_| {}),
        network_available: Box::new(|| true), physical_network: Box::new(move |_| f.lock().unwrap().clone()),
        local_dns: Box::new(move |_| d.lock().unwrap().clone()),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    let epoch = {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.physical_if = "en0".into(); c.watching = true;
        c.local_dns = vec!["192.168.1.1".into()]; c.tunnel_if = Some("utun5".into());
        engine.shared.update_forwarder(&c); c.forwarder.as_ref().unwrap().epoch()
    };
    engine.network_changed();
    assert!(!dns_event(&engine, epoch, "direct.example", true));
    {
        let mut c = engine.shared.core.lock().unwrap();
        assert_eq!(c.local_dns, *dns.lock().unwrap());
        assert_eq!(c.tunnel_if.as_deref(), Some("utun5"), "DNS-only updates do not falsely disconnect the VPN");
        let epoch = c.forwarder.as_ref().unwrap().epoch();
        engine.shared.refresh_network(&mut c);
        assert!(c.forwarder.as_ref().unwrap().is_current(epoch), "same facts do not churn configuration");
        *facts.lock().unwrap() = None; // sleep/offline: no physical service
        engine.shared.refresh_network(&mut c);
        assert!(c.local_dns.is_empty() && c.tunnel_if.is_none() && c.physical_gateway.is_none());
        assert!(!c.forwarder.as_ref().unwrap().is_current(epoch));
    }
    engine.stop(false, false); assert!(!dns_event(&engine, epoch, "direct.example", true));
    drop(engine); std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn sinkhole_and_local_dns_answers_cannot_install_routes_or_poison_other_names() {
    let (engine,support)=split_engine("special-addresses");
    engine.shared.routes.test_commands(Box::new(|_|panic!("special answer must not mutate routes")),crate::network_check::Output::default());
    let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    for ip in ["0.0.0.0","127.0.0.1","127.0.0.2","169.254.1.2","224.0.0.1","255.255.255.255"] {
        let ip=ip.parse().unwrap();
        let answered=commit(&engine,dns_forwarder::Observation { epoch,name:"direct.example".into(),entry:Some("direct.example".into()),addresses:vec![ip],direct:vec![ip] });
        assert!(answered);
        assert!(engine.shared.routes.addresses().is_empty()); assert!(engine.shared.guard.direct_addresses_locked().is_empty());
        assert!(dns_event(&engine,epoch,"vpn.example",false));
    }
    engine.stop(false,false); assert!(!dns_event(&engine,0,"old.example",true));
    drop(engine); std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn static_network_add_and_delete_failures_are_retried_without_changing_intent() {
    let (engine,support)=split_engine("network-retries");
    let fail=Arc::new(AtomicBool::new(true));let f=fail.clone();
    let adds=Arc::new(std::sync::atomic::AtomicUsize::new(0));let counted=adds.clone();
    engine.shared.routes.test_commands(Box::new(move |args|{if args.contains(&"add"){counted.fetch_add(1,Ordering::SeqCst);} if f.load(Ordering::SeqCst){1}else{0}}),
        crate::network_check::Output {ok:true,text:"Destination Gateway Flags Netif Expire\n".into()});
    {
        let mut c=engine.shared.core.lock().unwrap();c.config.allow_networks=vec!["198.51.100.0/24".into()];
        engine.shared.route_networks_direct(&mut c);assert!(c.routed_networks.is_empty());assert!(c.network_routes_error.is_some());
        // A failed network waits like a failed host address: further
        // routing events within the backoff issue no command (§80).
        for _ in 0..5 {engine.shared.route_networks_direct(&mut c);}
        assert_eq!(adds.load(Ordering::SeqCst),1);
        for retry in c.network_retries.values_mut(){retry.until=Instant::now()-Duration::from_secs(1);}
        fail.store(false,Ordering::SeqCst);engine.shared.route_networks_direct(&mut c);
        assert!(c.routed_networks.contains("198.51.100.0/24"));assert!(c.network_routes_error.is_none());
        let f=fail.clone();
        engine.shared.routes.test_commands(Box::new(move |_|if f.load(Ordering::SeqCst){1}else{0}),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n198.51.100/24 192.168.1.1 UGSc en0\n".into()});
        c.config.allow_networks.clear();fail.store(true,Ordering::SeqCst);engine.shared.route_networks_direct(&mut c);
        assert!(c.routed_networks.contains("198.51.100.0/24"));assert!(c.network_routes_error.is_some());
        fail.store(false,Ordering::SeqCst);engine.shared.route_networks_direct(&mut c);
        assert!(c.routed_networks.is_empty());assert!(c.network_routes_error.is_none());
    }
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
}

/// Two cards behind one router (2026-12-29): a route's card is the kernel's
/// choice. Rows are destination → (router, card).
type Rows = Arc<Mutex<std::collections::BTreeMap<String, (String, String)>>>;
fn two_card_kernel(engine: &Engine, lands_on: Arc<Mutex<&'static str>>, refuse: Arc<Mutex<&'static str>>) -> (Rows, Arc<AtomicUsize>) {
    let rows: Rows = Arc::default();
    let writes = Arc::new(AtomicUsize::new(0));
    let (run, read, count) = (rows.clone(), rows.clone(), writes.clone());
    let unreadable = refuse.clone();
    engine.shared.routes.test_route_table(Box::new(move |args| {
        count.fetch_add(1, Ordering::SeqCst);
        if args.contains(&*refuse.lock().unwrap()) { return 1; }
        let mut rows = run.lock().unwrap();
        match args {
            ["-n", "add", _, dst, gw] if !rows.contains_key(*dst) => { rows.insert(dst.to_string(), (gw.to_string(), lands_on.lock().unwrap().to_string())); 0 }
            ["-n", "change", _, dst, gw] if rows.contains_key(*dst) => { rows.insert(dst.to_string(), (gw.to_string(), lands_on.lock().unwrap().to_string())); 0 }
            ["-n", "delete", _, dst] if rows.remove(*dst).is_some() => 0,
            _ => 1,
        }
    }), Box::new(move || {
        if *unreadable.lock().unwrap() == "table" { return crate::network_check::Output::default(); }
        let mut text = "Destination Gateway Flags Netif Expire\n".to_string();
        for (dst, (gw, card)) in read.lock().unwrap().iter() { text += &format!("{dst} {gw} UGHS {card}\n"); }
        crate::network_check::Output { ok: true, text }
    }));
    (rows, writes)
}

#[test]
fn a_route_that_will_not_move_is_replaced_and_only_an_unreadable_table_waits() {
    let (engine,support)=split_engine("repoint-retry");
    let refuse=Arc::new(Mutex::new("none"));
    let (rows,_)=two_card_kernel(&engine,Arc::new(Mutex::new("en0")),refuse.clone());
    let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    engine.shared.core.lock().unwrap().config.physical_if="en0".into();
    assert!(dns_event(&engine,epoch,"direct.example",true));
    let mut c=engine.shared.core.lock().unwrap();
    c.physical_gateway=Some("192.168.2.1".into());c.routes_need_repoint=true;
    *refuse.lock().unwrap()="table";
    assert!(!engine.shared.sync_split_routes(&mut c));assert!(c.routes_need_repoint&&c.network_routes_error.is_some(),"nothing is known without the table");
    // The move itself is refused: that route goes and comes back on the new
    // router, nothing else has to wait for it.
    *refuse.lock().unwrap()="change";
    assert!(engine.shared.sync_split_routes(&mut c));assert!(!c.routes_need_repoint);
    engine.shared.route_networks_direct(&mut c);assert!(c.network_routes_error.is_none());
    assert_eq!(rows.lock().unwrap()["203.0.113.9"].0,"192.168.2.1");
    assert!(std::fs::read_to_string(support.join(crate::route_owner::LEDGER)).unwrap().contains("203.0.113.9 192.168.2.1"));
    drop(c);engine.stop(false,false);barrier(&engine);drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn watcher_withdraws_drifted_host_permission_and_reinstalls_only_after_conflict_clears() {
    let (engine, support) = split_engine("route-drift");
    let epoch = engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(dns_event(&engine, epoch, "direct.example", true));
    let ip = "203.0.113.9";
    let current = "192.168.1.1";
    let foreign = "192.0.2.77";
    let observed = Arc::new(Mutex::new(Some(foreign.to_owned())));
    let read = observed.clone();
    let write = observed.clone();
    engine.shared.routes.test_route_table(Box::new(move |args| {
        assert!(args.contains(&"add"), "a replaced route must never be changed or deleted");
        let mut installed = write.lock().unwrap();
        if installed.is_some() { return 1; }
        *installed = Some(current.into());
        0
    }), Box::new(move || {
        let mut text = "Destination Gateway Flags Netif Expire\n".to_string();
        if let Some(via) = &*read.lock().unwrap() { text += &format!("{ip} {via} UGHS en0\n"); }
        crate::network_check::Output { ok: true, text }
    }));
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.hook_fired = true;
        c.tunnel_if = Some("lo0".into());
        c.config.physical_if = "en0".into();
        c.last_route_audit = Instant::now() - Duration::from_secs(61);
        engine.shared.audit_direct_routes(&mut c, current, "en0");
        assert_eq!(observed.lock().unwrap().as_deref(), Some(foreign));
        assert!(engine.shared.routes.addresses().is_empty());
        assert!(!c.split_addresses.contains(ip));
        assert!(!engine.shared.guard.direct_contains(ip));
        assert!(c.split_needs_sync);
    }
    assert!(engine.check_expected().unwrap().0.routes.contains(&ip.to_string()), "pending conflict stays visible in diagnostics");
    {
        *observed.lock().unwrap() = None;
        let mut c = engine.shared.core.lock().unwrap();
        c.reset_direct_retries();
        assert!(engine.shared.sync_split_routes(&mut c));
        assert_eq!(observed.lock().unwrap().as_deref(), Some(current));
        assert!(engine.shared.guard.direct_contains(ip));
        // The fixture now models a native disappearance; teardown has no
        // permission to delete a successor and needs no real OS command.
        *observed.lock().unwrap() = None;
    }
    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn connect_rechecks_routes_after_unknown_gateway_or_interface_only_change() {
    let (engine,support)=split_engine("hook-path-recheck");
    let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(dns_event(&engine,epoch,"direct.example",true));
    {
        let mut c=engine.shared.core.lock().unwrap();c.physical_gateway=None;
        engine.shared.handle_hook(&mut c,"connect tun=lo0 gateway=198.51.100.1 phys=en0 physgw=192.168.2.1");
        assert!(!c.routes_need_repoint);
        assert!(std::fs::read_to_string(support.join(crate::route_owner::LEDGER)).unwrap().contains("203.0.113.9 192.168.2.1"));
        // Same gateway, different physical interface: the journal must
        // be checked again, not skipped because the address is unchanged.
        let path=support.join(crate::route_owner::LEDGER);std::fs::remove_file(&path).unwrap();std::fs::create_dir(&path).unwrap();
        engine.shared.handle_hook(&mut c,"connect tun=lo0 gateway=198.51.100.1 phys=en5 physgw=192.168.2.1");
        assert!(c.routes_need_repoint);assert!(c.network_routes_error.is_some());
        std::fs::remove_dir(&path).unwrap();
    }
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn optional_route_failure_keeps_initial_and_reenabled_base_protection() {
    use std::os::unix::fs::PermissionsExt;
    let support=std::env::temp_dir().join(format!("ac-base-protection-{}",std::process::id()));
    let _=std::fs::remove_dir_all(&support);std::fs::create_dir_all(&support).unwrap();
    let tool=support.join("pfctl-stub");
    std::fs::write(&tool,"#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *delete*|*replace*|*flush*) [ ! -f \"$0.fail\" ] || exit 1 ;;\n  *'-f -') cat >/dev/null ;;\nesac\nexit 0\n").unwrap();
    std::fs::set_permissions(&tool,std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard=Arc::new(Guard::new(network_guard::Settings {support_dir:support.clone(),boot:Some("B1".into()),grace:Duration::from_secs(120),pfctl:Some(tool.to_string_lossy().into())}));
    guard.owner_attached();
    let engine=Engine::new(Config {no_routes:true,test_active:true,support_dir:support.to_string_lossy().into(),boot_session:"B1".into(),script_path:"/usr/bin/true".into(),drop_protection:true,..Config::default()},Hooks {
        state:Box::new(|_,_|{}),terminal:Box::new(|_|{}),network_available: Box::new(|| true), physical_network:Box::new(|_|None),local_dns:Box::new(|_|vec![]),system_roots:Box::new(||None), verify_bundled_code: Box::new(|_| false),stopped:Box::new(||{}),
    },guard);
    {
        let mut c=engine.shared.core.lock().unwrap();c.physical_gateway=Some("192.168.1.1".into());
        c.forwarder=Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0),53,Duration::from_millis(50),vec!["direct.example".into()],Upstreams {tunnel:vec![],local:vec![],physical_if:None,tunnel_if:None},None));
    }
    engine.shared.routes.test_commands(Box::new(|_|1),crate::network_check::Output::default());
    let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(!dns_event(&engine,epoch,"direct.example",true));
    {
        let mut c=engine.shared.core.lock().unwrap();
        engine.shared.handle_hook(&mut c,"connect tun=lo0 gateway=198.51.100.1 phys=en0 physgw=192.168.1.1");
        assert!(engine.shared.guard.is_holding_locked(),"optional failure must not skip base PF");
        assert!(c.last_pf.is_some());
        assert!(engine.shared.guard.direct_addresses_locked().is_empty(),"failed optional installs must grant no dynamic address");
        assert!(c.route_error.as_deref().unwrap().contains("直连路由安装失败"));
        assert!(c.pf_error.is_none(),"a route failure is not a firewall failure (§80)");
        engine.shared.update_drop_protection(&mut c,false);assert!(!engine.shared.guard.is_holding_locked());
        engine.shared.update_drop_protection(&mut c,true);assert!(engine.shared.guard.is_holding_locked());
        engine.shared.gate.forget();
        engine.shared.load_pf(&mut c,Some("lo0".into()),vec!["198.51.100.1".into()],false);
        assert!(engine.shared.guard.expected_rules_snapshot().unwrap().contains("pass out quick to <ac_direct>"));
        assert!(engine.shared.guard.add_direct(&["203.0.113.9".into()]));
        let failure=tool.with_extension("fail");std::fs::write(&failure,"").unwrap();
        assert!(!engine.shared.sync_split_routes(&mut c));
        assert!(engine.shared.guard.is_holding_locked());
        assert!(!engine.shared.guard.expected_rules_snapshot().unwrap().contains("pass out quick to <ac_direct>"),"table revocation failure must disable dynamic bypasses");
        std::fs::remove_file(failure).unwrap();
        assert!(engine.shared.sync_split_routes(&mut c));assert!(c.pf_error.is_none());
        // Table replacement failure while enabling exceptions also keeps
        // the already-loaded conservative base set in force.
        let failure=tool.with_extension("fail");std::fs::write(&failure,"").unwrap();
        let (_,inputs)=engine.shared.guard.held_locked().unwrap();
        assert!(engine.shared.guard.apply(&engine.holder(),false,&inputs).is_some());
        assert!(!engine.shared.guard.expected_rules_snapshot().unwrap().contains("pass out quick to <ac_direct>"));
        std::fs::remove_file(failure).unwrap();
    }
    engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn withdrawn_route_already_removed_by_system_does_not_poison_other_dns_answers() {
    let (engine,support)=split_engine("absent-route");
    engine.shared.routes.test_commands(Box::new(|args| if args.contains(&"delete") {1}else{0}),
        crate::network_check::Output { ok:true,text:"Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGSc en0\n".into() });
    let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(dns_event(&engine,epoch,"direct.example",true));
    engine.update_direct_domains(vec![]); assert!(!dns_event(&engine,epoch,"direct.example",true));
    let current=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    assert!(engine.shared.routes.addresses().is_empty());
    assert!(dns_event(&engine,current,"vpn.example",false));
    assert!(dns_event(&engine,current,"another.example",false));
    engine.stop(false,false); assert!(!dns_event(&engine,0,"old.example",true));
    drop(engine); std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn live_tunnel_binding_recovers_after_short_outage_without_another_hook() {
    let facts = Arc::new(Mutex::new(Some(("192.168.1.1".into(), "en0".into()))));
    let observed = facts.clone();
    let (engine, support) = split_engine_with_hooks("live-binding", Hooks {
        state: Box::new(|_,_| {}), terminal: Box::new(|_| {}),
        network_available: Box::new(|| true), physical_network: Box::new(move |_| observed.lock().unwrap().clone()),
        local_dns: Box::new(|_| vec![]), system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    let iface = if cfg!(target_os="macos") { "lo0" } else { "lo" };
    let udp=std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let server=udp.local_addr().unwrap().to_string();
    let done=Arc::new(AtomicBool::new(false)); let stop=done.clone();
    let packets=Arc::new(std::sync::atomic::AtomicUsize::new(0));let count=packets.clone();
    let responder=std::thread::spawn(move || {
        let mut bytes=[0;512];
        while !stop.load(Ordering::SeqCst) { if let Ok((n,peer))=udp.recv_from(&mut bytes) {
            count.fetch_add(1,Ordering::SeqCst); let mut reply=bytes[..n].to_vec();
            reply[2]=0x81;reply[3]=0x80;reply[7]=1;
            reply.extend([0xc0,12,0,1,0,1,0,0,0,60,0,4,198,51,100,1]);let _=udp.send_to(&reply,peer);
        }}
    });
    let query=crate::on_demand::dns_query("vpn.example").unwrap();
    let mut c = engine.shared.core.lock().unwrap();
    c.tunnel_dns=vec![server];
    c.config.physical_if = "en0".into(); c.generation = 7; c.hook_fired = true;
    c.child = Some(Child { pid: i32::MAX, generation: 7, alive: Arc::new(AtomicBool::new(true)) });
    c.tunnel_if = Some(iface.into()); engine.shared.remember_tunnel(&mut c); engine.shared.update_forwarder(&c);
    *facts.lock().unwrap() = None; engine.shared.refresh_network(&mut c); assert!(c.tunnel_if.is_none());
    *facts.lock().unwrap() = Some(("192.168.1.1".into(), "en0".into()));
    engine.shared.refresh_network(&mut c);
    assert_eq!(c.forwarder.as_ref().unwrap().bound_tunnel_interface().as_deref(), Some(iface));
    assert!(c.forwarder.as_ref().unwrap().inner().resolve(&query).is_some());
    let before=packets.load(Ordering::SeqCst);
    let epoch=c.forwarder.as_ref().unwrap().epoch();
    let index=c.tunnel_lease.as_ref().unwrap().index;
    c.tunnel_lease.as_mut().unwrap().index=index+10000;
    engine.shared.refresh_network(&mut c);
    assert!(c.tunnel_if.is_none());
    assert!(!c.forwarder.as_ref().unwrap().is_current(epoch));
    assert!(c.forwarder.as_ref().unwrap().bound_tunnel_interface().is_none());
    assert!(c.forwarder.as_ref().unwrap().inner().resolve(&query).is_none());
    assert_eq!(packets.load(Ordering::SeqCst),before);
    c.tunnel_lease.as_mut().unwrap().index=index;
    engine.shared.refresh_network(&mut c);
    assert_eq!(c.forwarder.as_ref().unwrap().bound_tunnel_interface().as_deref(),Some(iface));
    c.tunnel_if = None; c.tunnel_retrying = true; engine.shared.refresh_network(&mut c);
    assert!(c.tunnel_if.is_none(), "an internal reconnect still needs its own confirmation");
    c.tunnel_retrying = false; c.generation = 8; engine.shared.refresh_network(&mut c);
    assert!(c.tunnel_if.is_none(), "old ownership cannot confirm a new child generation");
    c.child = None; drop(c); engine.stop(false,false); assert!(!dns_event(&engine,0,"old.example",true));
    done.store(true,Ordering::SeqCst);responder.join().unwrap();
    drop(engine); std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn pre_tunnel_auth_and_config_errors_surface_real_reason_and_stop_retrying() {
    let details = Arc::new(Mutex::new(Vec::<String>::new()));
    let terminals = Arc::new(Mutex::new(Vec::<i32>::new()));
    let seen = details.clone();
    let ended = terminals.clone();
    let (engine, support) = split_engine_with_hooks("pretunnel-classify", Hooks {
        state: Box::new(move |_, detail| seen.lock().unwrap().push(detail.to_owned())),
        terminal: Box::new(move |code| ended.lock().unwrap().push(code)),
        network_available: Box::new(|| true), physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.driver.start();
        c.driver.on_authenticated();
        // Invalid authgroup reported by openconnect stops cleanly instead of spinning as LOGIN_NO_TUNNEL.
        engine.shared.handle_line(&mut c, "Auth choice \"WrongGroup\" not available", false);
        assert_eq!(c.auth_error, Some(LOGIN_BAD_GROUP));
        assert_eq!(login_failure_detail(LOGIN_BAD_GROUP), Some(LOGIN_BAD_GROUP));
        engine.shared.child_exited(&mut c);
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_BAD_GROUP));
        assert_eq!(c.last_terminal, Some(Terminal::AuthFailure));
        assert_eq!(terminals.lock().unwrap().as_slice(), &[Terminal::AuthFailure as i32]);
    }
    drop(engine);
    std::fs::remove_dir_all(&support).unwrap();

    // Missing client certificate TLS alert surfaces clearly without relay.
    let (engine2, support2) = split_engine("pretunnel-cert-required");
    {
        let mut c = engine2.shared.core.lock().unwrap();
        engine2.shared.handle_line(&mut c, "Failed to read from TLS/DTLS socket: A TLS fatal alert has been received.", false);
        assert_eq!(c.transport_error, Some(LOGIN_CLIENT_CERT_REQUIRED));
        assert_eq!(login_exit_detail(false, false, c.transport_error), LOGIN_CLIENT_CERT_REQUIRED);
        assert_eq!(login_failure_detail(LOGIN_CLIENT_CERT_REQUIRED), Some(LOGIN_CLIENT_CERT_REQUIRED));
    }
    drop(engine2);
    std::fs::remove_dir_all(&support2).unwrap();

    // Extra interactive prompt (OTP / secondary password) before password stops instead of looping.
    let terminals3 = Arc::new(Mutex::new(Vec::<i32>::new()));
    let ended3 = terminals3.clone();
    let (engine3, support3) = split_engine_with_hooks("pretunnel-otp", Hooks {
        state: Box::new(|_, _| {}),
        terminal: Box::new(move |code| ended3.lock().unwrap().push(code)),
        network_available: Box::new(|| true), physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    {
        let mut c = engine3.shared.core.lock().unwrap();
        c.driver.start();
        c.driver.on_authenticated();
        c.fed = Credential::Password;
        engine3.shared.handle_line(&mut c, "fgets (stdin): Inappropriate ioctl for device", false);
        engine3.shared.child_exited(&mut c);
        assert_eq!(c.last_error.as_deref(), Some(LOGIN_EXTRA_INPUT));
        assert_eq!(c.last_terminal, Some(Terminal::AuthFailure));
        assert_eq!(terminals3.lock().unwrap().as_slice(), &[Terminal::AuthFailure as i32]);
        assert_eq!(login_failure_detail(LOGIN_EXTRA_INPUT), Some(LOGIN_EXTRA_INPUT));
    }
    drop(engine3);
    std::fs::remove_dir_all(&support3).unwrap();
}

#[test]
fn startup_cleanup_reports_pending_when_script_exits_unsuccessfully() {
    let dir=std::env::temp_dir().join(format!("ac-pending-{}",std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(route_state_path(&dir),"AC_BOOT=B1\n").unwrap();
    assert_eq!(crate::route_owner::restore_at_start(&dir,None,true),"pending");
    assert!(route_state_path(&dir).exists());
    std::fs::remove_dir_all(dir).unwrap();
}
mod session_and_policy_tests;

/// Two networks at once, each with its own router (§135.1). The hook answers
/// as the service does: by the one rule, for whatever the engine asks.
fn two_networks(name: &str) -> (Engine, std::path::PathBuf, Arc<Mutex<(Vec<crate::physical_path::Service>, String)>>) {
    let service = |router: &str, interface: &str| crate::physical_path::Service { router: router.into(), interface: interface.into() };
    let mac = Arc::new(Mutex::new((vec![service("192.168.1.1", "en0")], "en0".to_owned())));
    let seen = mac.clone();
    let (engine, support) = split_engine_with_hooks(name, Hooks {
        state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true),
        physical_network: Box::new(move |wish| {
            let (services, default) = seen.lock().unwrap().clone();
            let index = crate::physical_path::choose(&services, wish, || Some(default.clone()), |_| None)?;
            Some((services[index].router.clone(), services[index].interface.clone()))
        }),
        local_dns: Box::new(|_| vec![]), system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
    });
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.physical_if = "en0".into();
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_gateway.as_deref(), Some("192.168.1.1"));
    }
    (engine, support, mac)
}

#[test]
fn a_login_follows_the_mac_to_a_second_network_and_a_session_stays() {
    let (engine, support, mac) = two_networks("second-network");
    let plug = |default: &str| {
        let cable = crate::physical_path::Service { router: "198.51.100.1".into(), interface: "en11".into() };
        *mac.lock().unwrap() = (vec![cable, crate::physical_path::Service { router: "192.168.1.1".into(), interface: "en0".into() }], default.into());
    };
    {
        // Signing in, perhaps waiting for the phone: the cable of another
        // network becomes the default route, and the login goes out there.
        let mut c = engine.shared.core.lock().unwrap();
        plug("en11");
        engine.shared.refresh_network(&mut c);
        assert_eq!((c.physical_gateway.as_deref(), c.config.physical_if.as_str()), (Some("198.51.100.1"), "en11"));
        // Connected there: the Wi-Fi taking over again costs a phone approval, so the session stays.
        c.hook_fired = true;
        plug("en0");
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.config.physical_if, "en11");
        // Dropped, the session is still worth keeping.
        c.hook_fired = false; c.in_drop_episode = true;
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.config.physical_if, "en11");
    }
    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn a_session_leaves_a_network_the_gateway_no_longer_answers_through() {
    let (engine, support, mac) = two_networks("dead-network");
    {
        let mut c = engine.shared.core.lock().unwrap();
        let unanswered = |c: &mut Core, token: u64| {
            c.path_probe = Some(token);
            engine.shared.path_probed(c, token, Some(false), false, false);
        };
        c.hook_fired = true;
        // The tunnel works: a stray probe result moves nothing.
        unanswered(&mut c, 1); unanswered(&mut c, 2);
        assert_eq!(c.dead_router, None);
        // Down, and nowhere else to go: it stays and keeps trying.
        c.tunnel_retrying = true;
        unanswered(&mut c, 3); unanswered(&mut c, 4);
        assert_eq!(c.config.physical_if, "en0");
        // The cable comes; the system still prefers the dead Wi-Fi.
        mac.lock().unwrap().0.push(crate::physical_path::Service { router: "198.51.100.1".into(), interface: "en11".into() });
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.config.physical_if, "en0", "one more look before a move that may cost a phone approval");
        c.path_probe = Some(5);
        engine.shared.path_probed(&mut c, 5, Some(true), false, false);
        unanswered(&mut c, 6);
        assert_eq!(c.config.physical_if, "en0", "a single lost probe is no verdict");
        unanswered(&mut c, 7);
        assert_eq!((c.physical_gateway.as_deref(), c.config.physical_if.as_str()), (Some("198.51.100.1"), "en11"));
        // It holds on to the new one, whatever the system prefers.
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.config.physical_if, "en11");
        // That one dies too: back again, with the same patience.
        unanswered(&mut c, 8);
        assert_eq!(c.config.physical_if, "en11");
        unanswered(&mut c, 9);
        assert_eq!(c.config.physical_if, "en0");
    }
    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn captive_portal_is_reported_without_opening_pf_on_cert_rejection_or_unreachable_gateway() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let portal = match listener.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://hotel.example/login\r\n\r\n");
        }
    });
    let details = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = details.clone();
    let (engine, support) = split_engine_with_hooks("captive-portal", Hooks {
        state: Box::new(move |_, detail| seen.lock().unwrap().push(detail.to_owned())),
        terminal: Box::new(|_| {}),
        network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "lo0".into()))),
        local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None),
        verify_bundled_code: Box::new(|_| false),
        stopped: Box::new(|| {}),
    });
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.physical_if = if cfg!(target_os = "macos") { "lo0".into() } else { "lo".into() };
        c.config.captive_probe = Some(portal);
        c.physical_gateway = Some("192.0.2.1".into());
        c.config.drop_protection = false;
    }
    // Certificate rejection while router works triggers the card-bound portal probe.
    engine.record_gateway_rejection(42);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if details.lock().unwrap().iter().any(|d| d == CAPTIVE_PORTAL_NOTICE) { break; }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(details.lock().unwrap().iter().any(|d| d == CAPTIVE_PORTAL_NOTICE),
        "captive portal notice must be reported: {:?}", details.lock().unwrap());
    assert_eq!(login_failure_detail(CAPTIVE_PORTAL_NOTICE), Some(CAPTIVE_PORTAL_NOTICE));
    assert_eq!(login_exit_detail(false, true, Some(LOGIN_UNREACHABLE)), CAPTIVE_PORTAL_NOTICE);
    assert_eq!(login_exit_detail(true, true, Some(LOGIN_UNREACHABLE)), LOGIN_NO_ROUTER, "lost router takes precedence");
    server.join().unwrap();
    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn vm_networks_are_allowed_only_while_connected_with_local_lan_on() {
    let (engine, support) = split_engine("vm-lan-allow");
    let vm = vec!["10.211.55.0/24".to_string(), "192.168.64.0/24".to_string()];
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.allow_networks = vec!["192.168.1.0/24".into()];
        // Before connect (drop/login hold): VM networks stay blocked (§25.3).
        assert_eq!(c.pf_allow_networks(true, &vm), vec!["192.168.1.0/24"]);
        // Connected with 本地局域网直连 on: VM networks are admitted.
        c.tunnel_if = Some("utun5".into());
        c.tunnel_retrying = false;
        assert_eq!(c.pf_allow_networks(true, &vm), vec!["192.168.1.0/24", "10.211.55.0/24", "192.168.64.0/24"]);
        // Connected with 本地局域网直连 off: VM networks stay blocked.
        assert_eq!(c.pf_allow_networks(false, &vm), vec!["192.168.1.0/24"]);
        // Drop / reconnecting: VM networks stay blocked (§25.3).
        c.tunnel_retrying = true;
        assert_eq!(c.pf_allow_networks(true, &vm), vec!["192.168.1.0/24"]);
    }
    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn clocks_hook_fields_check_json_and_approval_backoff_boundaries() {
    // 1. Sleep-inclusive and awake-only clocks return realistic monotonic ms (> 1).
    let s1 = sleep_clock_ms();
    let a1 = awake_clock_ms();
    std::thread::sleep(Duration::from_millis(5));
    let s2 = sleep_clock_ms();
    let a2 = awake_clock_ms();
    assert!(s1 > 1 && s2 >= s1 && s2 - s1 < 60_000, "sleep_clock_ms: {s1} -> {s2}");
    assert!(a1 > 1 && a2 >= a1 && a2 - a1 < 60_000, "awake_clock_ms: {a1} -> {a2}");

    // 2. handle_hook populates tunnel_dns, tunnel_dns_domains, physical_if (ignoring empty),
    // and physical_gateway (ignoring non-IPv4), and check/split JSON return structured output.
    let (engine, support) = split_engine("hook-and-check");
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.physical_if = "en0".into();
        c.config.login_port = None;
        c.physical_gateway = None;
        engine.shared.handle_hook(
            &mut c,
            "connect tun=utun9 gateway=198.51.100.7 phys= dns=10.0.0.53,10.0.0.54 dnsdomains=corp.example,int.example physgw=not-an-ip",
        );
        assert_eq!(c.config.physical_if, "en0", "empty phys= must not overwrite physical_if");
        assert_eq!(c.tunnel_dns, vec!["10.0.0.53".to_string(), "10.0.0.54".to_string()]);
        assert_eq!(c.tunnel_dns_domains, vec!["corp.example".to_string(), "int.example".to_string()]);
        assert_eq!(c.physical_gateway, None, "non-IPv4 physgw must be ignored");

        engine.shared.handle_hook(
            &mut c,
            "connect tun=utun9 gateway=198.51.100.7 phys=en1 dns=10.0.0.53 dnsdomains=corp.example physgw=192.168.1.1",
        );
        assert_eq!(c.config.physical_if, "en1");
        assert_eq!(c.physical_gateway.as_deref(), Some("192.168.1.1"));
    }
    let check_json = engine.run_network_check();
    let parsed: serde_json::Value = serde_json::from_str(&check_json).expect("valid JSON array");
    assert!(parsed.is_array() && !parsed.as_array().unwrap().is_empty());

    // 3. reinitiate_expired_approval formats seconds (< 90s) vs minutes (>= 90s) and caps at QUIET_INTERVAL.
    let details = Arc::new(Mutex::new(Vec::<String>::new()));
    let details_out = details.clone();
    let (e2, s_dir) = split_engine_with_hooks(
        "approval-backoff",
        Hooks {
            state: Box::new(move |_, d| details_out.lock().unwrap().push(d.into())),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
    );
    let fake_now = Arc::new(std::sync::atomic::AtomicU64::new(10_000_000));
    let fake_now_c = fake_now.clone();
    e2.set_test_clock(Arc::new(move || fake_now_c.load(std::sync::atomic::Ordering::SeqCst)));
    {
        let mut c = e2.shared.core.lock().unwrap();
        c.config.push_backoff = vec![20.0, 180.0];
        c.unanswered_since_ms = Some(e2.shared.now_ms());
        e2.shared.reinitiate_expired_approval(&mut c);
        assert_eq!(c.expired_approvals, 1);
        assert!(details.lock().unwrap().last().unwrap().contains("秒后重新发起批准"));
        e2.shared.reinitiate_expired_approval(&mut c);
        assert_eq!(c.expired_approvals, 2);
        assert!(details.lock().unwrap().last().unwrap().contains("分钟后重新发起批准"));
        // After QUIET_AFTER, delay switches to QUIET_INTERVAL (minutes).
        fake_now.fetch_add((QUIET_AFTER as u64 + 10) * 1000, std::sync::atomic::Ordering::SeqCst);
        c.config.push_backoff = vec![10.0];
        e2.shared.reinitiate_expired_approval(&mut c);
        assert!(details.lock().unwrap().last().unwrap().contains("分钟后重新发起批准"));
    }

    engine.stop(false, false);
    assert!(!dns_event(&engine, 0, "barrier.example", false));
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
    e2.stop(false, false);
    assert!(!dns_event(&e2, 0, "barrier.example", false));
    drop(e2);
    std::fs::remove_dir_all(s_dir).unwrap();
}

#[test]
fn abandoned_engine_late_manual_stop_does_not_clobber_new_route_ledger() {
    // Review #2: after forced timeout calls stop() + kill_child() (abandoning a
    // wedged engine) or a newer engine takes over NetworkGuard, a late
    // finish_manual_stop from the old engine must not wipe a freshly written
    // route-ledger belonging to the restored network or new session.
    let (engine, support) = split_engine_with_hooks(
        "abandoned-late-stop",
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
    );
    let ledger = support.join(crate::route_owner::LEDGER);
    // Simulate a route-ledger entry (no kernel tunnel/gateway ops needed so
    // non-abandoned restore_tunnel deletes it even without root) plus a
    // manual-disconnect marker owned by a newer stop/session.
    let new_ledger = "boot B1\ntunnel {\"tunnel\":null,\"physical\":null,\"gateway\":null,\"gateway_owners\":[],\"dns_tunnels\":[]}\n";
    std::fs::write(&ledger, new_ledger).unwrap();
    let manual_flag = support.join("manual-disconnect");
    std::fs::write(&manual_flag, "1").unwrap();
    // Mark this engine as stopping and forcefully abandoned via kill_child().
    engine.shared.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
    engine.kill_child();
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.boot_session = "B1".into();
        c.config.no_routes = false;
        c.config.test_active = false;
        engine.shared.finish_manual_stop(&mut c);
    }
    assert!(
        ledger.exists(),
        "late finish_manual_stop from an abandoned engine must not touch route-ledger"
    );
    assert_eq!(std::fs::read_to_string(&ledger).unwrap(), new_ledger);
    assert!(
        manual_flag.exists(),
        "late finish_manual_stop from an abandoned engine must not remove manual-disconnect flag"
    );
    drop(engine);
    std::fs::remove_dir_all(support).unwrap();
}

#[test]
fn normal_disconnect_restores_routes_even_when_guard_holds_earlier_prelogin_record() {
    // Review2-a #1: when cold-login preparation (or restart adoption) holds an
    // earlier own:<gen> record (e.g. own:1) and the newly created engine holds
    // own:2, a normal disconnect BEFORE the engine overwrites guard.record must
    // NOT misclassify own:1 as a "newer owner" and skip route/ledger cleanup.
    let support = std::env::temp_dir().join(format!(
        "ac-prelogin-normal-stop-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&support);
    std::fs::create_dir_all(&support).unwrap();
    let pfctl = support.join("pfctl");
    std::fs::write(
        &pfctl,
        "#!/bin/sh\n\
         case \"$*\" in\n\
           -E) echo 'Token : 1001' >&2 ;;\n\
           '-s info') echo 'Status: Enabled' ;;\n\
           '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n\
           '-s Interfaces -v') echo 'en0' ;;\n\
           '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n\
           *'-s rules') echo 'block drop out quick all' ;;\n\
         esac\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
        support_dir: support.clone(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(pfctl.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();

    // 1. Pre-login preparation installs login PF under earlier holder own:1.
    let pre_holder = guard.new_own_holder();
    let login_inputs = network_guard::Inputs {
        physical_if: "en0".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        login_port: Some(443),
        ..network_guard::Inputs::default()
    };
    guard.install_login(&pre_holder, &login_inputs).unwrap();

    // 2. Engine created with newer holder own:2; normal disconnect lands before
    //    engine overwrites guard.record.
    let mut cfg = Config::default();
    cfg.support_dir = support.to_string_lossy().into_owned();
    cfg.boot_session = "B1".into();
    cfg.no_routes = false;
    cfg.test_active = false;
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
    assert!(
        !guard.has_other_active_owner_locked(&engine.shared.holder),
        "earlier pre-login holder ({pre_holder}) must NOT look like a newer owner to {}",
        engine.shared.holder
    );
    let ledger = support.join(crate::route_owner::LEDGER);
    let ledger_body = "boot B1\ntunnel {\"tunnel\":null,\"physical\":null,\"gateway\":null,\"gateway_owners\":[],\"dns_tunnels\":[]}\n";
    std::fs::write(&ledger, ledger_body).unwrap();
    let manual_flag = support.join("manual-disconnect");
    std::fs::write(&manual_flag, "1").unwrap();
    {
        let mut c = engine.shared.core.lock().unwrap();
        engine.shared.finish_manual_stop(&mut c);
    }
    // RouteOwner::restore invokes macOS `/usr/sbin/netstat -rn -f inet`, so
    // only macOS can confirm route-ledger removal; manual-disconnect removal
    // still proves across all platforms that finish_manual_stop was not
    // skipped by the earlier pre-login record.
    #[cfg(target_os = "macos")]
    assert!(
        !ledger.exists(),
        "normal disconnect with earlier pre-login record must restore/remove route-ledger"
    );
    assert!(
        !manual_flag.exists(),
        "normal disconnect with earlier pre-login record must remove manual-disconnect flag"
    );

    // 3. Conversely, once a strictly newer owner (own:3) takes over, a late
    //    finish_manual_stop from own:2 MUST still be blocked.
    let newer_holder = guard.new_own_holder();
    guard.install_login(&newer_holder, &login_inputs).unwrap();
    assert!(
        guard.has_other_active_owner_locked(&engine.shared.holder),
        "strictly newer holder ({newer_holder}) must block late cleanup from {}",
        engine.shared.holder
    );
    std::fs::write(&ledger, ledger_body).unwrap();
    std::fs::write(&manual_flag, "1").unwrap();
    {
        let mut c = engine.shared.core.lock().unwrap();
        engine.shared.finish_manual_stop(&mut c);
    }
    assert!(
        ledger.exists(),
        "late finish_manual_stop after strictly newer owner took over must not touch route-ledger"
    );
    assert!(
        manual_flag.exists(),
        "late finish_manual_stop after strictly newer owner took over must not remove manual-disconnect flag"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&support);
}

#[test]
fn restore_routes_keeping_guard_cleans_ledger_without_dropping_pf() {
    // R2-9A (DESIGN §156): restoring leftover routes/DNS after force-killing
    // an abandoned engine MUST remove route-ledger without releasing NetworkGuard.
    let support = std::env::temp_dir().join(format!(
        "ac-restore-keep-guard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&support);
    std::fs::create_dir_all(&support).unwrap();
    let ledger = support.join(crate::route_owner::LEDGER);
    let body = "boot B1\ntunnel {\"tunnel\":null,\"physical\":null,\"gateway\":null,\"gateway_owners\":[],\"dns_tunnels\":[]}\n";
    std::fs::write(&ledger, body).unwrap();
    assert!(crate::route_owner::held(&support), "seeded route-ledger must be detected as held");

    super::restore_routes_keeping_guard(&support, Some("B1"), true, false);
    assert!(!ledger.exists(), "restore_routes_keeping_guard must clean up same-boot route-ledger");
    assert!(!crate::route_owner::held(&support), "route_owner::held must be false after restore");

    let _ = std::fs::remove_dir_all(&support);
}
