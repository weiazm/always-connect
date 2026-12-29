use super::*;
use std::cell::RefCell;
use std::collections::HashMap;

fn sock(proto: Proto, local: &str, remote: &str, uid: u32) -> Socket {
    Socket { proto, local: local.parse().unwrap(), remote: remote.parse().unwrap(), uid, rcv_nxt: 1000 }
}

fn intent(relay: bool, direct: bool, protected: bool) -> Intent { Intent { relay, direct, protected } }

#[test]
fn decides_which_roads_are_wrong() {
    let s = sock(Proto::Tcp, "10.0.0.2:50000", "203.0.113.4:443", 501);
    let none = Intent::default();
    // In the tunnel, routed through it: right.
    assert_eq!(decide(&s, Some("utun4"), Some("utun4"), none, Some("utun4"), false), None);
    // A proxy takes the site now.
    assert_eq!(decide(&s, Some("utun4"), Some("utun4"), intent(true, false, false), Some("utun4"), false), Some(Cut::Proxy));
    // The direct list takes it now; still in the tunnel.
    assert_eq!(decide(&s, Some("utun4"), Some("utun4"), intent(false, true, false), Some("utun4"), false), Some(Cut::Direct));
    // Exit protection changed and covers it.
    assert_eq!(decide(&s, Some("utun4"), Some("utun4"), intent(false, false, true), Some("utun4"), true), Some(Cut::Protection));
    // Protection did not change: opened under the same rules, kept (§66.0).
    assert_eq!(decide(&s, Some("utun4"), Some("utun4"), intent(false, false, true), Some("utun4"), false), None);
    // The road went away: opened out the local network, now routed into the tunnel.
    let lan = sock(Proto::Tcp, "192.168.1.20:50000", "203.0.113.4:443", 501);
    assert_eq!(decide(&lan, Some("en0"), Some("utun4"), none, Some("utun4"), false), Some(Cut::Road));
    // Direct and routed direct: right.
    assert_eq!(decide(&lan, Some("en0"), Some("en0"), intent(false, true, false), Some("utun4"), false), None);
    // Proxy only (no tunnel of ours): the direct list means nothing more.
    assert_eq!(decide(&lan, Some("en0"), Some("en0"), intent(false, true, false), None, false), None);
    // Root's sockets (ours among them), loopback and our own addresses: never.
    let root = sock(Proto::Tcp, "10.0.0.2:50000", "203.0.113.4:443", 0);
    assert_eq!(decide(&root, Some("utun4"), Some("en0"), intent(true, false, false), Some("utun4"), true), None);
    let relay = sock(Proto::Tcp, "127.0.0.1:50000", "198.19.128.4:443", 501);
    assert_eq!(decide(&relay, Some("lo0"), Some("lo0"), intent(true, false, false), None, false), None);
    let fake = sock(Proto::Tcp, "10.0.0.2:50000", "198.19.128.4:443", 501);
    assert_eq!(decide(&fake, Some("utun4"), Some("utun4"), intent(true, false, false), None, false), None);
    // A local address on no interface any more: nothing can be delivered to it.
    assert_eq!(decide(&s, None, Some("en0"), intent(true, false, false), None, false), None);
    // No route known: only the rules decide.
    assert_eq!(decide(&s, Some("utun4"), None, none, Some("utun4"), false), None);
}

fn record(proto: Proto, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16), uid: u32, state: i32, rcv_nxt: u32) -> Vec<u8> {
    use layout::*;
    let len = if proto == Proto::Tcp { XTCPCB64 } else { XINPCB64 };
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
    let inp = if proto == Proto::Tcp { TCP_INPCB } else { 0 };
    r[inp + FPORT..inp + FPORT + 2].copy_from_slice(&remote.1.to_be_bytes());
    r[inp + LPORT..inp + LPORT + 2].copy_from_slice(&local.1.to_be_bytes());
    r[inp + VFLAG] = INP_IPV4;
    r[inp + FADDR4..inp + FADDR4 + 4].copy_from_slice(&remote.0.octets());
    r[inp + LADDR4..inp + LADDR4 + 4].copy_from_slice(&local.0.octets());
    r[inp + SOCKET + SO_UID..inp + SOCKET + SO_UID + 4].copy_from_slice(&uid.to_ne_bytes());
    if proto == Proto::Tcp {
        r[TCP_STATE..TCP_STATE + 4].copy_from_slice(&state.to_ne_bytes());
        r[TCP_RCV_NXT..TCP_RCV_NXT + 4].copy_from_slice(&rcv_nxt.to_ne_bytes());
    }
    r
}

fn gen() -> Vec<u8> {
    let mut g = vec![0u8; layout::XINPGEN];
    g[0..4].copy_from_slice(&(layout::XINPGEN as u32).to_ne_bytes());
    g
}

#[test]
fn reads_the_kernel_table() {
    let a = (Ipv4Addr::new(10, 12, 0, 2), 50000);
    let b = (Ipv4Addr::new(203, 0, 113, 4), 443);
    let mut buf = gen();
    buf.extend(record(Proto::Tcp, a, b, 501, 4, 77));
    buf.extend(record(Proto::Tcp, a, (b.0, 80), 501, 1, 0)); // listening/other state: skipped
    buf.extend(record(Proto::Tcp, (Ipv4Addr::UNSPECIFIED, 0), (Ipv4Addr::UNSPECIFIED, 0), 0, 4, 0));
    buf.extend(gen());
    let got = parse_pcblist(&buf, Proto::Tcp).unwrap();
    assert_eq!(got, vec![Socket { proto: Proto::Tcp, local: SocketAddrV4::new(a.0, a.1), remote: SocketAddrV4::new(b.0, b.1), uid: 501, rcv_nxt: 77 }]);

    let mut udp = gen();
    udp.extend(record(Proto::Udp, a, b, 501, 0, 0));
    udp.extend(record(Proto::Udp, a, (Ipv4Addr::UNSPECIFIED, 0), 501, 0, 0)); // not connected
    udp.extend(gen());
    assert_eq!(parse_pcblist(&udp, Proto::Udp).unwrap().len(), 1);

    // A record of another size: the layout changed, nothing is guessed.
    let mut odd = gen();
    let mut r = record(Proto::Tcp, a, b, 501, 4, 77);
    r[0..4].copy_from_slice(&480u32.to_ne_bytes());
    r.extend([0u8; 8]);
    odd.extend(r);
    odd.extend(gen());
    assert_eq!(parse_pcblist(&odd, Proto::Tcp), None);
    assert_eq!(parse_pcblist(&[1, 2, 3], Proto::Tcp), None);
}

#[cfg(target_os = "macos")]
#[test]
fn finds_this_process_connections_in_the_real_table() {
    use socket2::{Domain, Protocol, Type};
    use std::net::{SocketAddrV4, TcpListener, TcpStream};
    let listener = crate::child_io::creation(|| TcpListener::bind("127.0.0.1:0")).unwrap();
    let client = crate::child_io::socket(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    // The owner lookup is port-only. Reserve the port across interfaces;
    // connecting to the listener still selects the loopback address.
    let start = std::process::id() as u16 % 1_000;
    (0..1_000).find_map(|offset| {
        let port = 33_000 + (start + offset) % 1_000;
        let address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        match client.bind(&address.into()) {
            Ok(()) => Some(port),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => None,
            Err(error) => panic!("bind the socket table test client: {error}"),
        }
    }).expect("a client port below the macOS ephemeral range");
    client.connect(&listener.local_addr().unwrap().into()).unwrap();
    let client: TcpStream = client.into();
    let local = match client.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
    let uid = unsafe { libc::getuid() };
    let tcp = sys::pcb_list(Proto::Tcp).expect("the layout matches this macOS");
    let mine = tcp.iter().find(|s| s.local == local).expect("our connection is listed");
    assert_eq!(mine.remote, match listener.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() });
    assert_eq!(mine.uid, uid);

    let a = crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let b = crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    a.connect(b.local_addr().unwrap()).unwrap();
    let a_local = match a.local_addr().unwrap() { std::net::SocketAddr::V4(x) => x, _ => unreachable!() };
    let udp = sys::pcb_list(Proto::Udp).expect("the layout matches this macOS");
    assert!(udp.iter().any(|s| s.local == a_local && s.uid == uid), "a connected UDP socket is listed");
    assert_eq!(sys::interface_of(Ipv4Addr::LOCALHOST).as_deref(), Some("lo0"));

    let owners = split_proxy_owners(&[(true, local.port())]);
    assert_eq!(owners.get(&(true, local.port())).map(|o| o.0), Some(std::process::id() as i32));
}

#[cfg(target_os = "macos")]
fn split_proxy_owners(w: &[(bool, u16)]) -> HashMap<(bool, u16), (i32, String)> { crate::split_proxy::owner::owners(w) }

#[test]
fn reset_and_unreachable_packets_are_well_formed() {
    let s = Socket { proto: Proto::Tcp, local: "10.0.0.2:50000".parse().unwrap(), remote: "1.2.3.4:443".parse().unwrap(), uid: 501, rcv_nxt: 0xdead_beef };
    let p = tcp_reset_packet(&s);
    assert_eq!(p.len(), 40);
    assert_eq!(&p[12..16], &[1, 2, 3, 4], "from the peer");
    assert_eq!(&p[16..20], &[10, 0, 0, 2], "to the app's end");
    let tcp = &p[20..];
    assert_eq!(u16::from_be_bytes([tcp[0], tcp[1]]), 443);
    assert_eq!(u16::from_be_bytes([tcp[2], tcp[3]]), 50000);
    assert_eq!(u32::from_be_bytes(tcp[4..8].try_into().unwrap()), 0xdead_beef);
    assert_eq!(tcp[13], 0x04);
    let mut pseudo = vec![1, 2, 3, 4, 10, 0, 0, 2, 0, 6, 0, 20];
    pseudo.extend_from_slice(tcp);
    assert_eq!(checksum(&[&pseudo]), 0, "TCP checksum");

    let u = Socket { proto: Proto::Udp, ..s };
    let p = udp_unreachable_packet(&u);
    assert_eq!(p.len(), 20 + 8 + 28);
    let icmp = &p[20..];
    assert_eq!((icmp[0], icmp[1]), (3, 3));
    assert_eq!(checksum(&[icmp]), 0, "ICMP checksum");
    let quoted = &icmp[8..];
    assert_eq!(&quoted[12..16], &[10, 0, 0, 2], "the app's datagram, as sent");
    assert_eq!(&quoted[16..20], &[1, 2, 3, 4]);
    assert_eq!(checksum(&[&quoted[..20]]), 0, "quoted IP header checksum");
    assert_eq!(u16::from_be_bytes([quoted[20], quoted[21]]), 50000);
}

#[derive(Default)]
struct FakeMac {
    sockets: RefCell<Vec<Socket>>,
    owners: HashMap<(Proto, u16), (i32, String)>,
    routes: HashMap<Ipv4Addr, String>,
    interfaces: HashMap<Ipv4Addr, String>,
    routers: std::collections::HashSet<String>,
    /// Sockets that ignore the first resets (a sequence number moved on).
    stubborn: RefCell<HashMap<u16, usize>>,
    cut: RefCell<Vec<u16>>,
    flushed: RefCell<usize>,
}

impl Mac for FakeMac {
    fn flush_dns(&self) -> bool { *self.flushed.borrow_mut() += 1; true }
    fn sockets(&self) -> Option<Vec<Socket>> { Some(self.sockets.borrow().clone()) }
    fn interface_of(&self, local: Ipv4Addr) -> Option<String> { self.interfaces.get(&local).cloned() }
    fn route_of(&self, remote: Ipv4Addr) -> Option<String> { self.routes.get(&remote).cloned() }
    fn has_router(&self, interface: &str) -> bool { self.routers.contains(interface) }
    fn owners(&self, wanted: &[(Proto, u16)]) -> HashMap<(Proto, u16), (i32, String)> {
        self.owners.iter().filter(|(k, _)| wanted.contains(k)).map(|(k, v)| (*k, v.clone())).collect()
    }
    fn cut(&self, s: &Socket) -> bool {
        let port = s.local.port();
        self.cut.borrow_mut().push(port);
        let mut stubborn = self.stubborn.borrow_mut();
        if let Some(left) = stubborn.get_mut(&port) {
            if *left > 0 { *left -= 1; return true; }
        }
        self.sockets.borrow_mut().retain(|x| x.local.port() != port);
        true
    }
    fn pause(&self, _d: Duration) {}
}

fn policy(relay: &'static [&'static str], direct: &'static [&'static str], exempt: Vec<i32>) -> Policy {
    Policy {
        intent: Box::new(move |ip| Intent {
            relay: relay.iter().any(|r| r.parse::<Ipv4Addr>().unwrap() == ip),
            direct: direct.iter().any(|r| r.parse::<Ipv4Addr>().unwrap() == ip),
            protected: false,
        }),
        tunnel_if: Box::new(|| Some("utun4".into())),
        exempt_pids: Box::new(move || exempt.clone()),
        relay_connections: Box::new(Default::default),
    }
}

#[test]
fn settles_a_change_flushing_dns_and_resetting_the_wrong_roads() {
    let tunnel_ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
    let lan_ip: Ipv4Addr = "192.168.1.20".parse().unwrap();
    let mut mac = FakeMac::default();
    mac.interfaces.insert(tunnel_ip, "utun4".into());
    mac.interfaces.insert(lan_ip, "en0".into());
    for ip in ["203.0.113.4", "203.0.113.5", "198.51.100.8", "198.51.100.9"] { mac.routes.insert(ip.parse().unwrap(), "utun4".into()); }
    mac.routes.insert("198.51.100.1".parse().unwrap(), "en0".into());
    *mac.sockets.borrow_mut() = vec![
        sock(Proto::Tcp, "10.0.0.2:50001", "203.0.113.4:443", 501), // proxied now: app-a
        sock(Proto::Tcp, "10.0.0.2:50002", "203.0.113.4:443", 501), // proxied now: a local proxy's own (exempt)
        sock(Proto::Udp, "10.0.0.2:50003", "203.0.113.5:443", 501), // proxied now: Chrome QUIC
        sock(Proto::Tcp, "10.0.0.2:50004", "198.51.100.8:443", 501),     // right: tunnel
        sock(Proto::Tcp, "192.168.1.20:50005", "198.51.100.9:443", 501),  // road gone: LAN, now tunnel
        sock(Proto::Tcp, "192.168.1.20:50006", "198.51.100.1:443", 501),  // right: direct
        sock(Proto::Tcp, "10.0.0.2:50007", "203.0.113.4:443", 0),   // root: never
        sock(Proto::Tcp, "10.0.0.2:50008", "203.0.113.4:443", 501), // this App: never
    ];
    mac.owners.insert((Proto::Tcp, 50001), (11, "app-a".into()));
    mac.owners.insert((Proto::Tcp, 50002), (12, "local-proxy".into()));
    mac.owners.insert((Proto::Udp, 50003), (13, "Google Chrome".into()));
    mac.owners.insert((Proto::Tcp, 50005), (11, "app-a".into()));
    mac.owners.insert((Proto::Tcp, 50008), (14, "AlwaysConnect".into()));
    mac.stubborn.borrow_mut().insert(50001, 1);
    let p = policy(&["203.0.113.4", "203.0.113.5"], &[], vec![12]);
    let reasons: BTreeSet<&'static str> = ["分流代理改变"].into_iter().collect();
    let out = settle(&reasons, false, Some(&p), &mac);
    assert_eq!(*mac.flushed.borrow(), 1);
    assert_eq!(out.cut, 3);
    assert_eq!(out.failed, 0);
    assert!(out.dns_flushed);
    assert_eq!(out.programs, vec!["app-a 2".to_string(), "Google Chrome".into()]);
    assert_eq!(out.why, vec!["改走代理 2".to_string(), "线路已变".into()]);
    assert_eq!(out.reasons, vec!["分流代理改变".to_string()]);
    let mut cut = mac.cut.borrow().clone();
    cut.sort();
    cut.dedup();
    assert_eq!(cut, vec![50001, 50003, 50005], "the stubborn one was sent again; the others untouched");
    let left: Vec<u16> = mac.sockets.borrow().iter().map(|s| s.local.port()).collect();
    assert_eq!(left, vec![50002, 50004, 50006, 50007, 50008]);
}

#[test]
fn reports_connections_that_would_not_end() {
    let mut mac = FakeMac::default();
    mac.interfaces.insert("10.0.0.2".parse().unwrap(), "utun4".into());
    *mac.sockets.borrow_mut() = vec![sock(Proto::Tcp, "10.0.0.2:50001", "203.0.113.4:443", 501)];
    mac.stubborn.borrow_mut().insert(50001, 99);
    let p = policy(&["203.0.113.4"], &[], vec![]);
    let out = settle(&BTreeSet::new(), false, Some(&p), &mac);
    assert_eq!((out.cut, out.failed), (0, 1));
    assert_eq!(mac.cut.borrow().len(), 3, "three tries");
    assert_eq!(out.programs, vec!["未知程序".to_string()]);
}

#[test]
fn without_a_split_only_roads_that_went_away_are_reset() {
    let mut mac = FakeMac::default();
    mac.interfaces.insert("192.168.1.20".parse().unwrap(), "en0".into());
    mac.routes.insert("198.51.100.9".parse().unwrap(), "utun7".into());
    *mac.sockets.borrow_mut() = vec![sock(Proto::Tcp, "192.168.1.20:50005", "198.51.100.9:443", 501)];
    let out = settle(&BTreeSet::new(), false, None, &mac);
    assert_eq!(out.cut, 1);
}

#[test]
fn nothing_happens_until_the_service_enables_it() {
    reset_for_tests();
    request("测试");
    assert!(state().lock().unwrap().pending.is_none());
    assert!(!state().lock().unwrap().running);
    let reg = register(Arc::new(policy(&[], &[], vec![])));
    assert_eq!(state().lock().unwrap().policies.len(), 1);
    drop(reg);
    assert!(state().lock().unwrap().policies.is_empty());
    assert_eq!(status_value()["last"], serde_json::Value::Null);
}

#[test]
fn nearby_connection_changes_share_one_dns_flush() {
    let mut state = State::default();
    let now = Instant::now();
    for (elapsed, reason) in [
        (0, CONNECTION),
        (200, PROTECTION),
        (400, CONNECTION),
        (600, DNS_RECOVERED),
        (800, CONNECTION),
    ] {
        state.queue(now + Duration::from_millis(elapsed), reason);
    }
    let pending = state.pending.take().unwrap();
    assert_eq!(pending.due(), now + AT_MOST);
    assert!(matches!(pending.protection, ProtectionScope::All));
    let mac = FakeMac::default();
    let outcome = settle_with_scope(&pending.reasons, &pending.protection, None, &mac);
    assert_eq!(outcome.reasons.len(), 3);
    assert_eq!(*mac.flushed.borrow(), 1);
}

#[test]
fn f26_per_rule_protection_diff_cuts_only_changed_or_newly_protected_tunnel_sockets() {
    use crate::egress_control::{EgressConfig, Group, ProtectionDiff, Unverified};
    let old = EgressConfig {
        enabled: true,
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
    // Geosite updates Rule 1 to add c.example; Rule 2's country changes to XX.
    let mut new = old.clone();
    new.groups[0].matches = Some(Arc::new(vec!["a.example".into(), "c.example".into()]));
    new.groups[1].expect = vec!["XX".into()];
    let diff = Arc::new(ProtectionDiff::between(Some(&old), Some(&new)));

    let ip_a: Ipv4Addr = "198.51.100.1".parse().unwrap();
    let ip_b: Ipv4Addr = "198.51.100.2".parse().unwrap();
    let ip_c: Ipv4Addr = "198.51.100.3".parse().unwrap();
    let names = HashMap::from([
        (ip_a, "a.example"),
        (ip_b, "b.example"),
        (ip_c, "c.example"),
    ]);

    let mut mac = FakeMac::default();
    mac.interfaces.insert("10.0.0.2".parse().unwrap(), "utun4".into());
    for ip in [ip_a, ip_b, ip_c] {
        mac.routes.insert(ip, "utun4".into());
    }
    *mac.sockets.borrow_mut() = vec![
        sock(Proto::Tcp, "10.0.0.2:50001", "198.51.100.1:443", 501),
        sock(Proto::Tcp, "10.0.0.2:50002", "198.51.100.2:443", 501),
        sock(Proto::Tcp, "10.0.0.2:50003", "198.51.100.3:443", 501),
    ];
    let p = Policy {
        intent: Box::new(|_| intent(false, false, true)),
        tunnel_if: Box::new(|| Some("utun4".into())),
        exempt_pids: Box::new(Vec::new),
        relay_connections: Box::new(Default::default),
    };
    let scope = ProtectionScope::Selected(vec![Arc::new(move |ip| {
        let host = names.get(&ip).copied().unwrap_or("");
        diff.changed_for_tunnel(host, std::net::IpAddr::V4(ip))
    })]);
    let out = settle_with_scope(&BTreeSet::from([PROTECTION]), &scope, Some(&p), &mac);
    assert_eq!(out.cut, 2, "only changed Rule 2 (b) and newly protected (c) should be cut");
    let cut_ports: Vec<u16> = mac.cut.borrow().clone();
    assert!(!cut_ports.contains(&50001), "unchanged Rule 1 socket must stay open");
    assert!(cut_ports.contains(&50002), "changed Rule 2 socket must be cut");
    assert!(cut_ports.contains(&50003), "newly protected socket must be cut");
}

#[test]
fn f28_proxy_only_cable_plug_keeps_wifi_connections_while_wifi_still_has_router() {
    let wifi_ip: Ipv4Addr = "192.168.1.20".parse().unwrap();
    let remote_ip: Ipv4Addr = "203.0.113.4".parse().unwrap();
    let proxy_only = Policy {
        intent: Box::new(|_| Intent::default()),
        tunnel_if: Box::new(|| None),
        exempt_pids: Box::new(Vec::new),
        relay_connections: Box::new(Default::default),
    };

    // 1. Cable (en7) plugged in and becomes preferred route, while Wi-Fi (en0) still has IP and router.
    let mut mac = FakeMac::default();
    mac.interfaces.insert(wifi_ip, "en0".into());
    mac.routers.insert("en0".into());
    mac.routes.insert(remote_ip, "en7".into());
    *mac.sockets.borrow_mut() = vec![sock(Proto::Tcp, "192.168.1.20:51001", "203.0.113.4:443", 501)];
    let out = settle(&BTreeSet::from([NETWORK]), false, Some(&proxy_only), &mac);
    assert_eq!(out.cut, 0, "Wi-Fi connection must stay open when Wi-Fi still has its IP and router");

    // 2. Wi-Fi loses its router: the road is truly gone, so the connection must be cut.
    mac.routers.remove("en0");
    let out = settle(&BTreeSet::from([NETWORK]), false, Some(&proxy_only), &mac);
    assert_eq!(out.cut, 1, "connection on an interface whose router disappeared must be cut");

    // 3. Even while Wi-Fi still has IP and router, a site that now matches a proxy rule is cut immediately.
    mac.routers.insert("en0".into());
    *mac.sockets.borrow_mut() = vec![sock(Proto::Tcp, "192.168.1.20:51002", "203.0.113.4:443", 501)];
    let proxied = Policy {
        intent: Box::new(|_| intent(true, false, false)),
        tunnel_if: Box::new(|| None),
        exempt_pids: Box::new(Vec::new),
        relay_connections: Box::new(Default::default),
    };
    let out = settle(&BTreeSet::from([RULES]), false, Some(&proxied), &mac);
    assert_eq!(out.cut, 1, "site moved to proxy must still be cut");

    // 4. With a Cisco tunnel up, an en0 connection now routed into utun4 must still be cut even if en0 has a router.
    mac.routes.insert(remote_ip, "utun4".into());
    *mac.sockets.borrow_mut() = vec![sock(Proto::Tcp, "192.168.1.20:51003", "203.0.113.4:443", 501)];
    let cisco = policy(&[], &[], vec![]);
    let out = settle(&BTreeSet::from([CONNECTION]), false, Some(&cisco), &mac);
    assert_eq!(out.cut, 1, "connection routed into our VPN tunnel must still be cut");
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires an isolated macOS CI runner with root"]
fn runner_local_tcp_and_udp_cut() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    let socket = |proto, local, remote| sockets_now().into_iter().find(|s| {
        s.proto == proto && std::net::SocketAddr::V4(s.local) == local && std::net::SocketAddr::V4(s.remote) == remote
    }).expect("test connection in kernel table");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
    let mut stale = socket(Proto::Tcp, local, remote);
    server.write_all(b"test").unwrap();
    client.read_exact(&mut [0; 4]).unwrap();
    let current = socket(Proto::Tcp, local, remote);
    assert_ne!(stale.rcv_nxt, current.rcv_nxt);
    stale.rcv_nxt = current.rcv_nxt.wrapping_sub(32);
    assert!(sys::cut(&stale));
    server.write_all(b"live").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client.read_exact(&mut [0; 4]).unwrap();
    assert!(sys::cut(&socket(Proto::Tcp, local, remote)));
    assert_eq!(client.read(&mut [0; 1]).unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);

    let udp_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let remote = udp_peer.local_addr().unwrap();
    udp_client.connect(remote).unwrap();
    udp_client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(sys::cut(&socket(Proto::Udp, udp_client.local_addr().unwrap(), remote)));
    assert_eq!(udp_client.recv(&mut [0; 1]).unwrap_err().kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(sys::flush_dns(), "mDNSResponder received the refresh signal");
}
