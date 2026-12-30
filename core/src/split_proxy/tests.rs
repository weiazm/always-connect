use super::*;
use crate::dns_forwarder::SplitRules;

#[test]
fn static_proxy_networks_exclude_addresses_for_each_proxy_in_order() {
    let table = Table::parse(&[
        "proxy:0 socks5 127.0.0.1 1080", "vianet:0:198.51.100.0/24", "via:0:except:ipcidr:198.51.100.0/25",
        "proxy:1 socks5 127.0.0.1 1081", "vianet:1:198.51.100.0/26",
    ]);
    assert_eq!(table.route_ip("198.51.100.180".parse().unwrap()), Some(0));
    assert_eq!(table.route_ip("198.51.100.9".parse().unwrap()), Some(1));
    assert_eq!(table.route_ip("198.51.100.100".parse().unwrap()), None);
    assert_eq!(table.networks(), ["198.51.100.128/25", "198.51.100.0/26"]);
}
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn proxy_links_and_rules_trim_outer_whitespace() {
    let link = super::link::parse("\n\t socks5://proxy.example.test:1080 \t").unwrap();
    let link = serde_json::to_value(link).unwrap();
    assert_eq!(link["host"], "proxy.example.test");
    assert_eq!(link["port"], 1080);
    let table = Table::parse(&["  proxy:0 socks5 proxy.example.test 1080 \t", "\tvia:0:full:app.example.test \n"]);
    assert_eq!(table.named_route("app.example.test", &[]).unwrap().0, 0);
    assert_eq!(table.server(0).unwrap().host, "proxy.example.test");
}

#[test]
fn invalid_proxy_links_are_rejected_without_touching_other_routes() {
    for input in ["ftp://proxy.example.test:1080", "socks5://proxy.example.test:0",
                  "socks5://proxy.example.test:65536", "http://invalid host:8080", "http://:8080"] {
        assert!(super::link::parse(input).is_err(), "accepted {input}");
    }
    let table = Table::parse(&["proxy:0 socks5 proxy.example.test 1080", "via:0:full:app.example.test",
                               "proxy:1 http proxy.example.test 0", "via:1:full:other.example.test"]);
    assert_eq!(table.named_route("app.example.test", &[]).unwrap().0, 0);
    assert!(table.server(0).is_some() && table.server(1).is_none());
}
use std::sync::mpsc;

fn list(lines: &[&str]) -> Vec<String> { lines.iter().map(|s| s.to_string()).collect() }

#[test]
fn table_reads_proxies_and_rules_in_order() {
    let table = Table::parse(&list(&[
        "example.com", "full:direct.example",
        "proxy:0 socks5 127.0.0.1 1080", "via:0:domain:a.example", "via:0:keyword:shared",
        "proxy:1 http proxy.lan 8080 us%20er p%3Ass", "via:1:full:b.example", "via:1:shared.example",
        "via:1:ipcidr:1.2.3.0/24", "vianet:1:203.0.113.0/24",
        "proxy:2 gopher host 1", "via:2:c.example",
        "via:3:d.example",
    ]));
    assert_eq!(table.server(0), Some(&Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: 1080, auth: None, via_cisco: false, bind_interface: None }));
    assert_eq!(table.server(1).unwrap().auth, Some(("us er".into(), "p:ss".into())), "credentials are percent-decoded");
    assert!(!format!("{:?}", table.server(1).unwrap()).contains("p:ss"), "never printed");
    assert_eq!(table.route_name("www.a.example"), Some(0));
    assert_eq!(table.route_name("b.example"), Some(1));
    assert_eq!(table.route_name("x.b.example"), None, "full: is that name only");
    // Both proxies match: the first in the App's order takes it.
    assert_eq!(table.route_name("shared.example"), Some(0));
    // A bad or missing proxy keeps its sites (they are refused, not freed).
    assert_eq!(table.route_name("c.example"), Some(2));
    assert!(table.server(2).is_none());
    assert_eq!(table.route_name("d.example"), Some(3));
    assert!(table.server(3).is_none());
    // The direct list's own lines are not proxy rules.
    assert_eq!(table.route_name("example.com"), None);
    assert_eq!(table.route_name("direct.example"), None);
    // geoip ranges match answers; written networks also take connections by address.
    assert_eq!(table.route_addresses("", &[Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(1, 2, 3, 4)]), Some(1));
    assert_eq!(table.route_addresses("", &[Ipv4Addr::new(203, 0, 113, 5)]), Some(1));
    assert_eq!(table.route_ip(Ipv4Addr::new(203, 0, 113, 5)), Some(1));
    assert_eq!(table.route_ip(Ipv4Addr::new(1, 2, 3, 4)), None, "geoip ranges are never routed");
    assert_eq!(table.networks(), vec!["203.0.113.0/24".to_owned()]);
    assert!(table.carries_udp());
    assert!(!Table::parse(&list(&["proxy:0 http h 1", "via:0:x.example"])).carries_udp());
}

#[test]
fn an_old_list_has_no_proxies_and_an_old_service_ignores_proxy_lines() {
    assert!(Table::parse(&list(&["example.com", "full:x.example", "ipcidr:10.0.0.0/8"])).is_empty());
    // What a service without this feature does with the new lines: nothing,
    // so a proxied site stays in the VPN there (never direct).
    let direct = SplitRules::new(&list(&["proxy:0 socks5 127.0.0.1 1080 u p", "via:0:domain:a.example", "via:0:a.example",
        "via:0:ipcidr:1.2.3.0/24", "vianet:0:203.0.113.0/24", "direct.example"]));
    assert!(direct.matches("a.example").is_none());
    assert!(direct.matches("www.a.example").is_none());
    assert!(!direct.contains(Ipv4Addr::new(1, 2, 3, 4)) && !direct.contains(Ipv4Addr::new(203, 0, 113, 1)));
    assert!(direct.matches("direct.example").is_some());
}

#[test]
fn server_lines_are_strict() {
    for bad in ["socks5 host", "socks5 host 0", "socks5 host 70000", "socks4 host 1080", "http ho st 80", "http host 80 extra",
                "http h;rm 80", "http host 80 user", "http host 80 user pass extra", "http host 80 %zz pass", "http host 80 u %"] {
        assert!(Server::parse(bad).is_none(), "{bad}");
    }
    assert_eq!(Server::parse("http [::1] 3128").unwrap().host, "::1");
    assert_eq!(Server::parse("http ::1 3128").unwrap().label(), "HTTP [::1]:3128");
}

#[test]
fn each_name_keeps_one_address_in_the_range() {
    let routing = Routing::new(Table::parse(&list(&["proxy:0 socks5 127.0.0.1 1", "via:0:a.example", "via:0:b.example", "via:0:ipcidr:1.2.3.0/24"])));
    let a = routing.answer("WWW.A.example.").unwrap();
    assert!(is_fake(a));
    assert_eq!(routing.answer("www.a.example"), Some(a));
    let b = routing.answer("b.example").unwrap();
    assert_ne!(a, b);
    assert_eq!(routing.name_for(a).as_deref(), Some("www.a.example"));
    assert_eq!(routing.answer("other.example"), None);
    // By address: only when the VPN's answer falls in a proxy's ranges.
    assert_eq!(routing.answer_by_address("other.example", &[Ipv4Addr::new(5, 5, 5, 5)]), None);
    let c = routing.answer_by_address("cdn.example", &[Ipv4Addr::new(1, 2, 3, 9)]).unwrap();
    assert!(is_fake(c) && routing.knows("CDN.example.") && !routing.knows("other.example"));
    assert!(!is_fake(Ipv4Addr::new(198, 18, 0, 1)) && !is_fake(Ipv4Addr::new(198, 19, 127, 255)) && is_fake(Ipv4Addr::new(198, 19, 255, 254)));
}

#[test]
fn the_pool_forgets_the_least_recently_used_names_first() {
    let mut pool = Pool::default();
    let start = Instant::now();
    let first = pool.assign("first.example", &[], start);
    for n in 1..MAX_NAMES { pool.assign(&format!("n{n}.example"), &[], start + Duration::from_millis(n as u64)); }
    pool.assign("first.example", &[], start + Duration::from_secs(100));
    pool.assign("one-more.example", &[], start + Duration::from_secs(101));
    assert!(pool.by_offset.len() <= MAX_NAMES);
    assert_eq!(pool.entry(first, start + Duration::from_secs(102)).map(|e| e.0).as_deref(), Some("first.example"), "recently used survives");
    assert!(!pool.by_name.contains_key("n1.example"), "oldest forgotten");
    // A forgotten name's address is not reused right away.
    let fresh = pool.assign("n1.example", &[], start + Duration::from_secs(103));
    assert!(u32::from(fresh) - FAKE_BASE > MAX_NAMES as u32);
}

#[test]
fn the_pool_wraps_before_the_tunnel_reservation() {
    let mut pool = Pool { next: FAKE_SIZE - 10, ..Pool::default() };
    let now = Instant::now();
    assert_eq!(pool.assign("last.example", &[], now), Ipv4Addr::new(198, 19, 255, 247));
    assert_eq!(pool.assign("first.example", &[], now), Ipv4Addr::new(198, 19, 128, 1));
}

// MARK: - Forwarding through test proxies

struct Origin { address: SocketAddr, accepted: Arc<AtomicUsize> }

/// An echo server standing in for every site.
fn origin() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    std::thread::spawn(move || for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        count.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            let mut copy = stream.try_clone().unwrap();
            let _ = io::copy(&mut stream, &mut copy);
        });
    });
    Origin { address, accepted }
}

#[derive(Clone, Default)]
struct Behaviour {
    /// Require these credentials (RFC 1929 / Basic).
    password: Option<(&'static str, &'static str)>,
    refuse: bool,
    /// SOCKS5: answer UDP ASSOCIATE with 0.0.0.0 as the relay.
    unspecified_relay: bool,
    /// HTTP: leave the tunnel silent until the origin speaks.
    no_early_bytes: bool,
    /// SOCKS5: where a CONNECT to "<host>:<port>" goes (default: the origin).
    targets: Option<Arc<dyn Fn(&str) -> SocketAddr + Send + Sync>>,
}

struct TestProxy { port: u16, asked: mpsc::Receiver<String> }

fn splice_test(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    std::thread::spawn(move || { let mut a = a; let mut b = b; let _ = io::copy(&mut a, &mut b); let _ = b.shutdown(Shutdown::Write); });
    std::thread::spawn(move || { let _ = io::copy(&mut b2, &mut a2); let _ = a2.shutdown(Shutdown::Write); });
}

fn read_socks_address(s: &mut TcpStream, atyp: u8) -> String {
    match atyp {
        3 => {
            let mut n = [0u8; 1]; s.read_exact(&mut n).unwrap();
            let mut name = vec![0u8; n[0] as usize + 2]; s.read_exact(&mut name).unwrap();
            let port = u16::from_be_bytes([name[name.len() - 2], name[name.len() - 1]]);
            format!("{}:{port}", String::from_utf8_lossy(&name[..name.len() - 2]))
        }
        1 => {
            let mut b = [0u8; 6]; s.read_exact(&mut b).unwrap();
            format!("{}:{}", Ipv4Addr::new(b[0], b[1], b[2], b[3]), u16::from_be_bytes([b[4], b[5]]))
        }
        _ => panic!("unexpected address type"),
    }
}

/// A minimal SOCKS5 server: CONNECT (to the origin whatever was asked)
/// and UDP ASSOCIATE (echoes each datagram back as "echo:<payload>").
fn socks_proxy(origin: SocketAddr, behaviour: Behaviour) -> TestProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, asked) = mpsc::channel();
    std::thread::spawn(move || for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let (tx, behaviour) = (tx.clone(), behaviour.clone());
        std::thread::spawn(move || {
            let mut head = [0u8; 2];
            s.read_exact(&mut head).unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            s.read_exact(&mut methods).unwrap();
            match behaviour.password {
                Some((user, password)) => {
                    if !methods.contains(&2) { s.write_all(&[5, 0xff]).unwrap(); return; }
                    s.write_all(&[5, 2]).unwrap();
                    let mut v = [0u8; 2]; s.read_exact(&mut v).unwrap();
                    let mut u = vec![0u8; v[1] as usize]; s.read_exact(&mut u).unwrap();
                    let mut pl = [0u8; 1]; s.read_exact(&mut pl).unwrap();
                    let mut p = vec![0u8; pl[0] as usize]; s.read_exact(&mut p).unwrap();
                    let ok = u == user.as_bytes() && p == password.as_bytes();
                    s.write_all(&[1, if ok { 0 } else { 1 }]).unwrap();
                    if !ok { return; }
                }
                None => s.write_all(&[5, 0]).unwrap(),
            }
            let mut request = [0u8; 4];
            if let Err(err) = s.read_exact(&mut request) {
                assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
                return;
            }
            let address = read_socks_address(&mut s, request[3]);
            if request[1] == 3 {
                let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
                let relay_port = relay.local_addr().unwrap().port();
                let shown = if behaviour.unspecified_relay { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
                let mut reply = vec![5, 0, 0, 1];
                reply.extend_from_slice(&shown);
                reply.extend_from_slice(&relay_port.to_be_bytes());
                s.write_all(&reply).unwrap();
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 2048];
                    while let Ok((n, from)) = relay.recv_from(&mut buffer) {
                        let packet = &buffer[..n];
                        let header = match packet[3] { 1 => 10, 3 => 7 + packet[4] as usize, _ => continue };
                        let target = if packet[3] == 3 {
                            format!("{}:{}", String::from_utf8_lossy(&packet[5..5 + packet[4] as usize]), u16::from_be_bytes([packet[header - 2], packet[header - 1]]))
                        } else {
                            format!("{}:{}", Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]), u16::from_be_bytes([packet[8], packet[9]]))
                        };
                        let _ = tx.send(format!("udp {target}"));
                        let mut answer = packet[..header].to_vec();
                        answer.extend_from_slice(b"echo:");
                        answer.extend_from_slice(&packet[header..]);
                        let _ = relay.send_to(&answer, from);
                    }
                });
                // The association lives as long as the control connection.
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest);
                return;
            }
            let to = behaviour.targets.as_ref().map_or(origin, |route| route(&address));
            tx.send(address).unwrap();
            if behaviour.refuse { s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap(); return; }
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            splice_test(s, TcpStream::connect(to).unwrap());
        });
    });
    TestProxy { port, asked }
}

/// A minimal HTTP CONNECT proxy. Sends "early:" right after its header
/// (bytes the listener must pass on).
fn http_proxy(origin: SocketAddr, behaviour: Behaviour) -> TestProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, asked) = mpsc::channel();
    std::thread::spawn(move || for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let (tx, behaviour) = (tx.clone(), behaviour.clone());
        std::thread::spawn(move || {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if let Err(err) = s.read_exact(&mut byte) {
                    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
                    return;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let line = head.lines().next().unwrap().to_owned();
            tx.send(line.split_whitespace().nth(1).unwrap().to_owned()).unwrap();
            assert!(line.starts_with("CONNECT ") && head.contains("\r\nHost: "));
            if let Some((user, password)) = behaviour.password {
                let wanted = format!("Proxy-Authorization: Basic {}", protocol_base64(&format!("{user}:{password}")));
                if !head.lines().any(|l| l == wanted) {
                    s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").unwrap();
                    return;
                }
            }
            if behaviour.refuse { s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap(); return; }
            let reply = if behaviour.no_early_bytes {
                b"HTTP/1.1 200 Connection established\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 200 Connection established\r\n\r\nearly:".as_slice()
            };
            s.write_all(reply).unwrap();
            splice_test(s, TcpStream::connect(origin).unwrap());
        });
    });
    TestProxy { port, asked }
}

/// Reference encoder for the test proxy (independent of the client's).
fn protocol_base64(text: &str) -> String {
    let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits: String = text.bytes().map(|b| format!("{b:08b}")).collect();
    let mut out: String = bits.as_bytes().chunks(6).map(|c| {
        let mut s = String::from_utf8(c.to_vec()).unwrap();
        while s.len() < 6 { s.push('0'); }
        table[usize::from_str_radix(&s, 2).unwrap()] as char
    }).collect();
    while out.len() % 4 != 0 { out.push('='); }
    out
}

/// The listener with a stand-in for TUN: each test client registers the
/// address it "meant" under its own local port before sending.
struct Rig { listener: Listener, routing: Arc<Routing>, meant: Arc<Mutex<HashMap<u16, SocketAddrV4>>> }

fn rig(lines: &[String]) -> Rig {
    let routing = Routing::new(Table::parse(lines));
    // The stand-in proxies live in this process, like the test's apps.
    routing.same_process_proxies.store(true, Ordering::Relaxed);
    let meant: Arc<Mutex<HashMap<u16, SocketAddrV4>>> = Arc::default();
    let lookup = meant.clone();
    let original: FixtureDestination = Arc::new(move |_proto, peer: SocketAddrV4, _local| lookup.lock().unwrap().get(&peer.port()).copied());
    Rig { listener: Listener::start_fixture(routing.clone(), original).unwrap(), routing, meant }
}

impl Rig {
    fn open(&self, name: &str, port: u16) -> TcpStream {
        let ip = self.routing.answer(name).expect("a proxied name");
        self.open_address(SocketAddrV4::new(ip, port))
    }

    fn try_open(&self, name: &str, port: u16) -> io::Result<TcpStream> {
        let ip = self.routing.answer(name).expect("a proxied name");
        self.connect_address(SocketAddrV4::new(ip, port))
    }

    fn open_address(&self, meant: SocketAddrV4) -> TcpStream {
        self.connect_address(meant).unwrap()
    }

    fn connect_address(&self, meant: SocketAddrV4) -> io::Result<TcpStream> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        // Set SO_RCVTIMEO before connect(): on macOS, calling setsockopt after
        // a refused peer has already reset/closed the socket returns EINVAL.
        socket.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into()).unwrap();
        let local = socket.local_addr().unwrap().as_socket().unwrap().port();
        self.meant.lock().unwrap().insert(local, meant);
        socket.connect(&SocketAddr::from((Ipv4Addr::LOCALHOST, self.listener.port())).into())?;
        Ok(socket.into())
    }

    fn udp(&self, meant: SocketAddrV4) -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        self.meant.lock().unwrap().insert(socket.local_addr().unwrap().port(), meant);
        socket.connect(("127.0.0.1", self.listener.udp_port())).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        socket
    }
}

fn exchange(stream: &mut TcpStream, expect_prefix: &str) -> io::Result<()> {
    stream.write_all(b"ping through the proxy")?;
    let want = format!("{expect_prefix}ping through the proxy");
    let mut got = vec![0u8; want.len()];
    stream.read_exact(&mut got)?;
    assert_eq!(got, want.as_bytes());
    Ok(())
}

fn round_trip(stream: &mut TcpStream, expect_prefix: &str) {
    exchange(stream, expect_prefix).unwrap();
}

/// The app sees the connection end (reset or closed) without data.
/// A fast reset can reach the client before connect() returns.
fn refused(result: io::Result<TcpStream>) {
    let mut stream = match result {
        Ok(stream) => stream,
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return,
        Err(error) => panic!("failed to reach the proxy listener: {error}"),
    };
    let _ = stream.write_all(b"hello");
    let mut buf = [0u8; 16];
    match stream.read(&mut buf) {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("expected the connection to be refused, got {n} bytes"),
    }
}

/// Sends until an answer comes (the first datagrams are dropped while the
/// association is set up, as an app's retransmissions would cover).
fn udp_exchange(socket: &UdpSocket, payload: &[u8]) -> Option<Vec<u8>> { udp_tries(socket, payload, 30) }

fn udp_tries(socket: &UdpSocket, payload: &[u8], tries: usize) -> Option<Vec<u8>> {
    let mut buf = [0u8; 2048];
    for _ in 0..tries {
        socket.send(payload).unwrap();
        if let Ok(n) = socket.recv(&mut buf) { return Some(buf[..n].to_vec()); }
    }
    None
}

#[test]
fn self_check_reply_is_one_byte_then_a_clean_end() {
    use crate::route_owner::proxy::{PROBE, PROBE_PORT, PROBE_REPLY};
    let r = rig(&list(&[]));
    let mut prober = r.open_address(SocketAddrV4::new(PROBE, PROBE_PORT));
    let mut reply = Vec::new();
    prober.read_to_end(&mut reply).expect("a FIN, not a reset");
    assert_eq!(reply, [PROBE_REPLY]);
}

/// DESIGN §95.11–95.12: a Mac socket filter drops bytes it still holds when
/// the socket closes, so the app-facing side closes only after the peer has
/// acknowledged its FIN. A FIN queued behind unread data is not acknowledged.
#[cfg(target_os = "macos")]
#[test]
fn close_waits_until_the_peer_has_acknowledged_everything() {
    use super::protocol::close_when_delivered;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // A small receive buffer, filled until the window stays closed: buffers
    // that absorb the data would acknowledge the FIN without any read.
    let peer = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    peer.set_recv_buffer_size(4096).unwrap();
    peer.connect(&listener.local_addr().unwrap().into()).unwrap();
    let peer: TcpStream = peer.into();
    let (sender, _) = listener.accept().unwrap();
    sender.set_nonblocking(true).unwrap();
    let chunk = [7u8; 65536];
    let mut sent = 0;
    loop {
        let before = sent;
        while let Ok(n) = (&sender).write(&chunk) { sent += n; }
        if sent == before { break; }
        std::thread::sleep(Duration::from_millis(50));
    }
    let started = Instant::now();
    close_when_delivered(&[&sender], Duration::from_millis(300));
    assert!(started.elapsed() >= Duration::from_millis(300), "returned while data was still unread");
    let reader = std::thread::spawn(move || {
        let mut peer = peer;
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        got.len()
    });
    let started = Instant::now();
    close_when_delivered(&[&sender], Duration::from_secs(10));
    assert!(started.elapsed() < Duration::from_secs(5), "the acknowledged FIN ends the wait");
    assert_eq!(reader.join().unwrap(), sent);
}

#[test]
fn socks5_carries_the_name_and_both_directions() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", proxy.port), "via:0:domain:site.example"]));
    let mut app = r.open("www.site.example", 443);
    round_trip(&mut app, "");
    assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "www.site.example:443", "the proxy resolves the name");
    assert_eq!(r.routing.connections(), 1);
    // Half-close: the app finishing its side still gets the rest back.
    app.write_all(b"tail").unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    app.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"tail");
}

/// DESIGN §95.12: after the app half-closes, the relay's FIN waits behind the
/// last bytes, which a Mac socket filter can still hold for a few ms.
#[test]
fn after_the_app_half_closes_the_relay_fin_trails_the_last_bytes() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", proxy.port), "via:0:domain:site.example"]));
    let mut app = r.open("www.site.example", 443);
    round_trip(&mut app, "");
    app.write_all(b"tail").unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    let mut tail = [0u8; 4];
    app.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"tail");
    let last_bytes = Instant::now();
    assert_eq!(app.read(&mut tail).unwrap(), 0);
    assert!(last_bytes.elapsed() >= Duration::from_millis(40), "FIN came {:?} after the data", last_bytes.elapsed());
}

/// DESIGN §95.13: the same in the other direction. When the site has
/// half-closed first, the relay's FIN to the upstream trails the app's last
/// bytes, since local-network routes and remote proxies pass the filter too.
#[test]
fn after_the_site_half_closes_the_relay_fin_trails_the_apps_last_bytes() {
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let site_address = site.local_addr().unwrap();
    let (seen, report) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = site.accept().unwrap();
        stream.write_all(b"bye").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut tail = [0u8; 4];
        stream.read_exact(&mut tail).unwrap();
        let last_bytes = Instant::now();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        let _ = seen.send((tail, rest.len(), last_bytes.elapsed()));
    });
    let proxy = socks_proxy(site_address, Behaviour::default());
    let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", proxy.port), "via:0:domain:site.example"]));
    let mut app = r.open("www.site.example", 443);
    let mut first = Vec::new();
    app.read_to_end(&mut first).unwrap();
    assert_eq!(first, b"bye");
    app.write_all(b"tail").unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    let (tail, extra, gap) = report.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!((&tail, extra), (b"tail", 0));
    assert!(gap >= Duration::from_millis(40), "FIN came {gap:?} after the data");
}

#[test]
fn custom_proxy_doh_answer_reaches_socks5_as_the_answered_address() {
    // VM PUB-05 (2026-12-12): with a custom proxy DNS (here DoH) the relay
    // asks the proxy for the answered address, never the name (DESIGN §八十三).
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let r = rig(&list(&[
        &server,
        r#"proxydns:0 {"primary":"https://dns.example/dns-query","doh":true}"#,
        "via:0:full:site.example",
    ]));
    let (_, policy) = r.routing.dns_for_name("site.example").expect("the custom DoH policy");
    let fake = r.routing.answer_with_dns("site.example", &policy, Some(Ipv4Addr::new(203, 0, 113, 7)), 30).unwrap();
    assert!(is_fake(fake));
    round_trip(&mut r.open_address(SocketAddrV4::new(fake, 443)), "");
    assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "203.0.113.7:443");
    // Without the DNS policy the pinned answer is stale: refused, no proxy request.
    r.routing.set_table(Table::parse(&list(&[&server, "via:0:full:site.example"])));
    refused(r.connect_address(SocketAddrV4::new(fake, 443)));
    assert!(proxy.asked.recv_timeout(Duration::from_millis(300)).is_err());
}

#[test]
fn a_proxy_dns_answer_past_its_lifetime_keeps_serving_for_a_while() {
    // 2026-12-14: browsers reused a proxy DNS answer minutes after its TTL
    // and got "应答已过期，请重新打开网页" (DESIGN §112.8).
    let now = Instant::now();
    assert!(pin_usable(now + Duration::from_secs(5), now));
    assert!(pin_usable(now, now + Duration::from_secs(5 * 60)));
    assert!(!pin_usable(now, now + STALE_PIN_FOR + Duration::from_secs(1)));

    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let r = rig(&list(&[
        &server,
        r#"proxydns:0 {"primary":"https://dns.example/dns-query","doh":true}"#,
        "via:0:full:site.example",
    ]));
    let (_, policy) = r.routing.dns_for_name("site.example").expect("the custom DoH policy");
    let fake = r.routing.answer_with_dns("site.example", &policy, Some(Ipv4Addr::new(203, 0, 113, 7)), 30).unwrap();
    // Five minutes past its 30 s lifetime (skipped right after boot).
    let Some(expired) = Instant::now().checked_sub(Duration::from_secs(5 * 60)) else { return };
    {
        let mut pool = r.routing.pool.lock().unwrap();
        let entry = pool.by_offset.get_mut(&(u32::from(fake) - FAKE_BASE)).unwrap();
        entry.pin.as_mut().unwrap().expires = expired;
    }
    round_trip(&mut r.open_address(SocketAddrV4::new(fake, 443)), "");
    assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "203.0.113.7:443");
    assert!(r.routing.recent_notice().is_none());
}

#[test]
fn the_tunnels_own_addresses_and_multicast_are_not_reported_as_sites() {
    // 2026-12-14: twenty "经代理打开 198.19.255.249 失败" in four hours, the
    // tunnel's own address, shown as "有网站打不开" (DESIGN §112.7).
    use crate::route_owner::proxy::{LOCAL, PEER, PROBE};
    for ip in [LOCAL, PEER, PROBE, Ipv4Addr::new(224, 0, 0, 251), Ipv4Addr::BROADCAST] {
        assert!(not_a_site(ip), "{ip}");
    }
    assert!(!not_a_site(Ipv4Addr::new(198, 19, 128, 5)));
    assert!(!not_a_site(Ipv4Addr::new(203, 0, 113, 7)));

    let r = rig(&list(&["proxy:0 socks5 127.0.0.1 9", "via:0:full:site.example"]));
    refused(r.connect_address(SocketAddrV4::new(LOCAL, 443)));
    assert!(r.routing.recent_notice().is_none());
    // A record the service no longer has (it restarted) is logged, not shown:
    // the application asks again within a minute.
    let forgotten = Ipv4Addr::new(198, 19, 128, 200);
    refused(r.connect_address(SocketAddrV4::new(forgotten, 443)));
    assert!(r.routing.recent_notice().is_none());
    // A real site the person waits for still is.
    r.routing.refused(Ipv4Addr::new(203, 0, 113, 7), "site.example", "代理拒绝了用户名或密码");
    assert!(r.routing.recent_notice().is_some_and(|n| n.contains("site.example")));
}

#[test]
fn passwords_reach_socks5_and_http_proxies() {
    let site = origin();
    let socks = socks_proxy(site.address, Behaviour { password: Some(("alice", "s3cret:pw")), ..Default::default() });
    let http = http_proxy(site.address, Behaviour { password: Some(("alice", "s3cret:pw")), ..Default::default() });
    let r = rig(&list(&[
        &format!("proxy:0 socks5 127.0.0.1 {} alice s3cret%3Apw", socks.port), "via:0:full:s.example",
        &format!("proxy:1 http 127.0.0.1 {} alice s3cret%3Apw", http.port), "via:1:full:h.example",
    ]));
    round_trip(&mut r.open("s.example", 443), "");
    round_trip(&mut r.open("h.example", 443), "early:");
    // Wrong or missing passwords are refusals with their reason.
    for (line, expect) in [
        (format!("proxy:0 socks5 127.0.0.1 {} alice wrong", socks.port), "拒绝了用户名或密码"),
        (format!("proxy:0 socks5 127.0.0.1 {}", socks.port), "要求用户名密码"),
        (format!("proxy:0 http 127.0.0.1 {} alice wrong", http.port), "拒绝了用户名或密码"),
        (format!("proxy:0 http 127.0.0.1 {}", http.port), "要求用户名密码"),
    ] {
        r.routing.set_table(Table::parse(&list(&[&line, "via:0:full:x.example"])));
        refused(r.try_open("x.example", 443));
        let notice = r.routing.recent_notice().unwrap();
        assert!(notice.contains(expect), "{line}: {notice}");
    }
    assert_eq!(site.accepted.load(Ordering::SeqCst), 2);
}

#[test]
fn http_connect_carries_the_name_and_early_bytes() {
    let site = origin();
    let proxy = http_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[&format!("proxy:0 http localhost {}", proxy.port), "via:0:full:api.site.example"]));
    let mut app = r.open("api.site.example", 8443);
    round_trip(&mut app, "early:");
    assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "api.site.example:8443");
}

#[test]
fn changed_routes_close_only_their_existing_streams() {
    let site = origin();
    let first = socks_proxy(site.address, Behaviour::default());
    let second = socks_proxy(site.address, Behaviour::default());
    let first_line = format!("proxy:0 socks5 127.0.0.1 {}", first.port);
    let second_line = format!("proxy:1 socks5 127.0.0.1 {}", second.port);
    let rig = rig(&list(&[&first_line, "via:0:full:a.example", "via:0:full:b.example"]));
    let mut moved = rig.open("a.example", 443);
    moved.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut same = rig.open("b.example", 443);
    round_trip(&mut moved, "");
    round_trip(&mut same, "");

    rig.routing.set_table(Table::parse(&list(&[
        &first_line, &second_line, "via:1:full:a.example", "via:0:full:b.example",
    ])));
    assert_eq!(rig.listener.reroute(&rig.routing, false), 1);
    match moved.read(&mut [0; 1]) {
        Ok(0) => (),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("old connection still open: {other:?}"),
    }
    round_trip(&mut same, "");
    let mut imported = rig.open("a.example", 443);
    round_trip(&mut imported, "");
    assert_eq!(second.asked.recv_timeout(Duration::from_secs(1)).unwrap(), "a.example:443");

    // Undo: even an address held over from before import uses the restored
    // proxy. The unchanged stream keeps forwarding over the same socket.
    let cached = rig.routing.answer("a.example").unwrap();
    rig.routing.set_table(Table::parse(&list(&[&first_line, "via:0:full:a.example", "via:0:full:b.example"])));
    assert_eq!(rig.listener.reroute(&rig.routing, false), 1);
    round_trip(&mut same, "");
    round_trip(&mut rig.open_address(SocketAddrV4::new(cached, 443)), "");
    let calls: Vec<_> = first.asked.try_iter().collect();
    assert_eq!(calls.iter().filter(|name| *name == "a.example:443").count(), 2);
}

#[test]
fn retired_pool_reuses_names_without_carrying_old_answers() {
    let routing = Routing::new(Table::default());
    let address = routing.pool.lock().unwrap()
        .assign("old.example", &[Ipv4Addr::new(192, 0, 2, 1)], Instant::now());
    let mut pool = routing.retire_pool();
    let (name, ips, pin) = pool.entry(address, Instant::now()).unwrap();
    assert_eq!(name, "old.example");
    assert!(ips.is_empty() && pin.is_none());
    assert_ne!(pool.assign("new.example", &[], Instant::now()), address);
    assert_eq!(pool.assign("old.example", &[], Instant::now()), address);
}

#[test]
fn sites_matched_by_address_and_networks_go_through_the_proxy() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", proxy.port), "via:0:ipcidr:1.2.3.0/24", "vianet:0:203.0.113.0/24"]));
    // geoip-style: the name's answer fell in the range; the proxy still gets the name.
    let ip = r.routing.answer_by_address("cdn.example", &[Ipv4Addr::new(1, 2, 3, 4)]).unwrap();
    round_trip(&mut r.open_address(SocketAddrV4::new(ip, 443)), "");
    assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "cdn.example:443");
    // A connection straight to an address in a written network.
    round_trip(&mut r.open_address(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 8), 22)), "");
    assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "203.0.113.8:22");
    // An address outside every network is refused, never passed on.
    refused(r.connect_address(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 22)));
    assert!(r.routing.recent_notice().unwrap().contains("不在代理规则里"));
}

#[test]
fn udp_goes_through_socks5_by_name_and_address() {
    let site = origin();
    for unspecified_relay in [false, true] {
        let proxy = socks_proxy(site.address, Behaviour { unspecified_relay, password: Some(("u", "p")), ..Default::default() });
        let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {} u p", proxy.port), "via:0:quic.example", "vianet:0:203.0.113.0/24"]));
        let ip = r.routing.answer("quic.example").unwrap();
        let app = r.udp(SocketAddrV4::new(ip, 443));
        assert_eq!(udp_exchange(&app, b"hello").as_deref(), Some(&b"echo:hello"[..]), "relay 0.0.0.0 = the proxy's own address: {unspecified_relay}");
        assert_eq!(proxy.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "udp quic.example:443");
        let by_ip = r.udp(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 53));
        assert_eq!(udp_exchange(&by_ip, b"q").as_deref(), Some(&b"echo:q"[..]));
        while let Ok(seen) = proxy.asked.try_recv() { assert!(seen.starts_with("udp quic.example") || seen == "udp 203.0.113.9:53", "{seen}"); }
    }
}

#[test]
fn udp_is_never_sent_another_way() {
    let site = origin();
    let http = http_proxy(site.address, Behaviour::default());
    let socks = socks_proxy(site.address, Behaviour { password: Some(("u", "p")), ..Default::default() });
    let r = rig(&list(&[
        &format!("proxy:0 http 127.0.0.1 {}", http.port), "via:0:h.example",
        &format!("proxy:1 socks5 127.0.0.1 {} u wrong", socks.port), "via:1:s.example",
    ]));
    // HTTP proxies carry TCP only: datagrams are dropped (the app falls back).
    let h = r.udp(SocketAddrV4::new(r.routing.answer("h.example").unwrap(), 443));
    assert_eq!(udp_tries(&h, b"x", 5), None);
    // A refused association drops the flow's datagrams and says why.
    let s = r.udp(SocketAddrV4::new(r.routing.answer("s.example").unwrap(), 443));
    assert_eq!(udp_tries(&s, b"x", 5), None);
    assert!(r.routing.recent_notice().unwrap().contains("拒绝了用户名或密码"));
    assert!(http.asked.try_recv().is_err());
}

#[test]
fn rules_pick_the_first_matching_proxy() {
    let site = origin();
    let socks = socks_proxy(site.address, Behaviour::default());
    let http = http_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[
        &format!("proxy:0 http 127.0.0.1 {}", http.port), "via:0:full:only-http.example", "via:0:keyword:both",
        &format!("proxy:1 socks5 127.0.0.1 {}", socks.port), "via:1:both.example", "via:1:only-socks.example",
    ]));
    round_trip(&mut r.open("both.example", 443), "early:");
    assert_eq!(http.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "both.example:443");
    round_trip(&mut r.open("only-socks.example", 443), "");
    assert_eq!(socks.asked.recv_timeout(Duration::from_secs(5)).unwrap(), "only-socks.example:443");
    assert!(http.asked.try_recv().is_err() && socks.asked.try_recv().is_err());
}

#[test]
fn a_proxy_that_is_down_refuses_and_never_goes_direct() {
    let site = origin();
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {port}"), "via:0:site.example"]));
    refused(r.try_open("site.example", 80));
    assert_eq!(site.accepted.load(Ordering::SeqCst), 0);
    assert!(r.routing.recent_notice().unwrap().contains("拒绝连接"));
}

#[test]
fn proxies_that_say_no_are_refusals() {
    let site = origin();
    let refuse = Behaviour { refuse: true, ..Default::default() };
    for (proxy, kind, expect) in [
        (socks_proxy(site.address, refuse.clone()), "socks5", "拒绝"),
        (http_proxy(site.address, refuse.clone()), "http", "403"),
    ] {
        let r = rig(&list(&[&format!("proxy:0 {kind} 127.0.0.1 {}", proxy.port), "via:0:site.example"]));
        refused(r.try_open("site.example", 443));
        let notice = r.routing.recent_notice().unwrap();
        assert!(notice.contains(expect), "{kind}: {notice}");
    }
    assert_eq!(site.accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn changed_rules_missing_proxies_and_unknown_addresses_are_refused() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let server = format!("proxy:0 socks5 127.0.0.1 {}", proxy.port);
    let r = rig(&list(&[&server, "via:0:a.example", "via:1:b.example"]));
    let probe = |ip| refused(r.connect_address(SocketAddrV4::new(ip, 443)));
    // The rule pointed at a proxy that is not declared.
    probe(r.routing.answer("b.example").unwrap());
    assert!(r.routing.recent_notice().unwrap().contains("代理不存在"));
    // The answer was given, then the rule went away.
    let ip = r.routing.answer("a.example").unwrap();
    r.routing.set_table(Table::parse(&list(&[&server, "via:0:other.example"])));
    probe(ip);
    assert!(r.routing.recent_notice().unwrap().contains("规则已改"));
    // An address we never handed out.
    probe(Ipv4Addr::new(198, 19, 200, 1));
    // Not a redirected connection at all.
    let stray = (|| -> io::Result<TcpStream> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.connect(&SocketAddr::from((Ipv4Addr::LOCALHOST, r.listener.port())).into())?;
        Ok(socket.into())
    })();
    refused(stray);
    assert_eq!(site.accepted.load(Ordering::SeqCst), 0);
    assert!(proxy.asked.try_recv().is_err());
}

#[test]
fn a_proxy_address_inside_the_proxied_range_is_refused() {
    let r = rig(&list(&["proxy:0 socks5 198.19.128.9 1080", "via:0:site.example"]));
    refused(r.try_open("site.example", 443));
    assert!(r.routing.recent_notice().unwrap().contains("命中了代理规则"));
}

#[test]
fn stopping_ends_open_connections() {
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let mut r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", proxy.port), "via:0:site.example"]));
    let mut app = r.open("site.example", 443);
    round_trip(&mut app, "");
    r.listener.stop();
    let mut buf = [0u8; 8];
    assert!(matches!(app.read(&mut buf), Ok(0) | Err(_)));
}

/// Interoperability with a reference SOCKS5 server (CI runs Dante with
/// username/password, `scripts/socks5-interop-test.sh`):
/// AC_SOCKS5_INTEROP=host:port, AC_SOCKS5_INTEROP_AUTH=user:password.
#[test]
#[ignore]
fn interop_with_a_reference_socks5_server() {
    let address = std::env::var("AC_SOCKS5_INTEROP").expect("AC_SOCKS5_INTEROP=host:port");
    let (host, port) = address.rsplit_once(':').unwrap();
    let (user, password) = std::env::var("AC_SOCKS5_INTEROP_AUTH").expect("AC_SOCKS5_INTEROP_AUTH=user:password")
        .split_once(':').map(|(u, p)| (u.to_owned(), p.to_owned())).unwrap();
    let server = |auth: Option<(String, String)>| Server { kind: Kind::Socks5, host: host.into(), port: port.parse().unwrap(), auth, via_cisco: false, bind_interface: None };
    let site = origin();
    let site_port = site.address.port();
    // TCP by address and by name (the server resolves "127.0.0.1" itself).
    for target in [Target::Ip(Ipv4Addr::LOCALHOST), Target::Name("127.0.0.1".into())] {
        let (mut stream, early) = open_through(&server(Some((user.clone(), password.clone()))), &target, site_port)
            .unwrap_or_else(|e| panic!("CONNECT {target:?}: {e}"));
        assert!(early.is_empty());
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        round_trip(&mut stream, "");
    }
    // The server requires the password: without it, or with a wrong one, a
    // clear refusal (AC_SOCKS5_INTEROP_LAX=1: a server that lets clients
    // without a password in, as some do; only the wrong password is checked).
    let lax = std::env::var_os("AC_SOCKS5_INTEROP_LAX").is_some();
    if !lax {
    let missing = open_through(&server(None), &Target::Ip(Ipv4Addr::LOCALHOST), site_port).unwrap_err();
    assert!(missing.contains("要求用户名密码") || missing.contains("认证方式"), "{missing}");
    }
    let wrong = open_through(&server(Some((user.clone(), "wrong".into()))), &Target::Ip(Ipv4Addr::LOCALHOST), site_port).unwrap_err();
    assert!(wrong.contains("拒绝了用户名或密码"), "{wrong}");
    // UDP ASSOCIATE through the server's relay to a local UDP echo.
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf) { let _ = echo.send_to(&buf[..n], from); }
    });
    let (_control, relay) = udp_associate(&server(Some((user, password)))).expect("UDP ASSOCIATE");
    relay.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    for target in [Target::Ip(Ipv4Addr::LOCALHOST), Target::Name("127.0.0.1".into())] {
        let mut answered = None;
        for _ in 0..10 {
            relay.send(&udp_wrap(&target, echo_port, b"datagram").unwrap()).unwrap();
            let mut buf = [0u8; 2048];
            if let Ok(n) = relay.recv(&mut buf) { answered = udp_unwrap(&buf[..n]).map(<[u8]>::to_vec); break; }
        }
        assert_eq!(answered.as_deref(), Some(&b"datagram"[..]), "UDP via {target:?}");
    }
}

/// A proxy running on this Mac (another process) resolves the proxied
/// name through us and connects to our address for its own upstream:
/// that connection goes to the real address, never back into the proxy.
#[cfg(target_os = "macos")]
#[test]
fn a_local_proxys_own_connection_goes_to_the_real_address() {
    use std::io::BufRead;
    let site = origin();
    let r = rig(&list(&[]));
    r.routing.same_process_proxies.store(false, Ordering::Relaxed);
    let script = "import socket,sys\n\
l=socket.socket(); l.bind(('127.0.0.1',0)); l.listen(1)\n\
c=socket.socket(); c.bind(('127.0.0.1',0))\n\
print(l.getsockname()[1], c.getsockname()[1], flush=True)\n\
sys.stdin.readline()\n\
c.connect(('127.0.0.1', int(sys.argv[1]))); c.sendall(b'ping')\n\
print(c.recv(16).decode() or 'closed', flush=True)\n";
    let mut child = crate::child_io::spawn(std::process::Command::new("/usr/bin/python3").args(["-c", script, &r.listener.port().to_string()])
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())).unwrap();
    let mut out = io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let ports: Vec<u16> = line.split_whitespace().map(|p| p.parse().unwrap()).collect();
    // The child's listening port is the configured proxy.
    r.routing.set_table(Table::parse(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", ports[0]), "via:0:site.example"])));
    let resolved = Arc::new(AtomicUsize::new(0));
    let count = resolved.clone();
    r.routing.set_resolver(Some(Arc::new(move |name: &str| {
        assert_eq!(name, "site.example");
        count.fetch_add(1, Ordering::SeqCst);
        vec![Ipv4Addr::LOCALHOST]
    })));
    let ip = r.routing.answer("site.example").unwrap();
    r.meant.lock().unwrap().insert(ports[1], SocketAddrV4::new(ip, site.address.port()));
    child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    line.clear();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ping", "echoed by the real site");
    assert_eq!(site.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(resolved.load(Ordering::SeqCst), 1);
    let _ = child.wait();
    // This process is not the proxy: its connection still goes to the proxy
    // (which does not speak SOCKS here, so it is refused, never passed through).
    refused(r.try_open("site.example", site.address.port()));
    assert_eq!(site.accepted.load(Ordering::SeqCst), 1);
}

// MARK: - Checks and health (§69.8)

#[test]
fn a_check_tells_reach_password_and_site_apart() {
    let site = origin();
    let socks = socks_proxy(site.address, Behaviour { password: Some(("alice", "pw")), ..Default::default() });
    let http = http_proxy(site.address, Behaviour { password: Some(("alice", "pw")), no_early_bytes: true, ..Default::default() });
    let unsolicited_http = http_proxy(site.address, Behaviour::default());
    let refusing_socks = socks_proxy(site.address, Behaviour { refuse: true, ..Default::default() });
    let refusing_http = http_proxy(site.address, Behaviour { refuse: true, ..Default::default() });
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let down = unused.local_addr().unwrap().port();
    drop(unused);
    let check = |line: String, site: Option<&str>| probe(&Server::parse(&line).unwrap(), site, None);
    for (line, site, level, expect) in [
        (format!("socks5 127.0.0.1 {} alice pw", socks.port), Some("s.example"), Level::Ok, "经代理打开 s.example 正常"),
        (format!("socks5 127.0.0.1 {} alice pw", socks.port), None, Level::Ok, "用户名密码正确"),
        (format!("socks5 127.0.0.1 {} alice wrong", socks.port), Some("s.example"), Level::Fail, "拒绝了用户名或密码"),
        (format!("socks5 127.0.0.1 {}", socks.port), Some("s.example"), Level::Fail, "要求用户名密码"),
        (format!("socks5 127.0.0.1 {}", refusing_socks.port), Some("s.example"), Level::Warn, "打不开 s.example"),
        (format!("socks5 127.0.0.1 {down}"), Some("s.example"), Level::Fail, "拒绝连接"),
        (format!("http 127.0.0.1 {} alice pw", http.port), Some("h.example"), Level::Ok, "经代理打开 h.example 正常"),
        (format!("http 127.0.0.1 {} alice wrong", http.port), Some("h.example"), Level::Fail, "拒绝了用户名或密码"),
        (format!("http 127.0.0.1 {}", refusing_http.port), Some("h.example"), Level::Warn, "403"),
        (format!("http 127.0.0.1 {}", unsolicited_http.port), Some("h.example"), Level::Warn, "收到非预期的网站回应"),
        (format!("http 127.0.0.1 {}", http.port), None, Level::Ok, "密码要等用时才核对"),
        // Something that is not a proxy at all (the echo server).
        (format!("socks5 127.0.0.1 {}", site.address.port()), Some("s.example"), Level::Fail, "不支持的认证方式"),
        (format!("http 127.0.0.1 {}", site.address.port()), Some("h.example"), Level::Fail, "不是 HTTP 代理"),
    ] {
        let result = check(line.clone(), site);
        assert_eq!(result.level, level, "{line}: {}", result.text);
        assert!(result.text.contains(expect), "{line}: {}", result.text);
        assert_eq!(result.millis.is_some(), level == Level::Ok && site.is_some(), "{line}");
    }
}

#[test]
fn a_check_waits_for_the_site_to_answer_a_tls_hello() {
    // §70.7: "connected" from the proxy is not enough (Hysteria2's fast open
    // says so before the server has even tried): the site must answer.
    let closing = TcpListener::bind("127.0.0.1:0").unwrap();
    let closing_address = closing.local_addr().unwrap();
    std::thread::spawn(move || for stream in closing.incoming() { drop(stream); });
    let socks = socks_proxy(closing_address, Behaviour::default());
    let result = probe(&Server::parse(&format!("socks5 127.0.0.1 {}", socks.port)).unwrap(), Some("s.example"), None);
    assert_eq!(result.level, Level::Warn, "{}", result.text);
    assert!(result.text.contains("网站没有回应"), "{}", result.text);
    assert_eq!(result.millis, None);

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = socks_proxy(origin.local_addr().unwrap(), Behaviour::default());
    let reply_delay = Duration::from_millis(120);
    let mock = std::thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        let mut first = [0];
        stream.read_exact(&mut first).unwrap();
        assert_eq!(first[0], 0x16);
        std::thread::sleep(reply_delay);
        stream.write_all(&[0x16]).unwrap();
    });
    let result = probe(&Server::parse(&format!("socks5 127.0.0.1 {}", socks.port)).unwrap(), Some("s.example"), None);
    mock.join().unwrap();
    assert_eq!(result.level, Level::Ok, "{}", result.text);
    assert!(result.millis.unwrap() >= reply_delay.as_millis() as u64, "{result:?}");

    // The hello: one TLS handshake record, lengths consistent, naming the site.
    let hello = super::probe::client_hello("s.example");
    assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
    assert_eq!(u16::from_be_bytes([hello[3], hello[4]]) as usize, hello.len() - 5);
    assert_eq!(hello[5], 0x01, "client hello");
    assert_eq!(u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize, hello.len() - 9);
    assert!(hello.windows(9).any(|w| w == b"s.example"));
}

/// A DNS server over TCP: "missing.example" does not exist, every other
/// name is 203.0.113.7.
fn tcp_dns_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        std::thread::spawn(move || {
            let mut length = [0u8; 2];
            if s.read_exact(&mut length).is_err() { return; }
            let mut query = vec![0u8; u16::from_be_bytes(length) as usize];
            s.read_exact(&mut query).unwrap();
            let missing = query.windows(7).any(|w| w == b"missing");
            let mut reply = query[..2].to_vec();
            reply.extend_from_slice(if missing { &[0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0] } else { &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] });
            reply.extend_from_slice(&query[12..]);
            if !missing { reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]); }
            let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&reply);
            s.write_all(&framed).unwrap();
        });
    });
    address
}

/// A site that answers a TLS hello with one handshake byte.
fn tls_site() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let mut first = [0u8; 1];
        if s.read_exact(&mut first).is_ok() && first[0] == 0x16 { let _ = s.write_all(&[0x16]); }
    });
    address
}

#[test]
fn a_check_with_custom_dns_asks_that_dns_through_the_proxy_then_the_address() {
    // §69.22 / §八十三 (user 2026-12-12: "这个分流代理延迟1毫秒 明显不合理啊"):
    // with the route's own DNS the check opens the site the way traffic
    // does, and only then reports a time.
    let (dns, site) = (tcp_dns_server(), tls_site());
    let socks = socks_proxy(site, Behaviour {
        targets: Some(Arc::new(move |asked: &str| if asked.ends_with(":53") { dns } else { site })),
        ..Default::default()
    });
    let server = Server::parse(&format!("socks5 127.0.0.1 {}", socks.port)).unwrap();
    let config = |json: &str| serde_json::from_str::<crate::rule_dns::Config>(json).unwrap();
    let asked = || -> Vec<String> { socks.asked.try_iter().collect() };

    let plain = config(r#"{"primary":"198.51.100.53","doh":false}"#);
    let result = probe(&server, Some("s.example"), Some(&plain));
    assert_eq!(result.level, Level::Ok, "{}", result.text);
    assert!(result.millis.is_some(), "{result:?}");
    assert!(result.text.contains("经代理打开 s.example 正常") && result.text.contains("自定义 DNS 查询"), "{}", result.text);
    assert_eq!(asked(), ["198.51.100.53:53", "203.0.113.7:443"], "the answered address, never the name");

    // No such name: the proxy works, the DNS says so; no site request.
    let result = probe(&server, Some("missing.example"), Some(&plain));
    assert_eq!((result.level, result.millis), (Level::Warn, None), "{}", result.text);
    assert!(result.text.contains("自定义 DNS 查不到 missing.example：域名不存在"), "{}", result.text);
    assert!(!asked().iter().any(|a| a.ends_with(":443")));

    // The fallback to the proxy's own resolution sends the name, as traffic does.
    let fallback = config(r#"{"primary":"198.51.100.53","doh":false,"fallback":{"target":"routeDefault"}}"#);
    let result = probe(&server, Some("missing.example"), Some(&fallback));
    assert_eq!(result.level, Level::Ok, "{}", result.text);
    assert_eq!(asked(), ["198.51.100.53:53", "missing.example:443"]);

    // A proxy that is down is "unreachable", not a DNS problem.
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let down = Server::parse(&format!("socks5 127.0.0.1 {}", unused.local_addr().unwrap().port())).unwrap();
    drop(unused);
    let result = probe(&down, Some("s.example"), Some(&plain));
    assert_eq!(result.level, Level::Fail, "{}", result.text);
}

#[test]
fn the_app_passes_the_route_dns_with_the_rules() {
    let rules = ["keyword:x", "s.example", r#"proxydns:0 {"primary":"198.51.100.53","doh":false}"#];
    let (site, dns) = site_and_dns(&rules);
    assert_eq!(site.as_deref(), Some("s.example"));
    assert_eq!(dns.unwrap().primary, "198.51.100.53");
    assert_eq!(site_and_dns(&["s.example"]), (Some("s.example".into()), None));
    // A DNS line that does not parse never turns into proxy-side resolution.
    assert_eq!(site_and_dns(&["s.example", "proxydns:0 {broken"]), (None, None));
}

/// Run by hand (network): a real HTTPS server answers the hello.
#[test]
#[ignore]
fn a_real_https_server_answers_the_hello() {
    for site in ["www.apple.com", "www.cloudflare.com"] {
        let mut stream = TcpStream::connect((site, 443)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        stream.write_all(&super::probe::client_hello(site)).unwrap();
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).unwrap();
        assert_eq!(first[0], 0x16, "{site}: a handshake record");
    }
}

#[test]
fn the_site_to_check_is_the_first_plain_name() {
    assert_eq!(site_from_rules(&["geosite:github", "geoip:cn", "keyword:abc", "203.0.113.0/24", "full:Api.Example.org", "example.com"]),
               Some("api.example.org".into()));
    assert_eq!(site_from_rules(&["example.com"]), Some("example.com".into()));
    assert_eq!(site_from_rules(&["geosite:github", "10.0.0.1", "regexp:.*"]), None);
    assert_eq!(site_from_rules::<&str>(&[]), None);
}

#[test]
fn forwarded_bytes_are_counted_by_the_road_to_the_proxy() {
    // §69.17: the panel's 代理 speed. A proxy on this Mac is the local road.
    let site = origin();
    let proxy = socks_proxy(site.address, Behaviour::default());
    let r = rig(&list(&[&format!("proxy:0 socks5 127.0.0.1 {}", proxy.port), "via:0:full:count.example"]));
    let mut stream = r.open("count.example", 443);
    round_trip(&mut stream, "");
    let deadline = Instant::now() + Duration::from_secs(5);
    let sent = "ping through the proxy".len() as u64;
    loop {
        let traffic = r.routing.traffic_json();
        if traffic["local"][0].as_u64() == Some(sent) && traffic["local"][1].as_u64() == Some(sent) {
            assert_eq!(traffic["direct"], serde_json::json!([0, 0]));
            assert_eq!(traffic["vpn"], serde_json::json!([0, 0]));
            break;
        }
        assert!(Instant::now() < deadline, "{traffic}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(Leg::of("127.0.0.1".parse().unwrap()), Leg::Local);
}

#[test]
fn each_proxy_reports_its_last_success_and_failure() {
    let site = origin();
    let good = socks_proxy(site.address, Behaviour::default());
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let down = unused.local_addr().unwrap().port();
    drop(unused);
    let r = rig(&list(&[
        &format!("proxy:0 socks5 127.0.0.1 {}", good.port), "via:0:full:good.example",
        &format!("proxy:1 socks5 127.0.0.1 {down}"), "via:1:full:down.example",
    ]));
    assert_eq!(r.routing.health_json(), serde_json::json!([]));
    let mut stream = r.open("good.example", 443);
    round_trip(&mut stream, "");
    // The relay records success after writing the reply to the app. Its EOF
    // confirms the relay completed that accounting before we read the snapshot.
    stream.shutdown(Shutdown::Write).unwrap();
    assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    refused(r.try_open("down.example", 443));
    let health = r.routing.health_json();
    let rows = health.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{health}");
    assert_eq!(rows[0]["proxy"], 0);
    assert!(rows[0]["okAgo"].is_u64() && rows[0]["failedAgo"].is_null(), "{health}");
    assert_eq!(rows[1]["proxy"], 1);
    assert!(rows[1]["okAgo"].is_null() && rows[1]["failedAgo"].is_u64(), "{health}");
    assert!(rows[1]["reason"].as_str().unwrap().contains("拒绝连接"), "{health}");
}

#[test]
fn managed_hysteria_fails_closed_until_ready_and_attributes_leg_to_server_ip() {
    let pin = "ab".repeat(32);
    let table = Table::parse(&[
        &format!("proxy:0 hysteria2 203.0.113.10 20000-20010 auth=pw pin={pin}"),
        "via:0:full:hy2.example",
    ]);
    assert!(table.carries_udp(), "Hysteria2 carries UDP");
    assert!(table.server(0).is_none(), "unmanaged hysteria slot has no raw server");

    // Fail closed while unmanaged/unavailable
    let r = rig(&[
        format!("proxy:0 hysteria2 203.0.113.10 20000-20010 auth=pw pin={pin}"),
        "via:0:full:hy2.example".into(),
    ]);
    refused(r.try_open("hy2.example", 443));
    r.routing.set_managed_unavailable(0, "UDP 出不去".into());
    refused(r.try_open("hy2.example", 443));
    assert!(r.routing.recent_notice().unwrap_or_default().contains("UDP 出不去"));

    // Once managed backend is ready on 127.0.0.1, traffic succeeds and counts
    // on the remote server's road (NOT Leg::Local).
    let site = origin();
    let local_socks = socks_proxy(site.address, Behaviour::default());
    r.routing.set_managed_ready(
        0,
        Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: local_socks.port, auth: None, via_cisco: false, bind_interface: None },
        Ipv4Addr::new(203, 0, 113, 10),
        "20000-20010".into(),
    );
    assert_eq!(r.routing.upstream_proxy(Ipv4Addr::new(203, 0, 113, 10), 20005), Some(0));
    assert_eq!(r.routing.upstream_proxy(Ipv4Addr::new(203, 0, 113, 10), 443), None);

    let mut stream = r.open("hy2.example", 443);
    round_trip(&mut stream, "");
    let expected_leg = Leg::of(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    assert_ne!(expected_leg, Leg::Local, "remote IP must not count as local");
    let key = match expected_leg { Leg::Direct => "direct", Leg::Vpn => "vpn", Leg::Local => "local" };
    let sent = "ping through the proxy".len() as u64;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let traffic = r.routing.traffic_json();
        if traffic[key][0].as_u64() == Some(sent) && traffic[key][1].as_u64() == Some(sent) {
            assert_eq!(traffic["local"], serde_json::json!([0, 0]), "managed hysteria must not count as local");
            break;
        }
        assert!(Instant::now() < deadline, "{traffic}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

mod managed_e2e;

/// Real sing-box reference server + managed proxy engine interop (run by
/// `scripts/proxy-engine-interop-test.sh` in CI and locally).
/// Env:
///   AC_PROXY_ENGINE_BIN: path to built `alwaysconnect-proxy`
///   AC_INTEROP_MANIFEST: JSON file describing all 7 live loopback protocol endpoints
#[test]
#[ignore]
fn interop_with_managed_proxy_engine() {
    use super::managed::{self, ManagedSpec};
    use super::uri::{anytls, hysteria2, ss2022, trojan, tuic, vless, vmess};

    let bin = std::env::var("AC_PROXY_ENGINE_BIN").expect("AC_PROXY_ENGINE_BIN");
    let manifest_path = std::env::var("AC_INTEROP_MANIFEST").expect("AC_INTEROP_MANIFEST");
    let raw = std::fs::read_to_string(&manifest_path).expect("read manifest");
    let m: serde_json::Value = serde_json::from_str(&raw).expect("parse manifest");

    managed::configure_binary(std::path::PathBuf::from(&bin), None, true);

    let tcp_origin = origin();
    let udp_echo_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_origin = udp_echo_sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = udp_echo_sock.recv_from(&mut buf) {
            let _ = udp_echo_sock.send_to(&buf[..n], from);
        }
    });

    let pin = m["pin"].as_str().unwrap().to_string();
    let wrong_pin = "0".repeat(64);
    let resigned_pin = m["resigned_pin"].as_str().unwrap().to_string();
    let ca_pin = m["ca_pin"].as_str().unwrap().to_string();

    let hy2_spec = ManagedSpec::Hysteria2(hysteria2::HysteriaSpec {
        host: "127.0.0.1".into(),
        ports: m["hy2_port"].as_u64().unwrap().to_string(),
        auth: m["hy2_auth"].as_str().unwrap().into(),
        sni: Some("localhost".into()),
        pin_sha256: Some(pin.clone()),
        obfs: None,
        obfs_password: None,
        ech: None,
        up_mbps: Some(20),
        down_mbps: Some(50),
        hop_secs: None,
    });
    let hy2_salamander_spec = ManagedSpec::Hysteria2(hysteria2::HysteriaSpec {
        host: "127.0.0.1".into(),
        ports: m["hy2_obfs_port"].as_u64().unwrap().to_string(),
        auth: m["hy2_obfs_auth"].as_str().unwrap().into(),
        sni: Some("localhost".into()),
        pin_sha256: Some(pin.clone()),
        obfs: Some("salamander".into()),
        obfs_password: Some(m["hy2_obfs_pass"].as_str().unwrap().into()),
        ech: None,
        up_mbps: None,
        down_mbps: None,
        hop_secs: None,
    });
    let trojan_spec = ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "127.0.0.1".into(),
        port: m["trojan_port"].as_u64().unwrap() as u16,
        password: m["trojan_auth"].as_str().unwrap().into(),
        sni: Some("localhost".into()),
        pin_sha256: Some(pin.clone()),
        via_cisco: false,
    });
    let vless_spec = ManagedSpec::Vless(vless::VlessRealitySpec {
        host: "127.0.0.1".into(),
        port: m["vless_port"].as_u64().unwrap() as u16,
        uuid: m["vless_uuid"].as_str().unwrap().into(),
        sni: m["vless_sni"].as_str().unwrap().into(),
        public_key: m["vless_pbk"].as_str().unwrap().into(),
        short_id: Some(m["vless_sid"].as_str().unwrap().into()),
        fingerprint: "chrome".into(),
        flow: Some("xtls-rprx-vision".into()),
        via_cisco: false,
    });
    let anytls_spec = ManagedSpec::AnyTls(anytls::AnyTlsSpec {
        host: "127.0.0.1".into(),
        port: m["anytls_port"].as_u64().unwrap() as u16,
        password: m["anytls_auth"].as_str().unwrap().into(),
        sni: Some("localhost".into()),
        pin_sha256: Some(pin.clone()),
        via_cisco: false,
    });
    let ss_spec = ManagedSpec::Ss2022(ss2022::Ss2022Spec {
        host: "127.0.0.1".into(),
        port: m["ss_port"].as_u64().unwrap() as u16,
        method: m["ss_method"].as_str().unwrap().into(),
        password: m["ss_auth"].as_str().unwrap().into(),
        via_cisco: false,
    });
    let tuic_spec = ManagedSpec::Tuic(tuic::TuicSpec {
        host: "127.0.0.1".into(),
        port: m["tuic_port"].as_u64().unwrap() as u16,
        uuid: m["tuic_uuid"].as_str().unwrap().into(),
        password: m["tuic_auth"].as_str().unwrap().into(),
        sni: Some("localhost".into()),
        congestion_control: Some("bbr".into()),
        alpn: vec!["h3".into()],
        udp_relay_mode: Some("native".into()),
        pin_sha256: Some(pin.clone()),
    });
    let vmess_ws_spec = ManagedSpec::Vmess(vmess::VmessWsSpec {
        host: "127.0.0.1".into(),
        port: m["vmess_ws_port"].as_u64().unwrap() as u16,
        uuid: m["vmess_uuid"].as_str().unwrap().into(),
        security: "auto".into(),
        ws_host: Some("ws.example.local".into()),
        ws_path: m["vmess_path"].as_str().unwrap().into(),
        tls: false,
        sni: None,
        pin_sha256: None,
        via_cisco: false,
    });
    let vmess_wss_spec = ManagedSpec::Vmess(vmess::VmessWsSpec {
        host: "127.0.0.1".into(),
        port: m["vmess_wss_port"].as_u64().unwrap() as u16,
        uuid: m["vmess_uuid"].as_str().unwrap().into(),
        security: "auto".into(),
        ws_host: Some("localhost".into()),
        ws_path: m["vmess_path"].as_str().unwrap().into(),
        tls: true,
        sni: Some("localhost".into()),
        pin_sha256: Some(pin.clone()),
        via_cisco: false,
    });

    let probe_site = Some("probe.interop.local");

    // 1. Pre-save probe: valid specs succeed, wrong auth / wrong pin / resigned leaf / CA pin / wrong Reality key all fail.
    for (label, spec) in [
        ("hy2", &hy2_spec),
        ("hy2-salamander", &hy2_salamander_spec),
        ("trojan", &trojan_spec),
        ("vless-reality", &vless_spec),
        ("anytls", &anytls_spec),
        ("ss2022", &ss_spec),
        ("tuic", &tuic_spec),
        ("vmess-ws", &vmess_ws_spec),
        ("vmess-wss", &vmess_wss_spec),
    ] {
        let p = managed::probe_spec(spec, probe_site, None, None);
        assert_eq!(p.level, Level::Ok, "pre-save probe failed for {label}: {p:?}");
    }

    // Leaf cert pinning negative cases on Trojan & Hysteria2: wrong pin, same-key re-signed leaf, and CA (non-leaf) pin.
    for (label, bad) in [("wrong-pin", &wrong_pin), ("same-key-resigned", &resigned_pin), ("ca-non-leaf", &ca_pin)] {
        let mut tj = match &trojan_spec { ManagedSpec::Trojan(s) => s.clone(), _ => unreachable!() };
        tj.pin_sha256 = Some(bad.clone());
        let p = managed::probe_spec(&ManagedSpec::Trojan(tj), probe_site, None, None);
        assert_eq!(p.level, Level::Fail, "trojan {label} must fail: {p:?}");
        assert!(p.text.contains("证书"), "trojan {label} expected cert error, got: {p:?}");

        let mut hy = match &hy2_spec { ManagedSpec::Hysteria2(s) => s.clone(), _ => unreachable!() };
        hy.pin_sha256 = Some(bad.clone());
        let p = managed::probe_spec(&ManagedSpec::Hysteria2(hy), probe_site, None, None);
        assert_eq!(p.level, Level::Fail, "hy2 {label} must fail: {p:?}");
        assert!(p.text.contains("证书"), "hy2 {label} expected cert error, got: {p:?}");
    }

    // Wrong password / wrong Reality public key fail closed.
    let mut bad_hy_auth = match &hy2_spec { ManagedSpec::Hysteria2(s) => s.clone(), _ => unreachable!() };
    bad_hy_auth.auth = "wrong-password-123".into();
    let p = managed::probe_spec(&ManagedSpec::Hysteria2(bad_hy_auth), probe_site, None, None);
    assert_eq!(p.level, Level::Fail, "hy2 bad auth must fail: {p:?}");

    let mut bad_vless = match &vless_spec { ManagedSpec::Vless(s) => s.clone(), _ => unreachable!() };
    bad_vless.public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    let p = managed::probe_spec(&ManagedSpec::Vless(bad_vless), probe_site, None, None);
    assert_eq!(p.level, Level::Fail, "vless wrong pbk must fail: {p:?}");

    // 2. Shared single sing-box process serving ALL 9 managed nodes simultaneously!
    let all_specs = vec![
        ("hy2", hy2_spec.clone(), true),
        ("hy2-salamander", hy2_salamander_spec.clone(), true),
        ("trojan", trojan_spec.clone(), true),
        ("vless-reality", vless_spec.clone(), true),
        ("anytls", anytls_spec.clone(), true),
        ("ss2022", ss_spec.clone(), true),
        ("tuic", tuic_spec.clone(), true),
        ("vmess-ws", vmess_ws_spec.clone(), false),
        ("vmess-wss", vmess_wss_spec.clone(), false),
    ];
    let mut rule_lines = Vec::new();
    let mut spec_map = std::collections::BTreeMap::new();
    for (idx, (_name, spec, _udp)) in all_specs.iter().enumerate() {
        rule_lines.push(format!("proxy:{idx} {}", spec.to_rule_line()));
        rule_lines.push(format!("proxyhealth:{idx} 00000000-0000-0000-0000-{idx:012}"));
        rule_lines.push(format!("via:{idx}:full:node{idx}.interop.example"));
        spec_map.insert(idx, spec.clone());
    }
    rule_lines.push("vianet:0:127.0.0.0/8".into());
    let str_refs: Vec<&str> = rule_lines.iter().map(String::as_str).collect();
    let relay = rig(&list(&str_refs));
    let routing = relay.routing.clone();
    let manager = managed::shared();

    // Waiting for network path -> fail closed and reports waiting.
    manager.sync_on_path(spec_map.clone(), routing.clone(), None, None, None);
    let waiting = managed::probe_saved("00000000-0000-0000-0000-000000000000", probe_site, None);
    assert!(waiting.text.contains("本地网络"), "unexpected waiting text: {waiting:?}");
    assert!(manager.running_socks_for(&hy2_spec).is_none());

    // Register specs on path -> starts in zero-child Standby until first use.
    let path = Some(("wifi", "router-a"));
    manager.sync_on_path(spec_map.clone(), routing.clone(), None, path, None);
    assert_eq!(manager.running_process_count(), 0, "unused managed engine must stay in Standby");
    let (_ent, _warm_guard) = manager
        .ensure_ready_for(0, Duration::from_secs(12))
        .expect("on-demand start must bring all healthy nodes ready");
    drop(_warm_guard);
    assert!(
        all_specs.iter().all(|(_, s, _)| manager.running_socks_for(s).is_some()),
        "managed proxy engine did not bring all nodes ready"
    );

    // Verify all 9 entrances share ONE sing-box child process (PID count == 1).
    assert_eq!(manager.running_process_count(), 1, "all managed nodes must share a single sing-box process");

    // Verify TCP bidirectional (+ UDP where supported) through every single node!
    for (idx, (label, spec, udp_supported)) in all_specs.iter().enumerate() {
        let local_socks = manager.running_socks_for(spec).unwrap_or_else(|| panic!("missing entrance for {label}"));
        let (mut tcp_stream, _) = open_through(&local_socks, &Target::Ip(Ipv4Addr::LOCALHOST), tcp_origin.address.port())
            .unwrap_or_else(|e| panic!("TCP via {label} failed: {e}"));
        round_trip(&mut tcp_stream, "");

        let saved_key = format!("00000000-0000-0000-0000-{idx:012}");
        let saved_probe = managed::probe_saved(&saved_key, probe_site, None);
        assert_eq!(saved_probe.level, Level::Ok, "saved probe failed for {label}: {saved_probe:?}");

        if *udp_supported {
            let (_ctrl, udp_sock) = udp_associate(&local_socks)
                .unwrap_or_else(|e| panic!("UDP ASSOCIATE via {label} failed: {}", e.reason));
            udp_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let payload = format!("udp-{label}");
            let wrapped = udp_wrap(&Target::Ip(Ipv4Addr::LOCALHOST), udp_origin.port(), payload.as_bytes()).unwrap();
            udp_sock.send(&wrapped).unwrap_or_else(|e| panic!("udp send via {label}: {e}"));
            let mut buf = [0u8; 2048];
            let n = udp_sock.recv(&mut buf).unwrap_or_else(|e| panic!("udp recv via {label}: {e}"));
            assert_eq!(udp_unwrap(&buf[..n]), Some(payload.as_bytes()), "udp echo mismatch for {label}");
        }
    }

    // Handover on same network reuses the same process & entrance; physical loss retires it.
    let before_socks = manager.running_socks_for(&hy2_spec).unwrap();
    manager.sync_on_path(spec_map.clone(), routing.clone(), None, None, None);
    assert!(manager.running_socks_for(&hy2_spec).is_none());
    manager.sync_on_path(spec_map.clone(), routing.clone(), None, path, None);
    assert_eq!(manager.running_socks_for(&hy2_spec).unwrap(), before_socks);

    manager.physical_network_lost(&routing);
    assert!(manager.running_socks_for(&hy2_spec).is_none());
    assert_eq!(manager.running_process_count(), 0);
    manager.sync_on_path(spec_map.clone(), routing.clone(), None, Some(("wifi", "router-b")), None);
    assert_eq!(manager.running_process_count(), 0, "post-loss sync starts in Standby");
    let (rep_ent, _rep_guard) = manager
        .ensure_ready_for(2, Duration::from_secs(10))
        .expect("replacement engine did not become ready on demand");
    let replacement = rep_ent.local;
    assert_ne!(replacement.port, before_socks.port);
    let (mut stream, _) = open_through(&replacement, &Target::Ip(Ipv4Addr::LOCALHOST), tcp_origin.address.port()).unwrap();
    round_trip(&mut stream, "");

    // 2b. A cable plugged in or pulled (§135.2): from one path straight to
    // the next, with a connection still open. The nodes were taken out and
    // never came back: the addresses had not changed.
    manager.sync_on_path(spec_map, routing.clone(), None, Some(("cable", "router-b")), None);
    let (moved, moved_guard) = manager
        .ensure_ready_for(2, Duration::from_secs(12))
        .expect("the nodes did not come back on the next card");
    let (mut stream, _) = open_through(&moved.local, &Target::Ip(Ipv4Addr::LOCALHOST), tcp_origin.address.port()).unwrap();
    round_trip(&mut stream, "");
    drop(moved_guard);
    drop(_rep_guard);
    verify_a_node_finds_its_server_again(&routing);

    // 3. Trojan classified retry test:
    //    - 0x81 (cert) / 0x82 (auth) / 0x01 (unknown) MUST NOT retry tunnel
    //    - 0x83 (dial) / 0x84 (transient TLS) MUST retry tunnel and prefer tunnel 60s
    verify_trojan_classified_tunnel_retry(&tcp_origin);

    // 4. Shared process bad-node isolation, crash recovery, and in-flight stream survival across swap:
    {
        let mut isolated_map = std::collections::BTreeMap::new();
        isolated_map.insert(0, trojan_spec.clone());
        isolated_map.insert(1, ManagedSpec::AnyTls(anytls::AnyTlsSpec {
            host: "nonexistent.invalid".into(),
            port: 9443,
            password: "pw".into(),
            sni: Some("nonexistent.invalid".into()),
            pin_sha256: None,
            via_cisco: false,
        }));
        let iso_lines = vec![
            format!("proxy:0 {}", trojan_spec.to_rule_line()),
            format!("proxy:1 {}", isolated_map[&1].to_rule_line()),
            "via:0:full:good-node.interop.example".into(),
            "via:1:full:bad-node.interop.example".into(),
        ];
        let iso_refs: Vec<&str> = iso_lines.iter().map(String::as_str).collect();
        let iso_relay = rig(&list(&iso_refs));
        manager.sync_on_path(isolated_map.clone(), iso_relay.routing.clone(), None, path, None);
        let deadline = Instant::now() + Duration::from_secs(10);
        while manager.running_socks_for(&trojan_spec).is_none() {
            let _ = manager.ensure_ready_for(0, Duration::from_secs(10));
            if manager.running_socks_for(&trojan_spec).is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "healthy node blocked by bad sibling node");
            std::thread::sleep(Duration::from_millis(50));
        }
        // Open an in-flight stream through the real relay (which holds Arc<GenerationLease>)
        // BEFORE swapping config (adding another healthy node).
        let opens_before = iso_relay.routing.connections();
        let mut inflight = iso_relay.open("good-node.interop.example", tcp_origin.address.port());
        let open_deadline = Instant::now() + Duration::from_secs(3);
        while iso_relay.routing.connections() == opens_before {
            assert!(Instant::now() < open_deadline, "relay did not open inflight stream");
            std::thread::sleep(Duration::from_millis(10));
        }
        isolated_map.insert(2, ss_spec.clone());
        manager.sync_on_path(isolated_map, iso_relay.routing.clone(), None, path, None);
        let deadline = Instant::now() + Duration::from_secs(10);
        while manager.running_socks_for(&ss_spec).is_none() {
            assert!(Instant::now() < deadline, "new generation did not add ss2022 node");
            std::thread::sleep(Duration::from_millis(50));
        }
        // In-flight stream opened on old generation MUST survive config swap!
        round_trip(&mut inflight, "");
        drop(inflight);

        // Reordering two healthy nodes must keep the EXACT same PID (zero restart)!
        let mut ordered_a = std::collections::BTreeMap::new();
        ordered_a.insert(0, trojan_spec.clone());
        ordered_a.insert(1, ss_spec.clone());
        manager.sync_on_path(ordered_a, iso_relay.routing.clone(), None, path, None);
        let deadline = Instant::now() + Duration::from_secs(10);
        while manager.running_socks_for(&trojan_spec).is_none() || manager.running_socks_for(&ss_spec).is_none() {
            assert!(Instant::now() < deadline, "ordered_a did not become ready");
            std::thread::sleep(Duration::from_millis(40));
        }
        let pid_before_reorder = manager.running_pid().expect("running pid");
        let mut ordered_b = std::collections::BTreeMap::new();
        ordered_b.insert(0, ss_spec.clone());
        ordered_b.insert(1, trojan_spec.clone());
        manager.sync_on_path(ordered_b.clone(), iso_relay.routing.clone(), None, path, None);
        assert_eq!(
            manager.running_pid(),
            Some(pid_before_reorder),
            "reordering proxies must reuse the running sing-box process without restart"
        );

        // 5. Real SIGKILL crash recovery AFTER handover reuse into a NEW Routing,
        //    while another thread concurrently polls engine_status() & running_process_count()!
        let post_handover_lines = vec![
            format!("proxy:0 {}", ss_spec.to_rule_line()),
            format!("proxy:1 {}", trojan_spec.to_rule_line()),
            "via:0:full:ss-post.interop.example".into(),
            "via:1:full:tj-post.interop.example".into(),
        ];
        let post_refs: Vec<&str> = post_handover_lines.iter().map(String::as_str).collect();
        let post_relay = rig(&list(&post_refs));
        manager.sync_on_path(ordered_b.clone(), post_relay.routing.clone(), None, None, None);
        manager.sync_on_path(ordered_b.clone(), post_relay.routing.clone(), None, path, None);
        assert_eq!(
            manager.running_pid(),
            Some(pid_before_reorder),
            "handover on same path into new Routing must reuse running PID"
        );

        let polling = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let polling_c = polling.clone();
        let poller = std::thread::spawn(move || {
            while polling_c.load(Ordering::Relaxed) {
                let _ = managed::shared().engine_status();
                let _ = managed::shared().running_process_count();
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        // Kill the real sing-box child process abruptly!
        assert_eq!(unsafe { libc::kill(pid_before_reorder, libc::SIGKILL) }, 0);
        // Wait for the 0-Hz kqueue crash monitor to restart a replacement PID and
        // republish entrances into post_relay.routing!
        let deadline = Instant::now() + Duration::from_secs(10);
        let new_pid = loop {
            if let Some(pid) = manager.running_pid() {
                if pid != pid_before_reorder && manager.running_socks_for(&trojan_spec).is_some() {
                    break pid;
                }
            }
            assert!(Instant::now() < deadline, "crash monitor did not restart sing-box after SIGKILL + handover");
            std::thread::sleep(Duration::from_millis(40));
        };
        polling.store(false, Ordering::Relaxed);
        let _ = poller.join();
        assert_ne!(new_pid, pid_before_reorder);
        let mut recovered = post_relay.open("tj-post.interop.example", tcp_origin.address.port());
        round_trip(&mut recovered, "");
    }

    // 6. Primary + Backup managed proxies both unavailable -> fail closed (0 direct fallback),
    //    while an independent native SOCKS5 proxy keeps working uninterrupted!
    {
        let native_socks = socks_proxy(tcp_origin.address, Behaviour::default());
        let lines = list(&[
            "proxy:0 trojan 203.0.113.10 443 auth=pw sni=primary.example.net",
            "proxy:1 anytls 203.0.113.11 9443 auth=pw sni=backup.example.net",
            "fallback:0:1",
            &format!("proxy:2 socks5 127.0.0.1 {}", native_socks.port),
            "via:0:full:both-down.interop.example",
            "via:2:full:native-ok.interop.example",
        ]);
        let r = rig(&lines);
        assert_eq!(r.routing.table().fallback(0), Some(1));
        r.routing.set_managed_unavailable(0, "代理组件意外退出，正在重启".into());
        r.routing.set_managed_unavailable(1, "代理组件意外退出，正在重启".into());
        let before_origin = tcp_origin.accepted.load(Ordering::SeqCst);
        refused(r.try_open("both-down.interop.example", tcp_origin.address.port()));
        assert_eq!(
            tcp_origin.accepted.load(Ordering::SeqCst),
            before_origin,
            "when primary & backup managed proxies are both unavailable, traffic MUST fail closed with 0 direct fallback"
        );
        // Meanwhile, native Rust SOCKS5 proxy keeps serving uninterrupted!
        let mut native_stream = r.open("native-ok.interop.example", tcp_origin.address.port());
        round_trip(&mut native_stream, "");
        assert_eq!(
            native_socks.asked.recv_timeout(Duration::from_secs(2)).unwrap(),
            format!("native-ok.interop.example:{}", tcp_origin.address.port())
        );
    }

    // Stop cleanly -> zero running processes.
    manager.stop_all();
    assert_eq!(manager.running_process_count(), 0);
    assert!(manager.running_socks_for(&hy2_spec).is_none());

    managed_e2e::check_routes(&manifest_path, rule_lines, &tcp_origin, udp_origin.port());
}

/// A server name without an address for a moment, and one that moves
/// (§135.2). Only the entrance matters here: no server is behind it.
fn verify_a_node_finds_its_server_again(routing: &Arc<Routing>) {
    let manager = managed::shared();
    let answer: Arc<Mutex<Vec<Ipv4Addr>>> = Arc::default();
    let asked = answer.clone();
    let resolver: managed::HostResolver = Arc::new(move |_| asked.lock().unwrap().clone());
    let node = ManagedSpec::AnyTls(uri::anytls::AnyTlsSpec {
        host: "node.example".into(), port: 9443, password: "pw".into(),
        sni: Some("node.example".into()), pin_sha256: None, via_cisco: false,
    });
    let specs = std::collections::BTreeMap::from([(0, node)]);
    manager.sync_on_path(specs, routing.clone(), Some(resolver), Some(("wifi", "router-d")), None);
    let failed = manager.ensure_ready_for(0, Duration::from_secs(5)).err();
    assert_eq!(failed.as_deref(), Some("解析不了代理服务器地址"));
    assert!(routing.acquire_stream_endpoint(0).is_err(), "not every connection may ask again");
    let (first, second) = (Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(9, 9, 9, 9));
    *answer.lock().unwrap() = vec![first];
    std::thread::sleep(Duration::from_millis(1100));
    let (entrance, guard) = manager.ensure_ready_for(0, Duration::from_secs(10)).expect("the name resolves now");
    assert_eq!(entrance.server_ip, first);
    drop(guard);
    // DNS gone for a moment: nothing changes. A new address: a new generation.
    *answer.lock().unwrap() = Vec::new();
    routing.mark_hop_failed(0, failover::Road::Direct);
    std::thread::sleep(Duration::from_millis(200));
    *answer.lock().unwrap() = vec![second];
    manager.forget_doubt_for_test(0);
    routing.mark_hop_failed(0, failover::Road::Direct);
    let deadline = Instant::now() + Duration::from_secs(10);
    while manager.ensure_ready_for(0, Duration::from_secs(5)).is_ok_and(|(entrance, _)| entrance.server_ip == first) {
        assert!(Instant::now() < deadline, "the node stayed on the old address");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(manager.ensure_ready_for(0, Duration::from_secs(5)).unwrap().0.server_ip, second);
}

#[test]
fn managed_active_tunnel_interface_comes_from_sync_on_path() {
    let routing = Routing::new(Table::default());
    let manager = managed::ManagedManager::isolated_for_test();
    assert_eq!(manager.active_tunnel_interface(), None);
    manager.sync_on_path(std::collections::BTreeMap::new(), routing.clone(), None, Some(("en0", "192.168.1.1")), Some("utun9"));
    assert_eq!(manager.active_tunnel_interface().as_deref(), Some("utun9"));
    manager.sync_on_path(std::collections::BTreeMap::new(), routing.clone(), None, Some(("en0", "192.168.1.1")), Some("en0"));
    assert_eq!(manager.active_tunnel_interface(), None, "non-utun interface must be ignored");
    manager.sync_on_path(std::collections::BTreeMap::new(), routing, None, Some(("en0", "192.168.1.1")), None);
    assert_eq!(manager.active_tunnel_interface(), None);
}

fn verify_trojan_classified_tunnel_retry(origin: &Origin) {
    use std::sync::atomic::AtomicUsize;

    fn reply_socks(reply_code: u8) -> (u16, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let count_c = count.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                count_c.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut h = [0u8; 2];
                    if s.read_exact(&mut h).is_err() { return; }
                    let mut m = vec![0u8; h[1] as usize];
                    if s.read_exact(&mut m).is_err() { return; }
                    let _ = s.write_all(&[5, 0]);
                    let mut r = [0u8; 4];
                    if s.read_exact(&mut r).is_err() { return; }
                    let _ = read_socks_address(&mut s, r[3]);
                    let _ = s.write_all(&[5, reply_code, 0, 1, 0, 0, 0, 0, 0, 0]);
                });
            }
        });
        (port, count)
    }

    let tunnel_proxy = socks_proxy(origin.address, Behaviour::default());

    // 1. Non-retryable classes (0x81 cert, 0x82 auth, 0x01 unknown) MUST NOT touch tunnel_proxy.
    for (label, code) in [("cert-0x81", 0x81u8), ("auth-0x82", 0x82u8), ("unknown-0x01", 0x01u8)] {
        let (local_port, local_hits) = reply_socks(code);
        let lines = list(&[
            "proxy:0 trojan 203.0.113.10 443 auth=pw sni=proxy.example.net cisco=1",
            "via:0:full:tj-noretry.example",
        ]);
        let r = rig(&lines);
        r.routing.set_managed_ready_entrance(0, super::managed::NodeEntrance {
            local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: local_port, auth: None, via_cisco: false, bind_interface: None },
            tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: tunnel_proxy.port, auth: None, via_cisco: false, bind_interface: None }),
            server_ip: Ipv4Addr::new(203, 0, 113, 10),
            ports: "443".into(),
            lease: super::managed::process::GenerationLease::dummy_for_test(),
        });
        refused(r.try_open("tj-noretry.example", 443));
        assert!(local_hits.load(Ordering::SeqCst) >= 1, "{label} should hit local");
        assert!(
            tunnel_proxy.asked.recv_timeout(Duration::from_millis(120)).is_err(),
            "{label} MUST NOT retry via tunnel!"
        );
    }

    // 2. Retryable classes (0x83 dial, 0x84 transient TLS) MUST retry via tunnel and prefer tunnel 60s.
    for (label, code) in [("dial-0x83", 0x83u8), ("tls-0x84", 0x84u8)] {
        super::managed::shared().clear_tunnel_preference(0);
        let (local_port, local_hits) = reply_socks(code);
        let lines = list(&[
            "proxy:0 trojan 203.0.113.10 443 auth=pw sni=proxy.example.net cisco=1",
            "via:0:full:tj-retry.example",
        ]);
        let r = rig(&lines);
        r.routing.set_managed_ready_entrance(0, super::managed::NodeEntrance {
            local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: local_port, auth: None, via_cisco: false, bind_interface: None },
            tunnel: Some(Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: tunnel_proxy.port, auth: None, via_cisco: false, bind_interface: None }),
            server_ip: Ipv4Addr::new(203, 0, 113, 10),
            ports: "443".into(),
            lease: super::managed::process::GenerationLease::dummy_for_test(),
        });
        let mut s1 = r.open("tj-retry.example", 443);
        round_trip(&mut s1, "");
        assert_eq!(tunnel_proxy.asked.recv_timeout(Duration::from_secs(2)).unwrap(), "tj-retry.example:443", "{label} must retry via tunnel");
        let hits_after_first = local_hits.load(Ordering::SeqCst);
        // Second connection within 60s should go straight to tunnel (skipping local)!
        let mut s2 = r.open("tj-retry.example", 443);
        round_trip(&mut s2, "");
        assert_eq!(tunnel_proxy.asked.recv_timeout(Duration::from_secs(2)).unwrap(), "tj-retry.example:443");
        assert_eq!(local_hits.load(Ordering::SeqCst), hits_after_first, "{label} should prefer tunnel for 60s without re-hitting local");
    }
    super::managed::shared().clear_tunnel_preference(0);
}

// MARK: - Egress protection on proxy and local paths (§71)

#[test]
fn relay_egress_gate_allows_right_country_blocks_wrong_and_drops_protected_udp() {
    use crate::egress_control::{Controller, EgressConfig, Group, ProbeHook, Unverified};

    let site = origin();
    let proxy_ok = socks_proxy(site.address, Behaviour::default());
    let proxy_wrong = socks_proxy(site.address, Behaviour::default());

    let lines = list(&[
        &format!("proxy:0 socks5 127.0.0.1 {}", proxy_ok.port),
        "via:0:domain:good.example",
        "via:0:domain:plain.example",
        &format!("proxy:1 socks5 127.0.0.1 {}", proxy_wrong.port),
        "via:1:domain:bad.example",
    ]);
    let rig = rig(&lines);

    // Probe hook reads through the one-shot loopback bridge: verifies the probe
    // actually reaches the test proxy (which connects to echo origin) and
    // returns ZZ for good.example, YY for bad.example.
    let hook: ProbeHook = Arc::new(|req, peer| {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, req.port)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        *peer = Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        // Send a probe byte through the bridge -> SOCKS5 -> echo origin and
        // confirm the bridge actually spliced to the proxy.
        s.write_all(b"probe-check").ok()?;
        let mut echo = [0u8; 11];
        s.read_exact(&mut echo).ok()?;
        assert_eq!(&echo, b"probe-check");
        let country = if req.host.ends_with("good.example") { "ZZ" } else { "YY" };
        Some(format!("HTTP/1.1 200 OK\r\n\r\nloc={country}\n").into_bytes())
    });

    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1, name: "Protected".into(), enabled: true,
            sites: vec!["good.example".into(), "bad.example".into()],
            expect: vec!["ZZ".into()],
            unverified: Unverified::Block,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ctl = Controller::in_process(cfg, hook).unwrap();
    rig.routing.set_egress(Some(ctl.relay_gate()), false);

    // 1. Protected site on Proxy 0 (ZZ) -> probe runs first, then business TCP succeeds.
    let mut s = rig.open("api.good.example", 443);
    round_trip(&mut s, "");
    assert_eq!(proxy_ok.asked.recv_timeout(Duration::from_secs(2)).unwrap(), "api.good.example:443");
    assert_eq!(proxy_ok.asked.recv_timeout(Duration::from_secs(2)).unwrap(), "api.good.example:443");

    // 2. Protected site on Proxy 1 (YY) -> probe runs, business connection is reset before open_through!
    let before = site.accepted.load(Ordering::SeqCst);
    refused(rig.try_open("api.bad.example", 443));
    // Exactly ONE connection reached proxy_wrong (the probe), ZERO business connections!
    assert_eq!(proxy_wrong.asked.recv_timeout(Duration::from_secs(2)).unwrap(), "api.bad.example:443");
    assert!(proxy_wrong.asked.recv_timeout(Duration::from_millis(150)).is_err(), "blocked site never opened a business connection");
    assert_eq!(site.accepted.load(Ordering::SeqCst), before + 1);

    // 3. Protected UDP (QUIC) is dropped; non-protected UDP still forwards through SOCKS5.
    let protected_ip = rig.routing.answer("api.good.example").unwrap();
    let blocked_udp = rig.udp(SocketAddrV4::new(protected_ip, 443));
    blocked_udp.send(b"quic-protected").unwrap();
    let mut buf = [0u8; 64];
    assert!(blocked_udp.recv(&mut buf).is_err(), "protected UDP must be dropped");

    let plain_ip = rig.routing.answer("www.plain.example").unwrap();
    let plain_udp = rig.udp(SocketAddrV4::new(plain_ip, 443));
    plain_udp.send(b"quic-plain").unwrap();
    let n = plain_udp.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"echo:quic-plain");
}

#[test]
fn relay_egress_blocks_fast_open_silent_proxy_and_guards_local_path() {
    use crate::egress_control::{Controller, EgressConfig, Group, ProbeHook, Unverified};

    // Fast-open style proxy: immediately accepts SOCKS5 CONNECT, then closes
    // without answering /cdn-cgi/trace (simulating unreachable remote behind Hysteria2 fast open).
    let blackhole = TcpListener::bind("127.0.0.1:0").unwrap();
    let bh_port = blackhole.local_addr().unwrap().port();
    std::thread::spawn(move || for stream in blackhole.incoming().flatten() {
        std::thread::spawn(move || {
            let mut s = stream;
            let mut h = [0u8; 2]; if s.read_exact(&mut h).is_err() { return; }
            let mut m = vec![0u8; h[1] as usize]; if s.read_exact(&mut m).is_err() { return; }
            let _ = s.write_all(&[5, 0]);
            let mut r = [0u8; 4]; if s.read_exact(&mut r).is_err() { return; }
            let _ = read_socks_address(&mut s, r[3]);
            // Fast open replies success immediately, then closes on data.
            let _ = s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
            let _ = s.shutdown(Shutdown::Both);
        });
    });

    let local_site = origin();
    let lines = list(&[
        &format!("proxy:0 socks5 127.0.0.1 {bh_port}"),
        "via:0:domain:fastopen.example",
    ]);
    let rig = rig(&lines);
    let local_port = local_site.address.port();
    rig.routing.set_resolver(Some(Arc::new(|_| vec![Ipv4Addr::LOCALHOST])));

    let local_country = Arc::new(Mutex::new("YY".to_string()));
    let lc = local_country.clone();
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *peer = Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        if req.host.ends_with("fastopen.example") {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, req.port)).ok()?;
            s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
            s.write_all(b"GET /cdn-cgi/trace HTTP/1.1\r\n\r\n").ok()?;
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            return (!out.is_empty()).then_some(out);
        }
        // Complete one exchange through the local probe bridge. A synthetic
        // country alone can return before the echo server's accept runs.
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, req.port)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        stream.write_all(b"probe").ok()?;
        let mut echo = [0; 5];
        stream.read_exact(&mut echo).ok()?;
        if &echo != b"probe" { return None; }
        let code = lc.lock().unwrap().clone();
        Some(format!("HTTP/1.1 200 OK\r\n\r\nloc={code}\n").into_bytes())
    });

    let cfg = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1, name: "Strict".into(), enabled: true,
            sites: vec!["fastopen.example".into(), "local.example".into()],
            expect: vec!["ZZ".into()],
            unverified: Unverified::Block,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ctl = Controller::in_process(cfg, hook).unwrap();
    rig.routing.set_egress(Some(ctl.relay_gate()), true);

    // 1. Fast-open proxy returns no trace -> treated as unreadable -> Unverified::Block refuses.
    refused(rig.try_open("www.fastopen.example", 443));

    // For RouteVia::Local in a unit test (no port 443 listener on localhost),
    // install an opener pointing Local probes at the local echo server while
    // keeping real Proxy probes unchanged.
    let local_addr = local_site.address;
    ctl.set_relay_opener(Some(Arc::new(move |path, _host, peer_ip| {
        if matches!(path, crate::egress_control::EgressPath::Local) {
            let s = TcpStream::connect(local_addr).map_err(|e| e.to_string())?;
            Ok((s, Vec::new(), peer_ip))
        } else {
            Err("unexpected path".into())
        }
    })));

    // 2. Local protected path (proxy-only D2-A): wrong country (YY) is refused with 0 business bytes.
    let fake_local = rig.routing.answer_local_protected("www.local.example", &[]).unwrap();
    let before = local_site.accepted.load(Ordering::SeqCst);
    refused(rig.connect_address(SocketAddrV4::new(fake_local, local_port)));
    assert_eq!(local_site.accepted.load(Ordering::SeqCst), before + 1, "only probe hit local site, 0 business connections");

    // 3. Local exit becomes ZZ -> invalidated -> connects directly and echoes!
    *local_country.lock().unwrap() = "ZZ".into();
    ctl.invalidate();
    let mut ok_stream = rig.open_address(SocketAddrV4::new(fake_local, local_port));
    round_trip(&mut ok_stream, "");
}

#[test]
fn health_follows_the_saved_configuration_and_first_reply() {
    let first = "proxyhealth:0 00000000-0000-0000-0000-000000000001";
    let next = "proxyhealth:0 00000000-0000-0000-0000-000000000002";
    let lines = |id: &str| Table::parse(&[id, "proxy:0 socks5 127.0.0.1 1080", "via:0:full:one.example"]);
    let routing = Routing::new(lines(first));
    routing.record_for(0, Some((1, 0)), None);
    let old = routing.health_json();
    assert!(old[0]["okAt"].as_f64().unwrap() > 0.);
    assert_eq!(old[0]["key"], format!("{:032x}", 1));
    routing.set_table(lines(next));
    routing.record_for(0, Some((1, 0)), Some("late"));
    assert_eq!(routing.health_json(), serde_json::json!([]));
    routing.record_for(0, Some((2, 0)), None);
    assert_eq!(routing.health_json()[0]["key"], format!("{:032x}", 2));
    routing.reset_health();
    routing.record_for(0, Some((2, 0)), Some("previous network"));
    assert_eq!(routing.health_json(), serde_json::json!([]));
    routing.record_for(0, Some((2, 1)), None);
    assert!(routing.health_json()[0]["okAt"].is_number());
}

/// Falling to the next matching proxy in the App's order (§一百二十二).
mod order_tests;
/// A proxy server out of reach leaves a network snapshot (§98.2).
mod incident_tests;
/// Foresight F-26 / F-30 regression tests (§一百三十九).
mod foresight_tests;
