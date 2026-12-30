//! End-to-end regression for steering a protected name past a wrong exit
//! (DESIGN §66.28, §113; spec/vm-tests/cases.toml EGR-24).
//!
//! Real pieces: the DNS forwarder listening on UDP, an upstream DNS server
//! on UDP, the exit-protection controller on its UNIX socket, the
//! forwarder's protected-answer hook wired to the controller as the engine
//! wires it. Stand-ins: the gate (a client speaking its socket protocol) and
//! the exit probe (answers by destination address, as the company VPN picks
//! the exit by destination, §66.17).
//!
//! The story is the one seen on a real Mac (2026-12-14): every DNS address
//! of a protected name left through a wrong exit, the gate reset the first
//! connection, a verified entry was found, and then each tunnel reconnect
//! forgot it and handed the wrong entry out again.
//!
//! Example names, documentation-style addresses and user-assigned country
//! codes (ZZ allowed, YY not) only.

use super::*;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::AtomicBool;

/// Exits through an allowed country.
const RIGHT: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 1);
/// Exits through a country the rule does not allow.
const WRONG: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 2);

fn exit_of(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(ip) if ip == RIGHT => Some("ZZ"),
        IpAddr::V4(ip) if ip == WRONG => Some("YY"),
        _ => None,
    }
}

fn config() -> EgressConfig {
    EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group {
            id: 1, name: "Rule".into(), enabled: true,
            sites: vec!["a.example".into()], expect: vec!["ZZ".into()],
            unverified: Unverified::Allow, ..Group::default()
        }],
        ..Default::default()
    }
}

fn name_of(query: &[u8]) -> Option<(String, usize)> {
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = *query.get(at)? as usize;
        at += 1;
        if len == 0 { break; }
        labels.push(String::from_utf8_lossy(query.get(at..at + len)?).to_lowercase());
        at += len;
    }
    Some((labels.join("."), at + 4))
}

/// The resolver behind the tunnel: the main site on the right entry, every
/// other name of the site on the wrong one.
struct Upstream {
    addr: String,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Upstream {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let running = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while !running.load(Ordering::Relaxed) {
                let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
                let Some((name, end)) = name_of(&buf[..n]) else { continue };
                let ip = if name == "www.a.example" { RIGHT } else { WRONG };
                let mut reply = buf[..end].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4]);
                reply.extend_from_slice(&ip.octets());
                let _ = socket.send_to(&reply, from);
            }
        });
        Upstream { addr, stop, thread: Some(thread) }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}

/// The gate program's side of the controller socket.
struct Gate {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    next: u64,
}

impl Gate {
    fn connect(sock: &Path) -> Gate {
        let stream = UnixStream::connect(sock).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut gate = Gate { reader: BufReader::new(stream.try_clone().unwrap()), stream, next: 1 };
        let mut first = String::new();
        gate.reader.read_line(&mut first).unwrap();
        writeln!(gate.stream, "{}", serde_json::json!({"up": {"ifname": "utun9"}})).unwrap();
        gate
    }

    /// A new connection to `ip` showing `host`: "block" is the reset.
    fn connect_to(&mut self, host: &str, ip: Ipv4Addr) -> String {
        let id = self.next;
        self.next += 1;
        writeln!(self.stream, "{}", serde_json::json!({"check": {"group": 1, "host": host, "ip": ip.to_string(), "port": 443, "requestId": id}})).unwrap();
        loop {
            let mut line = String::new();
            assert_ne!(self.reader.read_line(&mut line).unwrap(), 0, "controller closed the gate");
            let frame: serde_json::Value = serde_json::from_str(&line).unwrap();
            if frame["verdict"]["requestId"] == id {
                return frame["verdict"]["result"].as_str().unwrap().to_owned();
            }
        }
    }
}

/// What an app gets from the system resolver: one UDP query to the forwarder.
fn resolve(port: u16, name: &str) -> (Vec<Ipv4Addr>, u32) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let query = crate::dns_forwarder::address_query(name).unwrap();
    socket.send_to(&query, ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = socket.recv_from(&mut buf).unwrap();
    let reply = &buf[..n];
    let ttl = u32::from_be_bytes(reply[n - 10..n - 6].try_into().unwrap());
    (crate::dns_forwarder::ipv4_answers(reply), ttl)
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_protected_name_past_a_wrong_exit_stays_steered_across_reconnects() {
    let dir = std::env::temp_dir().join(format!("ac-steer-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("egress.sock");
    let probes: Arc<Mutex<Vec<(String, IpAddr)>>> = Arc::default();
    let seen = probes.clone();
    let hook: ProbeHook = Arc::new(move |r: &ProbeRequest, peer| {
        let ip = r.connect_ip?;
        seen.lock().unwrap().push((r.host.clone(), ip));
        *peer = Some(ip);
        Some(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nip=192.0.2.200\nloc={}\n", exit_of(ip)?).into_bytes())
    });
    let ctl = Arc::new(Controller::start(&sock, config(), hook).unwrap());

    let upstream = Upstream::start();
    let port = free_port();
    let lo = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
    let fwd = crate::dns_forwarder::Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53,
        Duration::from_secs(1), vec![],
        crate::dns_forwarder::Upstreams { tunnel: vec![upstream.addr.clone()], local: vec![], physical_if: None, tunnel_if: Some(lo.into()) },
        None);
    fwd.set_parsed_rules(crate::dns_forwarder::SplitRules::new(&Vec::<String>::new())
        .with_protection(Some(Arc::new(config().protected_sites()))));
    let steering = Arc::downgrade(&ctl);
    fwd.set_protected_answer_hook(Some(Box::new(move |name, answer| steering.upgrade()?.steer(name, answer))));
    fwd.start().unwrap();
    let mut gate = Gate::connect(&sock);

    // The user opened the main site earlier; its entry's exit is not known yet.
    // `steer()` uses `try_lock` so DNS never blocks; right after `Gate::connect`
    // the controller may briefly hold `state` while processing `up` or starting
    // the refresher, which would skip recording `RIGHT` (same invariant as
    // `tests.rs` `a_sibling_name_is_steered_before_its_first_connection`).
    let group = config().groups.into_iter().next().unwrap();
    until("controller processed up and recorded www.a.example entry", || {
        assert_eq!(resolve(port, "www.a.example").0, vec![RIGHT]);
        let st = ctl.shared.state.lock().unwrap();
        st.interface == "utun9"
            && st.ledger.candidates(&group, "cdn.a.example", Instant::now()).contains(&RIGHT)
    });

    // First visit to a sub-site: its only entry exits wrongly. The gate
    // resets that one connection (what looked like an SNI block).
    let (first, ttl) = resolve(port, "cdn.a.example");
    assert_eq!((first, ttl), (vec![WRONG], 60), "nothing known yet: the resolver's answer, short TTL");
    assert_eq!(gate.connect_to("cdn.a.example", WRONG), "block");

    // A same-CDN entry verified for this very name takes over in DNS.
    until("DNS steered to the verified entry", || resolve(port, "cdn.a.example").0 == vec![RIGHT]);
    assert_eq!(gate.connect_to("cdn.a.example", RIGHT), "allow");

    // The tunnel reconnects: the gate program comes back, verdicts are
    // retired, the configuration is sent again (what each launch does).
    let before_reconnect = probes.lock().unwrap().len();
    drop(gate);
    ctl.invalidate();
    ctl.update(config());
    let mut gate = Gate::connect(&sock);
    until("the verified entry survives the reconnect", || {
        let st_ready = ctl.shared.state.lock().unwrap().interface == "utun9";
        st_ready && resolve(port, "cdn.a.example").0 == vec![RIGHT]
    });
    assert_eq!(probes.lock().unwrap().len(), before_reconnect, "surviving entry must not require re-probing");
    assert_eq!(gate.connect_to("cdn.a.example", RIGHT), "allow", "and the next connection is not reset");

    // A sibling name resolving to the same wrong entry is steered from its
    // DNS answer alone, before any of its connections is refused.
    let before = probes.lock().unwrap().len();
    assert_eq!(resolve(port, "static.a.example").0, vec![WRONG], "the first answer is the resolver's");
    until("sibling steered", || resolve(port, "static.a.example").0 == vec![RIGHT]);
    assert_eq!(gate.connect_to("static.a.example", RIGHT), "allow");
    let probes = probes.lock().unwrap();
    assert!(!probes[before..].iter().any(|(host, ip)| host == "static.a.example" && *ip == IpAddr::V4(WRONG)),
            "the entry already known wrong is not probed again: {probes:?}");

    fwd.stop();
    drop(upstream);
    let _ = std::fs::remove_dir_all(&dir);
}
