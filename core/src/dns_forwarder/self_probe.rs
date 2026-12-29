//! Verify that the macOS system resolver actually queries our local DNS
//! forwarder after takeover and after network changes (DESIGN §138, F-21).
//!
//! Resolves a random `.invalid` name owned only by this probe through the
//! system resolver (`getaddrinfo`). If our forwarder sees the name, it
//! answers NXDOMAIN locally without touching any upstream. If two attempts
//! never reach the forwarder, surface a notice explaining that proxy/split
//! rules are not taking effect without altering any foreign settings.

use std::io::Read;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const SYSTEM_DNS_BYPASSED: &str =
    "系统没有向本机转发器查域名，代理和分流规则当前没有生效（可能被加密 DNS 描述文件、iCloud 专用代理或其他 VPN 接管）";

#[derive(Default)]
pub(super) struct SelfProbe {
    epoch: u64,
    expected: Option<String>,
    seen: bool,
    bypassed: bool,
    in_flight_epoch: Option<u64>,
}

impl SelfProbe {
    pub(super) fn reset(&mut self, epoch: u64) {
        self.epoch = epoch;
        self.expected = None;
        self.seen = false;
        self.bypassed = false;
        self.in_flight_epoch = None;
    }

    /// True if `clean_name` matches our active probe name.
    pub(super) fn match_probe(&mut self, clean_name: &str) -> bool {
        if self.expected.as_deref().is_some_and(|name| name.eq_ignore_ascii_case(clean_name)) {
            self.seen = true;
            self.bypassed = false;
            return true;
        }
        false
    }

    /// Any real query arriving from the system confirms the resolver reaches us.
    pub(super) fn note_ordinary_query(&mut self) {
        self.bypassed = false;
    }

    pub(super) fn is_bypassed(&self, epoch: u64) -> bool {
        self.epoch == epoch && self.bypassed
    }
}

fn random_probe_name() -> String {
    let mut bytes = [0u8; 8];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).is_err() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        bytes = (now as u64).to_le_bytes();
    }
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("ac-probe-{hex}.invalid")
}

pub(super) fn spawn_probe(
    inner: Arc<super::Inner>,
    probe: Arc<Mutex<SelfProbe>>,
    initial_delay: Duration,
    retry_delay: Duration,
    resolver: Box<dyn Fn(&str) + Send + 'static>,
) {
    let epoch = {
        let settings = inner.settings.read().unwrap();
        if !settings.enabled { return; }
        settings.epoch
    };
    {
        let mut state = probe.lock().unwrap();
        if state.in_flight_epoch == Some(epoch) { return; }
        state.epoch = epoch;
        state.in_flight_epoch = Some(epoch);
    }
    let _ = std::thread::Builder::new()
        .name("ac-dns-self-probe".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let delays = [initial_delay, retry_delay];
            let mut reached = false;
            for delay in delays {
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                if !inner.current(epoch, None) {
                    break;
                }
                let name = random_probe_name();
                {
                    let mut state = probe.lock().unwrap();
                    if state.epoch != epoch { break; }
                    state.expected = Some(name.clone());
                    state.seen = false;
                }
                resolver(&name);
                let state = probe.lock().unwrap();
                if state.epoch != epoch { break; }
                if state.seen {
                    reached = true;
                    break;
                }
            }
            let mut state = probe.lock().unwrap();
            if state.epoch == epoch {
                state.expected = None;
                if state.in_flight_epoch == Some(epoch) {
                    state.in_flight_epoch = None;
                }
                if inner.current(epoch, None) {
                    state.bypassed = !reached;
                    if !reached {
                        crate::network_guard::log("dns forwarder: system resolver did not query our forwarder (F-21)");
                    }
                }
            }
        });
}

pub(super) fn system_resolver() -> Box<dyn Fn(&str) + Send + 'static> {
    Box::new(|name: &str| {
        let _ = (name, 80u16).to_socket_addrs();
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_forwarder::{Forwarder, Upstreams, TYPE_A};
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

    fn dns_query(name: &str) -> Vec<u8> {
        let mut m = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, (TYPE_A >> 8) as u8, TYPE_A as u8, 0, 1]);
        m
    }

    fn wait_done(probe: &Arc<Mutex<SelfProbe>>, epoch: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if probe.lock().unwrap().in_flight_epoch != Some(epoch) { return; }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("self probe did not finish in time");
    }

    #[test]
    fn probe_detects_bypassed_system_resolver_and_clears_when_reached() {
        let forwarder = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(200),
            vec![], Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None,
        );
        forwarder.start().unwrap();
        let port = forwarder.local_addr().unwrap().port();
        let epoch = forwarder.epoch();

        // Case 1: system resolver bypasses our forwarder (does not send query to us).
        forwarder.verify_system_routing_with(Duration::ZERO, Duration::ZERO, Box::new(|_name| {}));
        wait_done(&forwarder.inner().self_probe, epoch);
        assert!(forwarder.inner().system_dns_bypassed(), "bypassed system resolver must be flagged");
        assert_eq!(forwarder.inner().dns_bypass_notice(), Some(SYSTEM_DNS_BYPASSED));
        assert!(!forwarder.inner().names_unanswered(), "self probe must not trigger unanswered alarm");

        // Case 2: system resolver DOES query our forwarder with the random name.
        forwarder.verify_system_routing_with(Duration::ZERO, Duration::ZERO, Box::new(move |name| {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            sock.send_to(&dns_query(name), ("127.0.0.1", port)).unwrap();
            let mut buf = [0u8; 512];
            let n = sock.recv(&mut buf).unwrap();
            assert_eq!(buf[3] & 0x0f, 3, "probe name should get local NXDOMAIN");
            assert!(n >= 12);
        }));
        wait_done(&forwarder.inner().self_probe, epoch);
        assert!(!forwarder.inner().system_dns_bypassed(), "reached forwarder must clear bypass flag");
        assert_eq!(forwarder.inner().dns_bypass_notice(), None);
        assert_eq!(forwarder.inner().recent_dns_notice(), None, "probe NXDOMAIN must not show as failure");

        // Case 3: flagged bypassed, then an ordinary query arrives -> clears automatically.
        forwarder.verify_system_routing_with(Duration::ZERO, Duration::ZERO, Box::new(|_| {}));
        wait_done(&forwarder.inner().self_probe, epoch);
        assert!(forwarder.inner().system_dns_bypassed());
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(&dns_query("ordinary.example"), ("127.0.0.1", port)).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while forwarder.inner().system_dns_bypassed() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!forwarder.inner().system_dns_bypassed(), "ordinary system query must clear bypass flag");

        forwarder.stop();
    }
}
