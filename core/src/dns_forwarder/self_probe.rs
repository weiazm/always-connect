//! Verify that the macOS system resolver actually queries our local DNS
//! forwarder after takeover and after network changes (DESIGN §138, F-21).
//!
//! Resolves a random name under `example.com` owned only by this probe through
//! the system resolver (`getaddrinfo`). We avoid `.invalid` because RFC 6761
//! §6.4 permits stub/caching resolvers to answer `.invalid` locally without
//! querying DNS (Apple's open-source `mDNSResponder-2881.120.11` `mDNSCore/mDNS.c`
//! `AnswerNewQuestion` / `mDNS_StartQuery_internal` currently intercepts
//! `localhost.` per RFC 6761 §6.3, while `mDNSMacOSX/` is closed-source in
//! recent macOS releases). Under RFC 6761 §6.5 `example.com` must be resolved
//! normally, and our forwarder intercepts the active probe name locally with
//! NXDOMAIN before rule matching or any upstream query.
//!
//! Right after a network switch macOS may take several seconds to adopt our
//! DNS entry, so the probe retries across a ~10 s window and succeeds as soon
//! as any attempt (or any ordinary system query) reaches the forwarder.

use std::io::Read;
use std::net::ToSocketAddrs;
use crate::lock_order::{LockRank, OrderedCondvar, OrderedMutex};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const SYSTEM_DNS_BYPASSED: &str =
    "系统没有向本机转发器查域名，代理和分流规则当前没有生效（可能被加密 DNS 描述文件、iCloud 专用代理或其他 VPN 接管）";

/// Retry schedule across ~10 s (0.25 s, 1 s, 2 s, 4 s, 6 s, 10 s).
pub(super) const DEFAULT_PROBE_DELAYS: &[Duration] = &[
    Duration::from_millis(250),
    Duration::from_millis(750),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

#[derive(Default)]
pub(super) struct SelfProbe {
    epoch: u64,
    expected: Option<String>,
    seen: bool,
    ordinary_seen: bool,
    bypassed: bool,
    in_flight_epoch: Option<u64>,
}

pub(super) struct ProbeGate {
    state: OrderedMutex<SelfProbe>,
    wake: OrderedCondvar,
}

impl Default for ProbeGate {
    fn default() -> Self {
        Self {
            state: OrderedMutex::new(LockRank::DnsForwarderSelfProbe, SelfProbe::default()),
            wake: OrderedCondvar::new(),
        }
    }
}

impl ProbeGate {
    pub(super) fn reset(&self, epoch: u64) {
        let mut state = self.state.lock().unwrap();
        if epoch < state.epoch {
            return;
        }
        state.epoch = epoch;
        state.expected = None;
        state.seen = false;
        state.ordinary_seen = false;
        state.bypassed = false;
        state.in_flight_epoch = None;
        self.wake.notify_all();
    }

    /// True if `clean_name` matches our active probe name.
    pub(super) fn match_probe(&self, clean_name: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.expected.as_deref().is_some_and(|name| name.eq_ignore_ascii_case(clean_name)) {
            state.seen = true;
            state.bypassed = false;
            self.wake.notify_all();
            return true;
        }
        false
    }

    /// Any real query arriving from the system confirms the resolver reaches us.
    pub(super) fn note_ordinary_query(&self) {
        let mut state = self.state.lock().unwrap();
        state.ordinary_seen = true;
        state.bypassed = false;
        self.wake.notify_all();
    }

    pub(super) fn is_bypassed(&self, epoch: u64) -> bool {
        let state = self.state.lock().unwrap();
        state.epoch == epoch && state.bypassed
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
    format!("ac-probe-{hex}.example.com")
}

pub(super) fn spawn_probe(
    inner: Arc<super::Inner>,
    gate: Arc<ProbeGate>,
    delays: Vec<Duration>,
    resolver: Box<dyn Fn(&str) + Send + 'static>,
) {
    let epoch = {
        let settings = inner.settings.read().unwrap();
        if !settings.enabled { return; }
        settings.epoch
    };
    {
        let mut state = gate.state.lock().unwrap();
        if state.in_flight_epoch == Some(epoch) { return; }
        state.epoch = epoch;
        state.in_flight_epoch = Some(epoch);
        state.ordinary_seen = false;
    }
    let _ = std::thread::Builder::new()
        .name("ac-dns-self-probe".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let mut reached = false;
            for delay in delays {
                if !delay.is_zero() {
                    let deadline = Instant::now() + delay;
                    let mut state = gate.state.lock().unwrap();
                    loop {
                        // Never acquire `inner.settings` while holding `gate.state`:
                        // epoch changes update `state.epoch` and wake this condvar (§141).
                        if state.epoch != epoch {
                            break;
                        }
                        if state.seen || state.ordinary_seen {
                            reached = true;
                            break;
                        }
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else { break; };
                        let (next, timeout) = gate.wake.wait_timeout(state, rem).unwrap();
                        state = next;
                        if timeout.timed_out() { break; }
                    }
                    if reached || state.epoch != epoch { break; }
                }
                if !inner.current(epoch, None) {
                    break;
                }
                let name = random_probe_name();
                {
                    let mut state = gate.state.lock().unwrap();
                    if state.epoch != epoch { break; }
                    if state.ordinary_seen {
                        reached = true;
                        break;
                    }
                    state.expected = Some(name.clone());
                    state.seen = false;
                }
                resolver(&name);
                let state = gate.state.lock().unwrap();
                if state.epoch != epoch { break; }
                if state.seen || state.ordinary_seen {
                    reached = true;
                    break;
                }
            }
            let still_current = inner.current(epoch, None);
            let mut state = gate.state.lock().unwrap();
            if state.epoch == epoch {
                state.expected = None;
                if state.in_flight_epoch == Some(epoch) {
                    state.in_flight_epoch = None;
                }
                if still_current {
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn dns_query(name: &str) -> Vec<u8> {
        let mut m = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, (TYPE_A >> 8) as u8, TYPE_A as u8, 0, 1]);
        m
    }

    fn wait_done(gate: &Arc<ProbeGate>, epoch: u64) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if gate.state.lock().unwrap().in_flight_epoch != Some(epoch) { return; }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("self probe did not finish in time");
    }

    #[test]
    fn default_probe_schedule_spans_about_ten_seconds_with_multiple_attempts() {
        let total: Duration = DEFAULT_PROBE_DELAYS.iter().copied().sum();
        assert!(DEFAULT_PROBE_DELAYS.len() >= 4, "must retry multiple times");
        assert!(total >= Duration::from_secs(9) && total <= Duration::from_secs(12),
                "total window should be ~10 s, got {total:?}");
        let name = random_probe_name();
        assert!(name.ends_with(".example.com") && !name.ends_with(".invalid"),
                "probe name must avoid RFC 6761 .invalid: {name}");
    }

    #[test]
    fn probe_detects_bypassed_system_resolver_and_clears_when_reached() {
        // Fake upstream that fails the test if any probe name ever leaks to it.
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        upstream.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_bg = upstream_hits.clone();
        let stop_upstream = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = stop_upstream.clone();
        let upstream_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop_bg.load(Ordering::Relaxed) {
                if upstream.recv_from(&mut buf).is_ok() {
                    upstream_hits_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        let forwarder = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(200),
            vec![],
            Upstreams {
                tunnel: vec![],
                local: vec![format!("127.0.0.1:{upstream_port}")],
                physical_if: None,
                tunnel_if: None,
            },
            None,
        );
        forwarder.start().unwrap();
        let port = forwarder.local_addr().unwrap().port();
        let epoch = forwarder.epoch();

        // Case 1: system resolver bypasses our forwarder across all retries.
        let misses = Arc::new(AtomicUsize::new(0));
        let misses_cb = misses.clone();
        forwarder.verify_system_routing_with(
            vec![Duration::ZERO; 5],
            Box::new(move |_name| { misses_cb.fetch_add(1, Ordering::SeqCst); }),
        );
        wait_done(&forwarder.inner().self_probe, epoch);
        assert_eq!(misses.load(Ordering::SeqCst), 5, "all retries must run before flagging bypass");
        assert!(forwarder.inner().system_dns_bypassed(), "bypassed system resolver must be flagged");
        assert_eq!(forwarder.inner().dns_bypass_notice(), Some(SYSTEM_DNS_BYPASSED));
        assert!(!forwarder.inner().names_unanswered(), "self probe must not trigger unanswered alarm");

        // Case 2: system adopts our DNS only on the 4th attempt (simulating post-switch lag).
        // Must succeed on attempt 4, stop remaining retries, answer NXDOMAIN locally,
        // and never forward the probe name to any upstream.
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cb = attempts.clone();
        forwarder.verify_system_routing_with(
            vec![Duration::ZERO; 6],
            Box::new(move |name| {
                assert!(name.ends_with(".example.com"), "probe name should use example.com: {name}");
                let n = attempts_cb.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 4 { return; }
                let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                sock.send_to(&dns_query(name), ("127.0.0.1", port)).unwrap();
                let mut buf = [0u8; 512];
                let len = sock.recv(&mut buf).unwrap();
                assert_eq!(buf[3] & 0x0f, 3, "probe name should get local NXDOMAIN");
                assert!(len >= 12);
            }),
        );
        wait_done(&forwarder.inner().self_probe, epoch);
        assert_eq!(attempts.load(Ordering::SeqCst), 4, "must stop retrying as soon as an attempt reaches us");
        assert!(!forwarder.inner().system_dns_bypassed(), "late-reaching probe must clear bypass flag");
        assert_eq!(forwarder.inner().dns_bypass_notice(), None);
        assert_eq!(forwarder.inner().recent_dns_notice(), None, "probe NXDOMAIN must not show as failure");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0, "probe name must never be sent to any upstream");

        // Case 3: flagged bypassed, then an ordinary query arrives -> clears automatically.
        forwarder.verify_system_routing_with(vec![Duration::ZERO; 2], Box::new(|_| {}));
        wait_done(&forwarder.inner().self_probe, epoch);
        assert!(forwarder.inner().system_dns_bypassed());
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(&dns_query("ordinary.example"), ("127.0.0.1", port)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while forwarder.inner().system_dns_bypassed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!forwarder.inner().system_dns_bypassed(), "ordinary system query must clear bypass flag");

        forwarder.stop();
        stop_upstream.store(true, Ordering::Relaxed);
        let _ = upstream_thread.join();
    }

    #[test]
    fn probe_and_upstream_updates_never_deadlock() {
        // Regression (§141): previously `advance_epoch` locked `settings.write()`
        // then `self_probe.state`, while `ac-dns-self-probe` locked `gate.state`
        // then `inner.current()` (`settings.read()`), permanently deadlocking
        // ac-engine, DNS forwarding, status queries and disconnect on network switches.
        let forwarder = Arc::new(Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(50),
            vec![],
            Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None },
            None,
        ));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker_f = Arc::clone(&forwarder);
        std::thread::spawn(move || {
            for i in 0..400u32 {
                worker_f.verify_system_routing_with(
                    vec![Duration::from_micros(50), Duration::from_micros(50)],
                    Box::new(|_| {}),
                );
                worker_f.set_upstreams(Upstreams {
                    tunnel: vec![format!("192.0.2.{}", (i % 200) + 1)],
                    local: vec![],
                    physical_if: None,
                    tunnel_if: None,
                });
                let _ = worker_f.inner().system_dns_bypassed();
            }
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("deadlock between self_probe and forwarder epoch updates");
    }
}
