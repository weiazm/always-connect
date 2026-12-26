//! Post-connect first-flight inspection and safe TLS `ClientHello` replay
//! for 0-RTT / lazy-handshake proxies (e.g. Shadowsocks 2022, VLESS, Trojan)
//! when the local network drops or resets the stream after TCP connect
//! (DESIGN §131).

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::failover::Road;
use super::managed::process::ActiveStreamGuard;
use super::protocol::{open_through_classified_deadline, RetryClass};
use super::{ResolvedTarget, RouteVia, Routing, Server};

/// Maximum buffered TLS `ClientHello` size (covers post-quantum ML-KEM / Kyber
/// hellos while keeping memory strictly bounded).
const MAX_HELLO_BYTES: usize = 16 * 1024;

/// Maximum wait for the server's first TLS reply byte on one hop before
/// treating a silent post-connect stream as blackholed.
pub(crate) const FIRST_TLS_REPLY_TIMEOUT: Duration = Duration::from_secs(4);

/// Outcome of observing the initial exchange before entering steady-state splice.
pub(crate) enum InitialReply {
    /// Upstream replied with at least one byte (either server-speaks-first or
    /// after forwarding the client's first flight).
    Received { uploaded: usize, reply: Vec<u8> },
    /// Client sent an idempotent TLS `ClientHello`, and upstream closed, reset,
    /// or stayed completely silent past the deadline with zero reply bytes.
    TlsRetryable { client_hello: Vec<u8>, reason: &'static str },
    /// Non-TLS stream (or oversized flight) already forwarded to upstream;
    /// hand off immediately to `splice`.
    HandOff { uploaded: usize },
    /// Client closed or errored before upstream sent any reply.
    ClientClosed { uploaded: usize },
}

/// True when `bytes` begins with a TLS Handshake record (0x16, 0x03, ..) whose
/// handshake message type is `ClientHello` (0x01).
pub(crate) fn is_tls_client_hello(bytes: &[u8]) -> bool {
    bytes.len() >= 6 && bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[5] == 0x01
}

/// True while `bytes` is still too short (< 6 bytes) to rule out a TLS
/// `ClientHello` prefix (`0x16, 0x03, ...`).
fn could_be_tls_client_hello(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] != 0x16 {
        return false;
    }
    if bytes.len() >= 2 && bytes[1] != 0x03 {
        return false;
    }
    if bytes.len() >= 6 {
        return bytes[5] == 0x01;
    }
    true
}

fn poll_pair(client: &TcpStream, upstream: &TcpStream, c_ev: libc::c_short, u_ev: libc::c_short,
             deadline: Option<Instant>) -> io::Result<[libc::c_short; 2]> {
    loop {
        let timeout = match deadline {
            None => -1,
            Some(end) => {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok([0, 0]);
                }
                left.as_nanos().div_ceil(1_000_000) as libc::c_int
            }
        };
        let mut fds = [
            libc::pollfd { fd: if c_ev == 0 { -1 } else { client.as_raw_fd() }, events: c_ev, revents: 0 },
            libc::pollfd { fd: if u_ev == 0 { -1 } else { upstream.as_raw_fd() }, events: u_ev, revents: 0 },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        if rc >= 0 {
            return Ok([fds[0].revents, fds[1].revents]);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn write_all_with_deadline(stream: &TcpStream, mut data: &[u8], deadline: Instant) -> io::Result<()> {
    let mut s = stream;
    while !data.is_empty() {
        match s.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let mut fd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                let ms = left.as_nanos().div_ceil(1_000_000) as libc::c_int;
                let rc = unsafe { libc::poll(&mut fd, 1, ms) };
                if rc <= 0 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Observes the first exchange on a newly opened proxy stream without adding
/// latency to healthy connections or blocking server-speaks-first protocols.
///
/// Both sockets are restored to blocking mode before returning so callers can
/// write any returned reply bytes directly or hand off to `splice`.
pub(crate) fn await_initial_reply(
    client: &TcpStream,
    upstream: &TcpStream,
    tls_timeout: Duration,
) -> InitialReply {
    struct RestoreBlocking<'a>(&'a TcpStream, &'a TcpStream);
    impl Drop for RestoreBlocking<'_> {
        fn drop(&mut self) {
            let _ = self.0.set_nonblocking(false);
            let _ = self.1.set_nonblocking(false);
        }
    }
    if client.set_nonblocking(true).is_err() || upstream.set_nonblocking(true).is_err() {
        let _ = client.set_nonblocking(false);
        let _ = upstream.set_nonblocking(false);
        return InitialReply::HandOff { uploaded: 0 };
    }
    let _restore = RestoreBlocking(client, upstream);

    let mut flight = Vec::new();
    let mut uploaded = 0usize;
    let mut tls_deadline: Option<Instant> = None;
    let mut buf = [0u8; 4096];

    loop {
        if let Some(end) = tls_deadline {
            if Instant::now() >= end {
                return InitialReply::TlsRetryable {
                    client_hello: flight,
                    reason: "建连后上游超时未回应 TLS 握手",
                };
            }
        }
        let Ok([c_rev, u_rev]) = poll_pair(client, upstream, libc::POLLIN, libc::POLLIN, tls_deadline) else {
            return InitialReply::HandOff { uploaded };
        };
        if c_rev == 0 && u_rev == 0 {
            if is_tls_client_hello(&flight) {
                return InitialReply::TlsRetryable {
                    client_hello: flight,
                    reason: "建连后上游超时未回应 TLS 握手",
                };
            }
            return InitialReply::HandOff { uploaded };
        }

        // Check upstream first: server-speaks-first or TLS ServerHello arrived.
        if u_rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match (&*upstream).read(&mut buf) {
                Ok(n) if n > 0 => {
                    return InitialReply::Received { uploaded, reply: buf[..n].to_vec() };
                }
                Ok(_) => {
                    if is_tls_client_hello(&flight) {
                        return InitialReply::TlsRetryable {
                            client_hello: flight,
                            reason: "建连后上游未回应即关闭连接",
                        };
                    }
                    return InitialReply::HandOff { uploaded };
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(_) => {
                    if is_tls_client_hello(&flight) {
                        return InitialReply::TlsRetryable {
                            client_hello: flight,
                            reason: "建连后上游未回应即重置连接",
                        };
                    }
                    return InitialReply::HandOff { uploaded };
                }
            }
        }

        if c_rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match (&*client).read(&mut buf) {
                Ok(0) => return InitialReply::ClientClosed { uploaded },
                Ok(n) => {
                    let chunk = &buf[..n];
                    let write_deadline = tls_deadline.unwrap_or_else(|| Instant::now() + tls_timeout);
                    let keep_buffering = flight.len() + n <= MAX_HELLO_BYTES
                        && (flight.is_empty() && could_be_tls_client_hello(chunk)
                            || (!flight.is_empty() && could_be_tls_client_hello(&flight)));
                    if keep_buffering {
                        flight.extend_from_slice(chunk);
                    }
                    if write_all_with_deadline(upstream, chunk, write_deadline).is_err() {
                        if is_tls_client_hello(&flight) {
                            return InitialReply::TlsRetryable {
                                client_hello: flight,
                                reason: "向代理发送 TLS 握手失败",
                            };
                        }
                        return InitialReply::HandOff { uploaded };
                    }
                    uploaded += n;
                    if !keep_buffering || !could_be_tls_client_hello(&flight) {
                        return InitialReply::HandOff { uploaded };
                    }
                    if is_tls_client_hello(&flight) && tls_deadline.is_none() {
                        tls_deadline = Some(Instant::now() + tls_timeout);
                    }
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(_) => return InitialReply::ClientClosed { uploaded },
            }
        }
    }
}

/// Replays a captured TLS `ClientHello` on an alternate hop and waits for the
/// first reply chunk within `timeout`.
pub(crate) fn replay_tls_client_hello(
    upstream: &TcpStream,
    client_hello: &[u8],
    timeout: Duration,
) -> Option<Vec<u8>> {
    if timeout.is_zero() {
        return None;
    }
    let _ = upstream.set_write_timeout(Some(timeout));
    let _ = upstream.set_read_timeout(Some(timeout));
    let mut s = upstream;
    s.write_all(client_hello).ok()?;
    let mut buf = [0u8; 4096];
    let n = s.read(&mut buf).ok()?;
    let _ = upstream.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    (n > 0).then(|| buf[..n].to_vec())
}

fn reset_stream(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
    let _ = stream.shutdown(Shutdown::Both);
}

/// Replays a captured TLS `ClientHello` across remaining hops (same proxy's
/// untried alternate road, then later proxies in the chain) after a post-connect
/// zero-byte-reply failure (DESIGN §131). Only marks failed hops down when an
/// alternate hop proves the site is reachable; otherwise records a zero-reply
/// streak to avoid false failover on dead websites.
pub(crate) fn retry_tls_after_zero_reply(
    routing: &Arc<Routing>,
    current_route: &ResolvedTarget,
    failed_via: (usize, Option<(u128, u64)>),
    failed_road: Road,
    port: u16,
    client_hello: &[u8],
    deadline: Instant,
) -> Option<(TcpStream, Vec<u8>, Road, ResolvedTarget, (usize, Option<(u128, u64)>), Option<ActiveStreamGuard>)> {
    let (first_idx, first_key) = failed_via;
    let mut zero_reply_hops: Vec<(usize, Road)> = vec![(first_idx, failed_road)];
    let mut dial_failed_hops: Vec<(usize, Road)> = Vec::new();
    let target = current_route.dial_target();

    let try_hop = |srv: &Server, road: Road, idx: usize, zero_hops: &mut Vec<(usize, Road)>,
                   dial_hops: &mut Vec<(usize, Road)>| -> Option<(TcpStream, Vec<u8>)> {
        if Instant::now() >= deadline { return None; }
        match open_through_classified_deadline(srv, &target, port, Some(deadline)) {
            Ok((stream, early)) => {
                if !early.is_empty() {
                    return Some((stream, early));
                }
                let wait = deadline.saturating_duration_since(Instant::now()).min(FIRST_TLS_REPLY_TIMEOUT);
                if let Some(reply) = replay_tls_client_hello(&stream, client_hello, wait) {
                    return Some((stream, reply));
                }
                reset_stream(&stream);
                zero_hops.push((idx, road));
                None
            }
            Err((RetryClass::Unreachable, _)) => {
                dial_hops.push((idx, road));
                None
            }
            Err(_) => None,
        }
    };

    let mark_all_failed = |zero_hops: &[(usize, Road)], dial_hops: &[(usize, Road)]| {
        for &(p, r) in zero_hops.iter().chain(dial_hops.iter()) {
            routing.mark_hop_failed(p, r);
            if r == Road::Tunnel {
                super::managed::shared().clear_tunnel_preference(p);
            }
        }
    };

    // 1. Try the same proxy's alternate road (Direct <-> Tunnel) first.
    let managed_spec = match &current_route.via {
        RouteVia::Proxy { managed_spec, .. } | RouteVia::ManagedStandby { managed_spec, .. } => managed_spec.as_deref(),
        RouteVia::Local => None,
    };
    if let Ok((local_srv, tunnel_srv, guard)) = routing.acquire_stream_endpoint_checked(first_idx, managed_spec) {
        let alt = match failed_road {
            Road::Direct => tunnel_srv.as_ref().map(|t| (t, Road::Tunnel)),
            Road::Tunnel => Some((&local_srv, Road::Direct)),
        };
        if let Some((alt_srv, alt_road)) = alt {
            if let Some((stream, reply)) = try_hop(alt_srv, alt_road, first_idx, &mut zero_reply_hops, &mut dial_failed_hops) {
                mark_all_failed(&zero_reply_hops, &dial_failed_hops);
                return Some((stream, reply, alt_road, current_route.clone(), (first_idx, first_key), guard));
            }
        }
    }

    // 2. Walk later proxies in the priority chain without prematurely demoting.
    let mut cur = current_route.clone();
    while Instant::now() < deadline {
        let Some(mut retry) = routing.advance_chain(&cur, false) else { break };
        cur = retry.clone();
        if routing.check_egress(&retry).is_err() {
            continue;
        }
        let (index, health_key, spec) = match &retry.via {
            RouteVia::Proxy { index, health_key, managed_spec, .. }
            | RouteVia::ManagedStandby { index, health_key, managed_spec } => (*index, *health_key, managed_spec.clone()),
            RouteVia::Local => break,
        };
        let Ok((local_srv, tunnel_srv, guard)) = routing.acquire_stream_endpoint_checked(index, spec.as_deref()) else {
            continue;
        };
        retry.via = RouteVia::Proxy { server: local_srv.clone(), index, health_key, managed_spec: spec };
        let prefer_tun = tunnel_srv.is_some() && routing.should_prefer_tunnel(index);
        let candidates: [Option<(&Server, Road)>; 2] = if prefer_tun {
            [tunnel_srv.as_ref().map(|t| (t, Road::Tunnel)), Some((&local_srv, Road::Direct))]
        } else {
            [Some((&local_srv, Road::Direct)), tunnel_srv.as_ref().map(|t| (t, Road::Tunnel))]
        };
        for (srv, road) in candidates.into_iter().flatten() {
            if let Some((stream, reply)) = try_hop(srv, road, index, &mut zero_reply_hops, &mut dial_failed_hops) {
                mark_all_failed(&zero_reply_hops, &dial_failed_hops);
                return Some((stream, reply, road, retry, (index, health_key), guard));
            }
        }
    }

    // No alternate hop could reach the site: only record dial unreachability
    // immediately, and count zero-reply streaks against threshold to avoid
    // demoting healthy proxies on a broken website.
    for &(p, r) in &dial_failed_hops {
        routing.mark_hop_failed(p, r);
        if r == Road::Tunnel { super::managed::shared().clear_tunnel_preference(p); }
    }
    for &(p, r) in &zero_reply_hops {
        if routing.note_hop_zero_reply(p, r) && r == Road::Tunnel {
            super::managed::shared().clear_tunnel_preference(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let a = TcpStream::connect(addr).unwrap();
        let (b, _) = listener.accept().unwrap();
        (a, b)
    }

    fn sample_hello() -> Vec<u8> {
        crate::split_proxy::probe::client_hello("www.example.com")
    }

    #[test]
    fn recognizes_tls_client_hello_and_rejects_plain_http() {
        assert!(is_tls_client_hello(&sample_hello()));
        assert!(!is_tls_client_hello(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!is_tls_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x01]));
    }

    #[test]
    fn upstream_eof_after_tls_client_hello_returns_retryable() {
        let (app_client, relay_client) = tcp_pair();
        let (relay_up, mock_up) = tcp_pair();
        let hello = sample_hello();
        let h_send = hello.clone();
        thread::spawn(move || {
            let mut c = app_client;
            c.write_all(&h_send).unwrap();
            let mut b = [0u8; 8];
            let _ = c.read(&mut b);
        });
        thread::spawn(move || {
            let mut u = mock_up;
            let mut b = [0u8; 1024];
            let _ = u.read(&mut b);
            // Drop without sending any reply byte (simulates GFW/ISP post-connect close).
            drop(u);
        });
        match await_initial_reply(&relay_client, &relay_up, Duration::from_secs(2)) {
            InitialReply::TlsRetryable { client_hello, .. } => assert_eq!(client_hello, hello),
            _ => panic!("expected TlsRetryable on post-connect EOF"),
        }
    }

    #[test]
    fn upstream_blackhole_after_tls_client_hello_times_out_as_retryable() {
        let (app_client, relay_client) = tcp_pair();
        let (relay_up, _mock_up) = tcp_pair();
        let hello = sample_hello();
        let h_send = hello.clone();
        thread::spawn(move || {
            let mut c = app_client;
            c.write_all(&h_send).unwrap();
            let mut b = [0u8; 8];
            let _ = c.read(&mut b);
        });
        match await_initial_reply(&relay_client, &relay_up, Duration::from_millis(120)) {
            InitialReply::TlsRetryable { client_hello, .. } => assert_eq!(client_hello, hello),
            _ => panic!("expected TlsRetryable on blackhole timeout"),
        }
    }

    #[test]
    fn server_speaks_first_returns_received_without_waiting_for_client() {
        let (_app_client, relay_client) = tcp_pair();
        let (relay_up, mut mock_up) = tcp_pair();
        thread::spawn(move || {
            mock_up.write_all(b"SSH-2.0-OpenSSH\r\n").unwrap();
        });
        match await_initial_reply(&relay_client, &relay_up, Duration::from_secs(2)) {
            InitialReply::Received { uploaded, reply } => {
                assert_eq!(uploaded, 0);
                assert_eq!(reply, b"SSH-2.0-OpenSSH\r\n");
            }
            _ => panic!("expected Received for server-speaks-first"),
        }
    }

    #[test]
    fn non_tls_client_hands_off_immediately() {
        let (mut app_client, relay_client) = tcp_pair();
        let (relay_up, mut mock_up) = tcp_pair();
        thread::spawn(move || {
            app_client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        });
        match await_initial_reply(&relay_client, &relay_up, Duration::from_secs(2)) {
            InitialReply::HandOff { uploaded } => {
                assert_eq!(uploaded, 18);
                let mut got = [0u8; 18];
                mock_up.read_exact(&mut got).unwrap();
                assert_eq!(&got, b"GET / HTTP/1.1\r\n\r\n");
            }
            _ => panic!("expected immediate HandOff for plain HTTP"),
        }
    }
}
