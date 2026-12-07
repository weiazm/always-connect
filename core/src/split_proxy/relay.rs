//! Proxy receiver for the TUN packet path.

use super::hysteria::{start_stalled_peer_check, STALLED_AUTH_WAIT};
use super::protocol::{connect_proxy, finish_handshake, no_sigpipe, open_through, socks5_hello, socks5_request, udp_associate, udp_unwrap, udp_wrap};
use super::tun_packet::{self, Flow as PacketFlow, Packet, TcpRewrite};
use super::{Kind, Leg, ResolvedTarget, RouteVia, Routing, Server, Target};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Simultaneous proxied connections; more are reset.
pub(super) const MAX_CONNECTIONS: usize = 256;
/// Simultaneous UDP flows (app address + destination); more are dropped.
const MAX_FLOWS: usize = 256;
/// A UDP flow with no traffic either way this long is closed.
const UDP_IDLE: Duration = Duration::from_secs(120);
/// How often an open flow's thread looks at its idle time and the stop
/// flag (only while a flow exists; none when UDP is unused).
const UDP_CHECK: Duration = Duration::from_secs(10);
/// A proxy that refused a flow is not asked again for this long.
const UDP_RETRY: Duration = Duration::from_secs(15);
const HYSTERIA_REPLY_GRACE: Duration = Duration::from_secs(1);
const STACK: usize = 128 * 1024;
/// Return to the readiness check after a bounded burst so neither another
/// descriptor nor shutdown has to wait for a busy packet queue to empty.
const PACKET_BURST: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto { Tcp, Udp }

/// Maps a unit-test socket to a supplied application destination.
#[cfg(test)]
pub(super) type FixtureDestination = Arc<
    dyn Fn(Proto, SocketAddrV4, SocketAddrV4) -> Option<SocketAddrV4> + Send + Sync
>;

fn v4(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr { SocketAddr::V4(a) => Some(a), SocketAddr::V6(_) => None }
}

#[derive(Default)]
struct Open {
    next: u64,
    streams: HashMap<u64, OpenStream>,
}

struct OpenStream {
    client: TcpStream,
    upstream: Option<TcpStream>,
    app: SocketAddrV4,
    destination: SocketAddrV4,
    route: ResolvedTarget,
    protected: bool,
    local_proxy: bool,
}

impl OpenStream {
    fn close(self) {
        reset(&self.client);
        if let Some(upstream) = self.upstream { reset(&upstream); }
    }
}

enum FlowState {
    /// Associating: datagrams meanwhile are dropped (the app resends).
    Pending,
    Ready(Arc<UdpSocket>),
    /// Refused: dropped until then, without asking the proxy again.
    Refused(Instant),
}

struct Flow {
    state: FlowState, target: Target, port: u16, last: Instant, control: Option<TcpStream>,
    via: RouteVia,
    generation: Arc<()>,
    /// A local proxy's own datagrams: sent as they are to the real address.
    raw: bool,
    /// The road to the proxy's relay, for the panel's count (None: raw).
    leg: Option<Leg>,
}

type Flows = Arc<Mutex<HashMap<(SocketAddrV4, SocketAddrV4), Flow>>>;

pub struct Listener {
    #[cfg(test)]
    tcp_port: u16,
    #[cfg(test)]
    udp_port: u16,
    stopped: Arc<AtomicBool>,
    /// Writing a byte here ends the waiting thread (no loopback
    /// connection needed to wake it).
    wake: Option<std::os::fd::OwnedFd>,
    open: Arc<Mutex<Open>>,
    flows: Flows,
    thread: Option<JoinHandle<()>>,
}

enum Ingress {
    #[cfg(test)]
    Fixture { udp: Arc<UdpSocket>, original: FixtureDestination },
    Tunnel {
        device: Arc<dyn crate::tun::Tun + Send + Sync>,
        rewrite: TcpRewrite,
        reply: DatagramReply,
    },
}

impl Ingress {
    fn fd(&self) -> RawFd {
        match self {
            #[cfg(test)]
            Self::Fixture { udp, .. } => udp.as_raw_fd(),
            Self::Tunnel { device, .. } => device.fd(),
        }
    }

    fn tcp_flow(&self, stream: &TcpStream) -> Option<PacketFlow> {
        let peer = v4(stream.peer_addr().ok()?)?;
        match self {
            #[cfg(test)]
            Self::Fixture { original, .. } => {
                let local = v4(stream.local_addr().ok()?)?;
                Some(PacketFlow { source: peer, destination: original(Proto::Tcp, peer, local)? })
            }
            Self::Tunnel { rewrite, .. } => rewrite.original(peer, Instant::now()),
        }
    }

    fn finish_tcp(&mut self, buffer: &mut [u8]) {
        let (device, rewrite) = match self {
            Self::Tunnel { device, rewrite, .. } => (device, rewrite),
            #[cfg(test)]
            Self::Fixture { .. } => return,
        };
        // Forward any final TCP packets queued by closing the relay sockets.
        // No new applications are accepted after the stop pipe is signalled.
        let mut fd = libc::pollfd { fd: device.fd(), events: libc::POLLIN, revents: 0 };
        for _ in 0..MAX_CONNECTIONS * 2 {
            if unsafe { libc::poll(&mut fd, 1, 0) } <= 0 || fd.revents & libc::POLLIN == 0 { break; }
            let Ok(bytes) = device.read(buffer) else { break; };
            if let Some(mut packet) = Packet::parse(bytes) {
                if rewrite.rewrite(&mut packet, Instant::now()) { let _ = device.write(packet.bytes()); }
            }
        }
    }
}

/// The caller has observed read readiness. Only devices with per-call
/// nonblocking reads can safely consume additional frames before polling.
fn read_tunnel_burst(device: &dyn crate::tun::Tun, buffer: &mut [u8], mut receive: impl FnMut(&mut [u8])) {
    let limit = if device.has_nonblocking_reads() { PACKET_BURST } else { 1 };
    for _ in 0..limit {
        match device.read(buffer) {
            Ok(bytes) if !bytes.is_empty() => receive(bytes),
            _ => break,
        }
    }
}

#[derive(Clone)]
enum DatagramReply {
    #[cfg(test)]
    Fixture(Arc<UdpSocket>),
    // UDP workers can finish after the listener stops. They do not keep the
    // interface or its routes alive while waiting for a proxy reply.
    Tunnel(Weak<dyn crate::tun::Tun + Send + Sync>),
}

impl DatagramReply {
    fn send(&self, data: &[u8], flow: PacketFlow, buffer: &mut Vec<u8>) {
        match self {
            #[cfg(test)]
            Self::Fixture(udp) => { let _ = udp.send_to(data, flow.source); }
            Self::Tunnel(device) => {
                if let Some(device) = device.upgrade() {
                    if tun_packet::udp_reply(flow, data, buffer) { let _ = device.write(buffer); }
                }
            }
        }
    }
}

fn reset(stream: &TcpStream) {
    // Linger 0: close sends RST, so the app fails at once.
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
    let _ = stream.shutdown(Shutdown::Both);
}

impl Listener {
    #[cfg(test)]
    pub(super) fn start_fixture(routing: Arc<Routing>, original: FixtureDestination) -> io::Result<Listener> {
        let tcp = crate::child_io::creation(|| TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))?;
        let udp = Arc::new(crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?);
        udp.set_nonblocking(true)?;
        Self::listen(routing, tcp, Ingress::Fixture { udp, original })
    }

    /// Ingress on an already configured point-to-point tunnel.
    pub fn start_tun(
        routing: Arc<Routing>,
        device: Arc<dyn crate::tun::Tun + Send + Sync>,
        local: Ipv4Addr,
        peer: Ipv4Addr,
    ) -> io::Result<Self> {
        let tcp = crate::child_io::creation(|| TcpListener::bind(SocketAddrV4::new(local, 0)))?;
        let rewrite = TcpRewrite::new(SocketAddrV4::new(local, tcp.local_addr()?.port()), peer);
        let reply = DatagramReply::Tunnel(Arc::downgrade(&device));
        Self::listen(routing, tcp, Ingress::Tunnel { device, rewrite, reply })
    }

    fn listen(routing: Arc<Routing>, tcp: TcpListener, mut ingress: Ingress) -> io::Result<Self> {
        tcp.set_nonblocking(true)?;
        #[cfg(test)]
        let tcp_port = tcp.local_addr()?.port();
        #[cfg(test)]
        let udp_port = match &ingress { Ingress::Fixture { udp, .. } => udp.local_addr()?.port(), _ => 0 };
        let (read_end, write_end) = crate::child_io::pipe()?;
        let open = Arc::new(Mutex::new(Open::default()));
        let flows: Flows = Arc::default();
        let tcp_flows = Arc::downgrade(&open);
        let udp_flows = Arc::downgrade(&flows);
        routing.set_relay_connections(Box::new(move || {
            let mut active = std::collections::HashSet::new();
            if let Some(open) = tcp_flows.upgrade() {
                active.extend(open.lock().unwrap().streams.values()
                    .map(|stream| (crate::reroute::Proto::Tcp, stream.app, stream.destination)));
            }
            if let Some(flows) = udp_flows.upgrade() {
                active.extend(flows.lock().unwrap().keys()
                    .map(|(app, destination)| (crate::reroute::Proto::Udp, *app, *destination)));
            }
            active
        }));
        let stopped = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let thread = std::thread::Builder::new().name("ac-proxy".into()).stack_size(STACK).spawn({
            let (open, flows, stopped) = (open.clone(), flows.clone(), stopped.clone());
            move || {
                let mut buffer = vec![0u8; 65535 + 4];
                loop {
                    // Parked until a connection, a datagram or the stop pipe.
                    let mut polled = [
                        libc::pollfd { fd: tcp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                        libc::pollfd { fd: ingress.fd(), events: libc::POLLIN, revents: 0 },
                        libc::pollfd { fd: read_end.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    ];
                    if unsafe { libc::poll(polled.as_mut_ptr(), 3, -1) } < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                        return;
                    }
                    if polled[2].revents != 0 { ingress.finish_tcp(&mut buffer); return; }
                    if polled[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 { return; }
                    if polled[0].revents & libc::POLLIN != 0 {
                        while let Ok((stream, _)) = crate::child_io::accept(&tcp) {
                            let flow = ingress.tcp_flow(&stream);
                            accept(stream, &routing, flow, &open, &active, &stopped);
                        }
                    }
                    if polled[1].revents & libc::POLLIN == 0 { continue; }
                    match &mut ingress {
                        #[cfg(test)]
                        Ingress::Fixture { udp, original } => {
                            let reply = DatagramReply::Fixture(udp.clone());
                            let Some(local) = udp.local_addr().ok().and_then(v4) else { continue; };
                            while let Ok((n, from)) = udp.recv_from(&mut buffer) {
                                let Some(app) = v4(from) else { continue; };
                                let Some(destination) = original(Proto::Udp, app, local) else { continue; };
                                datagram(&buffer[..n], PacketFlow { source: app, destination }, &reply, &routing, &flows, &stopped);
                            }
                        }
                        Ingress::Tunnel { device, rewrite, reply } => {
                            let now = Instant::now();
                            read_tunnel_burst(device.as_ref(), &mut buffer, |bytes| {
                                if let Some(mut packet) = Packet::parse(bytes) {
                                    if let Some(payload) = packet.udp_payload() {
                                        if !datagram(payload, packet.flow(), reply, &routing, &flows, &stopped) {
                                            let _ = device.write(&packet.udp_unreachable());
                                        }
                                    } else if rewrite.rewrite(&mut packet, now) {
                                        let _ = device.write(packet.bytes());
                                    }
                                }
                            });
                        }
                    }
                }
            }
        })?;
        Ok(Listener {
            #[cfg(test)]
            tcp_port,
            #[cfg(test)]
            udp_port,
            stopped, wake: Some(write_end), open, flows, thread: Some(thread) })
    }

    #[cfg(test)]
    pub(super) fn port(&self) -> u16 { self.tcp_port }
    #[cfg(test)]
    pub(super) fn udp_port(&self) -> u16 { self.udp_port }

    /// Re-evaluate existing streams and UDP associations when rules change.
    pub(crate) fn reroute(&self, routing: &Routing, protection_changed: bool) -> usize {
        let mut open = self.open.lock().unwrap();
        let changed: Vec<_> = open.streams.iter().filter_map(|(id, stream)| {
            let ip = *stream.destination.ip();
            let keep = super::tunnel::routes_address(ip) != Some(false) && routing.target(ip).is_ok_and(|target| {
                target.dial_target() == stream.route.dial_target() && target.via == stream.route.via
                    && (!protection_changed || stream.local_proxy || (!stream.protected
                        && !routing.is_egress_protected(&target.target, &target.resolved_ips)))
            });
            (!keep).then_some(*id)
        }).collect();
        let mut cut = changed.len();
        for id in changed {
            open.streams.remove(&id).unwrap().close();
        }
        drop(open);
        let mut flows = self.flows.lock().unwrap();
        let before = flows.len();
        flows.retain(|(_, destination), flow| {
            let ip = *destination.ip();
            let keep = super::tunnel::routes_address(ip) != Some(false) && routing.target(ip).is_ok_and(|target| {
                target.via == flow.via && target.dial_target().as_ref() == &flow.target
                    && (flow.raw || !routing.is_egress_protected(&target.target, &target.resolved_ips))
            });
            if !keep {
                if let Some(control) = &flow.control { reset(control); }
            }
            keep
        });
        cut += before - flows.len();
        cut
    }

    /// Ends the listener and every connection and flow it carries.
    pub fn stop(&mut self) -> usize {
        if self.stopped.swap(true, Ordering::AcqRel) { return 0; }
        let mut open = self.open.lock().unwrap();
        let tcp = open.streams.len();
        for (_, stream) in open.streams.drain() {
            stream.close();
        }
        drop(open);
        // Closing the control connections ends the associations; each
        // flow's thread leaves at its next check.
        let mut flows = self.flows.lock().unwrap();
        let udp = flows.len();
        for (_, flow) in flows.drain() {
            if let Some(control) = flow.control { let _ = control.shutdown(Shutdown::Both); }
        }
        drop(flows);
        // EOF also wakes a poll even if there was no reader left. It does
        // not send SIGPIPE if the receive loop already exited.
        drop(self.wake.take());
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
        tcp + udp
    }
}

impl Drop for Listener {
    fn drop(&mut self) { self.stop(); }
}

// MARK: TCP

fn accept(stream: TcpStream, routing: &Arc<Routing>, flow: Option<PacketFlow>, open: &Arc<Mutex<Open>>,
          active: &Arc<AtomicUsize>, stopped: &Arc<AtomicBool>) {
    no_sigpipe(&stream);
    let _ = stream.set_nonblocking(false);
    let Some(flow) = flow else {
        reset(&stream);
        return;
    };
    if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
        active.fetch_sub(1, Ordering::AcqRel);
        routing.failed("网站", "同时经代理的连接太多");
        reset(&stream);
        return;
    }
    let (routing, open, active, stopped) =
        (routing.clone(), open.clone(), active.clone(), stopped.clone());
    let active_on_failure = active.clone();
    let started = std::thread::Builder::new().name("ac-proxy-conn".into()).stack_size(STACK).spawn(move || {
        serve(stream, &routing, flow, &open, &stopped);
        active.fetch_sub(1, Ordering::AcqRel);
    });
    if started.is_err() { active_on_failure.fetch_sub(1, Ordering::AcqRel); }
}

fn serve(client: TcpStream, routing: &Arc<Routing>, flow: PacketFlow, open: &Mutex<Open>, stopped: &AtomicBool) {
    let PacketFlow { source: app, destination } = flow;
    use crate::route_owner::proxy::{PROBE, PROBE_PORT, PROBE_REPLY};
    if *destination.ip() == PROBE && destination.port() == PROBE_PORT {
        let _ = (&client).write_all(&[PROBE_REPLY]);
        return;
    }
    // A proxy on this Mac connecting for its own upstream: the ordinary
    // split, never back into the proxy (a loop).
    let local_proxy = routing.from_local_proxy(Proto::Tcp, app.port());
    let (id, resolved) = {
        let mut open = open.lock().unwrap();
        if stopped.load(Ordering::Acquire) { reset(&client); return; }
        let resolved = match routing.target(*destination.ip()) {
            Ok(resolved) => resolved,
            Err((site, reason)) => { routing.failed(&site, &reason); reset(&client); return; }
        };
        let Ok(copy) = client.try_clone() else { reset(&client); return };
        open.next += 1;
        let id = open.next;
        let protected = routing.is_egress_protected(&resolved.target, &resolved.resolved_ips);
        open.streams.insert(id, OpenStream {
            client: copy, upstream: None, app, destination,
            route: resolved.clone(), protected, local_proxy,
        });
        (id, resolved)
    };
    let forget = || { open.lock().unwrap().streams.remove(&id); };

    // Exit protection gate (§71): verify the road's exit country BEFORE
    // opening the upstream business connection or forwarding a single byte.
    let local_ip = if !local_proxy {
        match routing.check_egress(&resolved) {
            Ok(local_ip) => local_ip,
            Err(reason) => {
                if let Some(reason) = reason {
                    routing.failed(&resolved.target.label(), &reason);
                }
                // Closing the last descriptor with linger zero sends a reset.
                // shutdown() can send FIN before close on macOS.
                let _ = socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO));
                forget();
                return;
            }
        }
    } else {
        None
    };

    let managed = match &resolved.via {
        RouteVia::Proxy { server, index, .. } if !local_proxy && routing.table().hysteria.contains_key(index) => {
            Some(ManagedPeer { routing, index: *index, backend: server })
        }
        _ => None,
    };
    let (opened, proxy_index) = if local_proxy {
        let res = match resolved.pin.or_else(|| routing.passthrough(&resolved.target)) {
            Some(ip) => crate::child_io::tcp_connect(&SocketAddr::from((ip, destination.port())), Duration::from_secs(8))
                .map(|stream| { no_sigpipe(&stream); (stream, Vec::new()) })
                .map_err(|e| format!("本机代理自己的连接没能接通（{e}）")),
            None => Err("本机代理自己的连接没有可用的真实地址".to_owned()),
        };
        (res, None)
    } else {
        match &resolved.via {
            RouteVia::Proxy { server, index, health_key } => {
                let target = resolved.dial_target();
                let port = destination.port();
                let opened = match &managed {
                    Some(peer) => peer.open(&target, port).map(|stream| (stream, Vec::new())),
                    None => open_through(server, &target, port),
                };
                (opened, Some((*index, *health_key)))
            }
            RouteVia::Local => {
                let res = match local_ip {
                    Some(ip) => crate::child_io::tcp_connect(&SocketAddr::from((ip, destination.port())), Duration::from_secs(8))
                        .map(|stream| { no_sigpipe(&stream); let _ = stream.set_nodelay(true); (stream, Vec::new()) })
                        .map_err(|e| format!("经本地网络直连失败（{e}）")),
                    None => Err("本地网络没有可用的真实地址".to_owned()),
                };
                (res, None)
            }
        }
    };
    let (upstream, early) = match opened {
        Ok(opened) => opened,
        Err(reason) => {
            if let Some((n, key)) = proxy_index { routing.record_for(n, key, Some(&reason)); }
            routing.failed(&resolved.target.label(), &reason);
            reset(&client);
            forget();
            return;
        }
    };
    // Proxied bytes are counted for the panel; a local proxy's own
    // connections and RouteVia::Local connections are direct, not proxied.
    let mut leg = None;
    if let Some((n, _)) = proxy_index {
        if let Ok(peer) = upstream.peer_addr() {
            routing.connected_to(n, peer);
            leg = Some(routing.leg_for(n, peer.ip()));
        }
    }
    routing.opened();
    {
        let mut open = open.lock().unwrap();
        if let (Some(entry), Ok(copy)) = (open.streams.get_mut(&id), upstream.try_clone()) {
            entry.upstream = Some(copy);
        } else {
            open.streams.remove(&id);
            reset(&client);
            reset(&upstream);
            return;
        }
    }
    let _ = client.set_nodelay(true);
    let mut to_app = &client;
    if !early.is_empty() && to_app.write_all(&early).is_err() { reset(&client); forget(); return; }
    if let Some(leg) = leg { routing.count(leg, true, early.len()); }
    let mut awaiting_reply = proxy_index;
    if !early.is_empty() {
        if let Some((n, key)) = awaiting_reply.take() { routing.record_for(n, key, None); }
    }
    splice(&client, &upstream, routing, leg, awaiting_reply, managed);
    forget();
}

struct ManagedPeer<'a> {
    routing: &'a Arc<Routing>,
    index: usize,
    backend: &'a Server,
}

impl ManagedPeer<'_> {
    fn open(&self, target: &Target, port: u16) -> Result<TcpStream, String> {
        let mut stream = connect_proxy(self.backend)?;
        socks5_hello(&mut stream, self.backend.auth.as_ref())?;
        // A reconnect in the official client can hold the CONNECT response
        // even with fastOpen enabled. Use the same check as for a stalled
        // first response once the tunnel is open.
        let mut request = ManagedConnect {
            stream: &stream, peer: self, grace: Some(Instant::now() + HYSTERIA_REPLY_GRACE), failure: None,
        };
        if let Err(error) = socks5_request(&mut request, 1, target, port) {
            return Err(request.failure.map(str::to_owned).unwrap_or(error));
        }
        finish_handshake(&stream);
        Ok(stream)
    }

    fn check_reply(&self, upstream: &TcpStream, grace: &mut Option<Instant>) -> Option<&'static str> {
        self.check_reply_with(grace, |other, deadline| {
            socket_events(upstream, other, Some(deadline)).map(|(ready, _)| ready)
        }).ok().flatten()
    }

    fn check_reply_with(
        &self,
        grace: &mut Option<Instant>,
        mut wait: impl FnMut(Option<RawFd>, Instant) -> io::Result<bool>,
    ) -> io::Result<Option<&'static str>> {
        let Some(deadline) = *grace else { return Ok(None) };
        if wait(None, deadline)? {
            return Ok(None);
        }
        *grace = None;
        let Some(check) = start_stalled_peer_check(self.routing, self.index, self.backend) else { return Ok(None) };
        if let Some(completion) = check.completion() {
            let deadline = Instant::now() + STALLED_AUTH_WAIT;
            if wait(Some(completion.as_raw_fd()), deadline)? { return Ok(None); }
        }
        let Some(reason) = check.failure(self.routing, self.index, self.backend) else { return Ok(None) };
        Ok((!wait(None, Instant::now())?).then_some(reason))
    }
}

struct ManagedConnect<'a> {
    stream: &'a TcpStream,
    peer: &'a ManagedPeer<'a>,
    grace: Option<Instant>,
    failure: Option<&'static str>,
}

impl Read for ManagedConnect<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.failure = self.peer.check_reply(self.stream, &mut self.grace);
        if self.failure.is_some() { return Err(io::ErrorKind::TimedOut.into()); }
        self.stream.read(bytes)
    }
}

impl Write for ManagedConnect<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.stream.write(bytes) }
    fn flush(&mut self) -> io::Result<()> { self.stream.flush() }
}

fn socket_events(upstream: &TcpStream, other: Option<RawFd>, deadline: Option<Instant>) -> io::Result<(bool, bool)> {
    let mut fds = [
        libc::pollfd { fd: upstream.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: other.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
    ];
    poll_sockets(&mut fds, deadline)?;
    Ok((fds[0].revents != 0, fds[1].revents != 0))
}

fn poll_sockets(fds: &mut [libc::pollfd], deadline: Option<Instant>) -> io::Result<()> {
    loop {
        let timeout = deadline.map_or(-1, |end| {
            let left = end.saturating_duration_since(Instant::now());
            left.as_nanos().div_ceil(1_000_000) as libc::c_int
        });
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted { return Err(error); }
    }
}

#[inline(never)]
fn first_upload(client: &TcpStream, upstream: &TcpStream) -> Option<usize> {
    // This buffer is needed only once there is data to send.
    let mut buffer = [0; 2048];
    loop {
        match (&*client).read(&mut buffer) {
            Ok(0) => return None,
            Ok(n) => return (&*upstream).write_all(&buffer[..n]).ok().map(|_| n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

const SPLICE_BUFFER_SIZE: usize = 16 * 1024;

#[derive(Default)]
struct SpliceDirection {
    buffer: Vec<u8>,
    pos: usize,
    len: usize,
    read_eof: bool,
    write_closed: bool,
}

impl SpliceDirection {
    fn read_interest(&self) -> libc::c_short {
        if self.pos == self.len && !self.read_eof { libc::POLLIN } else { 0 }
    }

    fn write_interest(&self) -> libc::c_short {
        if self.pos < self.len { libc::POLLOUT } else { 0 }
    }

    fn forward(
        &mut self,
        mut source: &TcpStream,
        mut destination: &TcpStream,
        source_events: libc::c_short,
        destination_events: libc::c_short,
    ) -> io::Result<usize> {
        let mut read_data = false;
        if self.read_interest() != 0 && source_events & (libc::POLLIN | libc::POLLHUP) != 0 {
            self.buffer.resize(SPLICE_BUFFER_SIZE, 0);
            match source.read(&mut self.buffer) {
                Ok(0) => {
                    self.read_eof = true;
                    destination.shutdown(Shutdown::Write)?;
                    self.write_closed = true;
                }
                Ok(n) => {
                    self.pos = 0;
                    self.len = n;
                    read_data = true;
                }
                Err(error) if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
                Err(error) => return Err(error),
            }
        }
        // A fresh read can usually be written immediately. Wait for POLLOUT
        // only if a nonblocking write leaves bytes queued.
        if self.pos < self.len && (read_data || destination_events & libc::POLLOUT != 0) {
            match destination.write(&self.buffer[self.pos..self.len]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.pos += n;
                    return Ok(n);
                }
                Err(error) if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(0)
    }
}

fn splice_pollfd(stream: &TcpStream, events: libc::c_short) -> libc::pollfd {
    // Ignore a socket with no work in either direction, including any
    // persistent HUP after its last byte was forwarded.
    let fd = if events == 0 { -1 } else { stream.as_raw_fd() };
    libc::pollfd { fd, events, revents: 0 }
}

fn splice_poll_error(fd: &libc::pollfd) -> bool {
    // Darwin can report HUP for the read half even while the write half
    // remains usable. Drain that read half before polling only for writes.
    fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0
        || (fd.revents & libc::POLLHUP != 0 && fd.events & libc::POLLIN == 0)
}

/// Advance uploads while waiting for the managed peer's first reply.
/// Authentication and its deadlines are shared with the SOCKS handshake.
fn wait_for_managed_reply(
    client: &TcpStream,
    upstream: &TcpStream,
    upload: &mut SpliceDirection,
    other: Option<RawFd>,
    deadline: Instant,
    mut counted: impl FnMut(usize),
) -> io::Result<bool> {
    loop {
        let mut fds = [
            splice_pollfd(client, upload.read_interest()),
            splice_pollfd(upstream, libc::POLLIN | upload.write_interest()),
            libc::pollfd { fd: other.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
        ];
        poll_sockets(&mut fds, Some(deadline))?;
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return Ok(true);
        }
        if fds[2].revents != 0 || Instant::now() >= deadline {
            return Ok(false);
        }
        if splice_poll_error(&fds[0]) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let sent = upload.forward(client, upstream, fds[0].revents, fds[1].revents)?;
        if sent != 0 { counted(sent); }
    }
}

/// Both directions until both ends are done; one end finishing closes
/// the other's sending side.
fn splice(client: &TcpStream, upstream: &TcpStream, routing: &Arc<Routing>, leg: Option<Leg>,
          mut awaiting_reply: Option<(usize, Option<(u128, u64)>)>, managed: Option<ManagedPeer<'_>>) {
    // Some applications pool idle TCP connections. Start the first-byte
    // grace period at the first write, and allow server-first protocols.
    let mut grace = None;
    let mut upload_finished = false;
    if managed.is_some() && socket_events(upstream, Some(client.as_raw_fd()), None).is_ok_and(|(u, c)| !u && c) {
        match first_upload(client, upstream) {
            Some(n) => {
                if let Some(leg) = leg { routing.count(leg, false, n); }
                grace = Some(Instant::now() + HYSTERIA_REPLY_GRACE);
            }
            None => {
                let _ = upstream.shutdown(Shutdown::Write);
                upload_finished = true;
            }
        }
    }
    let result = (|| -> io::Result<()> {
        client.set_nonblocking(true)?;
        upstream.set_nonblocking(true)?;
        let mut upload = SpliceDirection {
            read_eof: upload_finished,
            write_closed: upload_finished,
            ..Default::default()
        };
        let mut download = SpliceDirection::default();
        let count_upload = |sent| {
            if let Some(leg) = leg { routing.count(leg, false, sent); }
        };
        if let (Some(peer), Some((index, key))) = (managed, awaiting_reply) {
            let failure = peer.check_reply_with(&mut grace, |other, deadline| {
                wait_for_managed_reply(client, upstream, &mut upload, other, deadline, count_upload)
            })?;
            if let Some(reason) = failure {
                routing.record_for(index, key, Some(reason));
                reset(client);
                let _ = upstream.shutdown(Shutdown::Both);
                return Ok(());
            }
        }
        while !upload.write_closed || !download.write_closed {
            let mut fds = [
                splice_pollfd(client, upload.read_interest() | download.write_interest()),
                splice_pollfd(upstream, download.read_interest() | upload.write_interest()),
            ];
            poll_sockets(&mut fds, None)?;
            if fds.iter().any(splice_poll_error) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let [client_events, upstream_events] = fds.map(|fd| fd.revents);
            let sent = upload.forward(client, upstream, client_events, upstream_events)?;
            if sent != 0 { count_upload(sent); }
            let received = download.forward(upstream, client, upstream_events, client_events)?;
            if received != 0 {
                if let Some((index, key)) = awaiting_reply.take() { routing.record_for(index, key, None); }
                if let Some(leg) = leg { routing.count(leg, true, received); }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
    }
}

// MARK: UDP

/// One datagram from an app: to its flow's relay, opening the flow (a
/// SOCKS5 UDP association) on the first one. False means the traffic has no
/// UDP path and the tunnel should send an ICMP port unreachable.
fn datagram(payload: &[u8], addresses: PacketFlow, reply: &DatagramReply, routing: &Arc<Routing>,
            flows: &Flows, stopped: &Arc<AtomicBool>) -> bool {
    let PacketFlow { source: app, destination } = addresses;
    let key = (app, destination);
    let now = Instant::now();
    let mut table = flows.lock().unwrap();
    if stopped.load(Ordering::Acquire) { return true; }
    if let Some(flow) = table.get_mut(&key) {
        match &flow.state {
            FlowState::Ready(relay) => {
                flow.last = now;
                if let Some(leg) = flow.leg { routing.count(leg, false, payload.len()); }
                if flow.raw { let _ = relay.send(payload); }
                else if let Some(packet) = udp_wrap(&flow.target, flow.port, payload) { let _ = relay.send(&packet); }
                return true;
            }
            FlowState::Pending => return true,
            FlowState::Refused(until) if now < *until => return true,
            FlowState::Refused(_) => { table.remove(&key); }
        }
    }
    let resolved = match routing.target(*destination.ip()) {
        Ok(resolved) => resolved,
        Err((site, reason)) => { routing.failed(&site, &reason); return false; }
    };
    let raw = routing.from_local_proxy(Proto::Udp, app.port());
    // Drop UDP/QUIC for protected sites (§66.5, §71): browsers fall back to TCP
    // where exit protection checks before forwarding. Local protected paths
    // never forward UDP either.
    if !raw && (matches!(resolved.via, RouteVia::Local) || routing.is_egress_protected(&resolved.target, &resolved.resolved_ips)) {
        return false;
    }
    let pin = resolved.pin;
    let target = resolved.dial_target().into_owned();
    let (server, n, health_key) = match &resolved.via {
        RouteVia::Proxy { server, index, health_key } => (server.clone(), *index, *health_key),
        RouteVia::Local => return false,
    };
    if server.kind != Kind::Socks5 && !raw {
        // HTTP CONNECT carries TCP only; the app falls back to TCP.
        return false;
    }
    if table.len() >= MAX_FLOWS {
        table.retain(|_, flow| flow.last.elapsed() < UDP_IDLE);
        if table.len() >= MAX_FLOWS { routing.failed(&target.label(), "同时经代理的 UDP 太多"); return true; }
    }
    let generation = Arc::new(());
    table.insert(key, Flow {
        state: FlowState::Pending, target: target.clone(), port: destination.port(), last: now, control: None,
        via: resolved.via, generation: generation.clone(), raw, leg: None,
    });
    drop(table);
    let first = payload.to_vec();
    let (reply, routing, stopped) = (reply.clone(), routing.clone(), stopped.clone());
    let thread_flows = flows.clone();
    let started = std::thread::Builder::new().name("ac-proxy-udp".into()).stack_size(STACK).spawn(move || {
        let flows = thread_flows;
        let opened = if raw {
            pin.or_else(|| routing.passthrough(&target)).ok_or_else(|| "本机代理自己的 UDP 没有可用的真实地址".to_owned())
                .and_then(|ip| crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                    .and_then(|s| s.connect((ip, destination.port())).map(|_| s))
                    .map_err(|e| format!("本机代理自己的 UDP 没能接通（{e}）")))
                .map(|socket| (None, socket))
        } else {
            udp_associate(&server).map(|(control, socket)| (Some(control), socket))
        };
        let (control, relay) = match opened {
            Ok(opened) => opened,
            Err(reason) => {
                if !raw { routing.record_for(n, health_key, Some(&reason)); }
                routing.failed(&target.label(), &reason);
                if let Some(flow) = flows.lock().unwrap().get_mut(&key).filter(|flow| Arc::ptr_eq(&flow.generation, &generation)) {
                    flow.state = FlowState::Refused(Instant::now() + UDP_RETRY);
                }
                return;
            }
        };
        if !raw {
            if let Some(peer) = control.as_ref().and_then(|c| c.peer_addr().ok()) { routing.connected_to(n, peer); }
        }
        let relay = Arc::new(relay);
        let _ = relay.set_read_timeout(Some(UDP_CHECK));
        let leg = if raw { None } else { relay.peer_addr().ok().map(|peer| routing.leg_for(n, peer.ip())) };
        {
            let mut table = flows.lock().unwrap();
            let Some(flow) = table.get_mut(&key).filter(|flow| Arc::ptr_eq(&flow.generation, &generation)) else { return };
            if stopped.load(Ordering::Acquire) { return; }
            flow.state = FlowState::Ready(relay.clone());
            flow.control = control.as_ref().and_then(|c| c.try_clone().ok());
            flow.leg = leg;
            if raw { let _ = relay.send(&first); }
            else if let Some(packet) = udp_wrap(&target, destination.port(), &first) { let _ = relay.send(&packet); }
        }
        routing.opened();
        if let Some(leg) = leg { routing.count(leg, false, first.len()); }
        let mut awaiting_reply = !raw;
        let mut buffer = vec![0u8; 65535];
        let mut reply_buffer = Vec::new();
        loop {
            match relay.recv(&mut buffer) {
                Ok(size) => {
                    let data = if raw { Some(&buffer[..size]) } else { udp_unwrap(&buffer[..size]) };
                    if let Some(data) = data {
                        let mut table = flows.lock().unwrap();
                        let Some(flow) = table.get_mut(&key).filter(|flow| Arc::ptr_eq(&flow.generation, &generation)) else { break };
                        if awaiting_reply {
                            routing.record_for(n, health_key, None);
                            awaiting_reply = false;
                        }
                        if let Some(leg) = leg { routing.count(leg, true, data.len()); }
                        reply.send(data, addresses, &mut reply_buffer);
                        flow.last = Instant::now();
                    }
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
            if stopped.load(Ordering::Acquire) { break; }
            let idle = flows.lock().unwrap().get(&key)
                .is_none_or(|flow| !Arc::ptr_eq(&flow.generation, &generation) || flow.last.elapsed() >= UDP_IDLE);
            if idle { break; }
        }
        let mut table = flows.lock().unwrap();
        if table.get(&key).is_some_and(|flow| Arc::ptr_eq(&flow.generation, &generation)) {
            table.remove(&key);
        }
        drop(control);
    });
    if started.is_err() { flows.lock().unwrap().remove(&key); }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::Tun;
    use std::cell::Cell;
    use std::sync::mpsc::{self, Receiver};

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (relay, _) = listener.accept().unwrap();
        for stream in [&peer, &relay] {
            no_sigpipe(stream);
            let limit = Some(Duration::from_secs(8));
            stream.set_read_timeout(limit).unwrap();
            stream.set_write_timeout(limit).unwrap();
        }
        (peer, relay)
    }

    fn start_splice(
        client: TcpStream,
        upstream: TcpStream,
        managed: bool,
    ) -> (Arc<Routing>, Receiver<()>) {
        let backend = upstream.peer_addr().unwrap();
        let routing = Routing::new(super::super::Table::parse(&[
            format!("proxy:0 socks5 {} {}", backend.ip(), backend.port()),
        ]));
        let (finished, completion) = mpsc::channel();
        let route = routing.clone();
        std::thread::spawn(move || {
            let key = route.health_tag(&route.table(), 0);
            let backend = Server { kind: Kind::Socks5, host: backend.ip().to_string(), port: backend.port(), auth: None };
            let managed = managed.then_some(ManagedPeer { routing: &route, index: 0, backend: &backend });
            splice(&client, &upstream, &route, Some(Leg::Local), Some((0, key)), managed);
            drop((client, upstream));
            let _ = finished.send(());
        });
        (routing, completion)
    }

    fn send_then_eof(mut stream: &TcpStream, payload: &[u8]) {
        stream.write_all(payload).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
    }

    fn receive_to_eof(mut stream: &TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        data
    }

    #[test]
    fn splice_carries_large_simultaneous_transfers() {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        for stream in [&client, &from_client, &upstream, &to_upstream] {
            socket2::SockRef::from(stream).set_send_buffer_size(8 * 1024).unwrap();
        }
        let (routing, done) = start_splice(from_client, to_upstream, false);
        let upload: Vec<u8> = (0..305_119).map(|index| (index % 251) as u8).collect();
        let download: Vec<u8> = (0..342_019).map(|index| (index % 239) as u8).collect();
        std::thread::scope(|scope| {
            scope.spawn(|| send_then_eof(&client, &upload));
            scope.spawn(|| send_then_eof(&upstream, &download));
            let uploaded = scope.spawn(|| receive_to_eof(&upstream));
            let downloaded = receive_to_eof(&client);
            let uploaded = uploaded.join().unwrap();
            assert_eq!(downloaded.len(), download.len());
            assert_eq!(uploaded.len(), upload.len());
            assert!(downloaded == download && uploaded == upload, "forwarded payload was corrupted");
        });
        done.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(routing.traffic_json()["local"], serde_json::json!([download.len(), upload.len()]));
        assert!(routing.health_json()[0]["okAgo"].is_u64());
    }

    fn assert_half_close(first: &TcpStream, second: &TcpStream) {
        send_then_eof(first, b"first half");
        assert_eq!(receive_to_eof(second), b"first half");
        send_then_eof(second, b"return after EOF");
        assert_eq!(receive_to_eof(first), b"return after EOF");
    }

    #[test]
    fn splice_preserves_the_reply_after_client_half_close() {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        let (_, done) = start_splice(from_client, to_upstream, false);
        assert_half_close(&client, &upstream);
        done.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn splice_keeps_upload_open_after_upstream_half_close() {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        let (_, done) = start_splice(from_client, to_upstream, false);
        assert_half_close(&upstream, &client);
        done.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn splice_exits_when_either_peer_resets() {
        for reset_client in [true, false] {
            let (client, from_client) = tcp_pair();
            let (upstream, to_upstream) = tcp_pair();
            let (_, done) = start_splice(from_client, to_upstream, false);
            let (closed, mut other) = if reset_client { (client, upstream) } else { (upstream, client) };
            socket2::SockRef::from(&closed).set_linger(Some(Duration::ZERO)).unwrap();
            drop(closed);
            done.recv_timeout(Duration::from_secs(2)).unwrap();
            let read = other.read(&mut [0]);
            assert!(matches!(read, Ok(0)) || read.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionReset));
        }
    }

    #[test]
    fn managed_large_first_request_progresses_during_reply_grace() {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        let (routing, done) = start_splice(from_client, to_upstream, true);
        let request = [42; 8192];
        send_then_eof(&client, &request);
        upstream.set_read_timeout(Some(HYSTERIA_REPLY_GRACE.mul_f32(0.75))).unwrap();
        assert!(receive_to_eof(&upstream) == request);
        send_then_eof(&upstream, b"reply");
        assert_eq!(receive_to_eof(&client), b"reply");
        done.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(routing.traffic_json()["local"], serde_json::json!([5, request.len()]));
    }

    #[test]
    fn managed_first_upload_detects_a_closed_write_half() {
        let (mut client, from_client) = tcp_pair();
        let (_upstream, to_upstream) = tcp_pair();
        to_upstream.shutdown(Shutdown::Write).unwrap();
        client.write_all(b"first upload").unwrap();
        assert_eq!(first_upload(&from_client, &to_upstream), None);
    }

    #[test]
    fn managed_first_upload_eof_keeps_the_return_direction() {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        client.shutdown(Shutdown::Write).unwrap();
        let (routing, done) = start_splice(from_client, to_upstream, true);
        assert!(receive_to_eof(&upstream).is_empty());
        assert_eq!(routing.health_json(), serde_json::json!([]));
        send_then_eof(&upstream, b"upstream reply");
        assert_eq!(receive_to_eof(&client), b"upstream reply");
        done.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(routing.traffic_json()["local"], serde_json::json!([14, 0]));
    }

    struct Queue { frames: usize, calls: Cell<usize>, nonblocking: bool }

    impl Tun for Queue {
        fn fd(&self) -> RawFd { unreachable!("the caller already polled") }
        fn has_nonblocking_reads(&self) -> bool { self.nonblocking }
        fn read<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
            let next = self.calls.get();
            self.calls.set(next + 1);
            if next == self.frames { return Err(io::ErrorKind::WouldBlock.into()); }
            buffer[0] = next as u8;
            Ok(&mut buffer[..1])
        }
        fn write(&self, _: &[u8]) -> io::Result<()> { unreachable!() }
    }

    #[test]
    fn drain_is_bounded_and_preserves_order() {
        let queue = Queue { frames: PACKET_BURST + 3, calls: Cell::new(0), nonblocking: true };
        let mut saved = Vec::new();
        let mut buffer = [0];
        read_tunnel_burst(&queue, &mut buffer, |frame| saved.push(frame[0]));
        assert_eq!(queue.calls.get(), PACKET_BURST);
        assert_eq!(saved, (0..PACKET_BURST as u8).collect::<Vec<_>>());
        read_tunnel_burst(&queue, &mut buffer, |frame| saved.push(frame[0]));
        assert_eq!(queue.calls.get(), queue.frames + 1, "one empty read ends the next burst");
        assert_eq!(saved, (0..queue.frames as u8).collect::<Vec<_>>());
    }

    #[test]
    fn a_blocking_device_reads_at_most_one_frame_per_notification() {
        let queue = Queue { frames: 2, calls: Cell::new(0), nonblocking: false };
        let mut total = 0;
        read_tunnel_burst(&queue, &mut [0], |_| total += 1);
        assert_eq!((total, queue.calls.get()), (1, 1));
    }
}
