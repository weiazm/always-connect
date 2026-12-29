//! Proxy receiver for the TUN packet path.

use super::failover::{Hop, Road, CHAIN_BUDGET};
use super::managed::ActiveStreamGuard;
use super::protocol::{
    close_when_delivered, no_sigpipe, open_through_classified_deadline, udp_associate, udp_unwrap,
    udp_wrap, Failure, RetryClass, DELIVERY_WAIT,
};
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

#[cfg(test)]
static TEST_UDP_IDLE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
static TEST_UDP_CHECK_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
pub(super) fn set_udp_timeouts_for_test(idle: Option<Duration>, check: Option<Duration>) {
    TEST_UDP_IDLE_MS.store(idle.map_or(0, |d| d.as_millis() as u64), Ordering::Release);
    TEST_UDP_CHECK_MS.store(check.map_or(0, |d| d.as_millis() as u64), Ordering::Release);
}

fn udp_idle_timeout() -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_UDP_IDLE_MS.load(Ordering::Acquire);
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    UDP_IDLE
}

fn udp_check_interval() -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_UDP_CHECK_MS.load(Ordering::Acquire);
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    UDP_CHECK
}
/// A proxy that refused a flow is not asked again for this long.
const UDP_RETRY: Duration = Duration::from_secs(15);
/// After one end has half-closed, a Mac socket filter lets the FIN we send it
/// overtake the last bytes it still holds (about 1 ms, at most 6 ms measured)
/// and then drops them. Wait this long before passing the other end's EOF on
/// (DESIGN §95.12–95.13). That end has stopped sending; only its EOF is later.
const FIN_GRACE: Duration = Duration::from_millis(50);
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
    egress_rule: Option<crate::egress_control::EgressRuleStamp>,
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
    state: FlowState, target: Target, route: ResolvedTarget, port: u16, last: Instant, control: Option<TcpStream>,
    via: RouteVia,
    generation: Arc<()>,
    /// A local proxy's own datagrams: sent as they are to the real address.
    raw: bool,
    /// The road to the proxy's relay, for the panel's count (None: raw).
    leg: Option<Leg>,
    /// Keeps the shared engine generation alive and prevents idle retirement
    /// while this UDP flow is open.
    _guard: Option<ActiveStreamGuard>,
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
                        loop {
                            match crate::child_io::accept(&tcp) {
                                Ok((stream, _)) => {
                                    let flow = ingress.tcp_flow(&stream);
                                    accept(stream, &routing, flow, &open, &active, &stopped);
                                }
                                Err(error) => {
                                    // No descriptor for it: the connection stays in the
                                    // queue and the next poll returns at once. Wait for
                                    // others to close instead of spinning (§135.3).
                                    if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
                                        std::thread::sleep(Duration::from_millis(100));
                                    }
                                    break;
                                }
                            }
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
            let keep = super::tunnel::routes_address(ip) != Some(false)
                && routing.target_for_existing(ip, &stream.route).is_some_and(|target| {
                    target.target == stream.route.target
                        && target.via.same_route(&stream.route.via)
                        && (!protection_changed || stream.local_proxy
                            || routing.egress_rule_for(&target.target, &target.resolved_ips, matches!(target.via, RouteVia::Local))
                                == stream.egress_rule)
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
            let keep = super::tunnel::routes_address(ip) != Some(false)
                && routing.target_for_existing(ip, &flow.route).is_some_and(|target| {
                    target.via.same_route(&flow.via)
                        && target.target == flow.route.target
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
        if (&client).write_all(&[PROBE_REPLY]).is_ok() {
            close_when_delivered(&[&client], DELIVERY_WAIT);
        }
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
            Err((site, reason)) => { routing.refused(*destination.ip(), &site, &reason); reset(&client); return; }
        };
        let Ok(copy) = client.try_clone() else { reset(&client); return };
        open.next += 1;
        let id = open.next;
        let egress_rule = routing.egress_rule_for(
            &resolved.target,
            &resolved.resolved_ips,
            matches!(resolved.via, RouteVia::Local),
        );
        open.streams.insert(id, OpenStream {
            client: copy, upstream: None, app, destination,
            route: resolved.clone(), egress_rule, local_proxy,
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

    let mut stream_guard: Option<ActiveStreamGuard> = None;
    let mut resolved_via_update: Option<RouteVia> = None;
    let chain_deadline = Instant::now() + CHAIN_BUDGET;
    let (opened, proxy_index) = if local_proxy {
        let res = match resolved.pin.or_else(|| routing.passthrough(&resolved.target)) {
            Some(ip) => crate::child_io::tcp_connect(&SocketAddr::from((ip, destination.port())), Duration::from_secs(8))
                .map(|stream| { no_sigpipe(&stream); ((stream, Vec::new()), Road::Direct) })
                .map_err(|e| Failure::from(format!("本机代理自己的连接没能接通（{e}）"))),
            None => Err("本机代理自己的连接没有可用的真实地址".into()),
        };
        (res, None)
    } else {
        match &resolved.via {
            RouteVia::Proxy { index, health_key, managed_spec, .. }
            | RouteVia::ManagedStandby { index, health_key, managed_spec } => {
                let target = resolved.dial_target();
                let port = destination.port();
                let sni = match &resolved.target {
                    Target::Name(name) => Some(name.clone()),
                    Target::Ip(_) => None,
                };
                spawn_expired_reprobes(routing, &resolved.chain, *index, &target, sni, port);
                let opened = match routing.acquire_stream_endpoint_checked(*index, managed_spec.as_deref()) {
                    Ok((local_server, tunnel_server, guard)) => {
                        stream_guard = guard;
                        // Re-check that this stream was not evicted by a concurrent
                        // reroute while waiting for cold/post-idle startup.
                        if !open.lock().unwrap().streams.contains_key(&id) {
                            Err("代理规则已更改，连接已取消".into())
                        } else {
                            resolved_via_update = Some(RouteVia::Proxy {
                                server: local_server.clone(),
                                index: *index,
                                health_key: *health_key,
                                managed_spec: managed_spec.clone(),
                            });
                            open_on_proxy(
                                routing,
                                *index,
                                &local_server,
                                tunnel_server.as_ref(),
                                &target,
                                port,
                                Some(chain_deadline),
                            )
                        }
                    }
                    Err(reason) => Err(reason.into()),
                };
                (opened, Some((*index, *health_key)))
            }
            RouteVia::Local => {
                let res = match local_ip {
                    Some(ip) => crate::child_io::tcp_connect(&SocketAddr::from((ip, destination.port())), Duration::from_secs(8))
                        .map(|stream| { no_sigpipe(&stream); let _ = stream.set_nodelay(true); ((stream, Vec::new()), Road::Direct) })
                        .map_err(|e| Failure::from(format!("经本地网络直连失败（{e}）"))),
                    None => Err("本地网络没有可用的真实地址".into()),
                };
                (res, None)
            }
        }
    };
    let mut proxy_index = proxy_index;
    let mut active_resolved = resolved.clone();
    let ((mut upstream, early), mut used_road) = match opened {
        Ok(opened) => opened,
        Err(failure) => {
            if let Some((n, key)) = proxy_index { routing.record_failure(n, key, &failure); }
            // Release primary stream guard before failing over to backup.
            drop(stream_guard.take());
            resolved_via_update = None;
            // The proxy's backup, for this connection too (spec/trojan-proxy.md §4.2).
            match fail_over(routing, &resolved, destination.port(), chain_deadline) {
                Some((opened, road, retry, via, backup_guard)) => {
                    proxy_index = Some(via);
                    stream_guard = backup_guard;
                    active_resolved = retry.clone();
                    if let Some(entry) = open.lock().unwrap().streams.get_mut(&id) { entry.route = retry; }
                    (opened, road)
                }
                None => {
                    routing.failed(&resolved.target.label(), &failure.reason);
                    reset(&client);
                    forget();
                    return;
                }
            }
        }
    };
    // Proxied bytes are counted for the panel; a local proxy's own
    // connections and RouteVia::Local connections are direct, not proxied.
    let mut leg = None;
    if let Some((n, _)) = proxy_index {
        if let Ok(peer) = upstream.peer_addr() {
            routing.connected_to(n, peer);
            leg = Some(routing.leg_for_road(n, peer.ip(), used_road));
        }
    }
    routing.opened();
    {
        let mut open = open.lock().unwrap();
        if let (Some(entry), Ok(copy)) = (open.streams.get_mut(&id), upstream.try_clone()) {
            entry.upstream = Some(copy);
            if let Some(concrete_via) = resolved_via_update.take() {
                entry.route.via = concrete_via;
            }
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
    let mut awaiting_reply = proxy_index.map(|(n, key)| (n, key, used_road));
    let mut uploaded_any = false;
    if !early.is_empty() {
        if let Some((n, key, road)) = awaiting_reply.take() {
            confirm_hop_succeeded(routing, n, key, road);
        }
    } else if let Some((n, key)) = proxy_index {
        use super::first_flight::{await_initial_reply, InitialReply, FIRST_TLS_REPLY_TIMEOUT};
        let tls_wait = chain_deadline
            .saturating_duration_since(Instant::now())
            .min(FIRST_TLS_REPLY_TIMEOUT);
        match await_initial_reply(&client, &upstream, tls_wait) {
            InitialReply::Received { uploaded, reply } => {
                if let Some(leg) = leg {
                    if uploaded != 0 { routing.count(leg, false, uploaded); }
                    routing.count(leg, true, reply.len());
                }
                if to_app.write_all(&reply).is_err() { reset(&client); forget(); return; }
                if let Some((n, key, road)) = awaiting_reply.take() {
                    confirm_hop_succeeded(routing, n, key, road);
                }
            }
            InitialReply::TlsRetryable { client_hello, reason } => {
                reset(&upstream);
                drop(stream_guard.take());
                match super::first_flight::retry_tls_after_zero_reply(
                    routing,
                    &active_resolved,
                    (n, key),
                    used_road,
                    destination.port(),
                    &client_hello,
                    chain_deadline,
                ) {
                    Some((new_up, reply, new_road, new_route, new_via, new_guard)) => {
                        upstream = new_up;
                        used_road = new_road;
                        stream_guard = new_guard;
                        let (wn, wkey) = new_via;
                        leg = upstream.peer_addr().ok().map(|peer| {
                            routing.connected_to(wn, peer);
                            routing.leg_for_road(wn, peer.ip(), used_road)
                        });
                        {
                            let mut open_g = open.lock().unwrap();
                            if let (Some(entry), Ok(copy)) = (open_g.streams.get_mut(&id), upstream.try_clone()) {
                                entry.route = new_route;
                                entry.upstream = Some(copy);
                            } else {
                                open_g.streams.remove(&id);
                                reset(&client);
                                reset(&upstream);
                                return;
                            }
                        }
                        if let Some(leg) = leg {
                            routing.count(leg, false, client_hello.len());
                            routing.count(leg, true, reply.len());
                        }
                        if to_app.write_all(&reply).is_err() { reset(&client); forget(); return; }
                        awaiting_reply = None;
                        confirm_hop_succeeded(routing, wn, wkey, used_road);
                    }
                    None => {
                        routing.failed(&resolved.target.label(), reason);
                        reset(&client);
                        forget();
                        return;
                    }
                }
            }
            InitialReply::HandOff { uploaded } => {
                uploaded_any = uploaded != 0;
                if let Some(leg) = leg {
                    if uploaded != 0 { routing.count(leg, false, uploaded); }
                }
            }
            InitialReply::ClientClosed { uploaded } => {
                if let Some(leg) = leg {
                    if uploaded != 0 { routing.count(leg, false, uploaded); }
                }
                reset(&upstream);
                drop(stream_guard);
                forget();
                return;
            }
        }
    }
    splice(&client, &upstream, routing, leg, awaiting_reply, uploaded_any);
    drop(stream_guard);
    forget();
}

fn confirm_hop_succeeded(routing: &Routing, index: usize, health_key: Option<(u128, u64)>, road: Road) {
    routing.mark_hop_succeeded(index, road);
    if road == Road::Tunnel {
        super::managed::shared().mark_tunnel_succeeded(index);
    }
    routing.record_for(index, health_key, None);
}

/// Spawns a single-flight asynchronous reprobe for one expired hop so the
/// current user connection proceeds immediately without stalling.
fn spawn_hop_reprobe(routing: &Arc<Routing>, hop: Hop, target: Target, sni: Option<String>, port: u16) {
    let routing = routing.clone();
    let _ = std::thread::Builder::new()
        .name("ac-proxy-reprobe".into())
        .stack_size(STACK)
        .spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(4);
            let ok = match routing.acquire_stream_endpoint(hop.proxy) {
                Ok((local, tunnel, _guard)) => {
                    let srv = match hop.road {
                        Road::Direct => Some(&local),
                        Road::Tunnel => tunnel.as_ref(),
                    };
                    srv.is_some_and(|s| {
                        match open_through_classified_deadline(s, &target, port, Some(deadline)) {
                            Ok((mut stream, early)) => {
                                if port == 443 {
                                    if let Some(host) = sni.as_deref() {
                                        let left = deadline.saturating_duration_since(Instant::now());
                                        return !left.is_zero()
                                            && super::probe::site_answers_within(&mut stream, &early, host, left).is_ok();
                                    }
                                }
                                true
                            }
                            Err(_) => false,
                        }
                    })
                }
                Err(_) => false,
            };
            routing.finish_reprobe(hop.proxy, hop.road, ok);
            if ok && hop.road == Road::Direct {
                super::managed::shared().clear_tunnel_preference(hop.proxy);
            }
        });
}

fn spawn_expired_reprobes(routing: &Arc<Routing>, chain: &[usize], selected: usize,
                          target: &Target, sni: Option<String>, port: u16) {
    for hop in routing.claim_higher_priority_reprobes(chain, selected) {
        spawn_hop_reprobe(routing, hop, target.clone(), sni.clone(), port);
    }
    if routing.should_prefer_tunnel(selected) && routing.claim_reprobe(selected, Road::Direct) {
        spawn_hop_reprobe(routing, Hop::new(selected, Road::Direct), target.clone(), sni, port);
    }
}

/// Opens a connection through `local` (or `tunnel` for any TCP proxy with
/// `via_cisco` when `local` fails with a classified retryable transport error).
/// Certificate, authentication, policy, and unknown failures never trigger a
/// tunnel retry. Hop success is confirmed only after the first reply byte arrives.
pub(crate) fn open_on_proxy(
    routing: &Routing,
    index: usize,
    local: &Server,
    tunnel: Option<&Server>,
    target: &Target,
    port: u16,
    deadline: Option<Instant>,
) -> Result<((TcpStream, Vec<u8>), Road), Failure> {
    let Some(tunnel) = tunnel else {
        return match open_through_classified_deadline(local, target, port, deadline) {
            Ok(opened) => Ok((opened, Road::Direct)),
            Err((_, failure)) => {
                routing.mark_hop_failed(index, Road::Direct);
                Err(failure)
            }
        };
    };
    let prefer_tunnel = routing.should_prefer_tunnel(index);
    if prefer_tunnel {
        match open_through_classified_deadline(tunnel, target, port, deadline) {
            Ok(opened) => return Ok((opened, Road::Tunnel)),
            Err((RetryClass::Unreachable, tun_err)) => {
                routing.mark_hop_failed(index, Road::Tunnel);
                super::managed::shared().clear_tunnel_preference(index);
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(tun_err);
                }
                return match open_through_classified_deadline(local, target, port, deadline) {
                    Ok(opened) => Ok((opened, Road::Direct)),
                    Err((_, failure)) => {
                        routing.mark_hop_failed(index, Road::Direct);
                        Err(failure)
                    }
                };
            }
            Err((_, failure)) => return Err(failure),
        }
    }
    match open_through_classified_deadline(local, target, port, deadline) {
        Ok(opened) => Ok((opened, Road::Direct)),
        Err((RetryClass::Unreachable, local_err)) => {
            routing.mark_hop_failed(index, Road::Direct);
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(local_err);
            }
            match open_through_classified_deadline(tunnel, target, port, deadline) {
                Ok(opened) => Ok((opened, Road::Tunnel)),
                Err((_, _)) => {
                    routing.mark_hop_failed(index, Road::Tunnel);
                    Err(local_err)
                }
            }
        }
        Err((_, failure)) => Err(failure),
    }
}

/// Opens `resolved` through the next proxies in its chain after its proxy
/// failed (its backup, then the later proxies whose rules match the site,
/// §一百二十二): exit protection is checked again for each one's road, and
/// one that is refused there is passed over without marking it down.
fn fail_over(routing: &Arc<Routing>, resolved: &ResolvedTarget, port: u16, deadline: Instant)
    -> Option<((TcpStream, Vec<u8>), Road, ResolvedTarget, (usize, Option<(u128, u64)>), Option<ActiveStreamGuard>)>
{
    let mut current = resolved.clone();
    let mut mark_down = true;
    // Each step moves forward in the chain, so this ends.
    while Instant::now() < deadline {
        let Some(mut retry) = routing.advance_chain(&current, mark_down) else { break };
        current = retry.clone();
        if routing.check_egress(&retry).is_err() {
            mark_down = false;
            continue;
        }
        mark_down = true;
        let (index, health_key, managed_spec) = match &retry.via {
            RouteVia::Proxy { index, health_key, managed_spec, .. }
            | RouteVia::ManagedStandby { index, health_key, managed_spec } => (*index, *health_key, managed_spec.clone()),
            RouteVia::Local => return None,
        };
        let (local_server, tunnel_server, guard) = match routing.acquire_stream_endpoint_checked(index, managed_spec.as_deref()) {
            Ok(acquired) => acquired,
            Err(reason) => {
                routing.record_failure(index, health_key, &reason.into());
                continue;
            }
        };
        retry.via = RouteVia::Proxy {
            server: local_server.clone(),
            index,
            health_key,
            managed_spec,
        };
        let target = retry.dial_target();
        match open_on_proxy(routing, index, &local_server, tunnel_server.as_ref(), &target, port, Some(deadline)) {
            Ok((opened, road)) => return Some((opened, road, retry, (index, health_key), guard)),
            Err(failure) => routing.record_failure(index, health_key, &failure),
        }
    }
    None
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

const SPLICE_BUFFER_SIZE: usize = 16 * 1024;

#[derive(Default)]
struct SpliceDirection {
    buffer: Vec<u8>,
    pos: usize,
    len: usize,
    read_eof: bool,
    write_closed: bool,
    /// Wait `FIN_GRACE` before passing the source's EOF on (see there).
    fin_grace: bool,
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
                    if self.fin_grace { std::thread::sleep(FIN_GRACE); }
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
    let fd = if events == 0 { -1 } else { stream.as_raw_fd() };
    libc::pollfd { fd, events, revents: 0 }
}

fn splice_poll_error(fd: &libc::pollfd) -> bool {
    fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0
        || (fd.revents & libc::POLLHUP != 0 && fd.events & libc::POLLIN == 0)
}

/// Both directions until both ends are done; one end finishing closes
/// the other's sending side.
fn splice(client: &TcpStream, upstream: &TcpStream, routing: &Arc<Routing>, leg: Option<Leg>,
          mut awaiting_reply: Option<(usize, Option<(u128, u64)>, Road)>,
          mut uploaded_any: bool) {
    let mut download_eof = false;
    let result = (|| -> io::Result<()> {
        client.set_nonblocking(true)?;
        upstream.set_nonblocking(true)?;
        let mut upload = SpliceDirection::default();
        let mut download = SpliceDirection::default();
        let count_upload = |sent| {
            if let Some(leg) = leg { routing.count(leg, false, sent); }
        };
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
            upload.fin_grace = download.read_eof;
            let sent = upload.forward(client, upstream, client_events, upstream_events)?;
            if sent != 0 {
                uploaded_any = true;
                count_upload(sent);
            }
            download.fin_grace = upload.read_eof;
            let received = download.forward(upstream, client, upstream_events, client_events)?;
            download_eof = download.read_eof;
            if received != 0 {
                if let Some((index, key, road)) = awaiting_reply.take() {
                    confirm_hop_succeeded(routing, index, key, road);
                }
                if let Some(leg) = leg { routing.count(leg, true, received); }
            }
        }
        close_when_delivered(&[client, upstream], DELIVERY_WAIT);
        Ok(())
    })();
    if let Some((index, _, road)) = awaiting_reply {
        if uploaded_any && (download_eof || result.is_err()) {
            if routing.note_hop_zero_reply(index, road) && road == Road::Tunnel {
                super::managed::shared().clear_tunnel_preference(index);
            }
        }
    }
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
        Err((site, reason)) => { routing.refused(*destination.ip(), &site, &reason); return false; }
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
    let (n, health_key, managed_spec) = match &resolved.via {
        RouteVia::Proxy { server, index, health_key, managed_spec } => {
            if server.kind != Kind::Socks5 && !raw {
                // HTTP CONNECT carries TCP only; the app falls back to TCP.
                return false;
            }
            (*index, *health_key, managed_spec.clone())
        }
        RouteVia::ManagedStandby { index, health_key, managed_spec } => {
            if !raw && routing.table().managed_specs().get(index).is_some_and(|s| !s.kind().carries_udp()) {
                return false;
            }
            (*index, *health_key, managed_spec.clone())
        }
        RouteVia::Local => return false,
    };
    let udp_idle = udp_idle_timeout();
    if table.len() >= MAX_FLOWS {
        table.retain(|_, flow| flow.last.elapsed() < udp_idle);
        if table.len() >= MAX_FLOWS { routing.failed(&target.label(), "同时经代理的 UDP 太多"); return true; }
    }
    let generation = Arc::new(());
    table.insert(key, Flow {
        state: FlowState::Pending, target: target.clone(), route: resolved.clone(), port: destination.port(), last: now, control: None,
        via: resolved.via, generation: generation.clone(), raw, leg: None, _guard: None,
    });
    drop(table);
    let first = payload.to_vec();
    let (reply, routing, stopped) = (reply.clone(), routing.clone(), stopped.clone());
    let thread_flows = flows.clone();
    let started = std::thread::Builder::new().name("ac-proxy-udp".into()).stack_size(STACK).spawn(move || {
        let flows = thread_flows;
        let mut udp_guard: Option<ActiveStreamGuard> = None;
        let mut concrete_via: Option<RouteVia> = None;
        let mut udp_road = Road::Direct;
        let opened = if raw {
            pin.or_else(|| routing.passthrough(&target)).ok_or_else(|| "本机代理自己的 UDP 没有可用的真实地址".to_owned())
                .and_then(|ip| crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                    .and_then(|s| s.connect((ip, destination.port())).map(|_| s))
                    .map_err(|e| format!("本机代理自己的 UDP 没能接通（{e}）")))
                .map_err(Failure::from)
                .map(|socket| (None, socket))
        } else {
            routing.acquire_stream_endpoint_checked(n, managed_spec.as_deref()).map_err(Failure::from).and_then(|(server, tunnel, guard)| {
                udp_guard = guard;
                concrete_via = Some(RouteVia::Proxy {
                    server: server.clone(),
                    index: n,
                    health_key,
                    managed_spec: managed_spec.clone(),
                });
                let prefer_tunnel = tunnel.is_some() && routing.should_prefer_tunnel(n);
                let first_road = if prefer_tunnel { Road::Tunnel } else { Road::Direct };
                let first_srv = if prefer_tunnel { tunnel.as_ref().unwrap() } else { &server };
                match udp_associate(first_srv) {
                    Ok((control, socket)) => {
                        udp_road = first_road;
                        routing.mark_hop_succeeded(n, first_road);
                        if first_road == Road::Tunnel {
                            super::managed::shared().mark_tunnel_succeeded(n);
                        }
                        Ok((Some(control), socket))
                    }
                    Err(err) => {
                        let alt = if prefer_tunnel { Some((&server, Road::Direct)) } else { tunnel.as_ref().map(|t| (t, Road::Tunnel)) };
                        if err.server_unreachable {
                            routing.mark_hop_failed(n, first_road);
                            if first_road == Road::Tunnel {
                                super::managed::shared().clear_tunnel_preference(n);
                            }
                            if let Some((alt_srv, alt_road)) = alt {
                                if let Ok((control, socket)) = udp_associate(alt_srv) {
                                    udp_road = alt_road;
                                    routing.mark_hop_succeeded(n, alt_road);
                                    if alt_road == Road::Tunnel {
                                        super::managed::shared().mark_tunnel_succeeded(n);
                                    }
                                    return Ok((Some(control), socket));
                                }
                                routing.mark_hop_failed(n, alt_road);
                            }
                        }
                        Err(err)
                    }
                }
            })
        };
        let (control, relay) = match opened {
            Ok(opened) => opened,
            Err(failure) => {
                if !raw { routing.record_failure(n, health_key, &failure); }
                routing.failed(&target.label(), &failure.reason);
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
        let _ = relay.set_read_timeout(Some(udp_check_interval()));
        let leg = if raw { None } else { relay.peer_addr().ok().map(|peer| routing.leg_for_road(n, peer.ip(), udp_road)) };
        {
            let mut table = flows.lock().unwrap();
            let Some(flow) = table.get_mut(&key).filter(|flow| Arc::ptr_eq(&flow.generation, &generation)) else { return };
            if stopped.load(Ordering::Acquire) { return; }
            flow.state = FlowState::Ready(relay.clone());
            flow.control = control.as_ref().and_then(|c| c.try_clone().ok());
            flow.leg = leg;
            if let Some(via) = concrete_via {
                flow.via = via;
            }
            flow._guard = udp_guard;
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
                .is_none_or(|flow| !Arc::ptr_eq(&flow.generation, &generation) || flow.last.elapsed() >= udp_idle_timeout());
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
    ) -> (Arc<Routing>, Receiver<()>) {
        let backend = upstream.peer_addr().unwrap();
        let routing = Routing::new(super::super::Table::parse(&[
            format!("proxy:0 socks5 {} {}", backend.ip(), backend.port()),
        ]));
        let (finished, completion) = mpsc::channel();
        let route = routing.clone();
        std::thread::spawn(move || {
            let key = route.health_tag(&route.table(), 0);
            splice(&client, &upstream, &route, Some(Leg::Local), Some((0, key, Road::Direct)), false);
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
        let (routing, done) = start_splice(from_client, to_upstream);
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
        let (_, done) = start_splice(from_client, to_upstream);
        assert_half_close(&client, &upstream);
        done.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn splice_keeps_upload_open_after_upstream_half_close() {
        let (client, from_client) = tcp_pair();
        let (upstream, to_upstream) = tcp_pair();
        let (_, done) = start_splice(from_client, to_upstream);
        assert_half_close(&upstream, &client);
        done.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn splice_exits_when_either_peer_resets() {
        for reset_client in [true, false] {
            let (client, from_client) = tcp_pair();
            let (upstream, to_upstream) = tcp_pair();
            let (_, done) = start_splice(from_client, to_upstream);
            let (closed, mut other) = if reset_client { (client, upstream) } else { (upstream, client) };
            socket2::SockRef::from(&closed).set_linger(Some(Duration::ZERO)).unwrap();
            drop(closed);
            done.recv_timeout(Duration::from_secs(2)).unwrap();
            let read = other.read(&mut [0]);
            assert!(matches!(read, Ok(0)) || read.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionReset));
        }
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
