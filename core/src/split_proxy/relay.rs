//! The service's end of the redirect: TCP connections and UDP flows that
//! pf sent here, carried through the proxy their rules name.

use super::protocol::{no_sigpipe, open_through, udp_associate, udp_unwrap, udp_wrap};
use super::{Kind, Leg, ResolvedTarget, RouteVia, Routing, Server, Target};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Simultaneous proxied connections; more are reset.
const MAX_CONNECTIONS: usize = 256;
/// Simultaneous UDP flows (app address + destination); more are dropped.
const MAX_FLOWS: usize = 256;
/// A UDP flow with no traffic either way this long is closed.
const UDP_IDLE: Duration = Duration::from_secs(120);
/// How often an open flow's thread looks at its idle time and the stop
/// flag (only while a flow exists; none when UDP is unused).
const UDP_CHECK: Duration = Duration::from_secs(10);
/// A proxy that refused a flow is not asked again for this long.
const UDP_RETRY: Duration = Duration::from_secs(15);
const STACK: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto { Tcp, Udp }

/// The address a redirected packet was originally sent to, from the
/// app's (peer) and our (local) addresses.
pub type OriginalDestination = Arc<dyn Fn(Proto, SocketAddrV4, SocketAddrV4) -> Option<SocketAddrV4> + Send + Sync>;

/// pf's record of a redirected connection or flow (DIOCNATLOOK; root).
#[cfg(target_os = "macos")]
pub fn pf_original_destination() -> io::Result<OriginalDestination> {
    use std::os::fd::{FromRawFd, OwnedFd};
    #[repr(C, align(4))]
    struct NatLook {
        saddr: [u8; 16], daddr: [u8; 16], rsaddr: [u8; 16], rdaddr: [u8; 16],
        sxport: [u8; 4], dxport: [u8; 4], rsxport: [u8; 4], rdxport: [u8; 4],
        af: u8, proto: u8, proto_variant: u8, direction: u8,
    }
    const _: () = assert!(std::mem::size_of::<NatLook>() == 84);
    // _IOWR('D', 23, struct pfioc_natlook)
    const DIOCNATLOOK: libc::c_ulong = 0xC000_0000 | (84 << 16) | ((b'D' as libc::c_ulong) << 8) | 23;
    const PF_OUT: u8 = 2;
    let raw = unsafe { libc::open(c"/dev/pf".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 { return Err(io::Error::last_os_error()); }
    let pf = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
    Ok(Arc::new(move |proto, peer: SocketAddrV4, local: SocketAddrV4| {
        // xnu keys UDP states by their external filter mode as well (kept in
        // proto_variant: 0, then APD 1, AD 2, EI 3); TCP ignores it. Measured
        // on the CI Mac: with 0 alone every UDP lookup missed.
        let variants: &[u8] = if proto == Proto::Tcp { &[0] } else { &[1, 0, 2, 3] };
        variants.iter().find_map(|&variant| {
            let mut look = NatLook {
                saddr: [0; 16], daddr: [0; 16], rsaddr: [0; 16], rdaddr: [0; 16],
                sxport: [0; 4], dxport: [0; 4], rsxport: [0; 4], rdxport: [0; 4],
                af: libc::AF_INET as u8,
                proto: if proto == Proto::Tcp { libc::IPPROTO_TCP } else { libc::IPPROTO_UDP } as u8,
                proto_variant: variant, direction: PF_OUT,
            };
            look.saddr[..4].copy_from_slice(&peer.ip().octets());
            look.daddr[..4].copy_from_slice(&local.ip().octets());
            look.sxport[..2].copy_from_slice(&peer.port().to_be_bytes());
            look.dxport[..2].copy_from_slice(&local.port().to_be_bytes());
            if unsafe { libc::ioctl(pf.as_raw_fd(), DIOCNATLOOK, &mut look as *mut NatLook) } != 0 { return None; }
            let ip = Ipv4Addr::new(look.rdaddr[0], look.rdaddr[1], look.rdaddr[2], look.rdaddr[3]);
            Some(SocketAddrV4::new(ip, u16::from_be_bytes([look.rdxport[0], look.rdxport[1]])))
        })
    }))
}

#[cfg(not(target_os = "macos"))]
pub fn pf_original_destination() -> io::Result<OriginalDestination> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "pf is macOS only"))
}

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
    tcp_port: u16,
    udp_port: u16,
    stopped: Arc<AtomicBool>,
    /// Writing a byte here ends the waiting thread (no loopback
    /// connection needed to wake it).
    wake: Option<std::os::fd::OwnedFd>,
    open: Arc<Mutex<Open>>,
    flows: Flows,
    thread: Option<JoinHandle<()>>,
}

fn reset(stream: &TcpStream) {
    // Linger 0: close sends RST, so the app fails at once.
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
    let _ = stream.shutdown(Shutdown::Both);
}

impl Listener {
    pub fn start(routing: Arc<Routing>, original: OriginalDestination) -> io::Result<Listener> {
        let tcp = crate::child_io::creation(|| TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))?;
        tcp.set_nonblocking(true)?;
        let tcp_port = tcp.local_addr()?.port();
        let udp = Arc::new(crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?);
        udp.set_nonblocking(true)?;
        let udp_port = udp.local_addr()?.port();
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
                let mut buffer = vec![0u8; 65535];
                loop {
                    // Parked until a connection, a datagram or the stop pipe.
                    let mut polled = [
                        libc::pollfd { fd: tcp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                        libc::pollfd { fd: udp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                        libc::pollfd { fd: read_end.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    ];
                    if unsafe { libc::poll(polled.as_mut_ptr(), 3, -1) } < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                        return;
                    }
                    if polled[2].revents != 0 { return; }
                    while let Ok((stream, _)) = crate::child_io::accept(&tcp) {
                        accept(stream, &routing, &original, &open, &active, &stopped);
                    }
                    while let Ok((n, from)) = udp.recv_from(&mut buffer) {
                        datagram(&buffer[..n], from, &udp, &routing, &original, &flows, &stopped);
                    }
                }
            }
        })?;
        Ok(Listener { tcp_port, udp_port, stopped, wake: Some(write_end), open, flows, thread: Some(thread) })
    }

    pub fn port(&self) -> u16 { self.tcp_port }
    pub fn udp_port(&self) -> u16 { self.udp_port }

    /// Re-evaluate existing streams and UDP associations when rules change.
    pub(crate) fn reroute(&self, routing: &Routing, protection_changed: bool) -> usize {
        let mut open = self.open.lock().unwrap();
        let changed: Vec<_> = open.streams.iter().filter_map(|(id, stream)| {
            let keep = routing.target(*stream.destination.ip()).is_ok_and(|target| {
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
            let keep = routing.target(*destination.ip()).is_ok_and(|target| {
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
        if let Some(wake) = self.wake.take() {
            unsafe { libc::write(wake.as_raw_fd(), [1u8].as_ptr() as *const libc::c_void, 1) };
        }
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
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
        tcp + udp
    }
}

impl Drop for Listener {
    fn drop(&mut self) { self.stop(); }
}

// MARK: TCP

fn accept(stream: TcpStream, routing: &Arc<Routing>, original: &OriginalDestination, open: &Arc<Mutex<Open>>,
          active: &Arc<AtomicUsize>, stopped: &Arc<AtomicBool>) {
    no_sigpipe(&stream);
    let _ = stream.set_nonblocking(false);
    if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
        active.fetch_sub(1, Ordering::AcqRel);
        routing.failed("网站", "同时经代理的连接太多");
        reset(&stream);
        return;
    }
    let (routing, original, open, active, stopped) =
        (routing.clone(), original.clone(), open.clone(), active.clone(), stopped.clone());
    let active_on_failure = active.clone();
    let started = std::thread::Builder::new().name("ac-proxy-conn".into()).stack_size(STACK).spawn(move || {
        serve(stream, &routing, &original, &open, &stopped);
        active.fetch_sub(1, Ordering::AcqRel);
    });
    if started.is_err() { active_on_failure.fetch_sub(1, Ordering::AcqRel); }
}

fn serve(client: TcpStream, routing: &Arc<Routing>, original: &OriginalDestination, open: &Mutex<Open>, stopped: &AtomicBool) {
    let addresses = client.peer_addr().ok().and_then(v4).zip(client.local_addr().ok().and_then(v4));
    let Some((app, destination)) = addresses.and_then(|(peer, local)| original(Proto::Tcp, peer, local)
        .map(|destination| (peer, destination))) else {
        // Not a redirected connection (someone connected to the port).
        reset(&client);
        return;
    };
    // A proxy on this Mac connecting for its own upstream: the ordinary
    // split, never back into the proxy (a loop).
    let local_proxy = addresses.is_some_and(|(peer, _)| routing.from_local_proxy(Proto::Tcp, peer.port()));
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
            RouteVia::Proxy { server, index, health_key } => (open_through(server, &resolved.dial_target(), destination.port()), Some((*index, *health_key))),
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
    let managed = match &resolved.via {
        RouteVia::Proxy { server, index, .. } if awaiting_reply.is_some() && routing.table().hysteria.contains_key(index) => Some(server),
        _ => None,
    };
    splice(&client, &upstream, routing, leg, awaiting_reply, managed);
    forget();
}

/// One direction, counting as it goes (the panel's 代理 speed, §69.17).
fn pump(from: &TcpStream, to: &TcpStream, mut counted: impl FnMut(usize)) {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = match (&*from).read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        if (&*to).write_all(&buffer[..n]).is_err() { return; }
        counted(n);
    }
}

/// Both directions until both ends are done; one end finishing closes
/// the other's sending side.
fn splice(client: &TcpStream, upstream: &TcpStream, routing: &Arc<Routing>, leg: Option<Leg>,
          mut awaiting_reply: Option<(usize, Option<(u128, u64)>)>, managed: Option<&Server>) {
    let (Ok(client_read), Ok(upstream_write)) = (client.try_clone(), upstream.try_clone()) else { return };
    let up_routing = routing.clone();
    let sent = managed.map(|_| Arc::new(AtomicBool::new(false)));
    let sent_up = sent.clone();
    let up = std::thread::Builder::new().name("ac-proxy-up".into()).stack_size(STACK).spawn(move || {
        pump(&client_read, &upstream_write, |n| {
            if let Some(sent) = &sent_up { sent.store(true, Ordering::Release); }
            if let Some(leg) = leg { up_routing.count(leg, false, n); }
        });
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    if let (Some(backend), Some((index, key)), Some(sent)) = (managed, awaiting_reply, sent) {
        if stalled_without_reply(upstream, 1000) && sent.load(Ordering::Acquire)
            && super::hysteria::check_stalled_peer(routing, index, backend) == Some(false)
            && stalled_without_reply(upstream, 0)
        {
            routing.record_for(index, key, Some("代理没有回应（超时）"));
            reset(client);
            let _ = upstream.shutdown(Shutdown::Both);
            if let Ok(thread) = up { let _ = thread.join(); }
            return;
        }
    }
    pump(upstream, client, |n| {
        if let Some((index, key)) = awaiting_reply.take() { routing.record_for(index, key, None); }
        if let Some(leg) = leg { routing.count(leg, true, n); }
    });
    let _ = client.shutdown(Shutdown::Write);
    match up {
        Ok(thread) => { let _ = thread.join(); }
        Err(_) => { let _ = upstream.shutdown(Shutdown::Both); }
    }
}

fn stalled_without_reply(upstream: &TcpStream, milliseconds: libc::c_int) -> bool {
    let mut poll = libc::pollfd { fd: upstream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut poll, 1, milliseconds) == 0 }
}

// MARK: UDP

/// One datagram from an app: to its flow's relay, opening the flow (a
/// SOCKS5 UDP association) on the first one. Never sent another way.
fn datagram(payload: &[u8], from: SocketAddr, udp: &Arc<UdpSocket>, routing: &Arc<Routing>,
            original: &OriginalDestination, flows: &Flows, stopped: &Arc<AtomicBool>) {
    let Some(app) = v4(from) else { return };
    let Some(local) = udp.local_addr().ok().and_then(v4) else { return };
    let Some(destination) = original(Proto::Udp, app, local) else { return };
    let key = (app, destination);
    let now = Instant::now();
    let mut table = flows.lock().unwrap();
    if let Some(flow) = table.get_mut(&key) {
        match &flow.state {
            FlowState::Ready(relay) => {
                flow.last = now;
                if let Some(leg) = flow.leg { routing.count(leg, false, payload.len()); }
                if flow.raw { let _ = relay.send(payload); }
                else if let Some(packet) = udp_wrap(&flow.target, flow.port, payload) { let _ = relay.send(&packet); }
                return;
            }
            FlowState::Pending => return,
            FlowState::Refused(until) if now < *until => return,
            FlowState::Refused(_) => { table.remove(&key); }
        }
    }
    let resolved = match routing.target(*destination.ip()) {
        Ok(resolved) => resolved,
        Err((site, reason)) => { routing.failed(&site, &reason); return; }
    };
    let raw = routing.from_local_proxy(Proto::Udp, app.port());
    // Drop UDP/QUIC for protected sites (§66.5, §71): browsers fall back to TCP
    // where exit protection checks before forwarding. Local protected paths
    // never forward UDP either.
    if !raw && (matches!(resolved.via, RouteVia::Local) || routing.is_egress_protected(&resolved.target, &resolved.resolved_ips)) {
        return;
    }
    let pin = resolved.pin;
    let target = resolved.dial_target().into_owned();
    let (server, n, health_key) = match &resolved.via {
        RouteVia::Proxy { server, index, health_key } => (server.clone(), *index, *health_key),
        RouteVia::Local => return,
    };
    if server.kind != Kind::Socks5 && !raw {
        // HTTP CONNECT carries TCP only; the app falls back to TCP.
        return;
    }
    if table.len() >= MAX_FLOWS {
        table.retain(|_, flow| flow.last.elapsed() < UDP_IDLE);
        if table.len() >= MAX_FLOWS { routing.failed(&target.label(), "同时经代理的 UDP 太多"); return; }
    }
    let generation = Arc::new(());
    table.insert(key, Flow {
        state: FlowState::Pending, target: target.clone(), port: destination.port(), last: now, control: None,
        via: resolved.via, generation: generation.clone(), raw, leg: None,
    });
    drop(table);
    let first = payload.to_vec();
    let (udp, routing, stopped) = (udp.clone(), routing.clone(), stopped.clone());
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
        loop {
            match relay.recv(&mut buffer) {
                Ok(n) => {
                    let data = if raw { Some(&buffer[..n]) } else { udp_unwrap(&buffer[..n]) };
                    if let Some(data) = data {
                        let mut table = flows.lock().unwrap();
                        let Some(flow) = table.get_mut(&key).filter(|flow| Arc::ptr_eq(&flow.generation, &generation)) else { break };
                        if awaiting_reply {
                            routing.record_for(n, health_key, None);
                            awaiting_reply = false;
                        }
                        if let Some(leg) = leg { routing.count(leg, true, data.len()); }
                        // pf turns our source back into the address the app used.
                        let _ = udp.send_to(data, app);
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
}
