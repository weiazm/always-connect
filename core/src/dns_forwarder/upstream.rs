//! Upstream DNS transports, interface binding and gateway bootstrap.

use super::packet::{address_query, answer_addresses, is_truncated, same_id};
use crate::rule_dns::QueryError;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
// MARK: - Upstream exchanges

/// "a.b.c.d", or "a.b.c.d:port" (the harness's upstreams).
fn server_address(server: &str, port: u16) -> Option<SocketAddrV4> {
    let (host, p) = match server.split_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or(port)),
        None => (server, port),
    };
    Some(SocketAddrV4::new(Ipv4Addr::from_str(host).ok()?, p))
}

fn upstream_socket(ty: Type, interface: Option<&InterfaceBinding>) -> io::Result<Socket> {
    let proto = if ty == Type::DGRAM { Protocol::UDP } else { Protocol::TCP };
    let s = crate::child_io::socket(Domain::IPV4, ty, Some(proto))?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let _ = s.set_nosigpipe(true);
    if let Some(name) = interface {
        name.bind(&s)?;
    }
    Ok(s)
}

/// Resolve the interface once per configuration generation. Repeating
/// if_nametoindex for each packet is expensive on macOS; sockets still bind
/// before connect and an invalid index fails closed.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct InterfaceBinding {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    index: std::num::NonZeroU32,
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    name: String,
}
impl InterfaceBinding {
    pub(super) fn new(name: &str) -> Option<Self> {
        let c = std::ffi::CString::new(name).ok()?;
        let index = std::num::NonZeroU32::new(unsafe { libc::if_nametoindex(c.as_ptr()) })?;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        { Some(Self { index }) }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        { let _ = index; Some(Self { name: name.into() }) }
    }
    pub(super) fn pinned(name: &str, index: u32) -> Option<Self> {
        #[cfg(any(target_os="macos",target_os="ios"))]
        { let _=name; Some(Self {index:std::num::NonZeroU32::new(index)?}) }
        #[cfg(not(any(target_os="macos",target_os="ios")))]
        { let c=std::ffi::CString::new(name).ok()?; if unsafe{libc::if_nametoindex(c.as_ptr())}!=index{return None;} Self::new(name) }
    }
    fn bind(&self, socket: &Socket) -> io::Result<()> {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        { socket.bind_device_by_index_v4(Some(self.index)) }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        { socket.bind_device(Some(self.name.as_bytes())) }
    }
}

pub(super) fn tunnel_dns_query(endpoint: &crate::rule_dns::Endpoint, query: &[u8], binding: &InterfaceBinding,
                    servers: &[String], port: u16, deadline: Instant, https: &crate::rule_dns::HttpsPool,
                    epoch: u64) -> Result<Vec<u8>, QueryError> {
    use crate::rule_dns::{connect_https, tcp_query, DeadlineStream, Endpoint};
    match endpoint {
        Endpoint::Plain(ip) => {
            let address = SocketAddrV4::new(*ip, 53);
            let quick = deadline.min(Instant::now() + Duration::from_millis(350));
            if let Ok(answer) = udp_exchange_to(query, address, Some(binding), quick) {
                if !is_truncated(&answer) { return Ok(answer); }
            }
            let socket = upstream_socket(Type::STREAM, Some(binding))?;
            socket.connect_timeout(&SockAddr::from(address), remaining(deadline).ok_or(QueryError::Timeout)?)?;
            tcp_query(DeadlineStream(socket.into(), deadline), query)
        }
        Endpoint::Https { host, port: https_port, .. } => https.query(epoch, endpoint, query, deadline, || {
            let address = host.parse::<Ipv4Addr>().ok().or_else(|| {
                let bootstrap = address_query(host)?;
                servers.iter().find_map(|server| {
                    let quick = deadline.min(Instant::now() + Duration::from_millis(350));
                    let raw = udp_exchange_until(&bootstrap, server, port, Some(binding), quick);
                    let raw = raw.filter(|answer| !is_truncated(answer)).or_else(|| {
                        tcp_exchange_until(&bootstrap, server, port, Some(binding), quick)
                    })?;
                    answer_addresses(&raw, &bootstrap)?.into_iter()
                        .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip))
                })
            }).ok_or(QueryError::ServerFailure)?;
            let socket = upstream_socket(Type::STREAM, Some(binding))?;
            socket.connect_timeout(&SockAddr::from(SocketAddrV4::new(address, *https_port)), remaining(deadline).ok_or(QueryError::Timeout)?)?;
            connect_https(DeadlineStream(socket.into(), deadline), host)
        }),
    }
}
// A single absolute deadline, including retries and proxy bootstrap.
pub(super) fn check_bound_dns(query: &[u8], servers: &[String], binding: &InterfaceBinding,
                   port: u16, deadline: Instant) -> Option<Vec<u8>> {
    servers.iter().find_map(|server| {
        let quick = deadline.min(Instant::now() + Duration::from_millis(200));
        udp_exchange_until(query, server, port, Some(binding), quick)
            .filter(|answer| !is_truncated(answer))
            .or_else(|| tcp_exchange_until(query, server, port, Some(binding), deadline))
            .filter(|answer| matches!(answer[3] & 0xf, 0 | 3))
    })
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left)
}
fn read_exact_until(stream: &mut TcpStream, mut bytes: &mut [u8], deadline: Instant) -> Option<()> {
    while !bytes.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?)).ok()?;
        match stream.read(bytes) {
            Ok(0) => return None,
            Ok(n) => bytes = &mut bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}
pub(super) fn read_framed_until(stream: &mut TcpStream, deadline: Instant) -> Option<Vec<u8>> {
    let mut head = [0;2]; read_exact_until(stream,&mut head,deadline)?;
    let length=u16::from_be_bytes(head) as usize; if length==0 { return None; }
    let mut out=vec![0;length]; read_exact_until(stream,&mut out,deadline)?; Some(out)
}
pub(super) fn write_framed_until(stream: &mut TcpStream, message: &[u8], deadline: Instant) -> Option<()> {
    let length=u16::try_from(message.len()).ok()?;
    let mut frame=Vec::with_capacity(message.len()+2); frame.extend(length.to_be_bytes()); frame.extend(message);
    let mut bytes=frame.as_slice();
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?)).ok()?;
        match stream.write(bytes) {
            Ok(0) => return None,
            Ok(n) => bytes=&bytes[n..],
            Err(e) if e.kind()==io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}
fn udp_exchange_until(query: &[u8], server: &str, port: u16, interface: Option<&InterfaceBinding>, deadline: Instant) -> Option<Vec<u8>> {
    udp_exchange_to(query, server_address(server, port)?, interface, deadline).ok()
}

fn udp_exchange_to(query: &[u8], address: SocketAddrV4, interface: Option<&InterfaceBinding>, deadline: Instant) -> Result<Vec<u8>, QueryError> {
    let s = upstream_socket(Type::DGRAM, interface)?;
    let observe = |error: &std::io::Error| {
        crate::network_snapshot::observe_error(crate::network_snapshot::Reason::DnsUnreachable, error);
    };
    s.connect(&SockAddr::from(address)).inspect_err(observe)?;
    s.set_write_timeout(Some(remaining(deadline).ok_or(QueryError::Timeout)?))?;
    if s.send(query).inspect_err(observe)? != query.len() { return Err(QueryError::ServerFailure); }
    // Keep the full datagram capacity without allocating 64 KiB for every
    // small answer. Only recv's initialised prefix is copied into the result.
    let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 65535];
    loop {
        s.set_read_timeout(Some(remaining(deadline).ok_or(QueryError::Timeout)?))?;
        let n = s.recv(&mut buffer)?;
        if n == 0 { return Err(QueryError::InvalidReply); }
        // socket2 guarantees the returned prefix has been initialised by recv.
        let received = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), n) };
        if same_id(received, query) { return Ok(received.to_vec()); }
    }
}

#[cfg(test)]
pub(super) fn udp_exchange(query: &[u8], server: &str, port: u16, interface: Option<&InterfaceBinding>, timeout: Duration) -> Option<Vec<u8>> {
    udp_exchange_until(query,server,port,interface,Instant::now()+timeout)
}
fn tcp_exchange_until(query: &[u8], server: &str, port: u16, interface: Option<&InterfaceBinding>, deadline: Instant) -> Option<Vec<u8>> {
    let addr=server_address(server,port)?;
    let s=upstream_socket(Type::STREAM,interface).ok()?;
    s.connect_timeout(&SockAddr::from(addr),remaining(deadline)?).ok()?;
    let mut stream: TcpStream=s.into();
    write_framed_until(&mut stream,query,deadline)?;
    let answer=read_framed_until(&mut stream,deadline)?;
    same_id(&answer,query).then_some(answer)
}

/// Each server in turn, within one absolute budget. Partial TCP reads/writes
/// consume the same budget instead of starting another socket timeout.
pub fn exchange(query: &[u8], servers: &[String], port: u16, interface: Option<&str>, timeout: Duration) -> Option<Vec<u8>> {
    let binding=match interface {Some(name)=>Some(InterfaceBinding::new(name)?),None=>None};
    exchange_bound(query, servers, port, binding.as_ref(), timeout, 0).map(|(_, reply)| reply)
}

const BACKUP_DELAY: Duration = Duration::from_millis(350);
pub(super) const PREFER_BACKUP_FOR: Duration = Duration::from_secs(30);

/// Only NOERROR (0) and NXDOMAIN (3) are final answers; SERVFAIL (2),
/// REFUSED (5), etc. continue to the next upstream server (DESIGN §138, F-19).
fn is_final_reply(answer: &[u8]) -> bool {
    answer.len() >= 4 && matches!(answer[3] & 0x0f, 0 | 3)
}

pub(super) fn exchange_bound(query: &[u8], servers: &[String], port: u16, interface: Option<&InterfaceBinding>,
                  timeout: Duration, first: usize) -> Option<(usize, Vec<u8>)> {
    let attempts = u32::try_from(servers.len().saturating_mul(2)).unwrap_or(u32::MAX);
    let deadline = Instant::now() + timeout.saturating_mul(attempts).min(Duration::from_secs(8));
    let mut fallback: Option<(usize, Vec<u8>)> = None;
    let mut responded = vec![false; servers.len()];
    if servers.len() > 1 && timeout > BACKUP_DELAY {
        // A silent primary must not exhaust the system resolver's own timeout.
        // Try only peers in this DNS view, using the same interface binding.
        for offset in 0..servers.len() {
            if remaining(deadline).is_none() { return fallback; }
            let index = (first + offset) % servers.len();
            let server = &servers[index];
            if let Some(answer) = udp_exchange_until(query, server, port, interface, deadline.min(Instant::now() + BACKUP_DELAY)) {
                if !is_truncated(&answer) {
                    if is_final_reply(&answer) { return Some((index, answer)); }
                    responded[index] = true;
                    fallback.get_or_insert((index, answer));
                    continue;
                }
                if let Some(full) = tcp_exchange_until(query, server, port, interface, deadline.min(Instant::now() + BACKUP_DELAY)) {
                    if !is_truncated(&full) {
                        if is_final_reply(&full) { return Some((index, full)); }
                        responded[index] = true;
                        fallback.get_or_insert((index, full));
                    }
                }
            }
        }
    }
    // Slow UDP-only and TCP-only resolvers retain the full transport attempts.
    exchange_until_inner(query, servers, port, interface, timeout, deadline, &responded, fallback)
}

fn exchange_until(query: &[u8], servers: &[String], port: u16, interface: Option<&InterfaceBinding>,
                  attempt: Duration, deadline: Instant) -> Option<(usize, Vec<u8>)> {
    exchange_until_inner(query, servers, port, interface, attempt, deadline, &[], None)
}

fn exchange_until_inner(query: &[u8], servers: &[String], port: u16, interface: Option<&InterfaceBinding>,
                        attempt: Duration, deadline: Instant, skip: &[bool],
                        mut fallback: Option<(usize, Vec<u8>)>) -> Option<(usize, Vec<u8>)> {
    for (index, server) in servers.iter().enumerate() {
        if skip.get(index).copied().unwrap_or(false) { continue; }
        if remaining(deadline).is_none() { return fallback; }
        if let Some(answer) = udp_exchange_until(query, server, port, interface, deadline.min(Instant::now() + attempt)) {
            if !is_truncated(&answer) {
                if is_final_reply(&answer) { return Some((index, answer)); }
                fallback.get_or_insert((index, answer));
                continue;
            }
        }
        if remaining(deadline).is_none() { return fallback; }
        if let Some(answer) = tcp_exchange_until(query, server, port, interface, deadline.min(Instant::now() + attempt)) {
            if !is_truncated(&answer) {
                if is_final_reply(&answer) { return Some((index, answer)); }
                fallback.get_or_insert((index, answer));
            }
        }
    }
    fallback
}

pub fn read_framed<R: Read>(r: &mut R) -> Option<Vec<u8>> {
    read_framed_result(r).ok()
}

pub(crate) fn read_framed_result<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 2];
    r.read_exact(&mut head)?;
    let length = usize::from(u16::from_be_bytes(head));
    if length == 0 { return Err(io::ErrorKind::InvalidData.into()); }
    let mut out = vec![0u8; length];
    r.read_exact(&mut out)?;
    Ok(out)
}

pub fn write_framed<W: Write>(w: &mut W, message: &[u8]) -> io::Result<()> {
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.push((message.len() >> 8) as u8);
    framed.push((message.len() & 0xff) as u8);
    framed.extend_from_slice(message);
    w.write_all(&framed)
}

/// Bootstrap exception for the VPN gateway itself, called by the signed App
/// through the root service. Never a general resolver or a system fallback.
/// Direct/company site queries continue through the split forwarder.
static GATEWAY_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static GATEWAY_GENERATION: AtomicU64 = AtomicU64::new(0);
pub(super) const MAX_GATEWAY_INFLIGHT: usize = 4;
pub struct GatewayPermit { pub(super) deadline: Instant, generation: u64 }
impl GatewayPermit {
    pub(crate) fn claim() -> Option<Self> {
        let mut count=GATEWAY_INFLIGHT.load(Ordering::Acquire);
        loop {
            if count>=MAX_GATEWAY_INFLIGHT {return None;}
            match GATEWAY_INFLIGHT.compare_exchange_weak(count,count+1,Ordering::AcqRel,Ordering::Acquire) {
                Ok(_) => break, Err(actual) => count=actual,
            }
        }
        Some(Self {
            deadline: Instant::now()+Duration::from_millis(2400),
            generation: GATEWAY_GENERATION.load(Ordering::Acquire),
        })
    }
    /// Invalidates every in-flight gateway lookup permit when a pre-login block
    /// is installed so a permit claimed just before the block cannot resolve (§144).
    pub(crate) fn invalidate_all() {
        GATEWAY_GENERATION.fetch_add(1, Ordering::AcqRel);
    }
    pub(crate) fn active(&self) -> bool {
        self.generation == GATEWAY_GENERATION.load(Ordering::Acquire) && remaining(self.deadline).is_some()
    }
}
impl Drop for GatewayPermit { fn drop(&mut self) { GATEWAY_INFLIGHT.fetch_sub(1,Ordering::AcqRel); } }
pub fn resolve_gateway(host: &str, servers: &[String], physical_if: &str) -> Vec<String> {
    let Some(permit)=GatewayPermit::claim() else {return vec![]};
    resolve_gateway_with(&permit,host,servers,physical_if)
}
pub(crate) fn resolve_gateway_with(permit: &GatewayPermit, host: &str, servers: &[String], physical_if: &str) -> Vec<String> {
    if !permit.active() { return vec![]; }
    if let Ok(ip)=host.parse::<Ipv4Addr>() { return vec![ip.to_string()]; }
    let Some(mut query)=crate::on_demand::dns_query(host) else {return vec![]};
    let mut id=[0;2];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut id)).is_err() {return vec![];}
    query[..2].copy_from_slice(&id);
    let servers: Vec<_>=servers.iter().take(2).cloned().collect();
    let Some(binding)=InterfaceBinding::new(physical_if) else {return vec![]};
    let Some(left)=remaining(permit.deadline) else {return vec![]};
    let slots=(servers.len().max(1)*2) as u32;
    let Some((_, answer))=exchange_until(&query,&servers,53,Some(&binding),left/slots,permit.deadline) else {return vec![]};
    answer_addresses(&answer,&query).unwrap_or_default().iter().map(ToString::to_string).collect()
}

/// Only a fresh, explicit unheld reply permits system bootstrap. Unknown
/// service state remains fail closed; this applies to the gateway name only.
pub fn gateway_system_bootstrap(held:Option<bool>)->bool {held==Some(false)}

pub(crate) fn dhcp_dns(bytes: &[u8]) -> Vec<String> {
    if bytes.len()%4 != 0 {return vec![];}
    bytes.chunks_exact(4).map(|b| Ipv4Addr::new(b[0],b[1],b[2],b[3]).to_string()).collect()
}

/// Compatibility probe used only for the local port-conflict notice.
pub fn loopback_dns_busy(port:u16,timeout:Duration)->bool {
    if port==0||timeout.is_zero(){return false;}
    let deadline=Instant::now()+timeout.min(Duration::from_millis(500));
    (||->Option<()> {
        let socket=crate::child_io::socket(Domain::IPV4,Type::DGRAM,Some(Protocol::UDP)).ok()?;
        socket.connect(&SockAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST,port))).ok()?;
        socket.set_write_timeout(Some(remaining(deadline)?)).ok()?;
        let query=[0x41,0x43,1,0,0,1,0,0,0,0,0,0,9,b'l',b'o',b'c',b'a',b'l',b'h',b'o',b's',b't',0,0,1,0,1];
        if socket.send(&query).ok()?!=query.len(){return None;}
        socket.set_read_timeout(Some(remaining(deadline)?)).ok()?;
        let mut bytes=[std::mem::MaybeUninit::<u8>::uninit();512];
        (socket.recv(&mut bytes).ok()?>0).then_some(())
    })().is_some()
}
