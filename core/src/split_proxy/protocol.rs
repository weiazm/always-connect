//! The proxy protocols, client side: SOCKS5 (RFC 1928) CONNECT and UDP
//! ASSOCIATE with username/password (RFC 1929), and HTTP CONNECT with
//! Basic authentication. Every step has a timeout and a plain reason.

use super::{is_fake, Kind, Server, Target};
use crate::rule_dns::{DeadlineStream, QueryError};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_RETRIES: u32 = 5;
pub(super) const PROXY_CLOSED: &str = "代理关闭了连接";
pub(super) const PROXY_TIMEOUT: &str = "代理没有回应（超时）";
pub(super) const HTTP_NOT_A_PROXY: &str = "对方不是 HTTP 代理";

/// Failure class returned by a managed local SOCKS5 entrance (spec/sing-box-proxy.md §5).
/// Only `Unreachable` allows Trojan's optional retry through the VPN tunnel;
/// certificate, authentication, policy, and unknown failures conservatively refuse retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryClass {
    Unreachable,
    Refused,
    Unknown,
}

/// Why nothing opened through a proxy. `server_unreachable`: the proxy server
/// itself gave no answer, as opposed to refusing the login or the site.
#[derive(Debug)]
pub struct Failure {
    pub reason: String,
    pub server_unreachable: bool,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(reason: T) -> Self { Self { reason: reason.into(), server_unreachable: false } }
}

struct ProxyError {
    category: QueryError,
    message: String,
    retry_class: RetryClass,
    server_unreachable: bool,
}

impl ProxyError {
    fn new(category: QueryError, message: impl Into<String>) -> Self {
        Self::classified(category, RetryClass::Unknown, message)
    }

    fn classified(category: QueryError, retry_class: RetryClass, message: impl Into<String>) -> Self {
        Self { category, message: message.into(), retry_class, server_unreachable: false }
    }

    fn unreachable(self) -> Self { Self { server_unreachable: true, ..self } }

    fn failure(self) -> Failure {
        Failure { reason: self.message, server_unreachable: self.server_unreachable }
    }
}

impl From<&str> for ProxyError {
    fn from(message: &str) -> Self { Self::new(QueryError::InvalidReply, message) }
}

fn read_error(error: io::Error) -> ProxyError {
    let message = match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PROXY_TIMEOUT.to_owned(),
        io::ErrorKind::UnexpectedEof => PROXY_CLOSED.to_owned(),
        _ => format!("与代理通信出错（{error}）"),
    };
    ProxyError::new(error.into(), message)
}

fn read_exact(stream: &mut impl Read, bytes: &mut [u8]) -> Result<(), ProxyError> {
    stream.read_exact(bytes).map_err(read_error)
}

fn write_all(stream: &mut impl Write, bytes: &[u8]) -> Result<(), ProxyError> {
    stream.write_all(bytes).map_err(|error| {
        let message = format!("与代理通信出错（{error}）");
        ProxyError::new(error.into(), message)
    })
}

/// A reset peer must cost one connection, never the service (SIGPIPE).
pub(super) fn no_sigpipe(stream: &TcpStream) {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let _ = socket2::SockRef::from(stream).set_nosigpipe(true);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let _ = stream;
}

/// The longest a finished connection waits for its last bytes to arrive.
pub(super) const DELIVERY_WAIT: Duration = Duration::from_secs(2);

/// Half-close each stream, then return once every peer has acknowledged our
/// FIN, and so every byte before it, or after `limit`; the caller closes
/// afterwards. A socket-filter network extension on the Mac can still hold
/// bytes a non-loopback socket has written: close() then drops them and the
/// peer reads EOF without its last data (DESIGN §95.11–95.13).
pub(super) fn close_when_delivered(streams: &[&TcpStream], limit: Duration) {
    for stream in streams { let _ = stream.shutdown(std::net::Shutdown::Write); }
    let deadline = std::time::Instant::now() + limit;
    let mut pause = Duration::from_millis(1);
    while !streams.iter().all(|stream| fin_acknowledged(stream)) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() { return; }
        std::thread::sleep(pause.min(left));
        pause = (pause * 2).min(Duration::from_millis(64));
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn fin_acknowledged(stream: &TcpStream) -> bool {
    use std::os::fd::AsRawFd;
    // <netinet/tcp_fsm.h>: the states once our FIN has been acknowledged.
    const CLOSED: u8 = 0;
    const FIN_WAIT_2: u8 = 9;
    const TIME_WAIT: u8 = 10;
    let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    let read = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_CONNECTION_INFO,
                         (&mut info as *mut libc::tcp_connection_info).cast(), &mut size)
    };
    // Unreadable (already reset or gone): nothing left to wait for.
    read != 0 || matches!(info.tcpi_state, CLOSED | FIN_WAIT_2 | TIME_WAIT)
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn fin_acknowledged(_: &TcpStream) -> bool { true }

/// SOCKS5 address: ATYP, address, port.
fn socks_address(target: &Target, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match target {
        Target::Name(name) => {
            if name.is_empty() || name.len() > 255 { return Err("域名太长".into()); }
            out.push(3);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        Target::Ip(ip) => { out.push(1); out.extend_from_slice(&ip.octets()); }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Method negotiation and, when the proxy asks for it, RFC 1929.
pub(super) fn socks5_hello(stream: &mut (impl Read + Write), auth: Option<&(String, String)>) -> Result<(), String> {
    socks5_negotiate(stream, auth).map_err(|error| error.message)
}

fn socks5_negotiate(stream: &mut (impl Read + Write), auth: Option<&(String, String)>) -> Result<(), ProxyError> {
    let mut choice = [0u8; 2];
    write_all(stream, if auth.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] })
        .and_then(|()| read_exact(stream, &mut choice)).map_err(ProxyError::unreachable)?;
    if choice[0] != 5 { return Err("对方不是 SOCKS5 代理".into()); }
    match (choice[1], auth) {
        (0, _) => Ok(()),
        (2, Some((user, password))) => {
            let mut request = vec![1, user.len() as u8];
            request.extend_from_slice(user.as_bytes());
            request.push(password.len() as u8);
            request.extend_from_slice(password.as_bytes());
            write_all(stream, &request)?;
            let mut status = [0u8; 2];
            read_exact(stream, &mut status)?;
            if status[1] == 0 { Ok(()) } else { Err(ProxyError::new(QueryError::ConnectionRefused, "代理拒绝了用户名或密码")) }
        }
        (0xff, None) | (2, None) => Err(ProxyError::new(QueryError::ConnectionRefused, "代理要求用户名密码，请在「分流代理」里填写")),
        (0xff, Some(_)) => Err(ProxyError::new(QueryError::ConnectionRefused, "代理不接受用户名密码这种认证方式")),
        _ => Err("代理要求不支持的认证方式".into()),
    }
}

/// One SOCKS5 request; the proxy's bound address on success.
pub(super) fn socks5_request(stream: &mut (impl Read + Write), command: u8, target: &Target, port: u16) -> Result<Option<SocketAddr>, String> {
    socks5_command(stream, command, target, port).map_err(|error| error.message)
}

fn socks5_command(stream: &mut (impl Read + Write), command: u8, target: &Target, port: u16) -> Result<Option<SocketAddr>, ProxyError> {
    let mut request = vec![5, command, 0];
    request.extend(socks_address(target, port).map_err(|message| ProxyError::new(QueryError::InvalidReply, message))?);
    write_all(stream, &request)?;
    let mut head = [0u8; 4];
    read_exact(stream, &mut head)?;
    if head[0] != 5 { return Err("对方不是 SOCKS5 代理".into()); }
    if head[1] != 0 {
        let (category, retry_class, message) = match head[1] {
            0x81 => (QueryError::ConnectionRefused, RetryClass::Refused, "证书对不上（服务端证书校验失败）"),
            0x82 => (QueryError::ConnectionRefused, RetryClass::Refused, "认证失败（密码或凭据不对）"),
            0x83 => (QueryError::Timeout, RetryClass::Unreachable, "连不上服务器（连接超时或不可达）"),
            0x84 => (QueryError::ServerFailure, RetryClass::Unreachable, "TLS 握手中断（服务器关闭或重置连接）"),
            0x85 => (QueryError::ConnectionRefused, RetryClass::Refused, "指定的网络接口不可用"),
            2 => (QueryError::ConnectionRefused, RetryClass::Refused, "代理的规则不允许这个连接"),
            3 => (QueryError::ServerFailure, RetryClass::Unreachable, "代理那边网络不可达"),
            4 => (QueryError::ServerFailure, RetryClass::Unreachable, "代理那边找不到这个网站"),
            5 => (QueryError::ConnectionRefused, RetryClass::Unreachable, "网站拒绝了代理的连接"),
            6 => (QueryError::Timeout, RetryClass::Unreachable, "代理那边连接超时"),
            7 if command == 3 => (QueryError::ConnectionRefused, RetryClass::Refused, "代理不支持 UDP 转发"),
            7 | 8 => (QueryError::ConnectionRefused, RetryClass::Refused, "代理不支持这种请求"),
            _ => (QueryError::ServerFailure, RetryClass::Unknown, "代理报告连接失败"),
        };
        let error = ProxyError::classified(category, retry_class, message);
        // The managed engine's own codes for its server (0x83, 0x84).
        return Err(if matches!(head[1], 0x83 | 0x84) { error.unreachable() } else { error });
    }
    Ok(match head[3] {
        1 => {
            let mut b = [0u8; 6];
            read_exact(stream, &mut b)?;
            Some(SocketAddr::from((Ipv4Addr::new(b[0], b[1], b[2], b[3]), u16::from_be_bytes([b[4], b[5]]))))
        }
        4 => {
            let mut b = [0u8; 18];
            read_exact(stream, &mut b)?;
            let ip: [u8; 16] = b[..16].try_into().unwrap();
            Some(SocketAddr::from((Ipv6Addr::from(ip), u16::from_be_bytes([b[16], b[17]]))))
        }
        3 => {
            let mut n = [0u8; 1];
            read_exact(stream, &mut n)?;
            let mut skip = vec![0u8; n[0] as usize + 2];
            read_exact(stream, &mut skip)?;
            None
        }
        _ => return Err("代理的答复格式不对".into()),
    })
}

/// SOCKS5 CONNECT on a connected stream.
pub fn socks5_connect(stream: &mut (impl Read + Write), auth: Option<&(String, String)>, target: &Target, port: u16) -> Result<(), String> {
    socks5_hello(stream, auth)?;
    socks5_request(stream, 1, target, port).map(|_| ())
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() { out.push(TABLE[(n >> (18 - 6 * i) & 63) as usize] as char); } else { out.push('='); }
        }
    }
    out
}

/// HTTP CONNECT. Returns bytes the proxy sent after its header (already
/// the site's data).
pub fn http_connect(stream: &mut (impl Read + Write), auth: Option<&(String, String)>, target: &Target, port: u16) -> Result<Vec<u8>, String> {
    http_tunnel(stream, auth, target, port).map_err(|error| error.message)
}

fn http_tunnel(stream: &mut (impl Read + Write), auth: Option<&(String, String)>, target: &Target, port: u16) -> Result<Vec<u8>, ProxyError> {
    let authority = format!("{}:{port}", target.label());
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n");
    if let Some((user, password)) = auth {
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", base64(format!("{user}:{password}").as_bytes())));
    }
    request.push_str("\r\n");
    write_all(stream, request.as_bytes())?;
    let mut buffer = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let end = loop {
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") { break at + 4; }
        if buffer.len() > 16 * 1024 { return Err("代理的答复头太长".into()); }
        let n = stream.read(&mut chunk).map_err(read_error)?;
        if n == 0 { return Err(PROXY_CLOSED.into()); }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..end]);
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let code = match (parts.next(), parts.next().and_then(|c| c.parse::<u16>().ok())) {
        (Some(v), Some(code)) if v.starts_with("HTTP/") => code,
        _ => return Err(HTTP_NOT_A_PROXY.into()),
    };
    match code {
        200..=299 => Ok(buffer[end..].to_vec()),
        407 if auth.is_some() => Err(ProxyError::new(QueryError::ConnectionRefused, "代理拒绝了用户名或密码（407）")),
        407 => Err(ProxyError::new(QueryError::ConnectionRefused, "代理要求用户名密码，请在「分流代理」里填写")),
        403 => Err(ProxyError::new(QueryError::ConnectionRefused, "代理拒绝了这个连接（403）")),
        _ => {
            let category = match code {
                408 | 504 => QueryError::Timeout,
                500..=599 => QueryError::ServerFailure,
                _ => QueryError::ConnectionRefused,
            };
            Err(ProxyError::new(category, format!("代理拒绝了这个连接（{code}）")))
        }
    }
}

/// Connect to the proxy itself, through the ordinary system path.
pub(super) fn connect_proxy(server: &Server) -> Result<TcpStream, String> {
    connect_proxy_until(server, None).map_err(|error| error.message)
}

fn connect_proxy_until(server: &Server, deadline: Option<std::time::Instant>) -> Result<TcpStream, ProxyError> {
    let addresses: Vec<SocketAddr> = (server.host.as_str(), server.port).to_socket_addrs()
        .map_err(|_| ProxyError::new(QueryError::ServerFailure, format!("解析不了代理地址 {}", server.host)))?.collect();
    if addresses.iter().any(|a| matches!(a, SocketAddr::V4(v4) if is_fake(*v4.ip()) || super::tunnel::routes_address(*v4.ip()) == Some(true))) {
        return Err("代理地址本身命中了代理规则，请把它从规则里去掉".into());
    }
    let mut last = ProxyError::classified(
        QueryError::ServerFailure,
        RetryClass::Unreachable,
        format!("连不上代理 {}", server.label()),
    ).unreachable();
    for address in addresses {
        let timeout = deadline.map_or(CONNECT_TIMEOUT, |end| CONNECT_TIMEOUT.min(end.saturating_duration_since(std::time::Instant::now())));
        if timeout.is_zero() {
            return Err(ProxyError::classified(QueryError::Timeout, RetryClass::Unreachable, last.message).unreachable());
        }
        match crate::child_io::tcp_connect_bound(&address, timeout, server.bind_interface.as_deref()) {
            Ok(stream) => {
                no_sigpipe(&stream);
                let rw_timeout = deadline
                    .map(|end| HANDSHAKE_TIMEOUT.min(end.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(200))))
                    .unwrap_or(HANDSHAKE_TIMEOUT);
                let _ = stream.set_read_timeout(Some(rw_timeout));
                let _ = stream.set_write_timeout(Some(rw_timeout));
                return Ok(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                last = ProxyError::classified(QueryError::Timeout, RetryClass::Unreachable, format!("连接代理 {} 超时", server.label())).unreachable();
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                last = ProxyError::classified(QueryError::ConnectionRefused, RetryClass::Unreachable, format!("代理 {} 拒绝连接（没有在运行？）", server.label())).unreachable();
            }
            Err(e) if server.bind_interface.is_some() && e.kind() == io::ErrorKind::NotFound => {
                return Err(ProxyError::classified(QueryError::ConnectionRefused, RetryClass::Refused, "指定的网络接口不可用"));
            }
            Err(_) => {}
        }
    }
    Err(last)
}

/// Open `target:port` through `server`. Bytes already read past the
/// proxy's answer come back with the stream.
pub fn open_through(server: &Server, target: &Target, port: u16) -> Result<(TcpStream, Vec<u8>), String> {
    open_through_classified(server, target, port).map_err(|(_, failure)| failure.reason)
}

/// Like `open_through`, also returning the retry classification for managed
/// local entrances and native TCP proxies with optional VPN tunnel retry.
pub fn open_through_classified(
    server: &Server,
    target: &Target,
    port: u16,
) -> Result<(TcpStream, Vec<u8>), (RetryClass, Failure)> {
    open_through_classified_deadline(server, target, port, None)
}

/// Like `open_through_classified`, honoring an optional overall request deadline.
pub fn open_through_classified_deadline(
    server: &Server,
    target: &Target,
    port: u16,
    deadline: Option<std::time::Instant>,
) -> Result<(TcpStream, Vec<u8>), (RetryClass, Failure)> {
    let mut stream = connect_proxy_until(server, deadline).map_err(|e| (e.retry_class, e.failure()))?;
    let early = handshake(&mut stream, server, target, port).map_err(|e| (e.retry_class, e.failure()))?;
    finish_handshake(&stream);
    Ok((stream, early))
}

/// Enable TCP keepalive on upstream relay sockets so connections silently
/// dropped by a NAT, router, or proxy do not hang indefinitely (§139, F-30).
pub(super) fn enable_keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

pub(super) fn finish_handshake(stream: &TcpStream) {
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    let _ = stream.set_nodelay(true);
    enable_keepalive(stream);
}

fn handshake(stream: &mut (impl Read + Write), server: &Server, target: &Target, port: u16) -> Result<Vec<u8>, ProxyError> {
    match server.kind {
        Kind::Socks5 => {
            socks5_negotiate(stream, server.auth.as_ref())?;
            socks5_command(stream, 1, target, port)?;
            Ok(Vec::new())
        }
        Kind::Http => http_tunnel(stream, server.auth.as_ref(), target, port),
    }
}

pub(super) fn open_dns_stream(server: &Server, target: &Target, port: u16,
                              deadline: std::time::Instant) -> Result<DeadlineStream, QueryError> {
    let mut stream = DeadlineStream(connect_proxy_until(server, Some(deadline)).map_err(|error| error.category)?, deadline);
    // DNS and TLS both require a client request before the first response.
    let early = handshake(&mut stream, server, target, port).map_err(|error| error.category)?;
    early.is_empty().then_some(stream).ok_or(QueryError::InvalidReply)
}

/// SOCKS5 UDP ASSOCIATE: the control connection (the association lives
/// as long as it does) and a socket connected to the proxy's relay. A
/// relay given as 0.0.0.0 / :: (common) means the proxy's own address.
pub fn udp_associate(server: &Server) -> Result<(TcpStream, UdpSocket), Failure> {
    if server.kind != Kind::Socks5 { return Err("HTTP 代理不能转发 UDP".into()); }
    let mut control = connect_proxy_until(server, None).map_err(ProxyError::failure)?;
    socks5_negotiate(&mut control, server.auth.as_ref()).map_err(ProxyError::failure)?;
    let bound = socks5_command(&mut control, 3, &Target::Ip(Ipv4Addr::UNSPECIFIED), 0).map_err(ProxyError::failure)?;
    finish_handshake(&control);
    let proxy_ip = control.peer_addr().map_err(|e| format!("与代理通信出错（{e}）"))?.ip();
    let relay = match bound {
        Some(addr) if !addr.ip().is_unspecified() => addr,
        Some(addr) => SocketAddr::new(proxy_ip, addr.port()),
        None => return Err("代理给的 UDP 中继地址是域名（暂不支持）".into()),
    };
    if matches!(relay.ip(), IpAddr::V4(v4) if is_fake(v4) || super::tunnel::routes_address(v4) == Some(true)) {
        return Err("代理的 UDP 中继地址命中了代理规则".into());
    }
    let local: SocketAddr = if relay.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = crate::child_io::socket(
        socket2::Domain::for_address(local),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .and_then(|s| {
        if let Some(iface) = server.bind_interface.as_deref() {
            if relay.is_ipv4() {
                crate::child_io::bind_socket_interface(&s, iface)?;
            }
        }
        s.bind(&local.into())?;
        let udp: UdpSocket = s.into();
        udp.connect(relay)?;
        Ok(udp)
    })
    .map_err(|e| format!("连不上代理的 UDP 中继（{e}）"))?;
    let _ = control.set_read_timeout(None);
    let _ = control.set_write_timeout(None);
    Ok((control, socket))
}

/// A datagram for the relay: header (RSV, FRAG 0, address) + payload.
pub fn udp_wrap(target: &Target, port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0, 0, 0];
    out.extend(socks_address(target, port).ok()?);
    out.extend_from_slice(payload);
    Some(out)
}

/// The payload of a datagram from the relay; None for fragments and
/// malformed headers.
pub fn udp_unwrap(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 { return None; }
    let header = match packet[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => 4 + 1 + *packet.get(4)? as usize + 2,
        _ => return None,
    };
    packet.get(header..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_reference_vectors() {
        for (plain, encoded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy"), ("user:pa ss", "dXNlcjpwYSBzcw==")] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
    }

    #[test]
    fn udp_headers_round_trip() {
        let named = udp_wrap(&Target::Name("site.example".into()), 443, b"quic").unwrap();
        assert_eq!(&named[..5], &[0, 0, 0, 3, 12]);
        assert_eq!(udp_unwrap(&named), Some(&b"quic"[..]));
        let by_ip = udp_wrap(&Target::Ip(Ipv4Addr::new(203, 0, 113, 7)), 53, b"q").unwrap();
        assert_eq!(by_ip, vec![0, 0, 0, 1, 203, 0, 113, 7, 0, 53, b'q']);
        assert_eq!(udp_unwrap(&by_ip), Some(&b"q"[..]));
        let mut fragment = by_ip.clone();
        fragment[2] = 1;
        assert_eq!(udp_unwrap(&fragment), None, "fragments are dropped");
        assert_eq!(udp_unwrap(&[0, 0, 0, 3, 200]), None);
    }
}
