//! Optional DNS policy for a route. The caller supplies the connection
//! path. Neither this module nor the TLS layer resolves via the OS.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub(crate) const TUNNEL_DOH_BUDGET: Duration = Duration::from_secs(2);

use serde::{Deserialize, Serialize};

const MAX_PACKET: usize = u16::MAX as usize;
const MAX_HEADERS: usize = 16 * 1024;
const PREFER_BACKUP_FOR: Duration = Duration::from_secs(30);
const HEALTH_WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", from = "StoredConfig")]
pub struct Config {
    pub primary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    pub doh: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<Fallback>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "target", rename_all = "camelCase")]
pub enum Fallback {
    RouteDefault,
    Tunnel,
    Custom { server: String },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredConfig {
    primary: String,
    backup: Option<String>,
    #[serde(default)]
    doh: bool,
    fallback: Option<Fallback>,
    #[serde(default)]
    company_fallback: bool,
}

impl From<StoredConfig> for Config {
    fn from(stored: StoredConfig) -> Self {
        Self {
            primary: stored.primary, backup: stored.backup, doh: stored.doh,
            fallback: stored.fallback.or(stored.company_fallback.then_some(Fallback::Tunnel)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(from = "StoredTunnelConfig")]
pub struct TunnelConfig {
    pub dns: Config,
    pub rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredTunnelConfig {
    dns: Config,
    rules: Option<Vec<String>>,
    company_domains: Option<Vec<String>>,
}

impl From<StoredTunnelConfig> for TunnelConfig {
    fn from(stored: StoredTunnelConfig) -> Self {
        let rules = stored.rules.unwrap_or_else(|| stored.company_domains.unwrap_or_default()
            .into_iter().map(|value| legacy_company_rule(&value).unwrap_or(value)).collect());
        Self { dns: stored.dns, rules }
    }
}

impl TunnelConfig {
    pub fn valid(&self) -> bool {
        self.dns.valid() && self.rules.len() <= MAX_COMPANY_RULES
            && self.rules.iter().all(|rule| company_rule(rule).is_some())
    }
}

pub const MAX_COMPANY_RULES: usize = 512;

/// An old suffix can be a single label. Keep its suffix meaning explicitly.
pub(crate) fn legacy_company_rule(value: &str) -> Option<String> {
    let normalized = crate::idn::normalize_dots(value.trim());
    let name = normalized.trim_matches('.');
    if !crate::egress_control::valid_host(name) || name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let lower = name.to_lowercase();
    Some(if lower.contains('.') { lower } else { format!("domain:{lower}") })
}

pub(crate) fn company_rule(raw: &str) -> Option<String> {
    let rule = raw.trim();
    if !crate::egress_control::valid_rule(rule, false) { return None; }
    match rule.split_once(':') {
        Some(("regexp", _)) => Some(rule.to_owned()),
        Some(("keyword" | "geosite", _)) => Some(rule.to_ascii_lowercase()),
        Some(("domain", name)) => legacy_company_rule(name),
        Some(("full", name)) if name.trim_end_matches('.').parse::<IpAddr>().is_err() => {
            let normalized = crate::idn::normalize_dots(name);
            Some(format!("full:{}", normalized.trim_end_matches('.').to_lowercase()))
        }
        None if !rule.contains('/') => legacy_company_rule(rule),
        _ => None,
    }
}

pub(crate) fn uses_company_dns(name: &str, domains: &[String]) -> bool {
    let name = name.trim_end_matches('.');
    !name.contains('.') || domains.iter().map(String::as_str)
        .chain(["local", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa"])
        .any(|suffix| {
            let suffix = suffix.trim_matches('.');
            !suffix.is_empty() && (name.eq_ignore_ascii_case(suffix)
                || name.len().checked_sub(suffix.len() + 1).is_some_and(|start| {
                    name.as_bytes().get(start) == Some(&b'.')
                        && name.get(start + 1..).is_some_and(|rest| rest.eq_ignore_ascii_case(suffix))
                }))
        })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Endpoint {
    Plain(Ipv4Addr),
    Https { host: String, port: u16, path: String },
}

#[derive(Debug)]
pub(crate) enum FallbackTarget {
    RouteDefault,
    Tunnel,
    Custom(Endpoint),
}

fn usable_address(ip: Ipv4Addr) -> bool {
    crate::direct_routes::ordinary_unicast(ip) && !crate::split_proxy::is_fake(ip)
}

fn host_valid(host: &str) -> bool {
    if let Ok(ip) = host.parse::<Ipv4Addr>() { return usable_address(ip); }
    let labels = host.split('.');
    host.len() <= 253 && host.contains('.') && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && labels.clone().all(|label| {
            !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Endpoint {
    pub(crate) fn parse(value: &str, doh: bool) -> Option<Self> {
        if !doh {
            return value.parse().ok().filter(|ip| usable_address(*ip)).map(Self::Plain);
        }
        let url = value.strip_prefix("https://")?;
        let (authority, suffix) = url.split_once('/').unwrap_or((url, ""));
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok().filter(|p| *p != 0)?),
            None => (authority, 443),
        };
        if !host_valid(host) || suffix.len() > 512
            || !suffix.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\')) {
            return None;
        }
        Some(Self::Https { host: host.to_ascii_lowercase(), port, path: format!("/{suffix}") })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum QueryError {
    Timeout,
    Certificate,
    ConnectionRefused,
    InvalidReply,
    ServerFailure,
}

impl From<io::Error> for QueryError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Self::InvalidReply,
            _ => Self::ServerFailure,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum Peer {
    #[default]
    Primary,
    Backup,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Health {
    using: Peer,
    all_failing: bool,
    primary_ok: u64,
    primary_fail: u64,
    backup_ok: u64,
    backup_fail: u64,
    fallback_used: u64,
    last_error: Option<QueryError>,
}

#[derive(Debug, Default)]
struct Stats {
    epoch: u64,
    health: Health,
    backup_used: Option<Instant>,
    last_ok_at: Option<Instant>,
    last_fail_at: Option<Instant>,
}

impl Stats {
    fn using(&self, now: Instant) -> Peer {
        if self.backup_used.is_some_and(|used| now.duration_since(used) < PREFER_BACKUP_FOR) {
            Peer::Backup
        } else {
            Peer::Primary
        }
    }

    fn advance_to(&mut self, epoch: u64) -> bool {
        if epoch < self.epoch { return false; }
        if epoch != self.epoch { *self = Self { epoch, ..Self::default() }; }
        true
    }

    fn record(&mut self, peer: Peer, error: Option<QueryError>, now: Instant) {
        let counter = match (peer, error) {
            (Peer::Primary, None) => &mut self.health.primary_ok,
            (Peer::Primary, Some(_)) => &mut self.health.primary_fail,
            (Peer::Backup, None) => &mut self.health.backup_ok,
            (Peer::Backup, Some(_)) => &mut self.health.backup_fail,
        };
        *counter = counter.saturating_add(1);
        if let Some(error) = error {
            self.last_fail_at = Some(now);
            self.health.last_error = Some(error);
        } else {
            self.last_ok_at = Some(now);
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RouteHealth {
    pub route: String,
    pub protocol: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_key: Option<String>,
    #[serde(flatten)]
    pub health: Health,
}

/// Once constructed, a policy's peers and transport cannot change. Keep
/// counters and recent outcomes only for the active DNS epoch.
#[derive(Debug)]
pub(crate) struct Policy {
    pub config: Config,
    pub fallback: Option<FallbackTarget>,
    primary: Endpoint,
    backup: Option<Endpoint>,
    stats: Mutex<Stats>,
}

impl Config {
    pub fn valid(&self) -> bool { self.compile().is_some() }

    pub(crate) fn compile(&self) -> Option<Policy> {
        let primary = Endpoint::parse(&self.primary, self.doh)?;
        let backup = match &self.backup {
            Some(text) => Some(Endpoint::parse(text, self.doh)?),
            None => None,
        };
        if backup.as_ref() == Some(&primary) { return None; }
        let fallback = match &self.fallback {
            None => None,
            Some(Fallback::RouteDefault) => Some(FallbackTarget::RouteDefault),
            Some(Fallback::Tunnel) => Some(FallbackTarget::Tunnel),
            Some(Fallback::Custom { server }) => Some(FallbackTarget::Custom(Endpoint::parse(server, self.doh)?)),
        };
        Some(Policy { config: self.clone(), primary, backup, fallback, stats: Mutex::new(Stats::default()) })
    }
}

impl Policy {
    pub(crate) fn check_endpoints(&self, epoch: u64) -> (&Endpoint, Option<&Endpoint>, bool) {
        let using_backup = self.health(epoch).using == Peer::Backup;
        (&self.primary, self.backup.as_ref(), using_backup)
    }

    pub(crate) fn plain_servers(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        let fallback = match &self.fallback {
            Some(FallbackTarget::Custom(endpoint)) => Some(endpoint),
            _ => None,
        };
        std::iter::once(&self.primary).chain(self.backup.iter()).chain(fallback).filter_map(|e| match e {
            Endpoint::Plain(ip) => Some(*ip),
            Endpoint::Https { .. } => None,
        })
    }

    pub(crate) fn route_health(&self, epoch: u64, route: String, proxy_key: Option<String>) -> RouteHealth {
        RouteHealth {
            route, proxy_key,
            protocol: if self.config.doh { "doh" } else { "plain" },
            health: self.health(epoch),
        }
    }

    pub(crate) fn health(&self, epoch: u64) -> Health {
        self.health_at(epoch, Instant::now())
    }

    fn health_at(&self, epoch: u64, now: Instant) -> Health {
        let stats = self.stats.lock().unwrap();
        if stats.epoch != epoch { return Health::default(); }
        let recent = |at: Instant| now.duration_since(at) < HEALTH_WINDOW;
        Health {
            using: stats.using(now),
            all_failing: stats.last_fail_at.is_some_and(recent) && !stats.last_ok_at.is_some_and(recent),
            ..stats.health
        }
    }

    pub(crate) fn record_fallback(&self, epoch: u64) {
        let mut stats = self.stats.lock().unwrap();
        if stats.advance_to(epoch) {
            stats.health.fallback_used = stats.health.fallback_used.saturating_add(1);
        }
    }

    pub(crate) fn exchange(&self, query: &[u8], epoch: u64, duration: Duration,
                           mut send: impl FnMut(&Endpoint, Instant) -> Result<Vec<u8>, QueryError>) -> Option<Vec<u8>> {
        let try_peer = |peer, send: &mut dyn FnMut(&Endpoint, Instant) -> Result<Vec<u8>, QueryError>| {
            exchange_endpoint(query, peer, duration, send)
        };
        let mut first = Peer::Primary;
        let mut first_endpoint = &self.primary;
        let mut second_endpoint = self.backup.as_ref();
        if let Some(backup) = second_endpoint {
            let stats = self.stats.lock().unwrap();
            if stats.epoch == epoch && stats.using(Instant::now()) == Peer::Backup {
                first = Peer::Backup;
                first_endpoint = backup;
                second_endpoint = Some(&self.primary);
            }
        }
        let first_result = try_peer(first_endpoint, &mut send);
        let second_result = match first_result {
            Ok(_) => None,
            Err(_) => second_endpoint.map(|endpoint| try_peer(endpoint, &mut send)),
        };
        let mut stats = self.stats.lock().unwrap();
        if stats.advance_to(epoch) {
            let now = Instant::now();
            stats.record(first, first_result.as_ref().err().copied(), now);
            if let Some(result) = &second_result {
                let second = if first == Peer::Primary { Peer::Backup } else { Peer::Primary };
                stats.record(second, result.as_ref().err().copied(), now);
                if result.is_ok() { stats.backup_used = (second == Peer::Backup).then_some(now); }
            }
        }
        first_result.ok().or_else(|| second_result.and_then(Result::ok))
    }
}

pub(crate) fn exchange_endpoint(query: &[u8], endpoint: &Endpoint, duration: Duration,
                                mut send: impl FnMut(&Endpoint, Instant) -> Result<Vec<u8>, QueryError>) -> Result<Vec<u8>, QueryError> {
    let reply = send(endpoint, Instant::now() + duration)?;
    if !crate::dns_forwarder::same_id(&reply, query) || crate::dns_forwarder::is_truncated(&reply) {
        return Err(QueryError::InvalidReply);
    }
    match reply[3] & 0x0f {
        0 | 3 => Ok(reply),
        5 => Err(QueryError::ConnectionRefused),
        _ => Err(QueryError::ServerFailure),
    }
}

const HTTPS_IDLE: Duration = Duration::from_secs(4);
const HTTPS_MAX_AGE: Duration = Duration::from_secs(20);
const HTTPS_REUSE_BUDGET: Duration = Duration::from_millis(500);
const MAX_IDLE_HTTPS: usize = 2;
pub(crate) type HttpsStream = BufReader<native_tls::TlsStream<DeadlineStream>>;

struct IdleHttps {
    endpoint: Endpoint,
    stream: HttpsStream,
    opened: Instant,
    expires: Instant,
}

#[derive(Default)]
struct HttpsState {
    epoch: u64,
    idle: Vec<IdleHttps>,
}

impl HttpsState {
    /// Generation rule shared with `Stats::advance_to`: a newer epoch drops
    /// what belonged to the old one and is adopted; only an older epoch is
    /// stale. A forgotten `reset` can then never fail every query (§94.7).
    fn adopt(&mut self, epoch: u64) -> bool {
        if epoch < self.epoch { return false; }
        if epoch != self.epoch { *self = Self { epoch, idle: Vec::new() }; }
        true
    }
}

/// Idle connections belong to one forwarder and one bound tunnel epoch.
/// A query owns its socket until the complete response has been read.
pub(crate) struct HttpsPool {
    state: crate::lock_order::OrderedMutex<HttpsState>,
    has_idle: AtomicBool,
}

impl Default for HttpsPool {
    fn default() -> Self {
        Self {
            state: crate::lock_order::OrderedMutex::new(
                crate::lock_order::LockRank::DnsForwarderTunnelHttps,
                HttpsState::default(),
            ),
            has_idle: AtomicBool::new(false),
        }
    }
}

impl HttpsPool {
    #[cfg(test)]
    pub(crate) fn epoch(&self) -> u64 { self.state.lock().unwrap().epoch }

    pub fn reset(&self, epoch: u64) {
        let mut state = self.state.lock().unwrap();
        if epoch < state.epoch {
            return;
        }
        *state = HttpsState { epoch, idle: Vec::new() };
        self.has_idle.store(false, Ordering::Release);
    }

    pub fn expire(&self) -> Option<Instant> {
        if !self.has_idle.load(Ordering::Acquire) {
            return None;
        }
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.idle.retain(|entry| now < entry.expires);
        self.has_idle.store(!state.idle.is_empty(), Ordering::Release);
        state.idle.iter().map(|entry| entry.expires).min()
    }

    pub fn query(
        &self, epoch: u64, endpoint: &Endpoint, query: &[u8], deadline: Instant,
        connect: impl FnOnce() -> Result<HttpsStream, QueryError>,
    ) -> Result<Vec<u8>, QueryError> {
        let Endpoint::Https { host, port, path } = endpoint else { return Err(QueryError::ServerFailure) };
        let now = Instant::now();
        let cached = {
            let mut state = self.state.lock().unwrap();
            if !state.adopt(epoch) { return Err(QueryError::ServerFailure); }
            state.idle.retain(|entry| now < entry.expires);
            let cached = state.idle.iter().position(|entry| &entry.endpoint == endpoint)
                .map(|index| state.idle.swap_remove(index));
            self.has_idle.store(!state.idle.is_empty(), Ordering::Release);
            cached
        };
        if let Some(mut entry) = cached {
            // A peer may have closed an idle socket. Keep time for a fresh
            // attempt to the same endpoint within the original budget.
            entry.stream.get_mut().get_mut().1 = deadline.min(now + HTTPS_REUSE_BUDGET);
            if let Ok(reply) = send_http_query(&mut entry.stream, host, *port, path, query, true) {
                if crate::dns_forwarder::same_id(&reply.packet, query) {
                    return Ok(self.finish(epoch, entry, reply));
                }
            }
        }
        if self.state.lock().unwrap().epoch > epoch { return Err(QueryError::ServerFailure); }
        let mut stream = connect()?;
        if self.state.lock().unwrap().epoch > epoch { return Err(QueryError::ServerFailure); }
        let reply = send_http_query(&mut stream, host, *port, path, query, true)?;
        if !crate::dns_forwarder::same_id(&reply.packet, query) { return Err(QueryError::InvalidReply); }
        if !reply.keep_alive || !stream.buffer().is_empty() {
            return Ok(reply.packet);
        }
        let entry = IdleHttps { endpoint: endpoint.clone(), stream, opened: now, expires: now };
        Ok(self.finish(epoch, entry, reply))
    }

    fn finish(&self, epoch: u64, mut entry: IdleHttps, reply: HttpReply) -> Vec<u8> {
        let now = Instant::now();
        let expires = (now + HTTPS_IDLE).min(entry.opened + HTTPS_MAX_AGE);
        if reply.keep_alive && entry.stream.buffer().is_empty() && expires > now {
            let mut state = self.state.lock().unwrap();
            if state.epoch == epoch {
                state.idle.retain(|other| now < other.expires && other.endpoint != entry.endpoint);
                if state.idle.len() == MAX_IDLE_HTTPS {
                    let oldest = state.idle.iter().enumerate()
                        .min_by_key(|(_, other)| other.expires).unwrap().0;
                    state.idle.swap_remove(oldest);
                }
                entry.expires = expires;
                state.idle.push(entry);
                self.has_idle.store(true, Ordering::Release);
            }
        }
        reply.packet
    }
}

fn timed_out() -> io::Error { io::ErrorKind::TimedOut.into() }
fn invalid() -> io::Error { io::ErrorKind::InvalidData.into() }

/// Set each socket operation's timeout to the time left in this attempt.
/// In particular, a TLS peer sending partial records cannot extend it.
#[derive(Debug)]
pub(crate) struct DeadlineStream(pub TcpStream, pub Instant);

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(timed_out()) } else { Ok(left) }
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(buffer)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> { self.0.flush() }
}

pub(crate) fn tcp_query(mut stream: DeadlineStream, query: &[u8]) -> Result<Vec<u8>, QueryError> {
    crate::dns_forwarder::write_framed(&mut stream, query)?;
    Ok(crate::dns_forwarder::read_framed_result(&mut stream)?)
}

pub(crate) fn https_query(stream: DeadlineStream, host: &str, port: u16, path: &str, query: &[u8]) -> Result<Vec<u8>, QueryError> {
    https_query_with(tls_connector()?, stream, host, port, path, query)
}

pub(crate) fn connect_https(stream: DeadlineStream, host: &str) -> Result<HttpsStream, QueryError> {
    connect_https_with(tls_connector()?, stream, host)
}

fn tls_connector() -> Result<&'static native_tls::TlsConnector, QueryError> {
    static TLS: OnceLock<Result<native_tls::TlsConnector, native_tls::Error>> = OnceLock::new();
    TLS.get_or_init(native_tls::TlsConnector::new).as_ref().map_err(|_| QueryError::ServerFailure)
}

fn connect_https_with(connector: &native_tls::TlsConnector, stream: DeadlineStream, host: &str) -> Result<HttpsStream, QueryError> {
    let deadline = stream.1;
    let stream = connector.connect(host, stream).map_err(|error| {
        use native_tls::HandshakeError;
        match error {
            HandshakeError::WouldBlock(_) => QueryError::Timeout,
            HandshakeError::Failure(error) => tls_failure(&error, deadline),
        }
    })?;
    Ok(BufReader::new(stream))
}

fn https_query_with(connector: &native_tls::TlsConnector, stream: DeadlineStream, host: &str, port: u16, path: &str, query: &[u8]) -> Result<Vec<u8>, QueryError> {
    let mut stream = connect_https_with(connector, stream, host)?;
    send_http_query(&mut stream, host, port, path, query, false).map(|reply| reply.packet)
}

fn send_http_query(stream: &mut HttpsStream, host: &str, port: u16, path: &str, query: &[u8], keep_alive: bool) -> Result<HttpReply, QueryError> {
    let authority = if port == 443 { host.to_owned() } else { format!("{host}:{port}") };
    let connection = if keep_alive { "keep-alive" } else { "close" };
    write!(stream.get_mut(), "POST {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n", query.len())?;
    stream.get_mut().write_all(query)?;
    stream.get_mut().flush()?;
    read_http_reply(stream)
}

fn tls_failure(error: &native_tls::Error, deadline: Instant) -> QueryError {
    if Instant::now() >= deadline { return QueryError::Timeout; }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            return io::Error::from(io.kind()).into();
        }
        source = cause.source();
    }
    // native-tls exposes no verification result. Its Apple and OpenSSL
    // backends include the platform verification code in Debug output.
    let detail = format!("{error:?}");
    let code = |marker| detail.split_once(marker).and_then(|(_, tail)| {
        tail.split([',', ' ', '}']).next()?.parse::<i32>().ok()
    });
    let certificate = if cfg!(target_vendor = "apple") {
        matches!(code("code: "), Some(-9843 | -9814..=-9812 | -9808 | -9807 | -67602 | -67843 | -67818))
    } else {
        code("X509VerifyResult { code: ").is_some_and(|status| status != 0)
    };
    if certificate { QueryError::Certificate } else { QueryError::ServerFailure }
}

fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>, limit: usize) -> io::Result<()> {
    let read = reader.take(limit as u64).read_until(b'\n', line)?;
    if read == 0 || !line.ends_with(b"\r\n") { return Err(invalid()); }
    Ok(())
}

struct HttpReply {
    packet: Vec<u8>,
    keep_alive: bool,
}

fn read_http_reply(reader: &mut impl BufRead) -> Result<HttpReply, QueryError> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let limit = MAX_HEADERS - bytes.len();
        read_line(reader, &mut bytes, limit)?;
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    if !response.parse(&bytes).map_err(|_| invalid())?.is_complete() {
        return Err(QueryError::InvalidReply);
    }
    match response.code {
        Some(200) => {}
        Some(401 | 403 | 407) => return Err(QueryError::ConnectionRefused),
        Some(500..=599) => return Err(QueryError::ServerFailure),
        _ => return Err(QueryError::InvalidReply),
    }
    let mut length = None;
    let mut chunked = false;
    let mut dns_type = false;
    let mut close = false;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("Content-Length") {
            let value = std::str::from_utf8(header.value).map_err(|_| invalid())?;
            if length.is_some() { return Err(QueryError::InvalidReply); }
            length = Some(value.trim().parse::<usize>().map_err(|_| invalid())?);
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            if chunked || !header.value.eq_ignore_ascii_case(b"chunked") { return Err(QueryError::InvalidReply); }
            chunked = true;
        } else if header.name.eq_ignore_ascii_case("Content-Type") {
            dns_type = header.value.split(|b| *b == b';').next()
                .is_some_and(|kind| kind.eq_ignore_ascii_case(b"application/dns-message"));
        } else if header.name.eq_ignore_ascii_case("Connection") {
            close |= header.value.split(|b| *b == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"close"));
        }
    }
    if !dns_type || (chunked && length.is_some()) { return Err(QueryError::InvalidReply); }
    let keep_alive = response.version == Some(1) && !close && (chunked || length.is_some());
    let packet = if chunked {
        read_chunks(reader)?
    } else if let Some(length) = length {
        if length > MAX_PACKET { return Err(QueryError::InvalidReply); }
        let mut packet = vec![0; length];
        reader.read_exact(&mut packet)?;
        packet
    } else {
        let mut packet = Vec::new();
        reader.take((MAX_PACKET + 1) as u64).read_to_end(&mut packet)?;
        if packet.len() > MAX_PACKET { return Err(QueryError::InvalidReply); }
        packet
    };
    Ok(HttpReply { packet, keep_alive })
}

fn read_chunks(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut packet = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        read_line(reader, &mut line, 256)?;
        let size = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| invalid())?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or(""), 16).map_err(|_| invalid())?;
        if size == 0 {
            let mut trailers = Vec::new();
            loop {
                let previous = trailers.len();
                read_line(reader, &mut trailers, MAX_HEADERS - previous)?;
                if trailers.len() == previous + 2 { return Ok(packet); }
            }
        }
        let offset = packet.len();
        if size > MAX_PACKET - offset { return Err(invalid()); }
        packet.resize(offset + size, 0);
        reader.read_exact(&mut packet[offset..])?;
        let mut crlf = [0; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" { return Err(invalid()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_forwarder::empty_answer;

    #[test]
    fn company_rules_validate_names_only_and_migrate_old_suffixes() {
        for rule in ["internal.example", "domain:Internal.Example.", "full:api.example", "keyword:TEAM",
                     r"regexp:^svc[0-9]{2}\.example$", "geosite:sample@!label", "domain:internal"] {
            assert!(company_rule(rule).is_some(), "{rule}");
        }
        for rule in ["192.0.2.4", "192.0.2.0/24", "2001:db8::1", "full:192.0.2.4.", "domain:192.0.2.4",
                     "ipcidr:192.0.2.0/24", "geoip:cn", "regexp:(", "unknown:value"] {
            assert!(company_rule(rule).is_none(), "{rule}");
        }
        let legacy: TunnelConfig = serde_json::from_str(r#"{"dns":{"primary":"192.0.2.53"},
            "companyDomains":[".Team.Example.","Internal"]}"#).unwrap();
        assert!(legacy.valid());
        assert_eq!(legacy.rules, ["team.example", "domain:internal"]);
        let saved = serde_json::to_value(legacy).unwrap();
        assert!(saved.get("companyDomains").is_none());
        assert_eq!(saved["rules"], serde_json::json!(["team.example", "domain:internal"]));
    }

    #[test]
    fn transport_and_endpoints_are_validated() {
        let mut config = Config { primary: "1.1.1.1".into(), backup: Some("1.0.0.1".into()), doh: false, fallback: None };
        assert!(config.valid());
        config.backup = Some(config.primary.clone());
        assert!(!config.valid());
        config.backup = None;
        config.doh = true;
        assert!(!config.valid());
        config.primary = "https://dns.example.com:8443/dns-query".into();
        assert!(config.valid());
        for url in ["http://dns.example.com/dns-query", "https://user@dns.example.com/dns-query",
                    "https://dns.example.com/dns-query\r\n", "https://127.0.0.1/dns-query"] {
            config.primary = url.into();
            assert!(!config.valid(), "{url}");
        }
    }

    #[test]
    fn doh_pool_adopts_a_newer_epoch_and_refuses_an_older_one() {
        // A newer epoch must reach the network even if nobody reset the
        // pool (§94.7); only work from an older epoch is refused.
        let pool = HttpsPool::default();
        pool.reset(5);
        let endpoint = Endpoint::parse("https://192.0.2.53/dns-query", true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut connected = false;
        let newer = pool.query(6, &endpoint, &[0; 12], deadline, || { connected = true; Err(QueryError::Timeout) });
        assert!(connected, "a newer epoch connects");
        assert_eq!(newer.unwrap_err(), QueryError::Timeout);
        assert_eq!(pool.epoch(), 6);
        let mut stale = false;
        let older = pool.query(5, &endpoint, &[0; 12], deadline, || { stale = true; Err(QueryError::Timeout) });
        assert!(!stale, "an older epoch never connects");
        assert_eq!(older.unwrap_err(), QueryError::ServerFailure);
    }

    #[test]
    fn prefer_working_backup_for_the_epoch_and_keep_negative_answers() {
        let policy = Config { primary: "1.1.1.1".into(), backup: Some("1.0.0.1".into()), doh: false, fallback: None }
            .compile().unwrap();
        let query = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let mut negative = empty_answer(&query).unwrap();
        negative[3] |= 3;
        let mut seen = Vec::new();
        let first = policy.exchange(&query, 1, Duration::from_secs(1), |peer, _| {
            let Endpoint::Plain(ip) = peer else { panic!("plain DNS expected") };
            seen.push(*ip);
            (seen.len() == 2).then(|| negative.clone()).ok_or(QueryError::Timeout)
        });
        assert_eq!(first, Some(negative.clone()));
        assert_eq!(seen, [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)]);
        for (epoch, expected) in [(1, Ipv4Addr::new(1, 0, 0, 1)), (2, Ipv4Addr::new(1, 1, 1, 1))] {
            let mut calls = 0;
            let reply = policy.exchange(&query, epoch, Duration::from_secs(1), |peer, _| {
                assert_eq!(peer, &Endpoint::Plain(expected));
                calls += 1;
                Ok(negative.clone())
            });
            assert_eq!(reply, Some(negative.clone()));
            assert_eq!(calls, 1, "valid NXDOMAIN ends the public DNS group");
        }
    }

    #[test]
    fn health_tracks_backup_preference_outages_and_dns_epochs() {
        let policy = Config {
            primary: "192.0.2.53".into(), backup: Some("192.0.2.54".into()), doh: false, fallback: None,
        }.compile().unwrap();
        let query = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let reply = empty_answer(&query).unwrap();
        let budget = Duration::from_millis(1);
        assert_eq!(policy.health(1), Health::default());
        let backup = policy.backup.as_ref().unwrap();
        assert!(policy.exchange(&query, 1, budget, |peer, _| {
            if peer == backup { Ok(reply.clone()) } else { Err(QueryError::Timeout) }
        }).is_some());
        let when = policy.stats.lock().unwrap().backup_used.unwrap();
        let health = policy.health_at(1, when);
        assert_eq!(health, Health { using: Peer::Backup, primary_fail: 1, backup_ok: 1,
                                    last_error: Some(QueryError::Timeout), ..Health::default() });
        assert_eq!(policy.health_at(1, when + PREFER_BACKUP_FOR).using, Peer::Primary);
        assert!(policy.exchange(&query, 1, budget, |_, _| Err(QueryError::ConnectionRefused)).is_none());
        assert!(!policy.health(1).all_failing, "a recent success keeps an isolated failure from becoming an outage");

        assert_eq!(policy.health(2), Health::default());
        assert!(policy.exchange(&query, 2, budget, |_, _| Ok(vec![0])).is_none());
        policy.record_fallback(2);
        let failed_at = policy.stats.lock().unwrap().last_fail_at.unwrap();
        assert_eq!(policy.health(2), Health { all_failing: true, primary_fail: 1, backup_fail: 1, fallback_used: 1,
                                             last_error: Some(QueryError::InvalidReply), ..Health::default() });
        assert!(!policy.health_at(2, failed_at + HEALTH_WINDOW).all_failing);
        assert!(policy.exchange(&query, 1, budget, |_, _| Ok(reply.clone())).is_some());
        policy.record_fallback(1);
        assert!(policy.health(2).all_failing, "an old in-flight query cannot clear the new epoch's warning");
        assert_eq!(policy.health(2).fallback_used, 1);
        assert!(policy.exchange(&query, 2, budget, |_, _| Ok(reply.clone())).is_some());
        assert!(!policy.health(2).all_failing);
    }

    #[test]
    fn http_dns_reply_has_a_bounded_and_unambiguous_body() {
        for body in ["Content-Length: 3\r\n\r\nabc", "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"] {
            let http = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{body}");
            let reply = read_http_reply(&mut http.as_bytes()).unwrap();
            assert_eq!(reply.packet, b"abc");
            assert!(reply.keep_alive);
        }
        for body in ["Content-Length: 65536\r\n\r\n", "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"] {
            let http = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{body}");
            assert!(read_http_reply(&mut http.as_bytes()).is_err());
        }
        for (status, error) in [
            ("403 Forbidden", QueryError::ConnectionRefused),
            ("503 Service Unavailable", QueryError::ServerFailure),
        ] {
            let http = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            assert_eq!(read_http_reply(&mut http.as_bytes()).err(), Some(error));
        }
    }

    fn tls_fixture() -> (native_tls::TlsConnector, native_tls::TlsAcceptor) {
        use std::process::Command;

        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("test.cnf"), b"[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=extensions\n[dn]\nCN=dns.example.com\n[extensions]\nsubjectAltName=DNS:dns.example.com\nbasicConstraints=critical,CA:TRUE\nextendedKeyUsage=serverAuth\n").unwrap();
        let run = |args: &[&str]| {
            let result = crate::child_io::output(Command::new("openssl").args(args).current_dir(work.path())).unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        };
        run(&["req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
              "-keyout", "key.pem", "-out", "cert.pem", "-config", "test.cnf"]);
        run(&["pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-out", "identity.p12",
              "-passout", "pass:fixture", "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"]);
        let cert = native_tls::Certificate::from_pem(&std::fs::read(work.path().join("cert.pem")).unwrap()).unwrap();
        let identity = native_tls::Identity::from_pkcs12(&std::fs::read(work.path().join("identity.p12")).unwrap(), "fixture").unwrap();
        let connector = native_tls::TlsConnector::builder().add_root_certificate(cert).build().unwrap();
        let acceptor = native_tls::TlsAcceptor::new(identity).unwrap();
        (connector, acceptor)
    }

    #[test]
    fn do_h_validates_the_configured_host_on_the_open_socket() {
        use std::net::TcpListener;
        let (connector, acceptor) = tls_fixture();
        for host in ["dns.example.com", "wrong.example.com"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let stream = TcpStream::connect(address).unwrap();
            let acceptor = acceptor.clone();
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let stream = DeadlineStream(stream, Instant::now() + Duration::from_secs(4));
                let tls = acceptor.accept(stream);
                if host != "dns.example.com" {
                    if let Ok(mut tls) = tls {
                        assert!(matches!(tls.read(&mut [0; 1]), Ok(0) | Err(_)));
                    }
                    return;
                }
                let mut input = BufReader::new(tls.unwrap());
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let left = MAX_HEADERS - head.len();
                    read_line(&mut input, &mut head, left).unwrap();
                }
                assert!(head.starts_with(b"POST /dns-query HTTP/1.1\r\n"));
                let mut query = [0; 3];
                input.read_exact(&mut query).unwrap();
                assert_eq!(&query, b"abc");
                input.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndef").unwrap();
            });
            let reply = std::thread::Builder::new().stack_size(128 * 1024).spawn({
                let connector = connector.clone();
                move || https_query_with(&connector, DeadlineStream(stream, Instant::now() + Duration::from_secs(4)),
                                         host, address.port(), "/dns-query", b"abc")
            }).unwrap().join().unwrap();
            server.join().unwrap();
            if host == "dns.example.com" {
                assert_eq!(reply.unwrap(), b"def");
            } else {
                assert_eq!(reply, Err(QueryError::Certificate));
            }
        }
    }

    #[test]
    fn tunnel_https_reuses_one_socket_retries_closed_peers_and_resets_by_epoch() {
        use std::net::TcpListener;
        let (connector, acceptor) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let query = crate::on_demand::dns_query("site.example").unwrap();
        let size = query.len();
        let server = std::thread::spawn(move || {
            for (requests, close) in [(2, false), (1, false), (1, true)] {
                let (socket, _) = listener.accept().unwrap();
                let tls = acceptor.accept(DeadlineStream(socket, Instant::now() + Duration::from_secs(5))).unwrap();
                let mut input = BufReader::new(tls);
                for _ in 0..requests {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let left = MAX_HEADERS - head.len();
                        read_line(&mut input, &mut head, left).unwrap();
                    }
                    let mut query = vec![0; size];
                    input.read_exact(&mut query).unwrap();
                    let packet = empty_answer(&query).unwrap();
                    let connection = if close { "close" } else { "keep-alive" };
                    write!(input.get_mut(), "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n", packet.len()).unwrap();
                    input.get_mut().write_all(&packet).unwrap();
                }
                // The first peer closes without a header. After the retry,
                // the next peer stays open until we invalidate the epoch.
                if requests == 1 && !close {
                    assert!(matches!(input.read(&mut [0; 1]), Ok(0) | Err(_)));
                }
            }
        });
        std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
            let host = "dns.example.com";
            let endpoint = Endpoint::Https { host: host.into(), port: address.port(), path: "/dns-query".into() };
            let pool = HttpsPool::default();
            let connects = std::cell::Cell::new(0);
            let ask = |epoch, id| {
                let mut query = query.clone();
                query[1] = id;
                let deadline = Instant::now() + Duration::from_secs(3);
                let reply = pool.query(epoch, &endpoint, &query, deadline, || {
                    connects.set(connects.get() + 1);
                    let socket = TcpStream::connect(address).unwrap();
                    connect_https_with(&connector, DeadlineStream(socket, deadline), host)
                });
                if let Ok(reply) = reply.as_ref() {
                    assert!(crate::dns_forwarder::same_id(reply, &query));
                }
                reply
            };
            pool.reset(1);
            assert!(ask(1, 1).is_ok());
            assert!(ask(1, 2).is_ok());
            assert_eq!(connects.get(), 1, "two requests used the same socket");
            assert!(ask(1, 3).is_ok());
            assert_eq!(connects.get(), 2, "the closed idle connection was replaced");
            assert!(pool.expire().is_some());
            pool.reset(2);
            assert!(pool.expire().is_none(), "old idle sockets are dropped immediately");
            assert_eq!(ask(1, 4), Err(QueryError::ServerFailure), "a retired query cannot open a socket");
            assert!(ask(2, 5).is_ok());
            assert_eq!(connects.get(), 3);
            assert!(pool.expire().is_none(), "Connection: close is not pooled");
        }).unwrap().join().unwrap();
        server.join().unwrap();
    }
}
