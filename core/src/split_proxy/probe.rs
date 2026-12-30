//! A proxy checked on request (§69.8): the App's editor before saving,
//! and its pages while they are open. One connection, closed at once:
//! reach the proxy, complete its handshake (and password), then, when a
//! site is given, ask the proxy to open it and wait for the site's first
//! answer to a TLS hello (§70.7): the time is what opening a site through
//! the proxy takes, the same measure for every kind of proxy, and a proxy
//! that says "connected" before the site answered (Hysteria2's fast open)
//! cannot pass a site it cannot reach. The site gets that hello only.

use super::protocol::{connect_proxy, http_connect, socks5_hello, socks5_request, HTTP_NOT_A_PROXY, PROXY_CLOSED};
use super::{Kind, Server, Target};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use crate::rule_dns::Config as DnsConfig;

/// How long the site gets to answer the hello through the proxy.
const SITE_ANSWER: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// The saved managed client is waiting for its network or handshake.
    Pending,
    /// The proxy answered; the site (when given) opened through it.
    Ok,
    /// The proxy works, but it could not open the site.
    Warn,
    /// Unreachable, not this kind of proxy, or the password was refused.
    Fail,
}

impl Level {
    pub fn word(self) -> &'static str {
        match self { Level::Pending => "pending", Level::Ok => "ok", Level::Warn => "warn", Level::Fail => "fail" }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub level: Level,
    pub text: String,
    /// Time to the site's first TLS response, if measured.
    pub millis: Option<u64>,
}

/// The port asked of the proxy for the site: the common one.
const SITE_PORT: u16 = 443;
/// One lookup through the proxy gets what the forwarder gives it (§八十三).
const DNS_BUDGET: Duration = Duration::from_secs(2);

/// `dns`: the route's own DNS (§八十三). Then the site is opened the way
/// traffic opens it: that DNS is asked through the proxy, and the proxy is
/// asked for the answered address with the name in the TLS hello. Only the
/// fallback to the proxy's own resolution sends the name.
pub fn probe(server: &Server, site: Option<&str>, dns: Option<&DnsConfig>) -> Probe {
    let site = site.map(str::trim).filter(|s| !s.is_empty());
    let Some(site) = site else { return open(server, None) };
    let Some(dns) = dns else { return open(server, Some((site, Target::Name(site.to_owned())))) };
    let started = Instant::now();
    match lookup(server, site, dns) {
        Ok(target) => {
            let looked_up = started.elapsed().as_millis();
            let mut result = open(server, Some((site, target)));
            if result.millis.is_some() { result.text = format!("{}（自定义 DNS 查询 {looked_up} ms）", result.text); }
            result
        }
        Err(reason) => {
            // The lookup went through the proxy: say "unreachable" or a
            // refused password the way a check without DNS says it.
            let handshake = open(server, None);
            if handshake.level != Level::Ok { return handshake; }
            Probe { level: Level::Warn, text: format!("代理可用，但经它的自定义 DNS 查不到 {site}：{reason}"), millis: None }
        }
    }
}

/// The site's address from the route's DNS, through the proxy, with the
/// same order, fallback and address choice as the forwarder. The tunnel
/// fallback belongs to the background service's session and is not tried.
fn lookup(server: &Server, site: &str, dns: &DnsConfig) -> Result<Target, String> {
    use crate::dns_forwarder::{address_query, answer_addresses, needs_fallback};
    use crate::rule_dns::{exchange_endpoint, Endpoint, FallbackTarget};
    let policy = dns.compile().ok_or("自定义 DNS 设置无效")?;
    let query = address_query(site).ok_or("网站名无效")?;
    // Outside the forwarder: the proxy's own name resolves the way the
    // handshake resolves it (connect_proxy), never through this rule.
    let send = |endpoint: &Endpoint, deadline: Instant|
        super::Routing::query_dns_server(server.clone(), endpoint, &query, deadline, |host| Some(host.to_owned()));
    let mut reply = policy.exchange(&query, 0, DNS_BUDGET, &send);
    if let Some(target) = policy.fallback.as_ref().filter(|_| needs_fallback(&query, reply.as_deref())) {
        match target {
            FallbackTarget::RouteDefault => return Ok(Target::Name(site.to_owned())),
            FallbackTarget::Tunnel => {}
            FallbackTarget::Custom(endpoint) => reply = exchange_endpoint(&query, endpoint, DNS_BUDGET, &send).ok().or(reply),
        }
    }
    let reply = reply.ok_or("DNS 没有回应")?;
    let flags = *reply.get(3).ok_or("DNS 查询失败")?;
    match flags & 0x0f {
        0 => {}
        3 => return Err("域名不存在".into()),
        _ => return Err("DNS 查询失败".into()),
    }
    answer_addresses(&reply, &query).unwrap_or_default().into_iter()
        .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !super::is_fake(*ip))
        .map(Target::Ip).ok_or_else(|| "DNS 没有给出可用的地址".into())
}

/// One connection: the handshake, then (with a site) the site through it.
fn open(server: &Server, site: Option<(&str, Target)>) -> Probe {
    let started = Instant::now();
    let done = |level, text| Probe { level, text, millis: None };
    let answered = |site| Probe {
        level: Level::Ok,
        text: format!("经代理打开 {site} 正常"),
        millis: Some(started.elapsed().as_millis() as u64),
    };
    let mut stream = match connect_proxy(server) {
        Ok(stream) => stream,
        Err(reason) => return done(Level::Fail, reason),
    };
    match server.kind {
        Kind::Socks5 => {
            if let Err(reason) = socks5_hello(&mut stream, server.auth.as_ref()) { return done(Level::Fail, reason); }
            let Some((site, target)) = site else {
                return done(Level::Ok, if server.auth.is_some() { "代理握手通过，用户名密码正确，未检测网站".into() } else { "代理握手通过，未检测网站".into() });
            };
            match socks5_request(&mut stream, 1, &target, SITE_PORT)
                .and_then(|_| site_answers(&mut stream, &[], site)) {
                Ok(()) => answered(site),
                Err(reason) => done(Level::Warn, format!("代理可用，但它打不开 {site}：{reason}")),
            }
        }
        Kind::Http => {
            // An HTTP proxy checks the password only with a request.
            let Some((site, target)) = site else {
                return done(Level::Ok, "代理端口能连上，未检测网站，密码要等用时才核对".into());
            };
            match http_connect(&mut stream, server.auth.as_ref(), &target, SITE_PORT) {
                Ok(early) => match site_answers(&mut stream, &early, site) {
                    Ok(()) => answered(site),
                    Err(reason) => done(Level::Warn, format!("代理可用，但它打不开 {site}：{reason}")),
                },
                Err(reason) if reason.contains("用户名") || reason == HTTP_NOT_A_PROXY || reason == PROXY_CLOSED => done(Level::Fail, reason),
                Err(reason) => done(Level::Warn, format!("代理可用，但它打不开 {site}：{reason}")),
            }
        }
    }
}

/// Sends a TLS hello for `site` through the open tunnel and waits for the
/// first byte of a TLS handshake or alert. `early` is data read with the
/// proxy's reply, before the hello reached the site.
fn site_answers(stream: &mut TcpStream, early: &[u8], site: &str) -> Result<(), String> {
    site_answers_within(stream, early, site, SITE_ANSWER)
}

pub(crate) fn site_answers_within(stream: &mut TcpStream, early: &[u8], site: &str, timeout: Duration) -> Result<(), String> {
    if !early.is_empty() { return Err("收到非预期的网站回应".into()); }
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));
    stream.write_all(&client_hello(site)).map_err(|e| format!("网站没有回应（{e}）"))?;
    let mut first = [0u8; 1];
    match stream.read(&mut first) {
        Ok(1) if matches!(first[0], 0x15 | 0x16) => Ok(()),
        Ok(1) => Err("收到非预期的网站回应".into()),
        Ok(_) => Err("网站没有回应（连接被关闭）".into()),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Err("网站没有回应".into()),
        Err(e) => Err(format!("网站没有回应（{e}）")),
    }
}

/// A plain TLS 1.3 / 1.2 client hello naming `site` (SNI): enough for any
/// HTTPS server to answer. Nothing else of the handshake is ever sent.
pub(crate) fn client_hello(site: &str) -> Vec<u8> {
    fn u16be(out: &mut Vec<u8>, v: usize) { out.extend_from_slice(&(v as u16).to_be_bytes()); }
    let mut random = [0u8; 64];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") { let _ = f.read_exact(&mut random); }
    let host = site.as_bytes();
    let mut ext = Vec::new();
    // server_name
    u16be(&mut ext, 0x0000); u16be(&mut ext, host.len() + 5); u16be(&mut ext, host.len() + 3);
    ext.push(0); u16be(&mut ext, host.len()); ext.extend_from_slice(host);
    // supported_groups: x25519, secp256r1; ec_point_formats: uncompressed
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp384r1_sha384
    ext.extend_from_slice(&[0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03]);
    // ALPN: h2, http/1.1
    ext.extend_from_slice(&[0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08]);
    ext.extend_from_slice(b"http/1.1");
    // supported_versions: TLS 1.3, 1.2
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // key_share: x25519 (any 32 bytes are a public key)
    ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    ext.extend_from_slice(&random[32..64]);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&random[..32]);
    body.push(32);
    body.extend_from_slice(&random[32..64]);
    let suites: [u16; 7] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030];
    u16be(&mut body, suites.len() * 2);
    for suite in suites { body.extend_from_slice(&suite.to_be_bytes()); }
    body.extend_from_slice(&[0x01, 0x00]);
    u16be(&mut body, ext.len());
    body.extend_from_slice(&ext);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    u16be(&mut record, handshake.len());
    record.extend_from_slice(&handshake);
    record
}

/// A site to try from a proxy's rules: the first plain or full name.
pub fn site_from_rules<S: AsRef<str>>(rules: &[S]) -> Option<String> {
    rules.iter().find_map(|rule| {
        let rule = rule.as_ref().trim();
        let name = rule.strip_prefix("full:").or_else(|| rule.strip_prefix("domain:")).unwrap_or(rule);
        let plain = !name.is_empty() && name.contains('.') && !name.contains(['/', ':', '*', ' '])
            && name.parse::<std::net::Ipv4Addr>().is_err()
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
        plain.then(|| name.trim_matches('.').to_ascii_lowercase())
    })
}

/// What the App sends with a check, one item per line: the route's rules
/// and, when the route has its own DNS (§八十三), a "proxydns:<n> <json>"
/// line in the background service's table form. A DNS line that does not
/// parse leaves no site: the name is never sent to the proxy instead.
pub fn site_and_dns<S: AsRef<str>>(lines: &[S]) -> (Option<String>, Option<DnsConfig>) {
    let dns_line = lines.iter().find_map(|line| line.as_ref().trim().strip_prefix("proxydns:")
        .map(|rest| rest.split_once(' ').map_or("", |(_, json)| json.trim()).to_owned()));
    let site = site_from_rules(lines);
    match dns_line {
        None => (site, None),
        Some(json) => match serde_json::from_str::<DnsConfig>(&json) {
            Ok(config) if config.valid() => (site, Some(config)),
            _ => (None, None),
        },
    }
}
