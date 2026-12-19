//! Sites that go through a user-configured SOCKS5 or HTTP CONNECT proxy
//! (DESIGN.md §六十九). Same rule syntax and parser as the split list
//! (`SplitRules`); only the destination differs.
//!
//! - The App sends the proxies inside the split list: "proxy:<n> socks5|http
//!   <host> <port> [<user> <password>]" (percent-encoded) declares proxy n,
//!   "via:<n>:<rule>" sends a rule to it (names, site lists, and geoip as
//!   "ipcidr:" ranges matched against the DNS answer), "vianet:<n>:<cidr>"
//!   a network the user wrote (also routed, for connections by address).
//!   An older service ignores all three (they contain ':'), so those sites
//!   stay in the VPN there; never direct.
//! - Order: exit protection > proxy name rules > the direct list's names >
//!   proxy address rules > the direct list's addresses > the VPN.
//! - A name matched by a name rule is answered with an address of our own
//!   from 198.19.128.0/17 and never asked of any DNS server: the proxy
//!   resolves it. A name matched by its answer's address (geoip, networks)
//!   was resolved through the VPN's DNS like any VPN name, then answered
//!   with our address. The proxy is always given the NAME.
//! - The proxy tunnel routes the fake range and selected networks to this
//!   service. TCP is translated through the kernel stack and UDP is relayed
//!   through SOCKS5 (HTTP CONNECT only carries TCP).
//! - Fail closed: no mapping, a rule that changed, a missing proxy, a proxy
//!   that does not answer or refuses — the app's connection is reset.
//!   Nothing that matched a proxy rule is ever sent direct or into the VPN.
//! - The connection to the proxy itself follows the ordinary split. A proxy
//!   address that is itself proxied is refused (it would loop).

use crate::dns_forwarder::{cidr_range, SplitRules};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub(crate) mod link;
pub mod managed;
pub(crate) mod owner;
mod probe;
mod protocol;
pub mod redirect;
mod relay;
mod tun_packet;
pub(crate) mod tunnel;
pub mod uri;
pub use managed::{ManagedKind, ManagedSpec, NodeEntrance};
pub use probe::{probe, site_and_dns, site_from_rules, Level, Probe};
pub use protocol::{
    http_connect, open_through, open_through_classified, socks5_connect, udp_associate, udp_unwrap,
    udp_wrap, RetryClass,
};
pub use redirect::RedirectSession;
pub use relay::{Listener, Proto};
pub use uri::hysteria2::HysteriaSpec;
pub use uri::trojan::TrojanSpec;
#[cfg(test)]
use relay::FixtureDestination;

/// The answers' range: the upper half of 198.19/16 in the benchmarking
/// block, never routed publicly. Proxy tools' own TUN modes commonly take
/// 198.18.0.0/15 or 198.18.0.0/16; this narrower route wins over the first
/// and does not overlap the second.
pub const FAKE_NETWORK: &str = "198.19.128.0/17";
const FAKE_BASE: u32 = 0xC613_8000;
const FAKE_SIZE: u32 = 1 << 15;
// The last /29 belongs to the proxy tunnel, including its self-test target.
const FAKE_LAST_OFFSET: u32 = FAKE_SIZE - 8 - 1;
/// Applications re-ask within a minute; the mapping itself lives longer.
pub const ANSWER_TTL: u32 = 60;
/// Names kept at most; the least recently used go first.
const MAX_NAMES: usize = 8192;
const MAX_PROXIES: usize = 64;
/// A failure is shown on the panel this long and logged once per this.
const NOTICE_FOR: Duration = Duration::from_secs(60);
/// A proxy DNS answer an application still uses after its lifetime keeps
/// serving this long (serve-stale, RFC 8767): the application re-asks soon
/// and gets a fresh one, instead of a refused page (DESIGN §112.8).
const STALE_PIN_FOR: Duration = Duration::from_secs(30 * 60);
/// How long a proxy's last success or failure is reported (§69.8).
const HEALTH_FOR: Duration = Duration::from_secs(600);
/// After a failed connection, how long a proxy's backup goes first (§4.2).
const FALLBACK_FOR: Duration = Duration::from_secs(60);

pub fn is_fake(ip: Ipv4Addr) -> bool {
    u32::from(ip) & !(FAKE_SIZE - 1) == FAKE_BASE
}

/// A pinned proxy DNS answer still serves: within its lifetime, or past it
/// by less than `STALE_PIN_FOR`.
fn pin_usable(expires: Instant, now: Instant) -> bool {
    expires >= now || now.duration_since(expires) < STALE_PIN_FOR
}

/// Not a website: the proxy tunnel's own /29 (its address, its peer, the
/// self-test target) and multicast or broadcast. Some program on the Mac
/// connects to these now and then; refusing them is right, reporting
/// them as "a site failed" was not (DESIGN §112.7).
pub fn not_a_site(ip: Ipv4Addr) -> bool {
    (is_fake(ip) && u32::from(ip) - FAKE_BASE > FAKE_LAST_OFFSET)
        || ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Socks5, Http }

/// Where a connection goes: the site's name (the proxy resolves it), or
/// an address in a network the user wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target { Name(String), Ip(Ipv4Addr) }

impl Target {
    pub fn label(&self) -> String {
        match self { Target::Name(n) => n.clone(), Target::Ip(ip) => ip.to_string() }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Server {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    /// Username and password (SOCKS5 RFC 1929, HTTP Basic).
    pub auth: Option<(String, String)>,
}

/// Never print the password (logs, panics).
impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.label(), if self.auth.is_some() { " (with password)" } else { "" })
    }
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl Server {
    /// "socks5|http <host> <port> [<user> <password>]", percent-encoded
    /// as in the split list (the App's checks use the same line).
    pub fn parse(text: &str) -> Option<Server> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let kind = match *fields.first()? { "socks5" => Kind::Socks5, "http" => Kind::Http, _ => return None };
        let host = fields.get(1)?.trim_matches(|c| c == '[' || c == ']').to_owned();
        let port: u16 = fields.get(2)?.parse().ok().filter(|p| *p > 0)?;
        let valid = !host.is_empty() && host.len() <= 253
            && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':'));
        let auth = match fields.len() {
            3 => None,
            5 => {
                let (user, password) = (percent_decode(fields[3])?, percent_decode(fields[4])?);
                let fits = |s: &str| !s.is_empty() && s.len() <= 255;
                if !fits(&user) || !fits(&password) { return None; }
                Some((user, password))
            }
            _ => return None,
        };
        valid.then_some(Server { kind, host, port, auth })
    }

    pub fn label(&self) -> String {
        let kind = match self.kind { Kind::Socks5 => "SOCKS5", Kind::Http => "HTTP" };
        if self.host.contains(':') { format!("{kind} [{}]:{}", self.host, self.port) } else { format!("{kind} {}:{}", self.host, self.port) }
    }
}

fn clean(name: &str) -> String {
    name.trim_matches('.').to_ascii_lowercase()
}

fn proxy_index(text: &str) -> Option<usize> {
    text.parse::<usize>().ok().filter(|n| *n < MAX_PROXIES)
}

fn parse_health_key(text: &str) -> Option<u128> {
    if text.len() != 36 { return None; }
    u128::from_str_radix(&text.replace('-', ""), 16).ok()
}

/// The proxies and their rules, in the App's order: the first proxy whose
/// rules match takes the site.
#[derive(Default, Debug)]
pub struct Table {
    /// None: declared badly, not at all, or managed by the shared proxy engine.
    /// Its sites are refused unless a managed local backend is registered.
    servers: Vec<Option<Server>>,
    /// Managed sing-box proxies (Trojan, Hysteria2, VLESS-Reality, AnyTLS,
    /// SS2022, TUIC, VMess-WS), keyed by the App's proxy index.
    managed: BTreeMap<usize, Arc<ManagedSpec>>,
    /// Proxy n's backup when n cannot be reached (spec/trojan-proxy.md §4.2).
    fallbacks: BTreeMap<usize, usize>,
    health_keys: BTreeMap<usize, u128>,
    dns: BTreeMap<usize, Arc<crate::rule_dns::Policy>>,
    groups: Vec<(usize, SplitRules)>,
    /// Networks the user wrote, routed here for connections by address.
    networks: Vec<(usize, String, (u32, u32))>,
}

impl Table {
    pub fn parse<S: AsRef<str>>(list: &[S]) -> Table {
        let mut servers: BTreeMap<usize, Option<Server>> = BTreeMap::new();
        let mut managed: BTreeMap<usize, Arc<ManagedSpec>> = BTreeMap::new();
        let mut fallbacks: BTreeMap<usize, usize> = BTreeMap::new();
        let mut rules: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        let mut networks = Vec::new();
        let mut health_keys = BTreeMap::new();
        let mut dns = BTreeMap::new();
        for raw in list {
            let line = raw.as_ref().trim();
            if let Some(rest) = line.strip_prefix("proxy:") {
                let (index, server) = rest.split_once(' ').unwrap_or((rest, ""));
                if let Some(n) = proxy_index(index) {
                    managed.remove(&n);
                    if let Some(spec) = ManagedSpec::parse_rule_line(server) {
                        servers.insert(n, None);
                        managed.insert(n, Arc::new(spec));
                    } else {
                        servers.insert(n, Server::parse(server));
                    }
                }
            } else if let Some(rest) = line.strip_prefix("fallback:") {
                if let Some((n, m)) = rest.split_once(':').and_then(|(n, m)| Some((proxy_index(n)?, proxy_index(m.trim())?))) {
                    if n != m { fallbacks.insert(n, m); }
                }
            } else if let Some(rest) = line.strip_prefix("proxyhealth:") {
                if let Some((index, key)) = rest.split_once(' ') {
                    if let (Some(n), Some(key)) = (proxy_index(index), parse_health_key(key)) {
                        health_keys.insert(n, key);
                    }
                }
            } else if let Some(rest) = line.strip_prefix("proxydns:") {
                if let Some((index, config)) = rest.split_once(' ') {
                    if let (Some(index), Ok(config)) = (proxy_index(index), serde_json::from_str::<crate::rule_dns::Config>(config)) {
                        if let Some(policy) = config.compile() { dns.insert(index, Arc::new(policy)); }
                    }
                }
            } else if let Some(rest) = line.strip_prefix("vianet:") {
                if let Some((n, cidr)) = rest.split_once(':').and_then(|(i, c)| Some((proxy_index(i)?, c))) {
                    if crate::direct_routes::is_network(cidr) && cidr_range(cidr).is_some() {
                        networks.push((n, cidr.to_owned()));
                        rules.entry(n).or_default().push(format!("ipcidr:{cidr}"));
                    }
                }
            } else if let Some(rest) = line.strip_prefix("via:") {
                if let Some((n, rule)) = rest.split_once(':').and_then(|(i, r)| Some((proxy_index(i)?, r))) {
                    rules.entry(n).or_default().push(rule.to_owned());
                }
            }
        }
        let size = servers.keys().chain(rules.keys()).max().map_or(0, |n| n + 1);
        let groups: Vec<_> = rules.into_iter().map(|(n, list)| (n, SplitRules::new(&list))).collect();
        let mut routed = Vec::new();
        for (index, matcher) in &groups {
            let written = networks.iter().filter(|(n, _)| n == index).map(|(_, cidr)| cidr.as_str());
            routed.extend(matcher.effective_networks(written).into_iter()
                .filter_map(|cidr| {
                    let range = cidr_range(&cidr)?;
                    Some((*index, cidr, range))
                }));
        }
        // One step only: a backup that has a backup itself is used as is,
        // and a pair pointing at each other keeps neither (no loops).
        let pairs = fallbacks.clone();
        fallbacks.retain(|n, m| pairs.get(m) != Some(n));
        let mut table = Table { servers: vec![None; size], managed, fallbacks, health_keys, dns, groups, networks: routed };
        for (n, server) in servers { table.servers[n] = server; }
        table
    }

    pub fn managed_specs(&self) -> BTreeMap<usize, ManagedSpec> {
        self.managed.iter().map(|(&idx, spec)| (idx, (**spec).clone())).collect()
    }

    /// Managed proxies actually referenced by at least one rule group or by an
    /// active proxy's one-hop fallback (unreferenced declarations never spawn).
    pub fn active_managed_specs(&self) -> BTreeMap<usize, ManagedSpec> {
        let mut active = std::collections::HashSet::new();
        for (idx, _) in &self.groups {
            active.insert(*idx);
            if let Some(backup) = self.fallback(*idx) {
                active.insert(backup);
            }
        }
        self.managed
            .iter()
            .filter(|(idx, _)| active.contains(idx))
            .map(|(&idx, spec)| (idx, (**spec).clone()))
            .collect()
    }

    pub(crate) fn index_for_health_key(&self, hex_lower: &str) -> Option<usize> {
        let key = u128::from_str_radix(hex_lower, 16).ok()?;
        self.health_keys.iter().find_map(|(&idx, &v)| (v == key).then_some(idx))
    }

    /// Proxy n's backup (§4.2), if it names a proxy that exists.
    pub(crate) fn fallback(&self, n: usize) -> Option<usize> {
        self.fallbacks.get(&n).copied().filter(|m| self.declared(*m))
    }

    /// Whether proxy n is declared (any kind), valid or not.
    fn declared(&self, n: usize) -> bool {
        self.server(n).is_some() || self.managed.contains_key(&n)
    }

    pub fn is_empty(&self) -> bool { self.groups.is_empty() }

    /// The proxy rules' whole names, each once, in rule order (§93.3).
    pub(crate) fn exact_names(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        self.groups.iter().flat_map(|(_, rules)| rules.exact_names())
            .filter(|name| seen.insert(*name)).map(str::to_owned).collect()
    }

    /// Which proxy takes `name` by its name rules (trimmed, lowercased).
    fn named_route(&self, name: &str, addresses: &[Ipv4Addr]) -> Option<(usize, bool)> {
        self.groups.iter().find(|(_, rules)| rules.matches_name(name)
            && !addresses.iter().any(|ip| rules.excludes_ip(*ip)))
            .map(|(n, rules)| (*n, rules.has_ip_exceptions()))
    }

    pub(crate) fn check_proxies(&self) -> Vec<usize> {
        self.groups.iter().map(|(index, _)| *index).collect()
    }

    pub(crate) fn dns_policies(&self) -> impl Iterator<Item = (usize, Arc<crate::rule_dns::Policy>)> + '_ {
        self.groups.iter().filter_map(|(index, _)| self.dns.get(index).map(|policy| (*index, policy.clone())))
    }

    fn dns_for_name(&self, name: &str) -> Option<(usize, &Arc<crate::rule_dns::Policy>)> {
        if self.dns.is_empty() { return None; }
        let (index, needs_addresses) = self.named_route(name, &[])?;
        if needs_addresses { return None; }
        Some((index, self.dns.get(&index)?))
    }

    pub(crate) fn needs_dns_to_route(&self, name: &str) -> bool {
        match self.named_route(name, &[]) {
            Some((_, needs_addresses)) => needs_addresses,
            None => self.groups.iter().any(|(_, rules)| rules.has_ranges() && !rules.excludes_name(name)),
        }
    }

    #[cfg(test)]
    fn route_name(&self, name: &str) -> Option<usize> {
        self.named_route(name, &[]).map(|(n, _)| n)
    }

    /// Which proxy takes a name whose answer holds these addresses.
    fn route_addresses(&self, name: &str, addresses: &[Ipv4Addr]) -> Option<usize> {
        self.groups.iter().find(|(_, rules)| rules.has_ranges() && !rules.excludes_name(name)
            && !addresses.iter().any(|ip| rules.excludes_ip(*ip))
            && addresses.iter().any(|ip| rules.contains(*ip))).map(|(n, _)| *n)
    }

    fn route_target(&self, name: &str, addresses: &[Ipv4Addr], include_address_rules: bool) -> Option<usize> {
        self.named_route(name, addresses)
            .filter(|(_, needs_addresses)| !needs_addresses || !addresses.is_empty())
            .map(|(n, _)| n)
            .or_else(|| include_address_rules.then(|| self.route_addresses(name, addresses)).flatten())
    }

    /// Which proxy takes a connection made straight to `ip` (only the
    /// networks the user wrote are routed here).
    pub(crate) fn route_ip(&self, ip: Ipv4Addr) -> Option<usize> {
        let v = u32::from(ip);
        self.networks.iter().find(|(_, _, (lo, hi))| *lo <= v && v <= *hi).map(|(n, _, _)| *n)
    }

    pub(crate) fn server(&self, n: usize) -> Option<&Server> {
        self.servers.get(n).and_then(Option::as_ref)
    }

    /// The networks to route to this service, in order, without repeats.
    pub fn networks(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (_, cidr, _) in &self.networks { if !out.contains(cidr) { out.push(cidr.clone()); } }
        out
    }

    /// The proxies' own servers written as IPv4 addresses (native and managed):
    /// never routed back here, even inside a written network.
    pub fn server_addresses(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = self.servers.iter().flatten().map(|s| s.host.as_str())
            .chain(self.managed.values().map(|s| s.host()))
            .filter_map(|host| host.parse().ok())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Ports of proxies running on this Mac: their own connections come
    /// back here and must not be sent to them again.
    fn local_ports(&self) -> Vec<u16> {
        let mut out: Vec<u16> = self.servers.iter().flatten()
            .filter(|s| s.host == "localhost" || s.host == "::1" || s.host.starts_with("127."))
            .map(|s| s.port).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// UDP is redirected only when some proxy can carry it (SOCKS5 or managed protocols).
    pub fn carries_udp(&self) -> bool {
        self.servers.iter().flatten().any(|s| s.kind == Kind::Socks5) || !self.managed.is_empty()
    }
}

struct Entry { name: String, addresses: Vec<Ipv4Addr>, used: Instant, pin: Option<Pin> }

#[derive(Clone)]
struct Pin {
    policy: std::sync::Weak<crate::rule_dns::Policy>,
    expires: Instant,
    /// None records an explicit fallback to the proxy's own DNS.
    ip: Option<Ipv4Addr>,
}

#[derive(Default)]
struct Pool {
    by_name: HashMap<String, u32>,
    by_offset: HashMap<u32, Entry>,
    next: u32,
}

impl Pool {
    /// `addresses`: the real answer when the name was matched by address
    /// (empty for a name rule).
    fn assign(&mut self, name: &str, addresses: &[Ipv4Addr], now: Instant) -> Ipv4Addr {
        self.assign_with_pin(name, addresses, now, None)
    }

    fn assign_with_pin(&mut self, name: &str, addresses: &[Ipv4Addr], now: Instant, pin: Option<Pin>) -> Ipv4Addr {
        if let Some(&offset) = self.by_name.get(name) {
            if let Some(entry) = self.by_offset.get_mut(&offset) {
                entry.used = now;
                if pin.is_some() || !addresses.is_empty() { entry.addresses = addresses.to_vec(); }
                entry.pin = pin;
            }
            return Ipv4Addr::from(FAKE_BASE + offset);
        }
        if self.by_offset.len() >= MAX_NAMES {
            // Down to 7/8 in one pass, oldest first.
            let mut by_age: Vec<_> = self.by_offset.iter().map(|(o, e)| (e.used, *o)).collect();
            by_age.sort_unstable();
            for (_, offset) in by_age.into_iter().take(MAX_NAMES / 8) {
                if let Some(entry) = self.by_offset.remove(&offset) { self.by_name.remove(&entry.name); }
            }
        }
        // Walk the whole range before reusing an address, so a forgotten
        // name's address is not handed to another name soon after.
        let offset = loop {
            self.next = self.next % FAKE_LAST_OFFSET + 1;
            if !self.by_offset.contains_key(&self.next) { break self.next; }
        };
        self.by_name.insert(name.to_owned(), offset);
        self.by_offset.insert(offset, Entry { name: name.to_owned(), addresses: addresses.to_vec(), used: now, pin });
        Ipv4Addr::from(FAKE_BASE + offset)
    }

    fn entry(&mut self, ip: Ipv4Addr, now: Instant) -> Option<(String, Vec<Ipv4Addr>, Option<Pin>)> {
        if !is_fake(ip) { return None; }
        let entry = self.by_offset.get_mut(&(u32::from(ip) - FAKE_BASE))?;
        entry.used = now;
        Some((entry.name.clone(), entry.addresses.clone(), entry.pin.clone()))
    }

    fn knows(&self, name: &str) -> bool { self.by_name.contains_key(name) }
}

/// The real addresses of a name by the ordinary split (proxy rules
/// skipped), for a local proxy's own connections.
pub type Resolver = Arc<dyn Fn(&str) -> Vec<Ipv4Addr> + Send + Sync>;

/// How long the processes behind local proxies' ports are remembered.
const LOCAL_PIDS_FOR: Duration = Duration::from_secs(30);

#[derive(Clone)]
enum ManagedProxy {
    /// Configured and ready to start on demand when the first matching flow or
    /// probe arrives (zero child processes while unused or idle).
    Standby,
    Ready {
        server: Server,
        tunnel_server: Option<Server>,
        server_ip: Ipv4Addr,
        ports: String,
        lease: Option<Arc<managed::GenerationLease>>,
    },
    Unavailable(String),
}

/// Where the relay sends one redirected connection (§69, §71).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RouteVia {
    Proxy {
        server: Server,
        index: usize,
        health_key: Option<(u128, u64)>,
        /// Exact managed node identity (host, port, credentials, TLS/protocol)
        /// so replacing a node or rotating credentials at the same index never
        /// matches as the same route during reroute.
        managed_spec: Option<Arc<ManagedSpec>>,
    },
    /// Managed proxy currently parked in zero-child Standby; started on demand
    /// by worker threads so the TUN packet loop never blocks.
    ManagedStandby {
        index: usize,
        health_key: Option<(u128, u64)>,
        managed_spec: Option<Arc<ManagedSpec>>,
    },
    /// Proxy-only mode: a protected site not matched by any proxy (§71 D2).
    Local,
}

impl RouteVia {
    pub(crate) fn same_route(&self, other: &Self) -> bool {
        match (self, other) {
            (RouteVia::Local, RouteVia::Local) => true,
            (
                RouteVia::Proxy { server: s1, index: i1, managed_spec: None, .. },
                RouteVia::Proxy { server: s2, index: i2, managed_spec: None, .. },
            ) => i1 == i2 && s1 == s2,
            (
                RouteVia::Proxy { index: i1, managed_spec: Some(m1), .. }
                | RouteVia::ManagedStandby { index: i1, managed_spec: Some(m1), .. },
                RouteVia::Proxy { index: i2, managed_spec: Some(m2), .. }
                | RouteVia::ManagedStandby { index: i2, managed_spec: Some(m2), .. },
            ) => i1 == i2 && m1 == m2,
            _ => false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ResolvedTarget {
    pub target: Target,
    pub via: RouteVia,
    pub pin: Option<Ipv4Addr>,
    /// Real IPv4 addresses known from DNS (address rules or local protected).
    pub resolved_ips: Vec<Ipv4Addr>,
}

impl ResolvedTarget {
    pub(crate) fn dial_target(&self) -> std::borrow::Cow<'_, Target> {
        match self.pin {
            Some(ip) => std::borrow::Cow::Owned(Target::Ip(ip)),
            None => std::borrow::Cow::Borrowed(&self.target),
        }
    }
}

impl Routing {
    fn retire_pool(&self) -> Pool {
        let mut pool = std::mem::take(&mut *self.pool.lock().unwrap());
        for entry in pool.by_offset.values_mut() {
            entry.pin = None;
            entry.addresses = Vec::new();
        }
        pool
    }
}

/// Shared by the DNS forwarder (answers) and the listener (connections).
#[derive(Default)]
pub struct Routing {
    table: RwLock<Arc<Table>>,
    relay_connections: Mutex<Option<crate::reroute::RelayConnections>>,
    /// Runtime backends for managed Hysteria2 proxies (local SOCKS5 + remote IP).
    managed: Mutex<HashMap<usize, ManagedProxy>>,
    resolver: RwLock<Option<Resolver>>,
    /// Exit protection gate attached to this relay (§71).
    egress: RwLock<Option<crate::egress_control::RelayGate>>,
    /// True in proxy-only mode when non-proxied protected sites also pass
    /// through this relay (LocalPolicy::Probe / Block, §71 D2).
    local_egress: std::sync::atomic::AtomicBool,
    /// Processes listening on local proxies' ports, and when looked up.
    local_pids: Mutex<Option<(Instant, Vec<u16>, Vec<i32>)>>,
    /// Harnesses whose stand-in proxies share the test's own process.
    same_process_proxies: std::sync::atomic::AtomicBool,
    pool: Mutex<Pool>,
    notice: Mutex<Option<(Instant, String)>>,
    logged: Mutex<HashMap<String, Instant>>,
    connections: AtomicU64,
    /// Proxies with a backup that failed a connection, until when their
    /// backup takes their sites first (§4.2).
    down: Mutex<HashMap<usize, Instant>>,
    /// Per proxy (the App's index): the last connection that opened
    /// through it, and the last that did not, with why.
    health: Mutex<HashMap<usize, Health>>,
    health_generation: AtomicU64,
    /// The proxy servers' addresses this relay connected to, per proxy,
    /// and when: the connections page marks those connections (§69.12).
    upstreams: Mutex<HashMap<std::net::SocketAddr, (usize, Instant)>>,
    /// Bytes forwarded through proxies so far, by the road the proxy is
    /// reached on (§69.17): [to the apps, to the proxies] for each.
    traffic: [[AtomicU64; 2]; 3],
}

/// The road to a proxy server: the panel takes proxied bytes out of the
/// speed of that road, so nothing counts twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leg { Direct = 0, Vpn = 1, Local = 2 }

impl Leg {
    pub(crate) fn of(peer: std::net::IpAddr) -> Leg {
        if peer.is_loopback() { return Leg::Local; }
        match crate::connections::route_interface(&peer.to_string()) {
            Some(name) if name == "lo0" || tunnel::is_proxy_interface(&name) => Leg::Local,
            Some(name) if name.starts_with("utun") || name.starts_with("ipsec") || name.starts_with("ppp") => Leg::Vpn,
            _ => Leg::Direct,
        }
    }
}

#[derive(Default, Clone)]
struct Health { key: Option<u128>, ok: Option<f64>, failed: Option<(f64, String)> }


pub(crate) type Refusal = (String, String);

impl Routing {
    fn set_relay_connections(&self, connections: crate::reroute::RelayConnections) {
        *self.relay_connections.lock().unwrap() = Some(connections);
    }

    pub(crate) fn relay_connections(&self) -> crate::reroute::RelayedSockets {
        self.relay_connections.lock().unwrap().as_ref().map_or_else(Default::default, |snapshot| snapshot())
    }

    pub(crate) fn takes_real_address<'a>(
        &self, ip: Ipv4Addr, mut names: impl Iterator<Item = &'a str>, rules: &crate::dns_forwarder::SplitRules, protected: bool,
    ) -> bool {
        let table = self.table();
        if table.server_addresses().contains(&ip) { return false; }
        tunnel::routes_address(ip).unwrap_or_else(|| table.route_ip(ip).is_some()) || (protected && self.local_egress_active())
            || names.any(|name| table.route_target(name, &[ip], rules.direct_name(name).is_none()).is_some())
    }

    pub fn new(table: Table) -> Arc<Routing> {
        let routing = Routing::default();
        *routing.table.write().unwrap() = Arc::new(table);
        Arc::new(routing)
    }

    pub fn set_table(&self, mut table: Table) {
        let active: std::collections::HashSet<usize> = table.managed.keys().copied().collect();
        self.managed.lock().unwrap().retain(|k, _| active.contains(k));
        let changed: Vec<usize>;
        {
            let mut current = self.table.write().unwrap();
            let max_len = current.servers.len().max(table.servers.len());
            changed = (0..max_len)
                .filter(|&i| {
                    current.servers.get(i) != table.servers.get(i)
                        || current.managed.get(&i) != table.managed.get(&i)
                        || current.health_keys.get(&i) != table.health_keys.get(&i)
                })
                .collect();
            for (index, policy) in &mut table.dns {
                if let Some(previous) = current.dns.get(index).filter(|previous| previous.config == policy.config) {
                    if current.health_keys.get(index) == table.health_keys.get(index)
                        && current.servers.get(*index) == table.servers.get(*index)
                        && current.managed.get(index) == table.managed.get(index)
                    {
                        *policy = previous.clone();
                    }
                }
            }
            *current = Arc::new(table);
        }
        if !changed.is_empty() {
            let mut down = self.down.lock().unwrap();
            for i in changed {
                down.remove(&i);
            }
        }
        if let Some(gate) = self.egress.read().unwrap().as_ref() {
            gate.invalidate_all();
        }
    }

    /// Registers a running managed backend for proxy `n` (tests & simple fixtures).
    pub fn set_managed_ready(&self, n: usize, server: Server, server_ip: Ipv4Addr, ports: String) {
        if !server_ip.is_unspecified() { crate::network_snapshot::managed_proxy_target(server_ip); }
        self.managed.lock().unwrap().insert(n, ManagedProxy::Ready {
            server,
            tunnel_server: None,
            server_ip,
            ports,
            lease: None,
        });
        if let Some(gate) = self.egress.read().unwrap().as_ref() {
            gate.invalidate_path(crate::egress_control::EgressPath::Proxy(n));
        }
    }

    /// Registers a managed entrance from the shared engine (with optional Trojan
    /// VPN-tunnel entrance and generation lease for in-flight stream draining).
    pub fn set_managed_ready_entrance(&self, n: usize, entrance: NodeEntrance) {
        if !entrance.server_ip.is_unspecified() {
            crate::network_snapshot::managed_proxy_target(entrance.server_ip);
        }
        self.managed.lock().unwrap().insert(n, ManagedProxy::Ready {
            server: entrance.local,
            tunnel_server: entrance.tunnel,
            server_ip: entrance.server_ip,
            ports: entrance.ports,
            lease: Some(entrance.lease),
        });
        if let Some(gate) = self.egress.read().unwrap().as_ref() {
            gate.invalidate_path(crate::egress_control::EgressPath::Proxy(n));
        }
    }

    /// Marks managed proxy `n` as configured and parked in on-demand Standby
    /// (zero child process until the first matching stream or probe arrives).
    pub fn set_managed_standby(&self, n: usize) {
        self.managed.lock().unwrap().insert(n, ManagedProxy::Standby);
    }

    /// Marks managed Hysteria2 proxy `n` unavailable with a plain-Chinese reason (fail closed).
    pub fn set_managed_unavailable(&self, n: usize, reason: String) {
        self.managed.lock().unwrap().insert(n, ManagedProxy::Unavailable(reason));
        if let Some(gate) = self.egress.read().unwrap().as_ref() {
            gate.invalidate_path(crate::egress_control::EgressPath::Proxy(n));
        }
    }

    /// Attach or detach the exit-protection gate for this relay (§71).
    pub fn set_egress(self: &Arc<Self>, gate: Option<crate::egress_control::RelayGate>, local_egress: bool) {
        if let Some(prev) = self.egress.read().unwrap().as_ref() {
            prev.set_relay_opener(None);
        }
        self.local_egress.store(local_egress, Ordering::Release);
        if let Some(ref g) = gate {
            let weak = Arc::downgrade(self);
            let opener: crate::egress_control::RelayOpener = Arc::new(move |path, host, peer_ip| {
                let Some(routing) = weak.upgrade() else {
                    return Err("代理转发已停止".into());
                };
                routing.open_for_probe(path, host, peer_ip)
            });
            g.set_relay_opener(Some(opener));
        }
        *self.egress.write().unwrap() = gate;
    }

    pub fn local_egress_active(&self) -> bool {
        self.local_egress.load(Ordering::Acquire)
    }

    /// Opens an outbound TCP stream to `host:443` along `path` for one exit check (§71).
    fn open_for_probe(
        &self,
        path: &crate::egress_control::EgressPath,
        host: &str,
        peer_ip: Option<std::net::IpAddr>,
    ) -> Result<(std::net::TcpStream, Vec<u8>, Option<std::net::IpAddr>), String> {
        use crate::egress_control::EgressPath;
        match path {
            EgressPath::Proxy(n) => {
                let (server, _, _guard) = self.acquire_stream_endpoint(*n)?;
                let target = if let Some(std::net::IpAddr::V4(ip)) = peer_ip {
                    Target::Ip(ip)
                } else if !host.is_empty() {
                    Target::Name(host.to_owned())
                } else {
                    return Err("看不到网站名".into());
                };
                let (stream, early) = open_through(&server, &target, 443)?;
                Ok((stream, early, peer_ip))
            }
            EgressPath::Local => {
                let ip = match peer_ip {
                    Some(std::net::IpAddr::V4(ip)) => ip,
                    _ => self.passthrough(&Target::Name(host.to_owned()))
                        .ok_or_else(|| "本地网络解析不到这个网站的地址".to_owned())?,
                };
                let stream = crate::child_io::tcp_connect(
                    &std::net::SocketAddr::from((ip, 443)),
                    Duration::from_secs(4),
                ).map_err(|e| format!("经本地网络连接失败（{e}）"))?;
                protocol::no_sigpipe(&stream);
                Ok((stream, Vec::new(), Some(std::net::IpAddr::V4(ip))))
            }
            EgressPath::Cisco => Err("非代理通道".into()),
        }
    }

    /// Acquires the ready SOCKS5/HTTP endpoint for proxy `n`, starting the shared
    /// managed engine on demand if `n` is parked in `Standby`, and returning an
    /// `ActiveStreamGuard` that prevents idle retirement while this stream lives.
    pub fn acquire_stream_endpoint(
        &self,
        n: usize,
    ) -> Result<(Server, Option<Server>, Option<managed::ActiveStreamGuard>), String> {
        self.acquire_stream_endpoint_checked(n, None)
    }

    /// Acquires the endpoint for proxy `n`, enforcing that `n` still matches
    /// `expected_spec` (when supplied) and atomically rejecting retired leases.
    pub fn acquire_stream_endpoint_checked(
        &self,
        n: usize,
        expected_spec: Option<&ManagedSpec>,
    ) -> Result<(Server, Option<Server>, Option<managed::ActiveStreamGuard>), String> {
        if let Some(want) = expected_spec {
            let table = self.table();
            if table.managed.get(&n).map(Arc::as_ref) != Some(want) {
                return Err("代理配置已更改，请重新连接".to_owned());
            }
        }
        let state = self.managed.lock().unwrap().get(&n).cloned();
        match state {
            Some(ManagedProxy::Ready { server, tunnel_server, lease: Some(lease), .. })
                if lease.is_alive() =>
            {
                if let Some(guard) = lease.try_acquire_stream() {
                    return Ok((server, tunnel_server, Some(guard)));
                }
                // Lease was just sealed for idle retirement: fall through to
                // on-demand startup so we never bind to a terminating child.
                let (ent, guard) =
                    managed::shared().ensure_ready_for_spec(n, expected_spec, Duration::from_secs(5))?;
                Ok((ent.local, ent.tunnel, Some(guard)))
            }
            Some(ManagedProxy::Ready { server, tunnel_server, lease: None, .. }) => {
                Ok((server, tunnel_server, None))
            }
            Some(ManagedProxy::Standby)
            | Some(ManagedProxy::Ready { lease: Some(_), .. }) => {
                let (ent, guard) =
                    managed::shared().ensure_ready_for_spec(n, expected_spec, Duration::from_secs(5))?;
                Ok((ent.local, ent.tunnel, Some(guard)))
            }
            Some(ManagedProxy::Unavailable(reason)) => Err(reason),
            None => self
                .table()
                .server(n)
                .cloned()
                .map(|s| (s, None, None))
                .ok_or_else(|| "规则指向的代理不存在或地址无效".to_owned()),
        }
    }

    fn resolve_via_slot(&self, table: &Table, n: usize) -> Result<RouteVia, String> {
        let health_key = self.health_tag(table, n);
        let managed_spec = table.managed.get(&n).cloned();
        if let Some(entry) = self.managed.lock().unwrap().get(&n).cloned() {
            return match entry {
                ManagedProxy::Ready { lease: Some(lease), .. } if !lease.is_alive() => {
                    Ok(RouteVia::ManagedStandby { index: n, health_key, managed_spec })
                }
                ManagedProxy::Ready { server, .. } => {
                    Ok(RouteVia::Proxy { server, index: n, health_key, managed_spec })
                }
                ManagedProxy::Standby => {
                    Ok(RouteVia::ManagedStandby { index: n, health_key, managed_spec })
                }
                ManagedProxy::Unavailable(reason) => Err(reason),
            };
        }
        table
            .server(n)
            .cloned()
            .map(|server| RouteVia::Proxy { server, index: n, health_key, managed_spec: None })
            .ok_or_else(|| "规则指向的代理不存在或地址无效".to_owned())
    }

    /// Proxy n takes new connections now: not marked down after a failed
    /// connection (§4.2), and a managed backend is ready or parked in Standby.
    fn usable(&self, n: usize) -> bool {
        if self.down.lock().unwrap().get(&n).is_some_and(|until| Instant::now() < *until) { return false; }
        !matches!(self.managed.lock().unwrap().get(&n), Some(ManagedProxy::Unavailable(_)))
    }

    /// The proxy that takes proxy n's sites now: n, or its backup while n
    /// cannot be reached (spec/trojan-proxy.md §4.2). Never direct, never
    /// the VPN: with neither available the connection is refused. Non-blocking.
    fn resolve_route_via(&self, table: &Table, n: usize) -> Result<RouteVia, String> {
        let Some(m) = table.fallback(n) else { return self.resolve_via_slot(table, n) };
        if !self.usable(n) && self.usable(m) {
            if let Ok(via) = self.resolve_via_slot(table, m) { return Ok(via); }
        }
        match self.resolve_via_slot(table, n) {
            Ok(via) => Ok(via),
            Err(reason) => self.resolve_via_slot(table, m).map_err(|_| reason),
        }
    }

    /// Proxy `resolved` went through failed to open a connection: the same
    /// connection through its backup, and the backup first for the next
    /// minute (§4.2). None without a backup.
    pub(crate) fn fail_over(&self, resolved: &ResolvedTarget) -> Option<ResolvedTarget> {
        let index = match &resolved.via {
            RouteVia::Proxy { index, .. } | RouteVia::ManagedStandby { index, .. } => *index,
            RouteVia::Local => return None,
        };
        let table = self.table();
        let m = table.fallback(index)?;
        self.down.lock().unwrap().insert(index, Instant::now() + FALLBACK_FOR);
        let via = self.resolve_via_slot(&table, m).ok()?;
        Some(ResolvedTarget { via, ..resolved.clone() })
    }

    /// The backup now taking proxy n's sites, if any (panel, checkup).
    pub(crate) fn using_fallback(&self, table: &Table, n: usize) -> Option<usize> {
        table.fallback(n).filter(|_| !self.usable(n))
    }

    /// Assigns a local fake address for a protected name routed locally in
    /// proxy-only mode (§71 D2).
    pub fn answer_local_protected(&self, name: &str, addresses: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        if !self.local_egress_active() { return None; }
        let name = clean(name);
        if name.is_empty() { return None; }
        Some(self.pool.lock().unwrap().assign(&name, addresses, Instant::now()))
    }

    pub(crate) fn is_egress_protected(&self, target: &Target, resolved_ips: &[Ipv4Addr]) -> bool {
        let Some(gate) = self.egress.read().unwrap().clone() else { return false };
        let host = match target { Target::Name(n) => n.as_str(), Target::Ip(_) => "" };
        let ips: Vec<std::net::IpAddr> = match target {
            Target::Ip(ip) => vec![std::net::IpAddr::V4(*ip)],
            Target::Name(_) => resolved_ips.iter().copied().map(std::net::IpAddr::V4).collect(),
        };
        gate.protects_target(host, &ips).is_some()
    }

    /// Checks exit protection for `resolved` before forwarding any bytes (§71).
    /// Returns `Ok(Some(local_ip))` for an allowed `RouteVia::Local` connection,
    /// `Ok(None)` for an allowed `RouteVia::Proxy` connection, or `Err(reason)`
    /// when refused (`None` when exit protection already recorded the block).
    pub(crate) fn check_egress(&self, resolved: &ResolvedTarget) -> Result<Option<Ipv4Addr>, Option<String>> {
        use crate::egress_control::{EgressPath, LocalPolicy, RelayVerdict};
        let gate = self.egress.read().unwrap().clone();
        let host = match &resolved.target { Target::Name(n) => n.as_str(), Target::Ip(_) => "" };
        let ips: Vec<std::net::IpAddr> = match (&resolved.target, resolved.pin) {
            (Target::Ip(ip), _) => vec![std::net::IpAddr::V4(*ip)],
            (_, Some(ip)) => vec![std::net::IpAddr::V4(ip)],
            (Target::Name(_), None) => resolved.resolved_ips.iter().copied().map(std::net::IpAddr::V4).collect(),
        };
        match &resolved.via {
            RouteVia::Proxy { index, .. } | RouteVia::ManagedStandby { index, .. } => {
                if let Some(gate) = gate {
                    let peer_ip = resolved.pin.map(std::net::IpAddr::V4).or_else(|| match &resolved.target {
                        Target::Name(_) => None,
                        Target::Ip(ip) => Some(std::net::IpAddr::V4(*ip)),
                    });
                    if let Some(verdict) = gate.check_connection(host, &ips, EgressPath::Proxy(*index), peer_ip) {
                        if verdict == RelayVerdict::Block {
                            return Err(None);
                        }
                    }
                }
                Ok(None)
            }
            RouteVia::Local => {
                let Some(gate) = gate else {
                    return Err(Some("出口保护已关闭，请重新打开网页".into()));
                };
                if gate.local_policy() == LocalPolicy::Block {
                    let _ = gate.check_connection(host, &ips, EgressPath::Local, None);
                    return Err(None);
                }
                let local_ip = resolved.resolved_ips.first().copied()
                    .or_else(|| self.passthrough(&resolved.target))
                    .ok_or_else(|| Some("本地网络解析不到这个网站的地址".into()))?;
                let check_ips = if ips.is_empty() { vec![std::net::IpAddr::V4(local_ip)] } else { ips };
                match gate.check_connection(host, &check_ips, EgressPath::Local, Some(std::net::IpAddr::V4(local_ip))) {
                    Some(RelayVerdict::Block) => Err(None),
                    Some(RelayVerdict::Allow | RelayVerdict::Unverified) | None => Ok(Some(local_ip)),
                }
            }
        }
    }

    /// The road for counting proxied bytes (§69.17, §七十): for a managed
    /// proxy (whose local SOCKS5 sits on 127.0.0.1), attribute traffic
    /// to the road to the actual remote server IP (or VPN when Trojan uses tunnel).
    pub(crate) fn leg_for(&self, n: usize, peer: std::net::IpAddr) -> Leg {
        if self.table().managed.get(&n).is_some_and(|s| s.allows_via_cisco())
            && managed::shared().prefer_tunnel(n)
        {
            return Leg::Vpn;
        }
        if let Some(ManagedProxy::Ready { server_ip, .. }) = self.managed.lock().unwrap().get(&n) {
            if !server_ip.is_unspecified() { return Leg::of(std::net::IpAddr::V4(*server_ip)); }
        }
        Leg::of(peer)
    }

    pub fn table(&self) -> Arc<Table> { self.table.read().unwrap().clone() }

    pub fn set_resolver(&self, resolver: Option<Resolver>) { *self.resolver.write().unwrap() = resolver; }

    /// Harnesses only: stand-in proxies in the same process as the apps
    /// being tested would look like a local proxy's own connections.
    pub fn treat_same_process_as_apps(&self) { self.same_process_proxies.store(true, Ordering::Relaxed); }

    /// Whether the app socket on `port` belongs to a proxy running on this
    /// Mac (its own outbound connection, after resolving the proxied name
    /// through the same resolver). Looked up only when such a proxy exists.
    pub(crate) fn from_local_proxy(&self, proto: Proto, port: u16) -> bool {
        if self.same_process_proxies.load(Ordering::Relaxed) { return false; }
        self.local_proxy_pids().iter().any(|pid| owner::owns(*pid, proto, port))
    }

    pub(crate) fn local_proxy_pids(&self) -> Vec<i32> {
        let ports = self.table().local_ports();
        if ports.is_empty() { return Vec::new(); }
        let lookup = |ports: &[u16]| -> Vec<i32> { ports.iter().flat_map(|p| owner::listeners(*p)).collect() };
        let alive = |pid: &i32| unsafe { libc::kill(*pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        let mut cached = self.local_pids.lock().unwrap();
        // Looked up again when the ports changed, every LOCAL_PIDS_FOR, when
        // a proxy process ended (restarted) or, if none was found, after 5 s:
        // never a scan of every process per connection.
        let stale = match cached.as_ref() {
            None => true,
            Some((at, known, pids)) => *known != ports || at.elapsed() >= LOCAL_PIDS_FOR || !pids.iter().all(alive)
                || (pids.is_empty() && at.elapsed() >= Duration::from_secs(5)),
        };
        if stale { *cached = Some((Instant::now(), ports.clone(), lookup(&ports))); }
        cached.as_ref().map(|c| c.2.clone()).unwrap_or_default()
    }

    /// Where a local proxy's own connection to `target` really goes: the
    /// name's address by the ordinary split. A written network is never
    /// passed through (its route leads back here); None refuses.
    pub(crate) fn passthrough(&self, target: &Target) -> Option<Ipv4Addr> {
        let Target::Name(name) = target else { return None };
        let resolver = self.resolver.read().unwrap().clone()?;
        let table = self.table();
        resolver(name).into_iter().find(|ip| !is_fake(*ip) && table.route_ip(*ip).is_none())
    }

    pub fn is_empty(&self) -> bool { self.table.read().unwrap().is_empty() }

    pub(crate) fn dns_for_name(&self, name: &str) -> Option<(usize, Arc<crate::rule_dns::Policy>)> {
        self.table.read().unwrap().dns_for_name(name).map(|(index, policy)| (index, policy.clone()))
    }

    pub(crate) fn dns_is_current(&self, name: &str, index: usize, policy: &Arc<crate::rule_dns::Policy>) -> bool {
        self.table.read().unwrap().dns_for_name(name)
            .is_some_and(|(current, config)| current == index && Arc::ptr_eq(config, policy))
    }

    pub(crate) fn append_dns_health(&self, epoch: u64, rows: &mut Vec<crate::rule_dns::RouteHealth>) {
        let table = self.table.read().unwrap();
        rows.extend(table.groups.iter().filter_map(|(index, _)| {
            let policy = table.dns.get(index)?;
            let key = table.health_keys.get(index).map(|key| format!("{key:032x}"));
            Some(policy.route_health(epoch, format!("proxy:{index}"), key))
        }));
    }

    pub(crate) fn query_dns(&self, index: usize, policy: &Arc<crate::rule_dns::Policy>,
                            endpoint: &crate::rule_dns::Endpoint, query: &[u8], deadline: Instant) -> Result<Vec<u8>, crate::rule_dns::QueryError> {
        self.query_dns_resolving(index, policy, endpoint, query, deadline, |host|
            self.passthrough(&Target::Name(host.to_owned())).map(|ip| ip.to_string()))
    }

    pub(crate) fn query_dns_resolving(&self, index: usize, policy: &Arc<crate::rule_dns::Policy>,
        endpoint: &crate::rule_dns::Endpoint, query: &[u8], deadline: Instant,
        resolve: impl FnOnce(&str) -> Option<String>) -> Result<Vec<u8>, crate::rule_dns::QueryError> {
        use crate::rule_dns::QueryError;
        let table = self.table();
        if !table.dns.get(&index).is_some_and(|current| Arc::ptr_eq(current, policy)) { return Err(QueryError::ServerFailure); }
        let via = self.resolve_route_via(&table, index).map_err(|_| QueryError::ServerFailure)?;
        let target_idx = match via {
            RouteVia::Proxy { index, .. } | RouteVia::ManagedStandby { index, .. } => index,
            RouteVia::Local => return Err(QueryError::ServerFailure),
        };
        let (server, _, _guard) = self.acquire_stream_endpoint(target_idx).map_err(|_| QueryError::ServerFailure)?;
        Self::query_dns_server(server, endpoint, query, deadline, resolve)
    }

    /// A settings probe follows the saved proxy identity, including when indices change.
    pub(crate) fn dns_candidate_server(&self, key: &str) -> Option<Server> {
        let key = parse_health_key(key)?;
        let table = self.table();
        let index = table.health_keys.iter().find_map(|(index, value)| (*value == key).then_some(*index))?;
        let (server, _, _guard) = self.acquire_stream_endpoint(index).ok()?;
        Arc::ptr_eq(&table, &self.table()).then_some(server)
    }

    pub(crate) fn query_dns_server(mut server: Server, endpoint: &crate::rule_dns::Endpoint,
        query: &[u8], deadline: Instant, resolve: impl FnOnce(&str) -> Option<String>)
        -> Result<Vec<u8>, crate::rule_dns::QueryError> {
        use crate::rule_dns::{https_query, tcp_query, Endpoint, QueryError};
        if server.host.parse::<std::net::IpAddr>().is_err() {
            // The proxy's own address uses the existing unproxied lookup.
            // Resolving it via the OS can re-enter this very DNS rule.
            server.host = resolve(&server.host).ok_or(QueryError::ServerFailure)?;
        }
        match endpoint {
            Endpoint::Plain(ip) => tcp_query(protocol::open_dns_stream(&server, &Target::Ip(*ip), 53, deadline)?, query),
            Endpoint::Https { host, port, path } => {
                let target = host.parse().map(Target::Ip).unwrap_or_else(|_| Target::Name(host.clone()));
                https_query(protocol::open_dns_stream(&server, &target, *port, deadline)?, host, *port, path, query)
            }
        }
    }

    pub(crate) fn answer_with_dns(&self, name: &str, policy: &Arc<crate::rule_dns::Policy>, ip: Option<Ipv4Addr>, ttl: u32) -> Option<Ipv4Addr> {
        let table = self.table.read().unwrap();
        let (_, current) = table.dns_for_name(name)?;
        if !Arc::ptr_eq(current, policy) { return None; }
        let now = Instant::now();
        let pin = Pin { policy: Arc::downgrade(policy), expires: now + Duration::from_secs(u64::from(ttl.max(1))), ip };
        Some(self.pool.lock().unwrap().assign_with_pin(name, ip.as_slice(), now, Some(pin)))
    }

    /// Before any DNS server is asked: our address for a name a proxy's
    /// name rules take, or None (then the ordinary split decides).
    pub fn answer(&self, name: &str) -> Option<Ipv4Addr> {
        let name = clean(name);
        if name.is_empty() { return None; }
        let (_, requires_dns) = self.table.read().unwrap().named_route(&name, &[])?;
        if requires_dns { return None; }
        Some(self.pool.lock().unwrap().assign(&name, &[], Instant::now()))
    }

    /// After the VPN's DNS answered: our address when a proxy's address
    /// rules (geoip, networks) take one of `addresses`.
    pub fn answer_by_address(&self, name: &str, addresses: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        self.answer_resolved(name, addresses, true)
    }

    pub(crate) fn name_needs_addresses(&self, name: &str) -> bool {
        self.table.read().unwrap().named_route(name, &[]).is_some_and(|(_, needs)| needs)
    }

    pub(crate) fn answer_resolved(&self, name: &str, addresses: &[Ipv4Addr], include_address_rules: bool) -> Option<Ipv4Addr> {
        let name = clean(name);
        if name.is_empty() || addresses.is_empty() { return None; }
        self.table.read().unwrap().route_target(&name, addresses, include_address_rules)?;
        Some(self.pool.lock().unwrap().assign(&name, addresses, Instant::now()))
    }

    /// The name already goes through a proxy: its other record types
    /// (HTTPS address hints above all) must not point around it.
    pub fn knows(&self, name: &str) -> bool { self.pool.lock().unwrap().knows(&clean(name)) }

    /// Which proxy a connection to `ip` goes through now, for the
    /// connections page (§69.12): the same rules as `target`, without
    /// refreshing the answer's lifetime.
    pub fn proxy_for(&self, ip: Ipv4Addr) -> Option<usize> {
        let table = self.table();
        if is_fake(ip) {
            let (name, addresses) = {
                let pool = self.pool.lock().unwrap();
                let entry = pool.by_offset.get(&(u32::from(ip) - FAKE_BASE))?;
                (entry.name.clone(), entry.addresses.clone())
            };
            return table.route_target(&name, &addresses, true);
        }
        table.route_ip(ip)
    }

    /// This relay reached proxy `n` at `peer`. A few entries, each kept
    /// for the health window.
    pub(crate) fn connected_to(&self, n: usize, peer: std::net::SocketAddr) {
        let mut upstreams = self.upstreams.lock().unwrap();
        upstreams.retain(|_, (_, at)| at.elapsed() < HEALTH_FOR);
        if upstreams.len() < 64 || upstreams.contains_key(&peer) { upstreams.insert(peer, (n, Instant::now())); }
    }

    /// The proxy whose server sits at `ip:port`, when this relay talks to it
    /// (including a managed Hysteria2 child's UDP socket to its remote server).
    pub fn upstream_proxy(&self, ip: Ipv4Addr, port: u16) -> Option<usize> {
        {
            let managed = self.managed.lock().unwrap();
            for (&n, entry) in managed.iter() {
                if let ManagedProxy::Ready { server_ip, ports, .. } = entry {
                    if *server_ip == ip && uri::port_in_spec(ports, port) {
                        return Some(n);
                    }
                }
            }
        }
        let upstreams = self.upstreams.lock().unwrap();
        upstreams.get(&std::net::SocketAddr::from((ip, port))).filter(|(_, at)| at.elapsed() < HEALTH_FOR).map(|(n, _)| *n)
    }

    /// The name behind one of our addresses (the connections panel).
    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        self.pool.lock().unwrap().entry(ip, Instant::now()).map(|(name, _, _)| name)
    }

    /// The target and route (proxy or local-protected) for a connection to `ip`,
    /// decided by the rules now: a rule changed since the answer goes to its new
    /// proxy, or is refused when no rule takes it any more.
    pub(crate) fn target(&self, ip: Ipv4Addr) -> Result<ResolvedTarget, Refusal> {
        let table = self.table();
        if is_fake(ip) {
            let now = Instant::now();
            let (name, addresses, pin) = self.pool.lock().unwrap().entry(ip, now)
                .ok_or_else(|| (ip.to_string(), "这个地址的记录已过期，请重新打开网页".to_owned()))?;
            let pin = match (table.dns_for_name(&name), pin) {
                (Some((_, policy)), Some(pin))
                    if pin.policy.ptr_eq(&Arc::downgrade(policy)) && pin_usable(pin.expires, now) => pin.ip,
                (None, None) => None,
                _ => return Err((name, "代理的 DNS 设置刚改过，请重新打开网页".into())),
            };
            if let Some(n) = table.route_target(&name, &addresses, true) {
                let via = self.resolve_route_via(&table, n).map_err(|reason| (name.clone(), reason))?;
                return Ok(ResolvedTarget {
                    target: Target::Name(name),
                    via,
                    resolved_ips: addresses,
                    pin,
                });
            }
            if self.local_egress_active() {
                let target = Target::Name(name.clone());
                if self.is_egress_protected(&target, &addresses) {
                    return Ok(ResolvedTarget {
                        target,
                        via: RouteVia::Local,
                        resolved_ips: addresses,
                        pin: None,
                    });
                }
            }
            return Err((name, "代理规则已改，这条连接不再走代理，请重新打开网页".to_owned()));
        }
        let n = table.route_ip(ip).ok_or_else(|| (ip.to_string(), "这个地址已不在代理规则里".to_owned()))?;
        let via = self.resolve_route_via(&table, n).map_err(|reason| (ip.to_string(), reason))?;
        Ok(ResolvedTarget {
            target: Target::Ip(ip),
            via,
            resolved_ips: vec![ip],
            pin: None,
        })
    }

    /// A connection to `ip` was refused: shown on the panel only when it
    /// is a real site the person may be waiting for. Not-a-site addresses
    /// are dropped silently; an address whose record is gone (the service
    /// restarted while an application still held it) is only logged, the
    /// application asks again within a minute (DESIGN §112.7).
    pub(crate) fn refused(&self, ip: Ipv4Addr, site: &str, reason: &str) {
        if not_a_site(ip) { return; }
        if is_fake(ip) && self.name_for(ip).is_none() {
            self.log_once(site, reason);
            return;
        }
        self.failed(site, reason);
    }

    fn log_once(&self, site: &str, reason: &str) {
        let now = Instant::now();
        let mut logged = self.logged.lock().unwrap();
        if logged.len() > 256 { logged.retain(|_, at| now.duration_since(*at) < NOTICE_FOR); }
        let key = format!("{site}\u{0}{reason}");
        if logged.get(&key).is_none_or(|at| now.duration_since(*at) >= NOTICE_FOR) {
            logged.insert(key, now);
            crate::network_guard::log(&format!("split proxy: 经代理打开 {site} 失败：{reason}"));
        }
    }

    pub(crate) fn failed(&self, site: &str, reason: &str) {
        *self.notice.lock().unwrap() = Some((Instant::now(), format!("经代理打开 {site} 失败：{reason}")));
        self.log_once(site, reason);
    }

    /// The latest failure within the last minute, for the panel.
    pub fn recent_notice(&self) -> Option<String> {
        let mut notice = self.notice.lock().unwrap();
        match &*notice {
            Some((at, text)) if at.elapsed() < NOTICE_FOR => Some(format!("最近一分钟，{text}")),
            _ => { *notice = None; None }
        }
    }

    /// A connection through proxy `n` opened (None) or failed (Some(why)).
    #[cfg(test)]
    pub(crate) fn record(&self, n: usize, failure: Option<&str>) {
        self.record_for(n, self.health_tag(&self.table(), n), failure);
    }

    pub fn reset_health(&self) {
        let mut health = self.health.lock().unwrap();
        self.health_generation.fetch_add(1, Ordering::AcqRel);
        health.clear();
    }

    fn health_tag(&self, table: &Table, n: usize) -> Option<(u128, u64)> {
        table.health_keys.get(&n).map(|key| (*key, self.health_generation.load(Ordering::Acquire)))
    }

    fn record_for(&self, n: usize, tag: Option<(u128, u64)>, failure: Option<&str>) {
        let mut health = self.health.lock().unwrap();
        let table = self.table.read().unwrap();
        if self.health_tag(&table, n) != tag { return; }
        let key = tag.map(|(key, _)| key);
        let now = crate::proxy_health::ac_proxy_health_now();
        let entry = health.entry(n).or_default();
        if entry.key != key { *entry = Health { key, ..Health::default() }; }
        match failure {
            None => entry.ok = Some(now),
            Some(reason) => {
                if entry.failed.as_ref().is_none_or(|(when, _)| entry.ok.is_some_and(|at| at > *when)) {
                    crate::event_history::record(crate::event_history::Code::ProxyUnreachable,
                        Some(crate::event_history::Detail::Other), u16::try_from(n + 1).ok());
                }
                entry.failed = Some((now, reason.to_owned()));
            }
        }
    }

    /// Each proxy's recent results, for the panel: seconds since the last
    /// success and the last failure (within the last ten minutes).
    pub fn health_json(&self) -> serde_json::Value {
        let mut health = self.health.lock().unwrap();
        if health.is_empty() { return serde_json::Value::Array(Vec::new()); }
        self.health_rows(&mut health)
    }

    fn health_rows(&self, health: &mut HashMap<usize, Health>) -> serde_json::Value {
        let table = self.table.read().unwrap();
        let now = crate::proxy_health::ac_proxy_health_now();
        health.retain(|n, h| {
            if h.key != table.health_keys.get(n).copied() { return false; }
            if h.ok.is_some_and(|at| now - at >= HEALTH_FOR.as_secs_f64()) { h.ok = None; }
            if h.failed.as_ref().is_some_and(|(at, _)| now - at >= HEALTH_FOR.as_secs_f64()) { h.failed = None; }
            h.ok.is_some() || h.failed.is_some()
        });
        let mut rows: Vec<_> = health.iter().map(|(n, h)| serde_json::json!({
            "proxy": n,
            "fallback": self.using_fallback(&table, *n),
            "tunnel": table.managed.get(n).is_some_and(|s| s.allows_via_cisco()) && managed::shared().prefer_tunnel(*n),
            "key": h.key.map(|key| format!("{key:032x}")),
            "okAt": h.ok,
            "failedAt": h.failed.as_ref().map(|(at, _)| at),
            "okAgo": h.ok.map(|at| (now - at) as u64),
            "failedAgo": h.failed.as_ref().map(|(at, _)| (now - at) as u64),
            "reason": h.failed.as_ref().map(|(_, why)| why.clone()),
        })).collect();
        rows.sort_by_key(|row| row["proxy"].as_u64());
        serde_json::Value::Array(rows)
    }

    /// Connections and UDP flows opened through a proxy so far.
    pub fn connections(&self) -> u64 { self.connections.load(Ordering::Relaxed) }

    /// `n` bytes forwarded on `leg`, toward the app or toward the proxy.
    pub(crate) fn count(&self, leg: Leg, to_app: bool, n: usize) {
        self.traffic[leg as usize][usize::from(!to_app)].fetch_add(n as u64, Ordering::Relaxed);
    }

    /// The running totals for the panel's 代理 speed: per road, [in, out].
    pub fn traffic_json(&self) -> serde_json::Value {
        let leg = |l: Leg| {
            let c = &self.traffic[l as usize];
            serde_json::json!([c[0].load(Ordering::Relaxed), c[1].load(Ordering::Relaxed)])
        };
        serde_json::json!({ "direct": leg(Leg::Direct), "vpn": leg(Leg::Vpn), "local": leg(Leg::Local) })
    }

    pub(crate) fn opened(&self) { self.connections.fetch_add(1, Ordering::Relaxed); }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tun_routing_tests;
