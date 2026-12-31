//! The domain split's DNS forwarder (DESIGN.md §26.4, §26.13, §28.3;
//! moved from Swift to Rust in §32.6).
//!
//! The system resolver uses only this forwarder in split mode (§48).
//! Direct names use physical-interface DNS; other names use the current
//! VPN interface's DNS, over UDP then TCP. Unavailable/invalid bindings
//! fail closed. Validated address observations commit through the engine
//! queue before an answer is returned; stale generations are discarded.
//!
//! The tunnel carries IPv4 only and pf drops IPv6 out of the Mac in
//! split mode, so AAAA answers are empty for every name. HTTPS and SVCB
//! answers pass with their address hints taken out (§42), so a client
//! connects only to what an A query returned, which is routed first.
//!
//! Threads: one waits (poll, no timeout) on the UDP and TCP sockets and
//! drains whatever is ready; queries are answered by pooled workers with
//! a small stack, at most `MAX_INFLIGHT` at a time (more are dropped: the
//! client retries), which leave after 30 s without work. Idle, the
//! forwarder is one parked thread and wakes for nothing.

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use crate::lock_order::{LockRank, OrderedMutex, OrderedRwLock};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use crate::rule_dns::{exchange_endpoint, Endpoint, FallbackTarget, QueryError, RouteHealth};

pub(crate) mod candidate;
mod packet;
mod rules;
pub(crate) mod self_probe;
mod unanswered;
mod warm;
mod upstream;

pub use packet::{empty_answer, ipv4_answers, is_truncated, question, read_name, without_addresses,
    Question, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB};
pub(crate) use packet::same_id;
pub use rules::{cidr_range, ipv4, site_name, CompanyDnsRulesStatus, SplitRules};
pub(crate) use rules::subtract_networks;
pub use upstream::{exchange, gateway_system_bootstrap, loopback_dns_busy, read_framed,
    resolve_gateway, write_framed, GatewayPermit};
pub(crate) use upstream::{dhcp_dns, read_framed_result, resolve_gateway_with};

pub(crate) use packet::{address_query, answer_addresses, needs_fallback};
use packet::{a_answer, answer_succeeded, answer_ttl, is_service, sanitize_service_answer, service_reply,
    PROTECTED_TTL};
use rules::trim_dots;
use upstream::{check_bound_dns, exchange_bound, read_framed_until, tunnel_dns_query, write_framed_until,
    InterfaceBinding, PREFER_BACKUP_FOR};

const MAX_INFLIGHT: usize = 64;
/// Upstream exchanges per path (direct/local DNS vs company DNS). A dead or
/// blocked upstream on one path cannot take every worker slot (§61.6).
const PATH_INFLIGHT: usize = 48;
const WORKER_STACK: usize = 128 * 1024;
/// How long a worker waits for the next query before it leaves.
const WORKER_IDLE: Duration = Duration::from_secs(30);
/// Recently answered addresses kept for the connections page (§28.7).
const NAME_CACHE_LIMIT: usize = 4096;

/// Minimum spacing of system DNS refreshes after lookups recover (§94.7).
const RECOVERY_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// Upstream DNS path for recovery tracking (§94.11). Tracking per path avoids
/// a healthy direct lookup clearing a tunnel or proxy DNS failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum RecoveryPath {
    Local = 1 << 0,
    Tunnel = 1 << 1,
    Proxy = 1 << 2,
}

/// Tracks upstream A-record failures per route so the first valid answer on
/// that route refreshes the system DNS cache once (§94.7, §94.11).
#[derive(Default)]
struct RecoveryFlush {
    failed: u8,
    last: Option<Instant>,
    incident_failures: [u8; 3],
}

impl RecoveryFlush {
    fn on_outcome(&mut self, path: RecoveryPath, succeeded: bool, now: Instant) -> bool {
        let bit = path as u8;
        if !succeeded {
            self.failed |= bit;
            return false;
        }
        if self.failed & bit == 0
            || self.last.is_some_and(|at| now.duration_since(at) < RECOVERY_FLUSH_INTERVAL)
        {
            return false;
        }
        self.failed &= !bit;
        self.last = Some(now);
        true
    }
}

// MARK: - The forwarder

#[derive(Clone, Debug)]
pub struct Upstreams {
    /// The tunnel's DNS servers (connect hook), for every other name.
    pub tunnel: Vec<String>,
    /// The local network's DNS servers, for direct names.
    pub local: Vec<String>,
    /// Bind the local queries to this interface; None in tests.
    pub physical_if: Option<String>,
    /// Required for VPN queries. None means the tunnel is unavailable.
    pub tunnel_if: Option<String>,
}

/// Whose servers the ordinary path asks, as the panel names them (§167).
#[derive(Clone, Copy, PartialEq)]
enum Asked { Vpn, Local, Unknown }

impl Upstreams {
    /// Proxies running by themselves: the "tunnel" is the local network, on
    /// the same interface (proxy_only::upstreams).
    fn asked(&self) -> Asked {
        match (&self.tunnel_if, &self.physical_if) {
            (None, None) => Asked::Unknown,
            (tunnel, physical) if tunnel == physical => Asked::Local,
            _ => Asked::Vpn,
        }
    }
}

impl Asked {
    fn not_ready(self) -> &'static str {
        match self {
            Self::Vpn => "VPN DNS 尚未就绪",
            Self::Local => "本地 DNS 尚未就绪",
            Self::Unknown => "DNS 尚未就绪",
        }
    }

    /// What to tell the user about a lookup's response code (None: no answer).
    /// The local network's DNS is the public one: a name it does not know does
    /// not exist, which is an answer. The VPN's may be missing a site that
    /// does exist, so its word is still shown (§67.1).
    fn failure(self, rcode: Option<u8>) -> Option<&'static str> {
        let local = self == Self::Local;
        Some(match rcode {
            None if local => "本地 DNS 未返回有效应答",
            None => "VPN DNS 未返回有效应答",
            Some(2) if local => "本地 DNS 解析失败（SERVFAIL）",
            Some(2) => "VPN DNS 解析失败（SERVFAIL）",
            Some(5) if local => "本地 DNS 拒绝查询（REFUSED）",
            Some(5) => "VPN DNS 拒绝查询（REFUSED）",
            Some(3) if !local => "VPN DNS 返回域名不存在（NXDOMAIN）",
            _ => return None,
        })
    }
}

/// Called with the list entry a direct name matched and its IPv4
/// addresses before the answer is returned; must return only once they
/// are routed direct.
pub type DirectHook = Box<dyn Fn(&str, &[Ipv4Addr]) + Send + Sync>;

/// A DNS observation is committed (oc_engine::direct_gate) before its answer
/// is published. The epoch rejects old rules, networks and sessions.
pub struct Observation {
    pub epoch: u64,
    pub name: String,
    pub entry: Option<String>,
    pub addresses: Vec<Ipv4Addr>,
    pub direct: Vec<Ipv4Addr>,
}
/// The second argument says whether the query still belongs to the rules,
/// network and session in force; ask it under the lock that records the answer.
pub type AnswerHook = Box<dyn Fn(Observation, &dyn Fn() -> bool) -> bool + Send + Sync>;

/// The addresses to answer a protected name's A query with, None to keep
/// the resolver's (DESIGN §66.28). Called off the settings lock; must not
/// wait for the engine.
pub type ProtectedAnswerHook = Box<dyn Fn(&str, &[Ipv4Addr]) -> Option<Vec<Ipv4Addr>> + Send + Sync>;

static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);
struct Settings {
    epoch: u64,
    rules: Arc<SplitRules>,
    upstreams: Upstreams,
    enabled: bool,
    physical_binding: Option<InterfaceBinding>,
    tunnel_binding: Option<InterfaceBinding>,
    tunnel_domains: Arc<Vec<String>>,
    attached_lans: Arc<Vec<(u32, u32)>>,
}

// Only the latest failed A lookup is shown in the local panel.
struct DnsFailure {
    epoch: u64,
    observed: Instant,
    name: String,
    reason: &'static str,
}

// VPN name resolved into the Mac's own attached LAN subnet (§138, F-24).
struct LanOverlap {
    epoch: u64,
    observed: Instant,
    name: String,
}


pub struct Inner {
    upstream_port: u16,
    timeout: Duration,
    settings: OrderedRwLock<Settings>,
    on_answer: Option<AnswerHook>,
    recent_failure: Mutex<Option<DnsFailure>>,
    lan_overlap: Mutex<Option<LanOverlap>>,
    /// A query went unanswered since the system cache was last refreshed
    /// for a recovery, and when that refresh was asked for (§94.7).
    recovery: OrderedMutex<RecoveryFlush>,
    preferred_server: [Mutex<Option<(u64, usize, Instant)>>; 2],
    // The last four names share one allocation, separated by NUL. Most
    // addresses still have exactly one name.
    names: OrderedMutex<HashMap<Ipv4Addr, String>>,
    on_direct: Option<DirectHook>,
    protected_answer: RwLock<Option<ProtectedAnswerHook>>,
    /// Names that go through a proxy (§69): answered from its own range.
    proxy: OrderedRwLock<Option<Arc<crate::split_proxy::Routing>>>,
    inflight: AtomicUsize,
    /// [company DNS, direct/local DNS, proxy DNS] exchanges in progress.
    path_inflight: [AtomicUsize; 3],
    tunnel_https: crate::rule_dns::HttpsPool,
    pool: Pool,
    warm: OrderedMutex<warm::Warm>,
    unanswered: unanswered::Unanswered,
    self_probe: Arc<self_probe::ProbeGate>,
}

struct PathSlot<'a>(&'a AtomicUsize);
impl Drop for PathSlot<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }
impl<'a> PathSlot<'a> {
    fn claim(path: &'a AtomicUsize, limit: usize) -> Option<Self> {
        if path.fetch_add(1, Ordering::AcqRel) < limit { return Some(Self(path)); }
        path.fetch_sub(1, Ordering::AcqRel);
        None
    }
}

type Job = Box<dyn FnOnce(&Inner) + Send>;

/// Workers that stay for a while after their last job and then leave:
/// no thread is started per query under load, none is kept when idle.
#[derive(Default)]
struct Pool {
    state: Mutex<PoolState>,
    ready: Condvar,
}

#[derive(Default)]
struct PoolState {
    jobs: std::collections::VecDeque<Job>,
    idle: usize,
    workers: usize,
    /// The forwarder stopped: a worker with nothing left to do leaves at once
    /// instead of after WORKER_IDLE (§172).
    stopped: bool,
}

impl Pool {
    fn set_stopped(&self, stopped: bool) {
        self.state.lock().unwrap().stopped = stopped;
        if stopped { self.ready.notify_all(); }
    }
}

impl Inner {
    fn remember(&self, ips: &[Ipv4Addr], name: &str) {
        if ips.is_empty() {
            return;
        }
        let clean = trim_dots(name);
        if clean.contains('\0') { return; }
        let mut names = self.names.lock().unwrap();
        for ip in ips {
            if names.len() >= NAME_CACHE_LIMIT && !names.contains_key(ip) {
                names.clear();
            }
            let recent = names.entry(*ip).or_default();
            if recent.rsplit('\0').next() == Some(clean.as_str()) { continue; }
            let mut offset = 0;
            let previous = recent.split_inclusive('\0').find_map(|name| {
                let start = offset;
                offset += name.len();
                (name.strip_suffix('\0') == Some(clean.as_str())).then_some(start..offset)
            });
            if let Some(range) = previous {
                recent.drain(range);
            } else if recent.bytes().filter(|byte| *byte == 0).count() >= 3 {
                recent.drain(..=recent.find('\0').expect("at least three separators"));
            }
            if !recent.is_empty() { recent.push('\0'); }
            recent.push_str(&clean);
        }
    }

    fn reroute_intent(&self, ip: Ipv4Addr) -> crate::reroute::Intent {
        let rules = {
            let settings = self.settings.read().unwrap();
            if !settings.enabled { return Default::default(); }
            settings.rules.clone()
        };
        let proxy = self.proxy.read().unwrap().clone();
        let known = self.names.lock().unwrap();
        let mut names = known.get(&ip).into_iter().flat_map(|names| names.split('\0'));
        let protected = rules.protects_ip(ip) || names.clone().any(|name| rules.protects_name(name));
        let relay = proxy.as_ref().is_some_and(|proxy| proxy.takes_real_address(ip, names.clone(), &rules, protected));
        let direct = !relay && !protected && names.any(|name| rules.directs_address(name, rules.direct_name(name).is_some(), ip));
        crate::reroute::Intent { relay, direct, protected }
    }

    fn reroute_tunnel(&self) -> Option<String> {
        let settings = self.settings.read().unwrap();
        if !settings.enabled || settings.tunnel_binding.is_none() { return None; }
        settings.upstreams.tunnel_if.clone()
    }

    fn direct(&self, entry: &str, ips: &[Ipv4Addr]) {
        if let Some(hook) = &self.on_direct {
            hook(entry, ips);
        }
    }

    /// The answer to send back, or None when there is none to give (the
    /// client then retries or moves on to the next server).
    pub fn resolve(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.resolve_in_session(query, None)
    }

    fn record_dns_failure(&self, epoch: u64, name: &str, reason: &'static str) {
        let settings = self.settings.read().unwrap();
        if !settings.enabled || settings.epoch != epoch || name.is_empty()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')) {
            return;
        }
        *self.recent_failure.lock().unwrap() = Some(DnsFailure {
            epoch, observed: Instant::now(), name: name.to_owned(), reason,
        });
    }

    pub(crate) fn dns_health(&self, proxy: Option<&crate::split_proxy::Routing>, include_tunnel: bool) -> Vec<RouteHealth> {
        let settings = self.settings.read().unwrap();
        if !settings.enabled { return Vec::new(); }
        let epoch = settings.epoch;
        let mut rows = Vec::new();
        if include_tunnel && settings.tunnel_binding.is_some() && settings.upstreams.tunnel_if != settings.upstreams.physical_if {
            if let Some(policy) = &settings.rules.tunnel_policy {
                rows.push(policy.route_health(epoch, "tunnel".into(), None));
            }
            if let Some(sites) = &settings.rules.protected {
                rows.extend(sites.dns_health(epoch));
            }
        }
        if let Some(proxy) = proxy { proxy.append_dns_health(epoch, &mut rows); }
        rows
    }

    pub(crate) fn recent_dns_notice(&self) -> Option<String> {
        let settings = self.settings.read().unwrap();
        let mut recent = self.recent_failure.lock().unwrap();
        let issue = recent.as_ref()?;
        if !settings.enabled || settings.epoch != issue.epoch || issue.observed.elapsed() >= Duration::from_secs(60) {
            *recent = None;
            return None;
        }
        Some(format!("最近一分钟，{} 查询失败：{}", issue.name, issue.reason))
    }

    fn record_lan_overlap(&self, epoch: u64, name: &str) {
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')) {
            return;
        }
        let mut overlap = self.lan_overlap.lock().unwrap();
        let first_in_epoch = overlap.as_ref().is_none_or(|prev| prev.epoch != epoch);
        *overlap = Some(LanOverlap { epoch, observed: Instant::now(), name: name.to_owned() });
        if first_in_epoch {
            crate::network_guard::log("dns forwarder: VPN name resolved into attached local subnet (F-24)");
        }
    }

    /// Local panel warning when a VPN name resolves into the Mac's own
    /// attached LAN subnet (DESIGN §138, F-24). Never alters routes.
    pub(crate) fn lan_overlap_notice(&self) -> Option<String> {
        let settings = self.settings.read().unwrap();
        let mut overlap = self.lan_overlap.lock().unwrap();
        let issue = overlap.as_ref()?;
        if !settings.enabled || settings.epoch != issue.epoch || issue.observed.elapsed() >= Duration::from_secs(120) {
            *overlap = None;
            return None;
        }
        Some(format!("当前局域网和公司内网网段重合，{} 等公司网站可能打不开；换一个网络可避免", issue.name))
    }

    fn resolve_in_session(&self, query: &[u8], session: Option<&std::sync::atomic::AtomicBool>) -> Option<Vec<u8>> {
        self.resolve_with(query, session, false)
    }

    /// The same for a program on this Mac, noting whether it got its answer.
    fn serve(&self, query: &[u8], session: &std::sync::atomic::AtomicBool) -> Option<Vec<u8>> {
        use unanswered::Outcome;
        if let Some(q) = question(query) {
            let clean = trim_dots(&q.name);
            if self.self_probe.match_probe(&clean) {
                let mut reply = empty_answer(query)?;
                reply[3] = (reply[3] & 0xf0) | 3;
                return Some(reply);
            }
            self.self_probe.note_ordinary_query();
        }
        let resolve = || self.once_routed(self.resolve_in_session(query, Some(session)), session);
        match question(query) {
            Some(q) if q.qtype == TYPE_A => self.unanswered.watch(&trim_dots(&q.name), resolve, |answer| {
                if !answer_succeeded(answer.as_deref()) { return Outcome::Unanswered; }
                let own = answer.as_deref().map(ipv4_answers).is_some_and(|ips| ips.iter().copied().any(crate::split_proxy::is_fake));
                if own { Outcome::OwnAddress } else { Outcome::Answered }
            }),
            _ => resolve(),
        }
    }

    /// Our address for a proxied name leaves only when the routes behind it
    /// are in place (DESIGN §178). Nothing is locked while it waits.
    fn once_routed(&self, answer: Option<Vec<u8>>, session: &std::sync::atomic::AtomicBool) -> Option<Vec<u8>> {
        let ours = answer.as_deref().is_some_and(|answer| ipv4_answers(answer).into_iter().any(crate::split_proxy::is_fake));
        if !ours { return answer; }
        let proxy = self.proxy.read().unwrap().clone()?;
        let routed = proxy.wait_until_routed() && session.load(Ordering::Acquire)
            && self.proxy.read().unwrap().as_ref().is_some_and(|now| Arc::ptr_eq(now, &proxy));
        answer.filter(|_| routed)
    }

    pub(crate) fn system_dns_bypassed(&self) -> bool {
        let (enabled, epoch) = {
            let settings = self.settings.read().unwrap();
            (settings.enabled, settings.epoch)
        };
        enabled && self.self_probe.is_bypassed(epoch)
    }

    pub(crate) fn dns_bypass_notice(&self) -> Option<&'static str> {
        self.system_dns_bypassed().then_some(self_probe::SYSTEM_DNS_BYPASSED)
    }

    /// Several different names asked for just now, and not one answered.
    pub(crate) fn names_unanswered(&self) -> bool { self.unanswered.suspicious() }

    pub(crate) fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        if crate::split_proxy::is_fake(ip) {
            return self.proxy.read().unwrap().as_ref().and_then(|p| p.name_for(ip));
        }
        self.names.lock().unwrap().get(&ip).and_then(|recent| recent.rsplit('\0').next()).map(str::to_owned)
    }

    /// A failed upstream A lookup may leave a negative entry in the system
    /// cache after this forwarder answers again (§94.7, §94.11). Only real
    /// upstream A outcomes are tracked, per path, so synthetic AAAA/proxy
    /// replies, background PTR timeouts, and stale-epoch drops neither mask
    /// failures nor trigger idle 30-second cache flushes.
    fn note_outcome(&self, path: RecoveryPath, succeeded: bool) {
        use crate::event_history::{record, Code, Detail};
        let (refresh, event) = {
            let mut state = self.recovery.lock().unwrap();
            let failures = &mut state.incident_failures[(path as u8).trailing_zeros() as usize];
            let event = if succeeded {
                (std::mem::take(failures) >= 2).then_some(Code::DnsRecovered)
            } else {
                *failures = failures.saturating_add(1);
                (*failures == 2).then_some(Code::DnsFailed)
            };
            (state.on_outcome(path, succeeded, Instant::now()), event)
        };
        if let Some(event) = event {
            let role = match path {
                RecoveryPath::Local => Detail::LocalDns,
                RecoveryPath::Tunnel => Detail::TunnelDns,
                RecoveryPath::Proxy => Detail::ProxyDns,
            };
            record(event, Some(role), None);
        }
        if refresh {
            crate::reroute::request(crate::reroute::DNS_RECOVERED);
        }
    }

    /// A name's IPv4 addresses by the ordinary split, proxy rules skipped:
    /// a proxy running on this Mac connecting for its own upstream (§69).
    /// Direct names get their direct route first, as for any lookup.
    pub fn resolve_plain(&self, name: &str) -> Vec<Ipv4Addr> {
        let Some(query) = address_query(name) else { return Vec::new() };
        self.resolve_with(&query, None, true).map(|answer| ipv4_answers(&answer)).unwrap_or_default()
    }

    pub(crate) fn current(&self, epoch: u64, session: Option<&AtomicBool>) -> bool {
        let settings = self.settings.read().unwrap();
        settings.enabled && settings.epoch == epoch && session.is_none_or(|live| live.load(Ordering::Acquire))
    }

    fn resolve_with(&self, query: &[u8], session: Option<&std::sync::atomic::AtomicBool>, skip_proxy: bool) -> Option<Vec<u8>> {
        let q = question(query)?;
        let (epoch, rules, up, physical_binding, tunnel_binding, tunnel_domains) = {
            let settings = self.settings.read().unwrap();
            if !settings.enabled || session.is_some_and(|live| !live.load(Ordering::Acquire)) { return None; }
            (settings.epoch, settings.rules.clone(), settings.upstreams.clone(), settings.physical_binding.clone(),
             settings.tunnel_binding.clone(), settings.tunnel_domains.clone())
        };
        let clean_name = trim_dots(&q.name);
        let direct_server = rules.is_direct_server(&clean_name);
        let protected_name = rules.protects_name(&clean_name);
        let protection_needs_addresses = protected_name && rules.protection_needs_addresses(&clean_name);
        let proxy = self.proxy.read().unwrap().clone().filter(|_| !skip_proxy);
        // Ordinary proxy rules must not return a synthetic address for the
        // proxy's own upstream (§69.21). Explicit exit protection still
        // applies, including rules that can only be checked after resolution.
        let proxied = proxy.as_ref().filter(|_| !direct_server || protected_name);
        // Proxy-only mode models its ordinary local DNS as the tunnel
        // upstream. Only a distinct, bound tunnel can answer tunnel fallback.
        let company = tunnel_binding.as_ref().filter(|_| up.tunnel_if != up.physical_if);
        let company_reply = || {
            if !self.current(epoch, session) { return None; }
            let binding = company?;
            exchange_bound(query, &up.tunnel, self.upstream_port, Some(binding), self.timeout, 0).map(|(_, reply)| reply)
        };
        if let Some(proxy) = proxied {
            if let Some((index, policy)) = proxy.dns_for_name(&clean_name) {
                if q.qtype != TYPE_A { return empty_answer(query); }
                let _slot = PathSlot::claim(&self.path_inflight[2], 16)?;
                let duration = Duration::from_secs(2);
                let send = |endpoint: &Endpoint, deadline: Instant| {
                    if !self.current(epoch, session) || !proxy.dns_is_current(&clean_name, index, &policy) {
                        return Err(QueryError::ServerFailure);
                    }
                    proxy.query_dns(index, &policy, endpoint, query, deadline)
                };
                let mut reply = policy.exchange(query, epoch, duration, send);
                if !self.current(epoch, session) || !proxy.dns_is_current(&clean_name, index, &policy) { return None; }
                if let Some(target) = policy.fallback.as_ref().filter(|_| needs_fallback(query, reply.as_deref())) {
                    policy.record_fallback(epoch);
                    match target {
                        FallbackTarget::RouteDefault => {
                            let ttl = crate::split_proxy::ANSWER_TTL;
                            let fake = proxy.answer_with_dns(&clean_name, &policy, None, ttl)?;
                            self.note_outcome(RecoveryPath::Proxy, true);
                            return a_answer(query, &[fake], ttl);
                        }
                        FallbackTarget::Tunnel => reply = company_reply().or(reply),
                        FallbackTarget::Custom(endpoint) => reply = exchange_endpoint(query, endpoint, duration, send).ok().or(reply),
                    }
                }
                if !self.current(epoch, session) { return None; }
                let Some(reply) = reply else {
                    self.record_dns_failure(epoch, &q.name, "代理 DNS 未返回有效应答");
                    self.note_outcome(RecoveryPath::Proxy, false);
                    return None;
                };
                self.note_outcome(RecoveryPath::Proxy, answer_succeeded(Some(&reply)));
                if reply[3] & 0x0f != 0 { return Some(reply); }
                let Some(ip) = answer_addresses(&reply, query)?.into_iter().find(|ip| {
                    crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip)
                }) else { return empty_answer(query) };
                let ttl = answer_ttl(&reply)?;
                let fake = proxy.answer_with_dns(&clean_name, &policy, Some(ip), ttl)?;
                return a_answer(query, &[fake], ttl);
            }
            if !protection_needs_addresses {
                let route = proxy.answer(&clean_name).or_else(|| {
                    (protected_name && proxy.local_egress_active() && !proxy.name_needs_addresses(&clean_name))
                        .then(|| proxy.answer_local_protected(&clean_name, &[])).flatten()
                });
                if let Some(ip) = route {
                    return if q.qtype == TYPE_A { a_answer(query, &[ip], crate::split_proxy::ANSWER_TTL) } else { None }
                        .or_else(|| empty_answer(query));
                }
            }
            // Already proxied by its address: other types (HTTPS address
            // hints above all) must not point around the proxy.
            if q.qtype != TYPE_A && (proxy.knows(&clean_name) || proxy.name_needs_addresses(&clean_name)) {
                return empty_answer(query);
            }
        }
        let direct_name = rules.direct_name(&clean_name);
        let direct_by_name = direct_name.is_some() && !protected_name;
        let uses_local_dns = direct_by_name && (!rules.has_ip_exceptions() || direct_server);
        if q.qtype == TYPE_AAAA { return empty_answer(query); }
        let custom = if !skip_proxy && !direct_by_name && !protection_needs_addresses && up.tunnel_if != up.physical_if {
            let dns = if protected_name {
                rules.protected.as_ref().and_then(|sites| sites.dns_for_name(&clean_name))
            } else {
                rules.tunnel_policy.as_deref()
            };
            dns.filter(|_| !rules.uses_company_dns(&clean_name, &tunnel_domains) && !rules.requires_address_route(&clean_name)
                && !proxy.as_ref().is_some_and(|proxy| proxy.table().needs_dns_to_route(&clean_name)))
        } else {
            None
        };
        let (servers, interface) = if uses_local_dns {
            let binding = if up.physical_if.is_some() { Some(physical_binding.as_ref()?) } else { None };
            (&up.local, binding)
        } else {
            // Never create an unbound VPN socket, including before connect,
            // after a drop, or while an interface change is being confirmed.
            if q.qtype == TYPE_A && ((custom.is_none() && up.tunnel.is_empty()) || tunnel_binding.is_none()) {
                self.record_dns_failure(epoch, &q.name, up.asked().not_ready());
                if !skip_proxy { self.note_outcome(RecoveryPath::Tunnel, false); }
                return None;
            }
            (&up.tunnel, Some(tunnel_binding.as_ref()?))
        };
        let slot = PathSlot::claim(&self.path_inflight[usize::from(uses_local_dns)], PATH_INFLIGHT)?;
        let preference = &self.preferred_server[usize::from(uses_local_dns)];
        let first = if servers.len() > 1 {
            preference.lock().unwrap().filter(|(generation, index, since)|
                *generation == epoch && *index < servers.len() && since.elapsed() < PREFER_BACKUP_FOR
            ).map_or(0, |(_, index, _)| index)
        } else { 0 };
        let original = || exchange_bound(query, servers, self.upstream_port, interface, self.timeout, first)
            .map(|(index, answer)| {
                if first != index && self.settings.read().unwrap().epoch == epoch {
                    *preference.lock().unwrap() = Some((epoch, index, Instant::now()));
                }
                answer
            });
        let answer = if let Some(policy) = custom {
            let binding = company?;
            let duration = if policy.config.doh { crate::rule_dns::TUNNEL_DOH_BUDGET } else { Duration::from_millis(700) };
            let send = |endpoint: &Endpoint, deadline: Instant| {
                if !self.current(epoch, session) { return Err(QueryError::ServerFailure); }
                tunnel_dns_query(endpoint, query, binding, &up.tunnel, self.upstream_port,
                    deadline, &self.tunnel_https, epoch)
            };
            let answer = policy.exchange(query, epoch, duration, send);
            if let Some(target) = policy.fallback.as_ref().filter(|_| needs_fallback(query, answer.as_deref()) && self.current(epoch, session)) {
                policy.record_fallback(epoch);
                match target {
                    FallbackTarget::RouteDefault | FallbackTarget::Tunnel => original().or(answer),
                    FallbackTarget::Custom(endpoint) => exchange_endpoint(query, endpoint, duration, send).ok().or(answer),
                }
            } else {
                answer
            }
        } else {
            original()
        };
        drop(slot);
        if !self.current(epoch, session) {
            return None;
        }
        let path = if uses_local_dns { RecoveryPath::Local } else { RecoveryPath::Tunnel };
        if custom.is_some() && answer.is_none() {
            if q.qtype == TYPE_A {
                self.record_dns_failure(epoch, &q.name, "自定义 DNS 未返回有效应答");
                if !skip_proxy { self.note_outcome(path, false); }
            }
            return None;
        }
        if !uses_local_dns && q.qtype == TYPE_A {
            if let Some(reason) = up.asked().failure(answer.as_ref().map(|a| a[3] & 0x0f)) { self.record_dns_failure(epoch, &q.name, reason); }
        }
        if q.qtype == TYPE_A && !skip_proxy {
            self.note_outcome(path, answer_succeeded(answer.as_deref()));
        }
        let answer = answer?;
        let mut addresses = if q.qtype == TYPE_A && answer[3] & 0x0f == 0 {
            answer_addresses(&answer, query)?
        } else { Vec::new() };
        addresses.sort_unstable(); addresses.dedup();
        let protected = protected_name && (!protection_needs_addresses || rules.protects_addresses(&clean_name, &addresses));
        // Proxy address rules (geoip, networks, §69, §71 D1-A) after the direct
        // list's names and before its addresses: the DNS answer decides, then
        // the app gets our address and the proxy gets the name (and checks exit
        // if protected). In proxy-only mode (§71 D2-A), an answer hitting a
        // protected IP rule with no proxy also routes through our local relay.
        if q.qtype == TYPE_A {
            if let Some(ip) = proxied.and_then(|p| p.answer_resolved(&clean_name, &addresses, !direct_by_name)) {
                if self.settings.read().unwrap().epoch != epoch { return None; }
                return a_answer(query, &[ip], crate::split_proxy::ANSWER_TTL).or_else(|| empty_answer(query));
            }
            if let Some(proxy) = proxy.as_ref().filter(|p| p.local_egress_active()) {
                if rules.protects_addresses(&clean_name, &addresses) {
                    let ip = proxy.answer_local_protected(&clean_name, &addresses)?;
                    if self.settings.read().unwrap().epoch != epoch { return None; }
                    return a_answer(query, &[ip], crate::split_proxy::ANSWER_TTL).or_else(|| empty_answer(query));
                }
            }
        }
        let direct: Vec<_> = addresses.iter().copied()
            .filter(|ip| crate::direct_routes::ordinary_unicast(*ip) && rules.directs_address(&clean_name, direct_name.is_some(), *ip)).collect();
        let entry = direct_name.filter(|_| !direct.is_empty());
        if self.settings.read().unwrap().epoch != epoch { return None; }
        if q.qtype == TYPE_A {
            if let Some(hook) = &self.on_answer {
                let observation = Observation { epoch, name: trim_dots(&q.name), entry: entry.clone(),
                                                addresses: addresses.clone(), direct: direct.clone() };
                if !hook(observation, &|| self.settings.read().unwrap().epoch == epoch) { return None; }
            }
        }

        // A protected name answers with entries whose exit was verified when
        // the controller knows better ones, always with a short TTL (§66.28).
        let protected_answer = (protected && q.qtype == TYPE_A && !addresses.is_empty()).then(|| {
            let steered = self.protected_answer.read().unwrap().as_ref()
                .and_then(|hook| hook(&trim_dots(&q.name), &addresses))
                .filter(|ips| !ips.is_empty());
            let ttl = if custom.is_some() { answer_ttl(&answer).unwrap_or(0).min(PROTECTED_TTL) } else { PROTECTED_TTL };
            a_answer(query, steered.as_deref().unwrap_or(&addresses), ttl)
        }).flatten();

        // Legacy harness hook is protected against concurrent updates too.
        // Production uses on_answer.
        let settings = self.settings.read().unwrap();
        if settings.epoch != epoch { return None; }
        if q.qtype == TYPE_A && !uses_local_dns && company.is_some() && direct.is_empty() && !addresses.is_empty() {
            let overlaps = addresses.iter().any(|ip| {
                let v = u32::from(*ip);
                settings.attached_lans.iter().any(|&(lo, hi)| lo <= v && v <= hi)
            });
            if overlaps {
                self.record_lan_overlap(epoch, &clean_name);
            }
        }
        if !direct.is_empty() {
            self.direct(entry.as_deref().unwrap_or(&site_name(&q.name)), &direct);
        }
        if let Some(reply) = &protected_answer {
            self.remember(&ipv4_answers(reply), &q.name);
        } else {
            self.remember(&addresses, &q.name);
        }
        let bytes = if is_service(q.qtype) {
            if rules.protected.is_some() {
                service_reply(query, answer, uses_local_dns, protected)
            } else {
                sanitize_service_answer(&answer, uses_local_dns, false)
            }
        } else {
            Some(protected_answer.unwrap_or(answer))
        };
        drop(settings);
        bytes.or_else(|| empty_answer(query))
    }

    /// Runs `job` on a pooled worker unless MAX_INFLIGHT are queued or
    /// busy (then it is dropped: the client asks again).
    fn spawn(self: &Arc<Self>, job: impl FnOnce(&Inner) + Send + 'static) {
        if self.inflight.fetch_add(1, Ordering::AcqRel) >= MAX_INFLIGHT {
            self.inflight.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let mut state = self.pool.state.lock().unwrap();
        state.jobs.push_back(Box::new(job));
        if state.idle > 0 {
            drop(state);
            self.pool.ready.notify_one();
            return;
        }
        state.workers += 1;
        drop(state);
        let inner = Arc::clone(self);
        let started = crate::threads::start("ac-dns", WORKER_STACK, move || inner.work());
        if started.is_err() {
            let mut state = self.pool.state.lock().unwrap();
            state.workers -= 1;
            if state.workers == 0 {
                let dropped = state.jobs.len();
                state.jobs.clear();
                self.inflight.fetch_sub(dropped, Ordering::AcqRel);
            }
        }
    }

    fn work(&self) {
        let mut state = self.pool.state.lock().unwrap();
        let mut idle_deadline = None;
        loop {
            if let Some(job) = state.jobs.pop_front() {
                drop(state);
                idle_deadline = None;
                job(self);
                self.tunnel_https.expire();
                self.inflight.fetch_sub(1, Ordering::AcqRel);
                state = self.pool.state.lock().unwrap();
                continue;
            }
            if state.stopped {
                state.workers -= 1;
                return;
            }
            let now = Instant::now();
            let retire_at = *idle_deadline.get_or_insert(now + WORKER_IDLE);
            state.idle += 1;
            // The last busy worker closes idle HTTPS sockets while the
            // forwarder is quiet, using the existing DNS worker wait.
            let wake_at = if state.idle == state.workers {
                self.tunnel_https.expire().map_or(retire_at, |expires| expires.min(retire_at))
            } else {
                retire_at
            };
            let (next, _) = self.pool.ready.wait_timeout(state, wake_at.saturating_duration_since(now)).unwrap();
            state = next;
            state.idle -= 1;
            if Instant::now() >= retire_at && state.jobs.is_empty() {
                state.workers -= 1;
                return;
            }
        }
    }
}

struct Listening {
    /// Writing a byte here ends the listening thread.
    wake: std::os::fd::OwnedFd,
    thread: JoinHandle<()>,
    replies: Arc<Replies>,
    #[cfg(test)]
    bound: SocketAddrV4,
}

/// Workers own this gate, never a copy of the listener's descriptor. Closing
/// it only waits for a nonblocking UDP send, not DNS or an engine callback.
struct Replies {
    active: std::sync::atomic::AtomicBool,
    udp: Mutex<Option<UdpSocket>>,
}

impl Replies {
    fn close(&self) {
        self.active.store(false, Ordering::Release);
        self.udp.lock().unwrap().take();
    }

    fn send(&self, answer: &[u8], peer: std::net::SocketAddr) -> bool {
        self.udp.lock().unwrap().as_ref().is_some_and(|socket| {
            socket.send_to(answer, peer).is_ok_and(|written| written == answer.len())
        })
    }
}

pub struct Forwarder {
    inner: Arc<Inner>,
    listen: SocketAddrV4,
    listening: OrderedMutex<Option<Listening>>,
}

/// How long a restart waits for its own port. A child started just before the
/// old listener closed keeps a copy until its exec is done, which has taken up
/// to 15 ms (DESIGN §54.7). Another program's listener still fails, after half
/// a second; the least number of tries is for a Mac too busy to wake on time.
const REBIND_LIMIT: Duration = Duration::from_millis(500);
const REBIND_TRIES: u32 = 10;

fn listener(ty: Type, address: SocketAddrV4) -> io::Result<Socket> {
    let proto = if ty == Type::DGRAM { Protocol::UDP } else { Protocol::TCP };
    let s = crate::child_io::socket(Domain::IPV4, ty, Some(proto))?;
    s.set_reuse_address(true)?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    s.set_nosigpipe(true)?;
    let (deadline, mut tries) = (Instant::now() + REBIND_LIMIT, 1);
    while let Err(error) = s.bind(&SockAddr::from(address)) {
        let given_up = tries >= REBIND_TRIES && Instant::now() >= deadline;
        if error.kind() != io::ErrorKind::AddrInUse || given_up { return Err(error); }
        tries += 1;
        std::thread::sleep(Duration::from_millis(5));
    }
    if ty == Type::STREAM {
        s.listen(16)?;
    }
    Ok(s)
}

impl Forwarder {
    pub fn new(listen: SocketAddrV4, upstream_port: u16, timeout: Duration, direct: Vec<String>,
               upstreams: Upstreams, on_direct: Option<DirectHook>) -> Self {
        Self::with_answer_hook(listen, upstream_port, timeout, direct, upstreams, on_direct, None)
    }

    pub fn with_answer_hook(listen: SocketAddrV4, upstream_port: u16, timeout: Duration,
        direct: Vec<String>, upstreams: Upstreams, on_direct: Option<DirectHook>, on_answer: Option<AnswerHook>) -> Self {
        let physical_binding = upstreams.physical_if.as_deref().and_then(InterfaceBinding::new);
        let tunnel_binding = upstreams.tunnel_if.as_deref().and_then(InterfaceBinding::new);
        let epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        let tunnel_https = crate::rule_dns::HttpsPool::default();
        tunnel_https.reset(epoch);
        Forwarder {
            inner: Arc::new(Inner {
                upstream_port,
                timeout,
                settings: OrderedRwLock::new(LockRank::DnsForwarderSettings, Settings { epoch,
                    rules: Arc::new(SplitRules::new(&direct)), upstreams, enabled: true, physical_binding, tunnel_binding,
                    tunnel_domains: Arc::default(),
                    attached_lans: Arc::new(crate::direct_routes::attached_networks()) }),
                on_answer,
                recent_failure: Mutex::default(),
                lan_overlap: Mutex::default(),
                recovery: OrderedMutex::new(LockRank::DnsForwarderRecovery, RecoveryFlush::default()),
                preferred_server: Default::default(),
                names: OrderedMutex::new(LockRank::DnsForwarderNames, HashMap::new()),
                on_direct,
                protected_answer: RwLock::new(None),
                proxy: OrderedRwLock::new(LockRank::DnsForwarderProxy, None),
                inflight: AtomicUsize::new(0),
                path_inflight: Default::default(),
                tunnel_https,
                pool: Pool::default(),
                warm: OrderedMutex::new(LockRank::DnsForwarderWarm, warm::Warm::default()),
                unanswered: Default::default(),
                self_probe: Arc::new(self_probe::ProbeGate::default()),
            }),
            listen,
            listening: OrderedMutex::new(LockRank::DnsForwarderListening, None),
        }
    }

    pub fn inner(&self) -> &Arc<Inner> {
        &self.inner
    }

    pub(crate) fn set_protected_answer_hook(&self, hook: Option<ProtectedAnswerHook>) {
        *self.inner.protected_answer.write().unwrap() = hook;
    }

    /// Proxied names (§69); None = no proxy rules.
    /// The only way to start a new settings epoch. Queries carry the epoch
    /// they started under; the DoH pool must move with it, or every custom
    /// DNS query fails before connecting (2026-12-04: turning exit
    /// protection on while connected left protected names unresolvable).
    fn advance_epoch(&self, settings: &mut Settings) -> u64 {
        let epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        settings.epoch = epoch;
        epoch
    }

    fn reset_epoch_dependents(&self, epoch: u64) {
        self.inner.tunnel_https.reset(epoch);
        self.inner.self_probe.reset(epoch);
    }

    /// Ask the system resolver for a random `example.com` name across ~10 s
    /// to verify that queries reach our forwarder (DESIGN §138, F-21).
    pub fn verify_system_routing(&self) {
        self_probe::spawn_probe(
            Arc::clone(&self.inner),
            Arc::clone(&self.inner.self_probe),
            self_probe::DEFAULT_PROBE_DELAYS.to_vec(),
            self_probe::system_resolver(),
        );
    }

    #[cfg(test)]
    pub(crate) fn verify_system_routing_with(
        &self,
        delays: Vec<Duration>,
        resolver: Box<dyn Fn(&str) + Send + 'static>,
    ) {
        self_probe::spawn_probe(
            Arc::clone(&self.inner),
            Arc::clone(&self.inner.self_probe),
            delays,
            resolver,
        );
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> Option<SocketAddrV4> {
        self.listening.lock().unwrap().as_ref().map(|l| l.bound)
    }

    pub fn set_proxy(&self, routing: Option<Arc<crate::split_proxy::Routing>>) {
        let epoch = {
            let mut settings = self.inner.settings.write().unwrap();
            *self.inner.proxy.write().unwrap() = routing;
            self.advance_epoch(&mut settings)
        };
        self.reset_epoch_dependents(epoch);
    }

    pub fn set_rules(&self, direct: &[String]) {
        self.set_parsed_rules(SplitRules::new(direct));
    }

    pub(crate) fn set_parsed_rules(&self, parsed: SplitRules) {
        let epoch = {
            let mut settings = self.inner.settings.write().unwrap();
            settings.rules = Arc::new(parsed);
            self.advance_epoch(&mut settings)
        };
        self.reset_epoch_dependents(epoch);
    }

    pub fn set_upstreams(&self, upstreams: Upstreams) {
        self.update_upstreams(upstreams, None, false, &[]);
    }
    pub(crate) fn set_pinned_upstreams(&self, upstreams: Upstreams, index: Option<u32>, domains: &[String]) {
        self.update_upstreams(upstreams, index, true, domains);
    }
    fn update_upstreams(&self, upstreams: Upstreams, pinned: Option<u32>, require_pin: bool, domains: &[String]) {
        let epoch = {
            let mut settings=self.inner.settings.write().unwrap();
            settings.physical_binding=upstreams.physical_if.as_deref().and_then(InterfaceBinding::new);
            settings.tunnel_binding=upstreams.tunnel_if.as_deref().and_then(|name| {
                if require_pin {pinned.and_then(|index|InterfaceBinding::pinned(name,index))}
                else {InterfaceBinding::new(name)}
            });
            if settings.tunnel_domains.as_slice() != domains {
                settings.tunnel_domains = Arc::new(domains.to_vec());
            }
            settings.attached_lans = Arc::new(crate::direct_routes::attached_networks());
            settings.upstreams=upstreams;
            self.advance_epoch(&mut settings)
        };
        self.reset_epoch_dependents(epoch);
    }

    #[cfg(test)]
    pub(crate) fn set_attached_lans(&self, lans: Vec<(u32, u32)>) {
        self.inner.settings.write().unwrap().attached_lans = Arc::new(lans);
    }

    pub(crate) fn plain_tunnel_dns(&self) -> Vec<String> {
        self.inner.settings.read().unwrap().rules.plain_tunnel_dns()
    }

    /// Configuration counts for diagnostics. The live matcher and rule text
    /// stay private to the forwarder.
    pub fn company_dns_rules_status(&self) -> CompanyDnsRulesStatus {
        self.inner.settings.read().unwrap().rules.company_rules.as_ref()
            .map_or_else(CompanyDnsRulesStatus::default, |rules| rules.status)
    }

    /// Loaded binding, not the engine's intended interface name. Used only by
    /// the on-demand check, including detecting interface-index replacement.
    pub fn bound_tunnel_interface(&self) -> Option<String> {
        let settings = self.inner.settings.read().unwrap();
        if !settings.enabled { return None; }
        let name = settings.upstreams.tunnel_if.as_ref()?;
        let binding = settings.tunnel_binding.as_ref()?;
        (InterfaceBinding::new(name).as_ref() == Some(binding)).then(|| name.clone())
    }

    /// Capture the live binding and policies on demand. The resulting jobs
    /// never enter the normal resolver, install routes, or record DNS health.
    pub(crate) fn dns_check_jobs(&self, own_tunnel: bool) -> Vec<crate::network_check::DnsJob> {
        use crate::network_check::{dns_job, DnsJob, Item};
        let (epoch, rules, upstreams, physical, tunnel, domains) = {
            let settings = self.inner.settings.read().unwrap();
            if !settings.enabled { return Vec::new(); }
            (settings.epoch, settings.rules.clone(), settings.upstreams.clone(), settings.physical_binding.clone(),
                settings.tunnel_binding.clone(), settings.tunnel_domains.clone())
        };
        let port = self.inner.upstream_port;
        let mut jobs = Vec::<DnsJob>::new();
        if own_tunnel {
            let tunnel_job = |name, policy| {
                let inner = self.inner.clone();
                let tunnel = tunnel.clone();
                let servers = upstreams.tunnel.clone();
                let upstream_is_physical = upstreams.tunnel_if == upstreams.physical_if;
                // Probe sockets close when the check ends. Live DoH reuse and
                // its generation remain owned by the normal query path.
                let https = crate::rule_dns::HttpsPool::default();
                https.reset(epoch);
                dns_job(name, policy, epoch, move |endpoint, query, deadline| {
                    if !inner.current(epoch, None) || upstream_is_physical { return None; }
                    tunnel_dns_query(endpoint, query, tunnel.as_ref()?, &servers, port, deadline, &https, epoch).ok()
                })
            };
            if let Some(policy) = &rules.tunnel_policy {
                jobs.push(tunnel_job("Cisco".to_owned(), policy.clone()));
            }
            if let Some(sites) = &rules.protected {
                jobs.extend(sites.dns_policies().map(|(index, policy)|
                    tunnel_job(format!("出口保护规则 {}", index + 1), policy)));
            }
            if let Some(company) = &rules.company_rules {
                let inner = self.inner.clone();
                let status = company.status;
                // Suffix and exact-name rules have known matching names.
                // Regex and site-list matching use the same live matcher.
                let selected = rules.uses_company_dns("checkup", &domains)
                    && company.matcher.suffixes.iter().chain(&company.matcher.fulls)
                        .all(|name| rules.uses_company_dns(name, &domains));
                let binding = tunnel.clone().filter(|_| upstreams.tunnel_if != upstreams.physical_if);
                let servers = upstreams.tunnel.clone();
                jobs.push(Box::new(move || {
                    let Some(query) = crate::network_check::dns_test_query() else {
                        return Item::new("dns.company", "走公司 DNS 的网站", false, "未能准备 DNS 探测").info();
                    };
                    let reachable = binding.as_ref().is_some_and(|binding| inner.current(epoch, None)
                        && check_bound_dns(&query, &servers, binding, port, Instant::now() + Duration::from_millis(800)).is_some());
                    let name = "走公司 DNS 的网站";
                    if !selected {
                        Item::new("dns.company", name, false, "本机规则的 DNS 路径未通过核对")
                    } else if !reachable {
                        Item::new("dns.company", name, false, "规则已加载，公司 DNS 未在隧道内应答")
                    } else if status.site_lists_pending {
                        Item::new("dns.company", name, false, "公司 DNS 经隧道应答，网站清单就绪后恢复分流").warn()
                    } else {
                        Item::new("dns.company", name, true, format!("已加载 {} 条规则，公司 DNS 经隧道应答", status.rule_count))
                    }
                }));
            }
        }
        if let Some(proxy) = self.inner.proxy.read().unwrap().clone() {
            jobs.extend(proxy.table().dns_policies().map(|(index, policy)| {
                let inner = self.inner.clone();
                let proxy = proxy.clone();
                let upstreams = upstreams.clone();
                let rules = rules.clone();
                let physical = physical.clone();
                let tunnel = tunnel.clone();
                let live_policy = policy.clone();
                dns_job(format!("分流代理 {}", index + 1), policy, epoch, move |endpoint, query, deadline| {
                    if !inner.current(epoch, None) { return None; }
                    proxy.query_dns_resolving(index, &live_policy, endpoint, query, deadline, |host| {
                        candidate::resolve_probe_host(host, &upstreams, &rules, &physical, &tunnel, port, deadline, &proxy)
                    }).ok()
                })
            }));
        }
        jobs
    }

    pub fn epoch(&self) -> u64 { self.inner.settings.read().unwrap().epoch }

    pub fn is_current(&self, epoch: u64) -> bool {
        self.inner.settings.read().unwrap().epoch == epoch
    }

    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> { self.inner.name_for(ip) }

    pub(crate) fn register_reroute(&self, has_tunnel: bool) -> crate::reroute::Registration {
        let intent = Arc::downgrade(&self.inner);
        let tunnel = intent.clone();
        let proxy = intent.clone();
        let relay = intent.clone();
        crate::reroute::register(Arc::new(crate::reroute::Policy {
            intent: Box::new(move |ip| intent.upgrade().map_or_else(Default::default, |inner| inner.reroute_intent(ip))),
            tunnel_if: Box::new(move || has_tunnel.then(|| tunnel.upgrade()?.reroute_tunnel()).flatten()),
            exempt_pids: Box::new(move || proxy.upgrade().and_then(|inner| inner.proxy.read().unwrap().clone())
                .map_or_else(Vec::new, |routing| routing.local_proxy_pids())),
            relay_connections: Box::new(move || relay.upgrade().and_then(|inner| inner.proxy.read().unwrap().clone())
                .map_or_else(Default::default, |routing| routing.relay_connections())),
        }))
    }

    /// Listens on UDP and TCP; Err when the port is taken.
    pub fn start(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut listening = self.listening.lock().unwrap();
        self.stop_locked(&mut listening);
        let udp: UdpSocket = listener(Type::DGRAM, self.listen)?.into();
        #[cfg(test)]
        let bound = match udp.local_addr()? {
            std::net::SocketAddr::V4(addr) => addr,
            std::net::SocketAddr::V6(_) => self.listen,
        };
        let tcp: TcpListener = listener(Type::STREAM, self.listen)?.into();
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        let (read_end, write_end) = crate::child_io::pipe()?;
        let inner = Arc::clone(&self.inner);
        let replies = Arc::new(Replies {
            active: std::sync::atomic::AtomicBool::new(true),
            udp: Mutex::new(Some(udp.try_clone()?)),
        });
        let send_gate = Arc::clone(&replies);
        // Before the first query: the workers it starts are here to stay.
        self.inner.pool.set_stopped(false);
        // One thread waits on both sockets and the stop pipe; a wake-up
        // drains every datagram and connection that is ready.
        let thread = std::thread::Builder::new().name("ac-dns".into()).stack_size(WORKER_STACK).spawn(move || {
            let mut buffer = [0u8; 4096];
            while send_gate.active.load(Ordering::Acquire) {
                let mut polled = [
                    libc::pollfd { fd: udp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: tcp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: read_end.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                ];
                if unsafe { libc::poll(polled.as_mut_ptr(), 3, -1) } < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                }
                if polled[2].revents != 0 {
                    return; // stop: the sockets close as this thread ends
                }
                while send_gate.active.load(Ordering::Acquire) {
                    let Ok((n, from)) = udp.recv_from(&mut buffer) else { break };
                    if n == 0 {
                        continue;
                    }
                    let query = buffer[..n].to_vec();
                    let reply = Arc::clone(&send_gate);
                    inner.spawn(move |inner| {
                        if let Some(answer) = inner.serve(&query, &reply.active) {
                            reply.send(&answer, from);
                        }
                    });
                }
                while send_gate.active.load(Ordering::Acquire) {
                    let Ok((mut client, _)) = crate::child_io::accept(&tcp) else { break };
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    let _ = socket2::SockRef::from(&client).set_nosigpipe(true);
                    let _ = client.set_nonblocking(false);
                    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                    let session = Arc::clone(&send_gate);
                    inner.spawn(move |inner| {
                        if let Some(query) = read_framed_until(&mut client, Instant::now()+Duration::from_secs(5)) {
                            if let Some(answer) = inner.serve(&query, &session.active) {
                                if session.active.load(Ordering::Acquire) {
                                    let _ = write_framed_until(&mut client, &answer, Instant::now()+Duration::from_secs(5));
                                }
                            }
                        }
                    });
                }
            }
        }).inspect_err(|_| self.inner.pool.set_stopped(true))?;
        self.inner.settings.write().unwrap().enabled = true;
        *listening = Some(Listening {
            wake: write_end,
            thread,
            replies,
            #[cfg(test)]
            bound,
        });
        Ok(())
    }

    /// Stops listening and frees the port before returning. Queries
    /// already resolving may finish, but cannot send via the closed listener
    /// or enter a later listener session. Never waits for engine callbacks.
    pub fn stop(&self) {
        self.stop_locked(&mut self.listening.lock().unwrap());
    }

    fn stop_locked(&self, listening: &mut Option<Listening>) {
        use std::os::fd::AsRawFd;
        if let Some(listening) = listening.as_ref() { listening.replies.close(); }
        let epoch = {
            let mut settings = self.inner.settings.write().unwrap();
            let epoch = self.advance_epoch(&mut settings);
            settings.enabled = false;
            epoch
        };
        self.reset_epoch_dependents(epoch);
        self.inner.pool.set_stopped(true);
        *self.inner.names.lock().unwrap() = HashMap::new();
        let Some(listening) = listening.take() else { return };
        unsafe { libc::write(listening.wake.as_raw_fd(), [1u8].as_ptr() as *const libc::c_void, 1) };
        let _ = listening.thread.join();
        drop(listening.wake);
        drop(listening.replies);
        crate::child_io::after_close();
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests;
