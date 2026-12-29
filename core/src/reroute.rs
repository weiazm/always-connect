//! A change takes effect at once (DESIGN.md §九十三; user, 2026-12-03:
//! "没有立即切换或者生效的都算bug"). Whenever the road a site should take
//! changes — a proxy switched on or off, a rule edited, exit protection
//! changed, a connection coming up or going down — two things lag behind:
//! - the system resolver's cache still hands out the old answer (a real
//!   address while a proxy now wants our own one, or the other way round);
//!   measured on a real Mac: up to the upstream TTL, about 5 minutes;
//! - connections already open stay on the road they were opened on.
//!
//! So after every such change (coalesced, `request`) the background service
//! flushes the system DNS cache and resets the connections whose road is now
//! wrong: a TCP reset or an ICMP port-unreachable sent to the app's own end,
//! so only that one connection ends and the app reconnects (and resolves
//! again). Nothing is written to pf or routes; nothing stays behind.
//!
//! Which connections: those of ordinary users (root's, ours among them,
//! are left alone), IPv4 (§28.3), not on loopback (the proxy relay closes
//! its own, `Listener::reroute`):
//! - a site that now goes through a proxy, still connected some other way;
//! - a site now on the direct list, still inside the tunnel;
//! - a site whose exit protection just changed, opened before the change;
//! - any connection whose local address is not on the interface the
//!   kernel now routes its peer through (the road went away).
//!
//! Only the service enables the actions for its authenticated login UID.
//! The privileged CI test uses only its own loopback sockets.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto { Tcp, Udp }

/// One connected IPv4 socket from the kernel's table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    pub proto: Proto,
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub uid: u32,
    /// TCP: the next sequence number the app's end expects (a reset must
    /// carry exactly this one to be taken, RFC 5961).
    pub rcv_nxt: u32,
}

/// What the current rules want for a peer address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Intent {
    /// A proxy (or the relay's own exit check) takes it.
    pub relay: bool,
    /// The direct list takes it (out the local network, not the tunnel).
    pub direct: bool,
    /// Exit protection covers it.
    pub protected: bool,
}

/// Why a connection is reset; shown in the panel and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut { Proxy, Direct, Protection, Road }

impl Cut {
    pub fn label(self) -> &'static str {
        match self {
            Cut::Proxy => "改走代理",
            Cut::Direct => "改走直连",
            Cut::Protection => "出口保护变化",
            Cut::Road => "线路已变",
        }
    }
}

/// The decision for one socket. `local_if`: the interface holding its local
/// address; `route_if`: where the kernel routes its peer now; `tunnel_if`:
/// our own tunnel, when one is up and our split decides.
pub fn decide(s: &Socket, local_if: Option<&str>, route_if: Option<&str>, intent: Intent,
              tunnel_if: Option<&str>, protection_changed: bool) -> Option<Cut> {
    decide_with_router(s, local_if, false, route_if, intent, tunnel_if, protection_changed)
}

/// Like `decide`, taking whether `local_if` is a physical interface that still
/// has its own router. Without a VPN tunnel (proxy-only), plugging in a second
/// card changes the system default route while the original card still carries
/// its existing connections (§139, F-28).
pub fn decide_with_router(
    s: &Socket,
    local_if: Option<&str>,
    local_has_router: bool,
    route_if: Option<&str>,
    intent: Intent,
    tunnel_if: Option<&str>,
    protection_changed: bool,
) -> Option<Cut> {
    if s.uid == 0 { return None; }
    let (local, remote) = (*s.local.ip(), *s.remote.ip());
    if local.is_loopback() || remote.is_loopback() || local.is_unspecified() || remote.is_unspecified()
        || remote.is_multicast() || remote.is_broadcast() { return None; }
    let local_if = local_if?;
    if local_if == "lo0" || crate::split_proxy::tunnel::is_proxy_interface(local_if) { return None; }
    if crate::split_proxy::is_fake(remote) { return None; }
    if intent.relay { return Some(Cut::Proxy); }
    let in_tunnel = tunnel_if == Some(local_if);
    if intent.direct && in_tunnel { return Some(Cut::Direct); }
    if protection_changed && intent.protected && in_tunnel { return Some(Cut::Protection); }
    match route_if {
        Some(route) if route != local_if => {
            if tunnel_if.is_none()
                && local_has_router
                && !crate::split_proxy::tunnel::is_proxy_interface(route)
            {
                None
            } else {
                Some(Cut::Road)
            }
        }
        _ => None,
    }
}

/// What the split session (own connection or proxy only) knows: the rules
/// now in force, as `Intent`s per address. Registered while it runs.
pub struct Policy {
    pub intent: Box<dyn Fn(Ipv4Addr) -> Intent + Send + Sync>,
    /// Our tunnel when our split decides inside it (None in proxy only).
    pub tunnel_if: Box<dyn Fn() -> Option<String> + Send + Sync>,
    /// Processes whose connections are never reset (a proxy running on this
    /// Mac: it connects to proxied sites itself, by design).
    pub exempt_pids: Box<dyn Fn() -> Vec<i32> + Send + Sync>,
    pub relay_connections: RelayConnections,
}

pub(crate) type RelayedSockets = std::collections::HashSet<(Proto, SocketAddrV4, SocketAddrV4)>;
pub(crate) type RelayConnections = Box<dyn Fn() -> RelayedSockets + Send + Sync>;

/// The last change's outcome, for the panel and diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Outcome {
    /// Seconds since 1970 when it was done.
    pub at: u64,
    pub reasons: Vec<String>,
    #[serde(rename = "dnsFlushed")]
    pub dns_flushed: bool,
    #[serde(rename = "connectionsChecked")]
    pub connections_checked: bool,
    /// Connections reset (apps' own and the proxy relay's).
    pub cut: usize,
    /// Connections that should have been reset but are still open.
    pub failed: usize,
    /// The kernel accepted a local error for these still-open UDP sockets.
    #[serde(rename = "udpNotified")]
    pub udp_notified: usize,
    #[serde(skip)]
    skipped: SkippedConnections,
    /// Programs whose connections were reset, most first, at most 5.
    pub programs: Vec<String>,
    #[serde(rename = "failedPrograms")]
    pub failed_programs: Vec<String>,
    /// Why, per kind ("改走代理" …), most first.
    pub why: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SkippedConnections {
    relayed: usize,
    no_local_address: usize,
    unchanged_or_local: usize,
    exempt: usize,
}

const KEPT: usize = 10;
pub(crate) const RULES: &str = "分流规则改变";
pub(crate) const PROTECTION: &str = "出口保护改变";
pub(crate) const CONNECTION: &str = "连接状态改变";
pub(crate) const NETWORK: &str = "网络改变";
pub(crate) const DROP_PROTECTION: &str = "断线保护改变";
/// A lookup failed and a later one succeeded: the system may still cache
/// the failure, so its DNS cache is refreshed (§94.7).
pub(crate) const DNS_RECOVERED: &str = "DNS 恢复";
/// Exit protection found an entry of the same CDN with the right exit for a
/// name: the system still caches the wrong one (§113).
pub(crate) const STEERED: &str = "出口保护换入口";
/// Requests arriving this close together are one change.
const SETTLE: Duration = Duration::from_millis(300);
/// …but a stream of changes does not hold the work back longer than this.
const AT_MOST: Duration = Duration::from_secs(1);

#[derive(Default)]
struct State {
    uid: Option<u32>,
    pending: Option<Pending>,
    running: bool,
    next_owner: u64,
    policies: Vec<(u64, Weak<Policy>)>,
    relay_cut: usize,
    recent: std::collections::VecDeque<Outcome>,
}

pub(crate) type ProtectionFilter = Arc<dyn Fn(Ipv4Addr) -> bool + Send + Sync>;

#[derive(Default)]
pub(crate) enum ProtectionScope {
    #[default]
    None,
    All,
    Selected(Vec<ProtectionFilter>),
}

impl ProtectionScope {
    fn merge(&mut self, next: Self) {
        match (&mut *self, next) {
            (_, Self::None) => {}
            (Self::All, _) => {}
            (_, Self::All) => *self = Self::All,
            (Self::None, other) => *self = other,
            (Self::Selected(filters), Self::Selected(more)) => filters.extend(more),
        }
    }

    fn applies(&self, remote: Ipv4Addr) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Selected(filters) => filters.iter().any(|filter| filter(remote)),
        }
    }
}

struct Pending { first: Instant, last: Instant, reasons: BTreeSet<&'static str>, protection: ProtectionScope }

impl Pending {
    fn due(&self) -> Instant {
        (self.last + SETTLE).min(self.first + AT_MOST)
    }
}

impl State {
    #[cfg(test)]
    fn queue(&mut self, now: Instant, reason: &'static str) {
        let scope = if reason == PROTECTION { ProtectionScope::All } else { ProtectionScope::None };
        self.queue_with_protection(now, reason, scope);
    }

    fn queue_with_protection(&mut self, now: Instant, reason: &'static str, scope: ProtectionScope) {
        let pending = self.pending.get_or_insert_with(|| Pending {
            first: now, last: now, reasons: BTreeSet::new(), protection: ProtectionScope::None,
        });
        pending.last = now;
        pending.reasons.insert(reason);
        pending.protection.merge(scope);
    }
}

fn state() -> &'static Mutex<State> {
    static STATE: std::sync::OnceLock<Mutex<State>> = std::sync::OnceLock::new();
    STATE.get_or_init(Mutex::default)
}

/// Claim the same login UID authenticated by the background service.
pub(crate) fn enable_for_user(uid: u32) {
    if uid != 0 && unsafe { libc::geteuid() } == 0 {
        state().lock().unwrap().uid.get_or_insert(uid);
    }
}

/// Registers a split session's rules; the registration ends with the
/// returned token (dropped when the session stops).
pub fn register(policy: Arc<Policy>) -> Registration {
    let mut s = state().lock().unwrap();
    s.next_owner += 1;
    let id = s.next_owner;
    s.policies.retain(|(_, p)| p.strong_count() > 0);
    s.policies.push((id, Arc::downgrade(&policy)));
    Registration { id, _policy: policy }
}

pub struct Registration { id: u64, _policy: Arc<Policy> }

impl Drop for Registration {
    fn drop(&mut self) {
        let mut s = state().lock().unwrap();
        s.policies.retain(|(id, p)| *id != self.id && p.strong_count() > 0);
    }
}

/// The relay reset this many of its own connections for the change.
pub fn note_relay_cut(n: usize) {
    if n == 0 { return; }
    let mut state = state().lock().unwrap();
    if state.uid.is_some() { state.relay_cut += n; }
}

/// Something that decides roads changed: settle it shortly (coalesced).
/// `protection`: exit protection itself changed.
pub(crate) fn request(reason: &'static str) {
    let scope = if reason == PROTECTION { ProtectionScope::All } else { ProtectionScope::None };
    request_with_protection(reason, scope);
}

/// Exit protection changed for a subset of rules: cut only connections whose
/// governing rule changed (§139, F-26).
pub(crate) fn request_protection(filter: ProtectionFilter) {
    request_with_protection(PROTECTION, ProtectionScope::Selected(vec![filter]));
}

fn request_with_protection(reason: &'static str, scope: ProtectionScope) {
    let mut s = state().lock().unwrap();
    if s.uid.is_none() { return; }
    s.queue_with_protection(Instant::now(), reason, scope);
    if s.running { return; }
    s.running = true;
    drop(s);
    let started = std::thread::Builder::new().name("ac-reroute".into()).stack_size(256 * 1024).spawn(worker);
    if started.is_err() { state().lock().unwrap().running = false; }
}

/// One worker while there is something to do; none stays when idle.
fn worker() {
    loop {
        let job = {
            let mut s = state().lock().unwrap();
            let Some(p) = s.pending.as_ref() else { s.running = false; return };
            let due = p.due();
            let now = Instant::now();
            if due > now {
                drop(s);
                std::thread::sleep(due - now);
                continue;
            }
            let p = s.pending.take().expect("checked");
            let policy = s.policies.iter().rev().find_map(|(_, p)| p.upgrade());
            (p, policy, s.uid.expect("enabled"), std::mem::take(&mut s.relay_cut))
        };
        let (pending, policy, uid, relay_cut) = job;
        let mut outcome = settle_with_scope(&pending.reasons, &pending.protection, policy.as_deref(), &System { uid });
        outcome.cut += relay_cut;
        let skipped = &outcome.skipped;
        crate::network_guard::log(&format!("reroute: {} dns={} cut={} failed={} skipped={} no-local-address={} relayed={} exempt={} unchanged-or-local={} {:?}",
            outcome.reasons.join("、"), outcome.dns_flushed, outcome.cut, outcome.failed,
            skipped.no_local_address + skipped.relayed + skipped.exempt + skipped.unchanged_or_local,
            skipped.no_local_address, skipped.relayed, skipped.exempt, skipped.unchanged_or_local, outcome.programs));
        let mut s = state().lock().unwrap();
        if s.recent.len() >= KEPT { s.recent.pop_front(); }
        s.recent.push_back(outcome);
    }
}

/// The Mac seen and acted on; a stand-in in tests.
pub trait Mac {
    fn flush_dns(&self) -> bool;
    fn sockets(&self) -> Option<Vec<Socket>>;
    fn interface_of(&self, local: Ipv4Addr) -> Option<String>;
    fn route_of(&self, remote: Ipv4Addr) -> Option<String>;
    /// Whether `interface` is a physical interface that still has a router (§139, F-28).
    fn has_router(&self, _interface: &str) -> bool { false }
    /// (pid, program) owning each app end, by protocol and local port
    /// (one pass over the processes).
    fn owners(&self, wanted: &[(Proto, u16)]) -> std::collections::HashMap<(Proto, u16), (i32, String)>;
    /// Sends the reset (TCP) or port-unreachable (UDP) to the app's end.
    fn cut(&self, s: &Socket) -> bool;
    fn pause(&self, d: Duration);
}

/// Flushes the DNS cache, then resets every connection on a road that is
/// now wrong, checking afterwards that each one really ended (a reset whose
/// sequence number fell behind is sent again, up to three times).
pub fn settle(reasons: &BTreeSet<&'static str>, protection: bool, policy: Option<&Policy>, mac: &dyn Mac) -> Outcome {
    let scope = if protection { ProtectionScope::All } else { ProtectionScope::None };
    settle_with_scope(reasons, &scope, policy, mac)
}

pub(crate) fn settle_with_scope(
    reasons: &BTreeSet<&'static str>,
    protection: &ProtectionScope,
    policy: Option<&Policy>,
    mac: &dyn Mac,
) -> Outcome {
    let dns_flushed = mac.flush_dns();
    let mut outcome = Outcome {
        at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs()),
        reasons: reasons.iter().map(|reason| (*reason).to_owned()).collect(),
        dns_flushed,
        ..Default::default()
    };
    let Some(sockets) = mac.sockets() else { return outcome; };
    outcome.connections_checked = true;
    let tunnel_if = policy.and_then(|p| (p.tunnel_if)());
    let exempt = policy.map(|p| (p.exempt_pids)()).unwrap_or_default();
    let relayed = policy.map(|p| (p.relay_connections)()).unwrap_or_default();
    let mut interfaces = std::collections::HashMap::new();
    let mut routes = std::collections::HashMap::new();
    let mut routers = std::collections::HashMap::new();
    let mut wanted: Vec<(Socket, Cut)> = Vec::new();
    for s in sockets {
        if relayed.contains(&(s.proto, s.local, s.remote)) { outcome.skipped.relayed += 1; continue; }
        let local_if = interfaces.entry(*s.local.ip()).or_insert_with(|| mac.interface_of(*s.local.ip())).clone();
        let route_if = routes.entry(*s.remote.ip()).or_insert_with(|| mac.route_of(*s.remote.ip())).clone();
        let local_has_router = local_if.as_ref().is_some_and(|iface| {
            *routers.entry(iface.clone()).or_insert_with(|| mac.has_router(iface))
        });
        let intent = policy.map(|p| (p.intent)(*s.remote.ip())).unwrap_or_default();
        let protection_changed = protection.applies(*s.remote.ip());
        if let Some(cut) = decide_with_router(&s, local_if.as_deref(), local_has_router, route_if.as_deref(), intent, tunnel_if.as_deref(), protection_changed) {
            wanted.push((s, cut));
        } else if local_if.is_none() && !s.local.ip().is_unspecified() && !s.local.ip().is_loopback() {
            outcome.skipped.no_local_address += 1;
        } else {
            outcome.skipped.unchanged_or_local += 1;
        }
    }
    let mut programs: std::collections::BTreeMap<String, usize> = Default::default();
    let mut why: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut todo = Vec::new();
    let owners = if wanted.is_empty() { Default::default() }
        else { mac.owners(&wanted.iter().map(|(s, _)| (s.proto, s.local.port())).collect::<Vec<_>>()) };
    for (s, cut) in wanted {
        let owner = owners.get(&(s.proto, s.local.port())).cloned();
        // A proxy on this Mac, and this App itself (its checks of the proxy
        // servers and the exit go their own way on purpose).
        if owner.as_ref().is_some_and(|(pid, name)| exempt.contains(pid) || name.starts_with("AlwaysConnect")) {
            outcome.skipped.exempt += 1;
            continue;
        }
        *programs.entry(owner.map(|(_, name)| name).unwrap_or_else(|| "未知程序".into())).or_default() += 1;
        *why.entry(cut.label()).or_default() += 1;
        todo.push(s);
    }
    let total = todo.len();
    for round in 0..3 {
        if todo.is_empty() { break; }
        let udp_delivered: std::collections::HashSet<_> = todo.iter()
            .filter(|s| mac.cut(s) && s.proto == Proto::Udp)
            .map(|s| (s.local, s.remote)).collect();
        mac.pause(Duration::from_millis(60 * (round + 1)));
        // Still open: send again with the sequence number it has now.
        let Some(sockets) = mac.sockets() else {
            outcome.connections_checked = false;
            break;
        };
        let now: std::collections::HashMap<_, _> = sockets.into_iter().map(|s| ((s.proto, s.local, s.remote, s.uid), s)).collect();
        outcome.udp_notified += todo.iter().filter(|s| udp_delivered.contains(&(s.local, s.remote))
            && now.contains_key(&(s.proto, s.local, s.remote, s.uid))).count();
        todo = todo.into_iter()
            .filter(|s| s.proto != Proto::Udp || !udp_delivered.contains(&(s.local, s.remote)))
            .filter_map(|s| now.get(&(s.proto, s.local, s.remote, s.uid)).cloned())
            .collect();
    }
    let sorted = |map: std::collections::BTreeMap<String, usize>| {
        let mut v: Vec<(String, usize)> = map.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.into_iter().take(5).map(|(name, n)| if n > 1 { format!("{name} {n}") } else { name }).collect::<Vec<_>>()
    };
    let mut failed_programs = std::collections::BTreeMap::new();
    for socket in &todo {
        if let Some((_, name)) = owners.get(&(socket.proto, socket.local.port())) {
            *failed_programs.entry(name.clone()).or_default() += 1;
        }
    }
    outcome.cut = total - todo.len() - outcome.udp_notified;
    outcome.failed = todo.len();
    outcome.programs = sorted(programs);
    outcome.failed_programs = sorted(failed_programs);
    outcome.why = sorted(why.into_iter().map(|(kind, count)| (kind.to_owned(), count)).collect());
    outcome
}

/// The last outcome and the ones before it (newest last), as JSON.
pub fn status_value() -> serde_json::Value {
    let s = state().lock().unwrap();
    serde_json::json!({ "last": s.recent.back(), "recent": s.recent.iter().collect::<Vec<_>>() })
}

#[cfg(test)]
pub(crate) fn reset_for_tests() {
    let mut s = state().lock().unwrap();
    *s = State::default();
}

/// The real Mac.
struct System { uid: u32 }

impl Mac for System {
    fn flush_dns(&self) -> bool { sys::flush_dns() }
    fn sockets(&self) -> Option<Vec<Socket>> {
        let mut sockets = sys::pcb_list(Proto::Tcp)?;
        sockets.extend(sys::pcb_list(Proto::Udp)?);
        sockets.retain(|s| s.uid == self.uid);
        Some(sockets)
    }
    fn interface_of(&self, local: Ipv4Addr) -> Option<String> { sys::interface_of(local) }
    fn route_of(&self, remote: Ipv4Addr) -> Option<String> { crate::connections::route_interface(&remote.to_string()) }
    fn has_router(&self, interface: &str) -> bool {
        crate::physical_path::is_physical(interface)
            && crate::physical_path::services().is_some_and(|services| {
                services.iter().any(|s| s.interface == interface && !s.router.is_empty())
            })
    }
    fn owners(&self, wanted: &[(Proto, u16)]) -> std::collections::HashMap<(Proto, u16), (i32, String)> {
        let tcp = |p: Proto| p == Proto::Tcp;
        let found = crate::split_proxy::owner::owners(&wanted.iter().map(|(p, port)| (tcp(*p), *port)).collect::<Vec<_>>());
        found.into_iter().map(|((is_tcp, port), owner)| ((if is_tcp { Proto::Tcp } else { Proto::Udp }, port), owner)).collect()
    }
    fn cut(&self, s: &Socket) -> bool { sys::cut(s) }
    fn pause(&self, d: Duration) { std::thread::sleep(d) }
}

// MARK: The kernel's connection table (sysctl net.inet.{tcp,udp}.pcblist64)

/// Layout of the public <netinet/in_pcb.h>, <netinet/tcp_var.h> and
/// <sys/socketvar.h> structs (pack 4), the same on arm64 and x86_64
/// (checked with clang for both, 2026-12-03): sizes and the offsets read.
pub(crate) mod layout {
    pub const XINPGEN: usize = 24;
    pub const XINPCB64: usize = 260;
    pub const XTCPCB64: usize = 472;
    /// Within xinpcb64.
    pub const FPORT: usize = 16;
    pub const LPORT: usize = 18;
    pub const VFLAG: usize = 92;
    pub const FADDR4: usize = 96 + 12;
    pub const LADDR4: usize = 112 + 12;
    pub const SOCKET: usize = 144;
    /// Within xsocket64.
    pub const SO_UID: usize = 104;
    /// Within xtcpcb64.
    pub const TCP_INPCB: usize = 4;
    pub const TCP_STATE: usize = 292;
    pub const TCP_RCV_NXT: usize = 336;
    pub const INP_IPV4: u8 = 0x1;
    pub const TCPS_ESTABLISHED: i32 = 4;
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?)) }

/// The connected IPv4 sockets in a pcblist64 buffer. Records of another
/// length than the struct this was written for end the walk (None): a
/// changed layout never yields guesses.
pub fn parse_pcblist(buf: &[u8], proto: Proto) -> Option<Vec<Socket>> {
    use layout::*;
    let first = u32_at(buf, 0)? as usize;
    if first != XINPGEN { return None; }
    let record = if proto == Proto::Tcp { XTCPCB64 } else { XINPCB64 };
    let mut at = first;
    let mut out = Vec::new();
    loop {
        let len = u32_at(buf, at)? as usize;
        if len == XINPGEN && at + len == buf.len() { return Some(out); }
        if len != record { return None; }
        let r = buf.get(at..at + len)?;
        let inp = if proto == Proto::Tcp { TCP_INPCB } else { 0 };
        let port = |o: usize| u16::from_be_bytes([r[inp + o], r[inp + o + 1]]);
        let addr = |o: usize| Ipv4Addr::new(r[inp + o], r[inp + o + 1], r[inp + o + 2], r[inp + o + 3]);
        let (fport, lport) = (port(FPORT), port(LPORT));
        let (faddr, laddr) = (addr(FADDR4), addr(LADDR4));
        let v4 = r[inp + VFLAG] & INP_IPV4 != 0;
        let uid = u32_at(r, inp + SOCKET + SO_UID)?;
        let established = proto == Proto::Udp || u32_at(r, TCP_STATE)? as i32 == TCPS_ESTABLISHED;
        if v4 && established && fport != 0 && !faddr.is_unspecified() && !laddr.is_unspecified() {
            out.push(Socket {
                proto,
                local: SocketAddrV4::new(laddr, lport),
                remote: SocketAddrV4::new(faddr, fport),
                uid,
                rcv_nxt: if proto == Proto::Tcp { u32_at(r, TCP_RCV_NXT)? } else { 0 },
            });
        }
        at += len;
    }
}

// MARK: Packets

pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd { sum += u32::from(u16::from_be_bytes([hi, 0])); }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

/// The IPv4 header from `src` to `dst`. macOS takes a raw socket's total
/// length and fragment offset in host order (`host_order`), a packet
/// carried inside an ICMP error has them in network order.
pub(crate) fn ip_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, total: u16, host_order: bool) -> [u8; 20] {
    let mut h = [0u8; 20];
    h[0] = 0x45;
    let len = if host_order { total.to_ne_bytes() } else { total.to_be_bytes() };
    h[2..4].copy_from_slice(&len);
    h[8] = 64;
    h[9] = proto;
    h[12..16].copy_from_slice(&src.octets());
    h[16..20].copy_from_slice(&dst.octets());
    if !host_order {
        let sum = checksum(&[&h]);
        h[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    h
}

/// A reset as if from the peer, to the app's end of `s`.
pub fn tcp_reset_packet(s: &Socket) -> Vec<u8> {
    let (src, dst) = (*s.remote.ip(), *s.local.ip());
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&s.remote.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&s.local.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&s.rcv_nxt.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x04; // RST
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = libc::IPPROTO_TCP as u8;
    pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
    let sum = checksum(&[&pseudo, &tcp]);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut packet = ip_header(src, dst, libc::IPPROTO_TCP as u8, 40, true).to_vec();
    packet.extend_from_slice(&tcp);
    packet
}

/// "Port unreachable" from the peer about the app's datagrams: a connected
/// UDP socket then fails its next read or write (QUIC starts over).
pub fn udp_unreachable_packet(s: &Socket) -> Vec<u8> {
    let (local, remote) = (*s.local.ip(), *s.remote.ip());
    let mut quoted = ip_header(local, remote, libc::IPPROTO_UDP as u8, 28, false).to_vec();
    let mut udp = [0u8; 8];
    udp[0..2].copy_from_slice(&s.local.port().to_be_bytes());
    udp[2..4].copy_from_slice(&s.remote.port().to_be_bytes());
    udp[4..6].copy_from_slice(&8u16.to_be_bytes());
    quoted.extend_from_slice(&udp);
    let mut icmp = vec![3u8, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(&quoted);
    let sum = checksum(&[&icmp]);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = ip_header(remote, local, libc::IPPROTO_ICMP as u8, (20 + icmp.len()) as u16, true).to_vec();
    packet.extend_from_slice(&icmp);
    packet
}

#[cfg(target_os = "macos")]
mod sys {
    use super::{parse_pcblist, Proto, Socket};
    use std::net::Ipv4Addr;

    pub fn pcb_list(proto: Proto) -> Option<Vec<Socket>> {
        let name = if proto == Proto::Tcp { c"net.inet.tcp.pcblist64" } else { c"net.inet.udp.pcblist64" };
        for _ in 0..3 {
            let mut len: libc::size_t = 0;
            if unsafe { libc::sysctlbyname(name.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) } != 0 { return None; }
            len += len / 8 + 4096;
            let mut buf = vec![0u8; len];
            if unsafe { libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) } != 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOMEM) { continue; }
                return None;
            }
            buf.truncate(len);
            return parse_pcblist(&buf, proto);
        }
        None
    }

    pub fn interface_of(local: Ipv4Addr) -> Option<String> {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut list) } != 0 { return None; }
        let mut found = None;
        let mut at = list;
        while !at.is_null() {
            let entry = unsafe { &*at };
            if !entry.ifa_addr.is_null() && unsafe { (*entry.ifa_addr).sa_family } as i32 == libc::AF_INET {
                let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                if Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)) == local {
                    found = Some(unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_string_lossy().into_owned());
                    break;
                }
            }
            at = entry.ifa_next;
        }
        unsafe { libc::freeifaddrs(list) };
        found
    }

    /// SIGHUP to mDNSResponder drops its cache; `dscacheutil -flushcache`
    /// the directory service's (Apple's own recipe, both root).
    pub fn flush_dns() -> bool {
        let pids = mdns_pids();
        let hup = !pids.is_empty() && pids.iter().all(|pid| unsafe { libc::kill(*pid, libc::SIGHUP) } == 0);
        let _ = crate::child_io::spawn(std::process::Command::new("/usr/bin/dscacheutil").arg("-flushcache")
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()))
            .and_then(|mut child| child.wait());
        hup
    }

    fn mdns_pids() -> Vec<i32> {
        crate::split_proxy::owner::pids_named("mDNSResponder").into_iter().filter(|&pid| {
            let mut path = [0u8; 4096];
            let count = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
            if count <= 0 { return false; }
            std::ffi::CStr::from_bytes_until_nul(&path).is_ok_and(|path| path == c"/usr/sbin/mDNSResponder")
        }).collect()
    }

    pub fn cut(s: &Socket) -> bool {
        use std::os::fd::AsRawFd;
        // Do not send anything if the address disappeared or the kernel
        // cannot constrain this socket to the machine's loopback interface.
        if interface_of(*s.local.ip()).is_none() { return false; }
        let loopback = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        if loopback == 0 { return false; }
        let Ok(fd) = crate::child_io::raw_socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) else { return false };
        let bound = unsafe { libc::setsockopt(fd.as_raw_fd(), libc::IPPROTO_IP, libc::IP_BOUND_IF,
            (&loopback as *const u32).cast(), std::mem::size_of_val(&loopback) as libc::socklen_t) };
        if bound != 0 { return false; }
        let on: libc::c_int = 1;
        let header = unsafe { libc::setsockopt(fd.as_raw_fd(), libc::IPPROTO_IP, libc::IP_HDRINCL,
            (&on as *const libc::c_int).cast(), std::mem::size_of_val(&on) as libc::socklen_t) };
        if header != 0 { return false; }
        let packet = if s.proto == Proto::Tcp { super::tcp_reset_packet(s) } else { super::udp_unreachable_packet(s) };
        let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        to.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        to.sin_family = libc::AF_INET as libc::sa_family_t;
        to.sin_addr.s_addr = u32::from(*s.local.ip()).to_be();
        let sent = unsafe {
            libc::sendto(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len(), 0,
                         (&to as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        };
        sent == packet.len() as isize
    }
}

#[cfg(not(target_os = "macos"))]
mod sys {
    use super::{Proto, Socket};
    use std::net::Ipv4Addr;
    pub fn pcb_list(_proto: Proto) -> Option<Vec<Socket>> { None }
    pub fn interface_of(_local: Ipv4Addr) -> Option<String> { None }
    pub fn flush_dns() -> bool { false }
    pub fn cut(_s: &Socket) -> bool { false }
}

/// The harness's loopback connections, inspected via the kernel table.
#[cfg(all(test, target_os = "macos"))]
fn sockets_now() -> Vec<Socket> {
    let mut out = sys::pcb_list(Proto::Tcp).unwrap_or_default();
    out.extend(sys::pcb_list(Proto::Udp).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests;
