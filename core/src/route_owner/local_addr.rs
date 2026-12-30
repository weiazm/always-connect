//! Physical-interface local IPv4 identity, kernel `rt_ifa` health checks, and
//! route-refresh throttling (DESIGN §148.6).
//!
//! On macOS (XNU), a static host/net route (`route add -host <dst> <router>`)
//! caches the interface's local IPv4 address (`rt_ifa`) inside the kernel
//! `rtentry`. When DHCP renews to a new local IPv4 on the same interface and
//! router, `netstat -rn` still shows the same `(interface, router)` pair, but
//! `connect(2)` fails immediately with `EADDRNOTAVAIL` (49). This module
//! provides:
//! 1. Subnet-matched local IPv4 selection (`interface_ipv4_for_router`).
//! 2. Single-shot `NET_RT_DUMP` routing-table snapshot (`dump_route_ifas`) so
//!    bulk direct-route checks inspect `RTA_IFA` in O(1) memory with zero
//!    per-route sockets, plus zero-packet UDP `connect(2)` reserved strictly
//!    for critical destinations (VPN gateway, local DNS, proxy servers).
//! 3. Sliding-window rate limiting (`RouteRefreshBudget`) shared across engine,
//!    gateway-pinning, and proxy-only refresh paths.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Default rate limit for address-change / stale-ifa route refreshes:
/// allows consecutive triple IP changes immediately while preventing storms
/// during sustained address flapping.
pub(crate) const DEFAULT_MAX_REFRESHES: usize = 4;
pub(crate) const DEFAULT_WINDOW: Duration = Duration::from_secs(60);

/// One-shot `NET_RT_DUMP` map: `(masked_network_ip, prefix_len) -> (iface, rt_ifa)`.
pub(crate) type RouteIfaSnapshot = HashMap<(Ipv4Addr, u8), (Option<String>, Ipv4Addr)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteIfaHealth {
    Healthy,
    /// Kernel route still pins an `rt_ifa` no longer assigned to the interface.
    StaleIfa { observed: Ipv4Addr },
    /// Kernel `connect(2)` rejected the route with `EADDRNOTAVAIL` (49).
    AddrNotAvailable,
    /// Kernel `connect(2)` reported network/host unreachable (offline/no carrier).
    Unreachable(i32),
}

impl RouteIfaHealth {
    /// Only true when the route's cached source address is stale or rejected
    /// with `EADDRNOTAVAIL`. Offline `Unreachable` errors must NOT rewrite routes.
    pub(crate) fn needs_refresh(self) -> bool {
        matches!(self, Self::StaleIfa { .. } | Self::AddrNotAvailable)
    }
}

/// Sliding-window limiter for route refreshes caused by local IP changes or
/// kernel `rt_ifa` drift.
#[derive(Clone, Debug)]
pub(crate) struct RouteRefreshBudget {
    max_refreshes: usize,
    window: Duration,
    history: VecDeque<Instant>,
    throttled: u64,
}

impl Default for RouteRefreshBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_REFRESHES, DEFAULT_WINDOW)
    }
}

impl RouteRefreshBudget {
    pub(crate) fn new(max_refreshes: usize, window: Duration) -> Self {
        Self {
            max_refreshes: max_refreshes.max(1),
            window,
            history: VecDeque::new(),
            throttled: 0,
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&front) = self.history.front() {
            if now.saturating_duration_since(front) >= self.window {
                self.history.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns `true` and consumes one refresh slot if under the limit.
    pub(crate) fn try_acquire(&mut self, now: Instant) -> bool {
        self.prune(now);
        if self.history.len() >= self.max_refreshes {
            self.throttled = self.throttled.saturating_add(1);
            return false;
        }
        self.history.push_back(now);
        true
    }

    pub(crate) fn cooldown(&mut self, now: Instant) -> Option<Duration> {
        self.prune(now);
        if self.history.len() < self.max_refreshes {
            return None;
        }
        self.history
            .front()
            .map(|&front| self.window.saturating_sub(now.saturating_duration_since(front)))
    }

    #[cfg(test)]
    pub(crate) fn throttled_count(&self) -> u64 {
        self.throttled
    }
}

static GATEWAY_REFRESH_BUDGET: OnceLock<Mutex<RouteRefreshBudget>> = OnceLock::new();

pub(crate) fn try_acquire_gateway_refresh() -> bool {
    GATEWAY_REFRESH_BUDGET
        .get_or_init(|| Mutex::new(RouteRefreshBudget::default()))
        .lock()
        .unwrap()
        .try_acquire(Instant::now())
}

/// Parses a direct route entry (host IP or CIDR) into `(masked_ip, prefix_len)`.
pub(crate) fn entry_prefix(entry: &str) -> Option<(Ipv4Addr, u8)> {
    if let Ok(ip) = entry.parse::<Ipv4Addr>() {
        return Some((ip, 32));
    }
    let (base, bits) = entry.split_once('/')?;
    let ip: Ipv4Addr = base.parse().ok()?;
    let prefix: u8 = bits.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
    Some((Ipv4Addr::from(u32::from(ip) & mask), prefix))
}

/// Picks a concrete IPv4 target to probe for a route entry (host IP or CIDR).
#[cfg(test)]
pub(crate) fn probe_target_ip(entry: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = entry.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let (lo, hi) = crate::dns_forwarder::cidr_range(entry)?;
    let target = if hi.saturating_sub(lo) >= 2 { lo.saturating_add(1) } else { lo };
    Some(Ipv4Addr::from(target))
}

/// Pure filter/dedup/sort for live IPv4 `(address, netmask)` entries on `interface`.
pub(crate) fn interface_ipv4_entries_from(
    interface: &str,
    raw: &[(String, bool, Ipv4Addr, u32)],
) -> Vec<(Ipv4Addr, u32)> {
    if interface.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<(Ipv4Addr, u32)> = Vec::new();
    for (name, is_up, ip, mask) in raw {
        if !*is_up || name != interface || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
            continue;
        }
        if !out.iter().any(|(existing, _)| *existing == *ip) {
            out.push((*ip, *mask));
        }
    }
    out.sort_unstable_by_key(|&(ip, mask)| (u32::from(ip), mask));
    out
}

/// All live, non-loopback, non-link-local IPv4 `(address, netmask)` pairs on
/// `interface` (`IFF_UP`), sorted deterministically by `(address, netmask)` so
/// kernel enumeration order changes cannot trigger spurious route rewrites.
pub(crate) fn interface_ipv4_entries(interface: &str) -> Vec<(Ipv4Addr, u32)> {
    if interface.is_empty() {
        return Vec::new();
    }
    let mut raw: Vec<(String, bool, Ipv4Addr, u32)> = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut cursor = list;
    while !cursor.is_null() {
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_name.is_null() || entry.ifa_addr.is_null() {
            continue;
        }
        if unsafe { (*entry.ifa_addr).sa_family } as i32 != libc::AF_INET {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_string_lossy().into_owned();
        let is_up = (entry.ifa_flags & libc::IFF_UP as u32) != 0;
        let ip = Ipv4Addr::from(u32::from_be(unsafe {
            (*(entry.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr
        }));
        let mask = if !entry.ifa_netmask.is_null()
            && unsafe { (*entry.ifa_netmask).sa_family } as i32 == libc::AF_INET
        {
            u32::from_be(unsafe { (*(entry.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr })
        } else {
            0
        };
        raw.push((name, is_up, ip, mask));
    }
    unsafe { libc::freeifaddrs(list) };
    interface_ipv4_entries_from(interface, &raw)
}

/// All live, non-loopback, non-link-local IPv4 addresses currently assigned to
/// `interface` (`IFF_UP`), sorted deterministically.
pub(crate) fn interface_ipv4s(interface: &str) -> Vec<Ipv4Addr> {
    interface_ipv4_entries(interface).into_iter().map(|(ip, _)| ip).collect()
}

/// Deterministic local IPv4 selection given `entries = [(ip, netmask)]` and an
/// optional router. Prefers an address whose subnet contains `router` (most
/// specific mask first, then lowest IP for determinism); falls back to the
/// lowest live IPv4 on the interface.
pub(crate) fn select_ipv4_for_router(
    entries: &[(Ipv4Addr, u32)],
    router: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if entries.is_empty() {
        return None;
    }
    if let Some(r) = router {
        let r_u32 = u32::from(r);
        let mut best: Option<(u32, Ipv4Addr)> = None;
        for &(ip, mask) in entries {
            if mask != 0 && (u32::from(ip) & mask) == (r_u32 & mask) {
                let prefix_bits = mask.count_ones();
                match best {
                    Some((best_bits, best_ip))
                        if best_bits > prefix_bits || (best_bits == prefix_bits && best_ip <= ip) => {}
                    _ => best = Some((prefix_bits, ip)),
                }
            }
        }
        if let Some((_, ip)) = best {
            return Some(ip);
        }
    }
    entries.iter().map(|&(ip, _)| ip).min()
}

/// Preferred live IPv4 on `interface`, matching `router`'s subnet when given.
/// Sole source-IP selection entry point across the crate so `System::physical`,
/// `pin_gateway`, `check_paths`, and `ProxyOnly` never disagree on multi-IP cards.
pub(crate) fn interface_ipv4_for_router(
    interface: &str,
    router: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    let entries = interface_ipv4_entries(interface);
    select_ipv4_for_router(&entries, router)
}

// Darwin PF_ROUTE / NET_RT_DUMP wire constants & header layout (matching
// <net/route.h> and <sys/socket.h>, verified against libc on macOS in tests).
pub(crate) const DARWIN_AF_INET: i32 = 2;
pub(crate) const DARWIN_AF_LINK: i32 = 18;
pub(crate) const DARWIN_RTAX_MAX: usize = 8;
pub(crate) const DARWIN_RTA_DST: i32 = 0x1;
pub(crate) const DARWIN_RTA_NETMASK: i32 = 0x4;
pub(crate) const DARWIN_RTA_IFP: i32 = 0x10;
pub(crate) const DARWIN_RTA_IFA: i32 = 0x20;
pub(crate) const DARWIN_RTM_VERSION: u8 = 5;
pub(crate) const DARWIN_RTM_GET: u8 = 0x4;
pub(crate) const DARWIN_RTF_UP: i32 = 0x1;
pub(crate) const DARWIN_RTF_HOST: i32 = 0x4;
pub(crate) const DARWIN_RTF_IFSCOPE: i32 = 0x100_0000;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct DarwinRtMsghdr {
    pub(crate) rtm_msglen: u16,
    pub(crate) rtm_version: u8,
    pub(crate) rtm_type: u8,
    pub(crate) rtm_index: u16,
    pub(crate) _pad: u16,
    pub(crate) rtm_flags: i32,
    pub(crate) rtm_addrs: i32,
    pub(crate) rtm_pid: i32,
    pub(crate) rtm_seq: i32,
    pub(crate) rtm_errno: i32,
    pub(crate) rtm_use: i32,
    pub(crate) rtm_inits: u32,
    pub(crate) rtm_rmx: [u32; 14],
}

pub(crate) const DARWIN_RT_MSGHDR_LEN: usize = std::mem::size_of::<DarwinRtMsghdr>();

pub(crate) fn parse_rt_addrs(rtm_addrs: i32, mut payload: &[u8]) -> (Option<Ipv4Addr>, Option<u8>, Option<String>, Option<Ipv4Addr>) {
    let mut dst = None;
    let mut netmask_bits = None;
    let mut iface = None;
    let mut ifa = None;
    for bit in 0..DARWIN_RTAX_MAX {
        let flag = 1 << bit;
        if rtm_addrs & flag == 0 {
            continue;
        }
        let Some(&len_byte) = payload.first() else { break };
        let len = len_byte as usize;
        let Some(addr_bytes) = payload.get(..len) else { break };
        let family = addr_bytes.get(1).copied().unwrap_or_default() as i32;
        match flag {
            DARWIN_RTA_DST if family == DARWIN_AF_INET => {
                if let Ok(octets) = <[u8; 4]>::try_from(addr_bytes.get(4..8).unwrap_or_default()) {
                    dst = Some(Ipv4Addr::from(octets));
                }
            }
            DARWIN_RTA_NETMASK => {
                // BSD truncated sockaddr_in netmask: bytes 4..len hold high
                // octets of the mask (len==0 means /0 default).
                let mut octets = [0u8; 4];
                if len > 4 {
                    let take = (len - 4).min(4);
                    octets[..take].copy_from_slice(&addr_bytes[4..4 + take]);
                }
                let mask = u32::from_be_bytes(octets);
                if mask.leading_ones() + mask.trailing_zeros() == 32 {
                    netmask_bits = Some(mask.leading_ones() as u8);
                }
            }
            DARWIN_RTA_IFP if family == DARWIN_AF_LINK => {
                if let Some(&nlen) = addr_bytes.get(5) {
                    if let Some(raw_name) = addr_bytes.get(8..8 + nlen as usize) {
                        if let Ok(text) = std::str::from_utf8(raw_name) {
                            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric()) {
                                iface = Some(text.to_owned());
                            }
                        }
                    }
                }
            }
            DARWIN_RTA_IFA if family == DARWIN_AF_INET => {
                if let Ok(octets) = <[u8; 4]>::try_from(addr_bytes.get(4..8).unwrap_or_default()) {
                    let ip = Ipv4Addr::from(octets);
                    if !ip.is_unspecified() {
                        ifa = Some(ip);
                    }
                }
            }
            _ => {}
        }
        let step = len.max(1).next_multiple_of(4);
        payload = payload.get(step..).unwrap_or_default();
    }
    (dst, netmask_bits, iface, ifa)
}

/// Cross-platform pure parser for a macOS `NET_RT_DUMP` buffer into
/// `(masked_dst, prefix_len) -> (iface, rt_ifa)`, with an injectable
/// interface-index resolver for entries lacking `RTA_IFP`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_rt_dump_with(
    buf: &[u8],
    mut resolve_if_index: impl FnMut(u16) -> Option<String>,
) -> RouteIfaSnapshot {
    const HEADER: usize = DARWIN_RT_MSGHDR_LEN;
    let mut map = HashMap::new();
    let mut if_names: HashMap<u16, String> = HashMap::new();
    let mut offset = 0usize;
    while offset + HEADER <= buf.len() {
        let hdr = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<DarwinRtMsghdr>()) };
        let msglen = hdr.rtm_msglen as usize;
        if msglen < HEADER || offset + msglen > buf.len() {
            break;
        }
        let payload = &buf[offset + HEADER..offset + msglen];
        offset += msglen;
        if hdr.rtm_flags & DARWIN_RTF_UP == 0 || hdr.rtm_flags & DARWIN_RTF_IFSCOPE != 0 {
            continue;
        }
        let (dst, mask_bits, mut iface, ifa) = parse_rt_addrs(hdr.rtm_addrs, payload);
        let (Some(dst), Some(ifa)) = (dst, ifa) else { continue };
        let prefix = if hdr.rtm_flags & DARWIN_RTF_HOST != 0 {
            32
        } else {
            mask_bits.unwrap_or(32)
        };
        let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
        let key = (Ipv4Addr::from(u32::from(dst) & mask), prefix);
        if iface.is_none() && hdr.rtm_index != 0 {
            let resolved = if_names
                .entry(hdr.rtm_index)
                .or_insert_with(|| resolve_if_index(hdr.rtm_index).unwrap_or_default())
                .clone();
            if !resolved.is_empty() {
                iface = Some(resolved);
            }
        }
        map.entry(key).or_insert((iface, ifa));
    }
    map
}

/// Parses a macOS `NET_RT_DUMP` buffer into `(masked_dst, prefix_len) -> (iface, rt_ifa)`.
/// Uses `if_indextoname` fallback when `RTA_IFP` is absent from a dump entry.
#[cfg(target_os = "macos")]
pub(crate) fn parse_rt_dump(buf: &[u8]) -> RouteIfaSnapshot {
    parse_rt_dump_with(buf, |index| {
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        let ptr = unsafe { libc::if_indextoname(index as u32, name.as_mut_ptr()) };
        if ptr.is_null() {
            None
        } else {
            Some(
                unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    })
}

/// Reads the entire IPv4 kernel routing table once via `NET_RT_DUMP` so bulk
/// `rt_ifa` checks across hundreds/thousands of direct routes cost one syscall
/// and O(1) hash lookups instead of per-route sockets.
#[cfg(target_os = "macos")]
pub(crate) fn dump_route_ifas() -> Option<RouteIfaSnapshot> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_DUMP, 0];
    for _ in 0..3 {
        let mut len: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len + len / 8 + 4096];
        let mut actual = buf.len();
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut actual,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(actual);
            return Some(parse_rt_dump(&buf));
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn dump_route_ifas() -> Option<RouteIfaSnapshot> {
    None
}

/// Evaluates one direct-route entry against a single `NET_RT_DUMP` snapshot
/// and the live IPv4 list of `interface` in O(1) memory, zero sockets.
/// Any `rt_ifa` still assigned to `interface` is considered healthy.
pub(crate) fn check_entry_from_snapshot(
    entry: &str,
    interface: &str,
    live_ips: &[Ipv4Addr],
    snapshot: &RouteIfaSnapshot,
) -> RouteIfaHealth {
    if live_ips.is_empty() {
        return RouteIfaHealth::Healthy;
    }
    let Some(key) = entry_prefix(entry) else {
        return RouteIfaHealth::Healthy;
    };
    let Some((observed_if, observed_ifa)) = snapshot.get(&key) else {
        return RouteIfaHealth::Healthy;
    };
    let same_card = observed_if.as_deref().is_none_or(|name| name == interface);
    if same_card && !live_ips.contains(observed_ifa) {
        return RouteIfaHealth::StaleIfa { observed: *observed_ifa };
    }
    RouteIfaHealth::Healthy
}

/// Builds a Darwin `PF_ROUTE` `RTM_GET` request packet for `dst`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn build_rtm_get_request(dst: Ipv4Addr, pid: i32, seq: i32) -> [u8; DARWIN_RT_MSGHDR_LEN + 36] {
    const HEADER: usize = DARWIN_RT_MSGHDR_LEN;
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = DARWIN_AF_INET as u8;
    sa[4..8].copy_from_slice(&dst.octets());

    let mut msg = [0u8; HEADER + 36];
    let length = msg.len();
    let mut header: DarwinRtMsghdr = unsafe { std::mem::zeroed() };
    header.rtm_msglen = length as u16;
    header.rtm_version = DARWIN_RTM_VERSION;
    header.rtm_type = DARWIN_RTM_GET;
    header.rtm_addrs = DARWIN_RTA_DST | DARWIN_RTA_IFP;
    header.rtm_pid = pid;
    header.rtm_seq = seq;
    unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<DarwinRtMsghdr>(), header) };
    let ifp_offset = HEADER + sa.len();
    msg[HEADER..ifp_offset].copy_from_slice(&sa);
    msg[ifp_offset] = 20;
    msg[ifp_offset + 1] = DARWIN_AF_LINK as u8;
    msg
}

/// Parses one `PF_ROUTE` `RTM_GET` datagram.
/// Returns `None` if the message does not match `(expected_pid, expected_seq)`
/// or `RTM_GET` (caller should keep reading), `Some(None)` if the kernel
/// reported a non-zero `rtm_errno`, or `Some(Some((iface, ifa)))` on match.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_rtm_get_reply(
    bytes: &[u8],
    expected_pid: i32,
    expected_seq: i32,
) -> Option<Option<(Option<String>, Option<Ipv4Addr>)>> {
    const HEADER: usize = DARWIN_RT_MSGHDR_LEN;
    if bytes.len() < HEADER {
        return None;
    }
    let reply = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<DarwinRtMsghdr>()) };
    if reply.rtm_seq != expected_seq
        || reply.rtm_pid != expected_pid
        || reply.rtm_type != DARWIN_RTM_GET
    {
        return None;
    }
    if reply.rtm_errno != 0 {
        return Some(None);
    }
    let (_, _, iface, ifa) = parse_rt_addrs(reply.rtm_addrs, bytes.get(HEADER..).unwrap_or_default());
    Some(Some((iface, ifa)))
}

/// Queries XNU's routing table via `PF_ROUTE` `RTM_GET` for one critical target
/// (VPN gateway, local DNS, proxy server).
#[cfg(target_os = "macos")]
pub(crate) fn kernel_route_ifa(dst: Ipv4Addr) -> Option<(Option<String>, Option<Ipv4Addr>)> {
    let socket = crate::child_io::raw_socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET).ok()?;
    let fd = socket.as_raw_fd();
    let pid = unsafe { libc::getpid() };
    static SEQUENCE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(10_000);
    let seq = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let req = build_rtm_get_request(dst, pid, seq);

    if unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), libc::MSG_DONTWAIT) } != req.len() as isize {
        return None;
    }
    let mut msg = [0u8; 2048];
    let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let until = Instant::now() + Duration::from_millis(35);
    while Instant::now() < until {
        let wait_ms = until.saturating_duration_since(Instant::now()).as_millis().min(35) as i32;
        if unsafe { libc::poll(&mut poll, 1, wait_ms) } <= 0 {
            break;
        }
        let size = unsafe { libc::recv(fd, msg.as_mut_ptr().cast(), msg.len(), libc::MSG_DONTWAIT) };
        let Some(bytes) = usize::try_from(size).ok().and_then(|n| msg.get(..n)) else {
            return None;
        };
        if let Some(matched) = parse_rtm_get_reply(bytes, pid, seq) {
            return matched;
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn kernel_route_ifa(_dst: Ipv4Addr) -> Option<(Option<String>, Option<Ipv4Addr>)> {
    None
}

/// Zero-packet UDP `connect(2)` reserved strictly for critical destinations
/// (VPN gateway, local DNS, proxy server): catches `EADDRNOTAVAIL` (49)
/// without sending any packet.
pub(crate) fn udp_connect_health(dst: Ipv4Addr) -> RouteIfaHealth {
    let Ok(socket) = crate::child_io::raw_socket(libc::AF_INET, libc::SOCK_DGRAM, 0) else {
        return RouteIfaHealth::Healthy;
    };
    #[cfg(target_os = "macos")]
    let fd = socket.as_raw_fd();
    #[cfg(not(target_os = "macos"))]
    let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "macos")]
    {
        address.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_port = 9u16.to_be();
    address.sin_addr.s_addr = u32::from(dst).to_be();
    let rc = unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return RouteIfaHealth::Healthy;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EADDRNOTAVAIL) => RouteIfaHealth::AddrNotAvailable,
        Some(code @ (libc::ENETUNREACH | libc::EHOSTUNREACH)) => RouteIfaHealth::Unreachable(code),
        _ => RouteIfaHealth::Healthy,
    }
}

/// Pure decision for critical-target `rt_ifa` health given an observed
/// `(iface, rt_ifa)` pair from `RTM_GET` and the interface's live IPv4s.
pub(crate) fn evaluate_route_ifa_observation(
    observed: Option<(Option<String>, Option<Ipv4Addr>)>,
    interface: &str,
    live_ips: &[Ipv4Addr],
) -> Option<RouteIfaHealth> {
    if let Some((observed_if, Some(observed_ifa))) = observed {
        let same_card = observed_if.as_deref().is_none_or(|name| name == interface);
        if same_card && !live_ips.is_empty() && !live_ips.contains(&observed_ifa) {
            return Some(RouteIfaHealth::StaleIfa { observed: observed_ifa });
        }
    }
    None
}

/// Critical-target `rt_ifa` check (VPN gateway, local DNS, proxy server).
/// Any `rt_ifa` currently present on `interface` is considered healthy (even
/// when the interface holds multiple addresses or aliases).
pub(crate) fn check_route_ifa(
    dst: Ipv4Addr,
    _expected_local: Option<Ipv4Addr>,
    interface: &str,
) -> RouteIfaHealth {
    let live_ips = interface_ipv4s(interface);
    if let Some(stale) = evaluate_route_ifa_observation(kernel_route_ifa(dst), interface, &live_ips) {
        return stale;
    }
    udp_connect_health(dst)
}

#[cfg(test)]
#[path = "local_addr_tests.rs"]
mod tests;
