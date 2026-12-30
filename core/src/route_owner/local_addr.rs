//! Physical-interface local IPv4 identity, kernel `rt_ifa` health checks, and
//! route-refresh throttling (DESIGN §149).
//!
//! On macOS (XNU), a static host/net route (`route add -host <dst> <router>`)
//! caches the interface's local IPv4 address (`rt_ifa`) inside the kernel
//! `rtentry`. When DHCP renews to a new local IPv4 on the same interface and
//! router, `netstat -rn` still shows the same `(interface, router)` pair, but
//! `connect(2)` fails immediately with `EADDRNOTAVAIL` (49). This module
//! provides:
//! 1. Local IPv4 lookup for a physical interface (`getifaddrs`).
//! 2. Zero-packet kernel health checks (`PF_ROUTE` `RTM_GET` `RTA_IFA` plus
//!    non-sending UDP `connect(2)` to detect `EADDRNOTAVAIL`).
//! 3. A sliding-window rate limiter (`RouteRefreshBudget`) so rapid IP flapping
//!    never triggers a route-rewrite storm.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

/// Default rate limit for address-change / stale-ifa route refreshes:
/// allows consecutive triple IP changes immediately while preventing storms
/// during sustained address flapping.
pub(crate) const DEFAULT_MAX_REFRESHES: usize = 4;
pub(crate) const DEFAULT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteIfaHealth {
    Healthy,
    /// Kernel route still pins an `rt_ifa` not present on the interface (or
    /// differing from the expected current local address).
    StaleIfa { observed: Ipv4Addr },
    /// Kernel `connect(2)` rejected the route with `EADDRNOTAVAIL` (49).
    AddrNotAvailable,
    /// Kernel `connect(2)` reported network/host unreachable.
    Unreachable(i32),
}

impl RouteIfaHealth {
    pub(crate) fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }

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

/// Picks a concrete IPv4 target to probe for a route entry (host IP or CIDR).
pub(crate) fn probe_target_ip(entry: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = entry.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let (lo, hi) = crate::dns_forwarder::cidr_range(entry)?;
    // Prefer first host address inside a subnet when it has more than 2 IPs.
    let target = if hi.saturating_sub(lo) >= 2 { lo.saturating_add(1) } else { lo };
    Some(Ipv4Addr::from(target))
}

/// All live, non-loopback, non-link-local IPv4 addresses currently assigned to
/// `interface` (`IFF_UP`), in kernel order.
pub(crate) fn interface_ipv4s(interface: &str) -> Vec<Ipv4Addr> {
    if interface.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut cursor = list;
    while !cursor.is_null() {
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_name.is_null()
            || entry.ifa_addr.is_null()
            || (entry.ifa_flags & libc::IFF_UP as u32) == 0
        {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        if name != interface {
            continue;
        }
        if unsafe { (*entry.ifa_addr).sa_family } as i32 != libc::AF_INET {
            continue;
        }
        let raw = unsafe { (*(entry.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr };
        let ip = Ipv4Addr::from(u32::from_be(raw));
        if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
            continue;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    unsafe { libc::freeifaddrs(list) };
    out
}

/// Primary live IPv4 address currently assigned to `interface`.
pub(crate) fn interface_ipv4(interface: &str) -> Option<Ipv4Addr> {
    interface_ipv4s(interface).into_iter().next()
}

/// Queries XNU's routing table via `PF_ROUTE` `RTM_GET` for the interface name
/// (`RTA_IFP`) and cached interface address (`RTA_IFA`) bound to `dst`.
#[cfg(target_os = "macos")]
pub(crate) fn kernel_route_ifa(dst: Ipv4Addr) -> Option<(Option<String>, Option<Ipv4Addr>)> {
    const HEADER: usize = std::mem::size_of::<libc::rt_msghdr>();
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = libc::AF_INET as u8;
    sa[4..8].copy_from_slice(&dst.octets());

    let socket = crate::child_io::raw_socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET).ok()?;
    let fd = socket.as_raw_fd();
    let mut msg = [0u8; 2048];
    let length = HEADER + sa.len() + 20;
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_msglen = length as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_GET as u8;
    header.rtm_addrs = libc::RTA_DST | libc::RTA_IFP;
    header.rtm_pid = unsafe { libc::getpid() };
    static SEQUENCE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(10_000);
    header.rtm_seq = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<libc::rt_msghdr>(), header) };
    let ifp_offset = HEADER + sa.len();
    msg[HEADER..ifp_offset].copy_from_slice(&sa);
    msg[ifp_offset] = 20;
    msg[ifp_offset + 1] = libc::AF_LINK as u8;

    if unsafe { libc::send(fd, msg.as_ptr().cast(), length, libc::MSG_DONTWAIT) } != length as isize {
        return None;
    }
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
        if bytes.len() < HEADER {
            continue;
        }
        let reply = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::rt_msghdr>()) };
        if reply.rtm_seq != header.rtm_seq
            || reply.rtm_pid != header.rtm_pid
            || reply.rtm_type as i32 != libc::RTM_GET
        {
            continue;
        }
        if reply.rtm_errno != 0 {
            return None;
        }
        let mut iface = None;
        let mut ifa = None;
        let mut payload = bytes.get(HEADER..).unwrap_or_default();
        for bit in 0..libc::RTAX_MAX {
            let flag = 1 << bit;
            if reply.rtm_addrs & flag == 0 {
                continue;
            }
            let Some(&len_byte) = payload.first() else { break };
            let len = len_byte as usize;
            let Some(addr_bytes) = payload.get(..len) else { break };
            let family = addr_bytes.get(1).copied().unwrap_or_default() as i32;
            match flag {
                libc::RTA_IFP if family == libc::AF_LINK => {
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
                libc::RTA_IFA if family == libc::AF_INET => {
                    if let Ok(octets) = <[u8; 4]>::try_from(addr_bytes.get(4..8).unwrap_or_default()) {
                        iface_or_ifa_assign(&mut ifa, Ipv4Addr::from(octets));
                    }
                }
                _ => {}
            }
            let step = len.max(1).next_multiple_of(4);
            payload = payload.get(step..).unwrap_or_default();
        }
        return Some((iface, ifa));
    }
    None
}

#[cfg(target_os = "macos")]
fn iface_or_ifa_assign(slot: &mut Option<Ipv4Addr>, ip: Ipv4Addr) {
    if !ip.is_unspecified() {
        *slot = Some(ip);
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn kernel_route_ifa(_dst: Ipv4Addr) -> Option<(Option<String>, Option<Ipv4Addr>)> {
    None
}

/// Zero-packet UDP `connect(2)` against `dst`: exercises the kernel route
/// lookup and `in_pcbladdr` source-address selection without transmitting any
/// network packet, catching stale `rt_ifa` (`EADDRNOTAVAIL`) immediately.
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

/// Evaluates whether the kernel route currently selected for `dst` has a live
/// source interface address on `interface`.
pub(crate) fn check_route_ifa(
    dst: Ipv4Addr,
    expected_local: Option<Ipv4Addr>,
    interface: &str,
) -> RouteIfaHealth {
    let live_ips = interface_ipv4s(interface);
    if let Some((observed_if, Some(observed_ifa))) = kernel_route_ifa(dst) {
        let same_card = observed_if.as_deref().is_none_or(|name| name == interface);
        if same_card && !live_ips.is_empty() && !live_ips.contains(&observed_ifa) {
            return RouteIfaHealth::StaleIfa { observed: observed_ifa };
        }
        if same_card {
            if let Some(expected) = expected_local {
                if observed_ifa != expected && !live_ips.contains(&observed_ifa) {
                    return RouteIfaHealth::StaleIfa { observed: observed_ifa };
                }
            }
        }
    }
    udp_connect_health(dst)
}

#[cfg(test)]
#[path = "local_addr_tests.rs"]
mod tests;
