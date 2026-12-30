//! The paths the session depends on (DESIGN.md §81). For every critical
//! destination (the VPN gateway, the local DNS servers, proxy servers given
//! by address) the route the kernel would really use is checked, whoever
//! wrote it and whenever. A static route on a physical interface whose next
//! hop is on none of the attached networks serves nobody; when one carries a
//! critical destination it is repaired. This replaces chasing each kind of
//! leftover (borrowed, interrupted, another process's) one by one.
//!
//! When an attempt still cannot reach the gateway, a probe over the physical
//! interface decides: unreachable means every dead static route on a
//! physical interface is repaired (the same effect as switching Wi-Fi off and
//! on, without opening the firewall); reachable means routes are not the cause.

use crate::direct_routes::table::{Hop, Table};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

pub(crate) const CAPTIVE_PORTAL_NOTICE: &str =
    "这个 Wi-Fi 要先在网页上登录：点「恢复直连」，登录后再连接";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role { Gateway, Dns, Proxy }

impl Role {
    fn label(self) -> &'static str {
        match self { Role::Gateway => "VPN 网关", Role::Dns => "本地 DNS", Role::Proxy => "代理服务器" }
    }
}

/// A verified owned VPN gateway host route on a physical interface.
/// Private fields make it impossible to construct `Fix::Refresh` for system
/// routes (`default`, kernel `link#` LAN subnets, foreign `utun`, or unowned
/// static routes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnedGatewayRoute {
    prefix: String,
    router: String,
}

impl OwnedGatewayRoute {
    fn from_hop(hop: &Hop, gateways: &[Ipv4Addr], router: Option<&str>) -> Option<Self> {
        if hop.is_default()
            || !hop.static_gateway
            || !crate::physical_path::is_physical(hop.interface)
        {
            return None;
        }
        let host = hop.prefix.parse::<Ipv4Addr>().ok()?;
        if !gateways.contains(&host) {
            return None;
        }
        let router = router?;
        Some(Self {
            prefix: hop.prefix.clone(),
            router: router.to_owned(),
        })
    }

    pub(crate) fn prefix(&self) -> &str { &self.prefix }
    pub(crate) fn router(&self) -> &str { &self.router }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fix {
    /// Moved to the current router: a dead default route or dead VPN gateway host route (§81).
    Change { prefix: String, router: String },
    /// Same `(interface, router)` in the table, but kernel `rt_ifa` is stale or
    /// returns `EADDRNOTAVAIL`: only constructible for our owned physical VPN
    /// gateway host route (`OwnedGatewayRoute`).
    Refresh(OwnedGatewayRoute),
    /// Tracked by the DirectRoutes journal: its own repoint moves it.
    Ours(String),
    /// Dead static physical route on a vanished next-hop: deleted so traffic falls back.
    Delete(String),
}

#[derive(Debug, Default)]
pub(crate) struct Check {
    pub fixes: Vec<Fix>,
    /// One line for the log: roles and counts, never addresses.
    pub summary: String,
    /// True when at least one critical destination has a dead, stale-ifa, or missing route.
    pub has_unhealthy_critical: bool,
}

fn fix_for_dead(
    hop: &Hop,
    attached: &[(u32, u32)],
    gateways: &[Ipv4Addr],
    router: Option<&str>,
    ours: &dyn Fn(&str) -> bool,
) -> Option<Fix> {
    if !hop.dead(attached) {
        return None;
    }
    let prefix = hop.prefix.clone();
    if ours(&prefix) {
        return Some(Fix::Ours(prefix));
    }
    let gateway_host = prefix.parse::<Ipv4Addr>().is_ok_and(|ip| gateways.contains(&ip));
    if hop.is_default() || gateway_host {
        // Without a live router there is nothing better to point it at.
        return router.map(|router| Fix::Change { prefix, router: router.to_owned() });
    }
    Some(Fix::Delete(prefix))
}

/// Stale source-address repairs ONLY touch routes AlwaysConnect owns and
/// registered: our `DirectRoutes` ledger entries or our pinned physical VPN
/// gateway host route. Kernel-managed LAN subnet routes (`link#`), system
/// `default`, foreign `utun` routes, and unowned static routes are never
/// deleted or mutated—we wait for the OS to update them.
fn fix_for_stale_ifa(
    hop: &Hop,
    gateways: &[Ipv4Addr],
    router: Option<&str>,
    ours: &dyn Fn(&str) -> bool,
) -> Option<Fix> {
    if hop.static_gateway && crate::physical_path::is_physical(hop.interface) && ours(&hop.prefix) {
        return Some(Fix::Ours(hop.prefix.clone()));
    }
    OwnedGatewayRoute::from_hop(hop, gateways, router).map(Fix::Refresh)
}

/// `router` is the current physical router, only when it is itself on an
/// attached network. `sweep` also repairs dead routes no critical
/// destination uses (the escalation after an unreachable gateway).
#[cfg(test)]
pub(crate) fn plan(table: &Table, critical: &[(Role, Ipv4Addr)], attached: &[(u32, u32)], router: Option<&str>,
                   ours: &dyn Fn(&str) -> bool, sweep: bool) -> Check {
    plan_with_health(table, critical, attached, router, ours, sweep, &|_| false)
}

pub(crate) fn plan_with_health(
    table: &Table,
    critical: &[(Role, Ipv4Addr)],
    attached: &[(u32, u32)],
    router: Option<&str>,
    ours: &dyn Fn(&str) -> bool,
    sweep: bool,
    stale_ifa: &dyn Fn(Ipv4Addr) -> bool,
) -> Check {
    let router = router.filter(|r| r.parse::<Ipv4Addr>().is_ok_and(|ip| {
        let ip = u32::from(ip);
        attached.iter().any(|&(lo, hi)| lo <= ip && ip <= hi)
    }));
    let gateways: Vec<_> = critical.iter().filter(|(role, _)| *role == Role::Gateway).map(|(_, ip)| *ip).collect();
    let mut fixes: Vec<Fix> = Vec::new();
    let add = |fix: Option<Fix>, fixes: &mut Vec<Fix>| if let Some(fix) = fix { if !fixes.contains(&fix) { fixes.push(fix); } };
    let mut parts = Vec::new();
    let mut on_path: Vec<String> = Vec::new();
    let mut has_unhealthy_critical = false;
    for role in [Role::Gateway, Role::Dns, Role::Proxy] {
        let (mut live, mut dead, mut stale_src, mut unknown, mut missing) = (0, 0, 0, 0, 0);
        for (_, ip) in critical.iter().filter(|(r, _)| *r == role) {
            match table.effective(*ip) {
                None => unknown += 1,
                Some(None) => {
                    missing += 1;
                    has_unhealthy_critical = true;
                }
                Some(Some(hop)) if hop.dead(attached) => {
                    dead += 1;
                    has_unhealthy_critical = true;
                    on_path.push(hop.prefix.clone());
                    add(fix_for_dead(&hop, attached, &gateways, router, ours), &mut fixes);
                }
                Some(Some(hop)) if stale_ifa(*ip) => {
                    stale_src += 1;
                    has_unhealthy_critical = true;
                    on_path.push(hop.prefix.clone());
                    add(fix_for_stale_ifa(&hop, &gateways, router, ours), &mut fixes);
                }
                Some(Some(_)) => live += 1,
            }
        }
        if live + dead + stale_src + unknown + missing == 0 { continue; }
        let mut text = format!("{} {live} 通", role.label());
        if dead > 0 { text.push_str(&format!("、{dead} 条挂在失效下一跳上")); }
        if stale_src > 0 { text.push_str(&format!("、{stale_src} 条源地址失效")); }
        if missing > 0 { text.push_str(&format!("、{missing} 无路由")); }
        if unknown > 0 { text.push_str(&format!("、{unknown} 未确认")); }
        parts.push(text);
    }
    // The default route is what everything else falls back to.
    if let Some(Some(hop)) = table.effective(Ipv4Addr::UNSPECIFIED) {
        if hop.is_default() && hop.dead(attached) {
            parts.push("默认路由挂在失效下一跳上".into());
            on_path.push(hop.prefix.clone());
            add(fix_for_dead(&hop, attached, &gateways, router, ours), &mut fixes);
        }
    }
    let dead = table.dead_routes(attached);
    if sweep {
        for hop in &dead { add(fix_for_dead(hop, attached, &gateways, router, ours), &mut fixes); }
    }
    let others = dead.iter().filter(|hop| !on_path.contains(&hop.prefix)).count();
    if others > 0 { parts.push(format!("另有 {others} 条无关的失效路由{}", if sweep { "" } else { "（未改）" })); }
    Check { fixes, summary: parts.join("；"), has_unhealthy_critical }
}

/// A TCP connection to the gateway bound to the physical interface:
/// whether the gateway answers over the local network at all.
pub(crate) fn probe(gateway: Ipv4Addr, port: u16, interface: &str, limit: Duration) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    unsafe {
        let Ok(name) = std::ffi::CString::new(interface) else { return false };
        let index = libc::if_nametoindex(name.as_ptr());
        if index == 0 { return false; }
        let Ok(socket) = crate::child_io::raw_socket(libc::AF_INET, libc::SOCK_STREAM, 0) else { return false };
        let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
        let index = index as libc::c_int;
        if libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, (&index as *const libc::c_int).cast(),
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t) != 0 { return false; }
        let one: libc::c_int = 1;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, (&one as *const libc::c_int).cast(),
                         std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        libc::fcntl(fd, libc::F_SETFL, libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK);
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_port = port.to_be();
        address.sin_addr.s_addr = u32::from(gateway).to_be();
        let started = libc::connect(fd, (&address as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t);
        if started == 0 { return true; }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            crate::network_snapshot::observe_error(crate::network_snapshot::Reason::GatewayUnreachable, &error);
            return false;
        }
        let mut poll = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        if libc::poll(&mut poll, 1, limit.as_millis().min(i32::MAX as u128) as i32) != 1 { return false; }
        let mut error: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let read = libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut error as *mut libc::c_int).cast(), &mut length);
        if read == 0 && error != 0 {
            crate::network_snapshot::observe_error(crate::network_snapshot::Reason::GatewayUnreachable,
                &std::io::Error::from_raw_os_error(error));
        }
        read == 0 && error == 0
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    { let _ = (gateway, port, interface, limit); false }
}

/// Decides whether an HTTP response to an Apple captive-portal probe indicates
/// interception by a hotel/airport sign-in page (DESIGN §138, F-22).
/// For `router_target`, ordinary home router admin pages must not false-positive.
pub(crate) fn is_captive_portal_response(response: &[u8], router_target: bool) -> bool {
    let text = String::from_utf8_lossy(response);
    let mut lines = text.lines();
    let Some(status_line) = lines.next() else { return false; };
    if !status_line.starts_with("HTTP/1.") { return false; }
    let code = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok());
    let Some(code) = code else { return false; };
    if code == 511 { return true; }
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        let location = lines
            .take_while(|line| !line.trim().is_empty())
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim().eq_ignore_ascii_case("location").then(|| value.trim())
            });
        let Some(location) = location.filter(|v| !v.is_empty()) else { return false; };
        if !router_target { return true; }
        let lower = location.to_ascii_lowercase();
        return ["captive", "portal", "hotspot", "wifilogin", "webauth", "redirect", "captive.apple.com"]
            .iter()
            .any(|needle| lower.contains(needle));
    }
    if !router_target && code == 200 {
        let lower = text.to_ascii_lowercase();
        if lower.contains("<title>success</title>") { return false; }
        return lower.contains("http-equiv=\"refresh\"") || lower.contains("window.location");
    }
    false
}

/// One plain HTTP probe bound to the physical interface (`IP_BOUND_IF`).
/// Never goes through a system proxy and never modifies pf rules.
pub(crate) fn probe_captive_portal(
    target: SocketAddrV4,
    interface: &str,
    router_target: bool,
    limit: Duration,
) -> bool {
    let deadline = Instant::now() + limit;
    let remaining = || {
        let left = deadline.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    };
    let Ok(socket) = crate::child_io::socket(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    ) else { return false; };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let _ = socket.set_nosigpipe(true);
        if !interface.is_empty() {
            let Ok(name) = std::ffi::CString::new(interface) else { return false; };
            let Some(index) = std::num::NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) }) else {
                return false;
            };
            if socket.bind_device_by_index_v4(Some(index)).is_err() { return false; }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    { let _ = interface; }
    let Some(left) = remaining() else { return false; };
    if socket.connect_timeout(&socket2::SockAddr::from(target), left).is_err() {
        return false;
    }
    let mut stream: TcpStream = socket.into();
    let _ = stream.set_write_timeout(remaining());
    let req = b"GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\nUser-Agent: CaptiveNetworkSupport\r\nConnection: close\r\n\r\n";
    if stream.write_all(req).is_err() { return false; }
    let mut buf = [0u8; 2048];
    let mut total = 0;
    while total < buf.len() {
        let Some(left) = remaining() else { break; };
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") && total >= 64 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    total > 0 && is_captive_portal_response(&buf[..total], router_target)
}

pub(crate) fn detect_captive_portal(
    gateway: Option<Ipv4Addr>,
    port: u16,
    router: Option<Ipv4Addr>,
    interface: &str,
    override_target: Option<SocketAddrV4>,
    try_gateway_port: bool,
) -> bool {
    let limit = Duration::from_millis(1500);
    if let Some(target) = override_target {
        return probe_captive_portal(target, interface, false, limit);
    }
    if try_gateway_port {
        if let Some(gw) = gateway {
            if probe_captive_portal(SocketAddrV4::new(gw, port), interface, false, limit) {
                return true;
            }
        }
    }
    if let Some(gw) = gateway {
        if probe_captive_portal(SocketAddrV4::new(gw, 80), interface, false, limit) {
            return true;
        }
    }
    if let Some(r) = router {
        if probe_captive_portal(SocketAddrV4::new(r, 80), interface, true, limit) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOME: (u32, u32) = (0xC633_6400, 0xC633_64FF); // 198.51.100.0/24, the current network

    fn ip(text: &str) -> Ipv4Addr { text.parse().unwrap() }

    #[test]
    fn dead_routes_in_front_of_critical_destinations_are_repaired_whoever_wrote_them() {
        // Left from a previous network whose router was 192.0.2.1.
        let text = "Destination Gateway Flags Netif Expire\n\
            default link#25 UCSg utun4\n\
            203.0.113.10 192.0.2.1 UGHS en0\n\
            10/8 192.0.2.1 UGSc en0\n\
            203.0.113.30 192.0.2.1 UGHS en0\n\
            203.0.113.40 198.51.100.1 UGHS en0\n\
            203.0.113.50 192.0.2.1 UGHS en0\n\
            203.0.113.60 192.0.2.1 UGHS en0\n";
        let table = Table::parse(text).unwrap();
        let critical = [(Role::Gateway, ip("203.0.113.10")), (Role::Dns, ip("10.1.2.3")), (Role::Proxy, ip("203.0.113.30")),
                        (Role::Proxy, ip("203.0.113.40")), (Role::Dns, ip("203.0.113.99"))];
        let ours = |prefix: &str| prefix == "203.0.113.30";
        let check = plan(&table, &critical, &[HOME], Some("198.51.100.1"), &ours, false);
        assert_eq!(check.fixes, vec![
            Fix::Change { prefix: "203.0.113.10".into(), router: "198.51.100.1".into() },
            Fix::Delete("10.0.0.0/8".into()),
            Fix::Ours("203.0.113.30".into()),
        ]);
        assert!(check.summary.contains("VPN 网关 0 通、1 条挂在失效下一跳上"));
        assert!(check.summary.contains("代理服务器 1 通、1 条挂在失效下一跳上"));
        assert!(check.summary.contains("另有 2 条无关的失效路由（未改）"));
        assert!(!check.summary.contains("203.0.113") && !check.summary.contains("192.0.2"), "no addresses in the log line");
        // The escalation also repairs the unrelated dead routes.
        let swept = plan(&table, &critical, &[HOME], Some("198.51.100.1"), &ours, true);
        assert!(swept.fixes.contains(&Fix::Delete("203.0.113.50".into())) && swept.fixes.contains(&Fix::Delete("203.0.113.60".into())));
    }

    #[test]
    fn stale_ifa_never_deletes_or_mutates_system_lan_default_or_foreign_routes() {
        let text = "Destination Gateway Flags Netif Expire\n\
                    default 192.168.1.1 UGScg en0\n\
                    192.168.1/24 link#6 UCS en0\n\
                    198.18/16 link#12 UCS utun5\n\
                    10/8 192.168.1.1 UGSc en0\n";
        let table = Table::parse(text).unwrap();
        let home = (u32::from(ip("192.168.1.0")), u32::from(ip("192.168.1.255")));
        let critical = [
            (Role::Dns, ip("192.168.1.1")),     // router-as-DNS via kernel LAN link# route
            (Role::Dns, ip("198.18.0.53")),     // foreign VPN utun route
            (Role::Proxy, ip("10.1.2.3")),      // unowned static route
            (Role::Proxy, ip("203.0.113.20")),  // system default route
        ];
        let check = plan_with_health(
            &table,
            &critical,
            &[home],
            Some("192.168.1.1"),
            &|_| false,
            false,
            &|_| true,
        );
        assert!(check.has_unhealthy_critical, "stale critical paths still flagged unhealthy");
        assert!(
            check.fixes.is_empty(),
            "stale_ifa must never delete or mutate system LAN, default, or unowned routes: {:?}",
            check.fixes
        );
    }

    #[test]
    fn nothing_is_judged_between_networks_and_a_dead_default_moves_to_the_live_router() {
        let text = "Destination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGScg en0\n203.0.113.10 192.0.2.1 UGHS en0\n";
        let table = Table::parse(text).unwrap();
        let critical = [(Role::Gateway, ip("203.0.113.10")), (Role::Dns, ip("203.0.113.53"))];
        let none = |_: &str| false;
        assert!(plan(&table, &critical, &[], Some("198.51.100.1"), &none, true).fixes.is_empty(), "no attached network: no verdict");
        let check = plan(&table, &critical, &[HOME], Some("198.51.100.1"), &none, false);
        assert!(check.fixes.contains(&Fix::Change { prefix: "default".into(), router: "198.51.100.1".into() }));
        assert!(check.fixes.contains(&Fix::Change { prefix: "203.0.113.10".into(), router: "198.51.100.1".into() }));
        // A router that is not on an attached network is no repair target.
        let unsure = plan(&table, &critical, &[HOME], Some("192.0.2.9"), &none, false);
        assert!(unsure.fixes.iter().all(|fix| !matches!(fix, Fix::Change { .. })));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_probe_answers_for_a_listening_and_a_closed_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(probe(ip("127.0.0.1"), port, "lo0", Duration::from_secs(2)));
        // Reserve a port without listening so another parallel test cannot
        // take it between closing the listener and the negative probe.
        let closed = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        closed.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
        let closed_port = closed.local_addr().unwrap().as_socket().unwrap().port();
        assert!(!probe(ip("127.0.0.1"), closed_port, "lo0", Duration::from_secs(2)));
        assert!(!probe(ip("127.0.0.1"), port, "nonexistent9", Duration::from_secs(1)));
    }

    #[test]
    fn captive_portal_detector_recognises_redirects_and_511_without_flagging_normal_responses() {
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://portal.hotel.example/login\r\n\r\n";
        let auth_req = b"HTTP/1.1 511 Network Authentication Required\r\n\r\n";
        let apple_ok = b"HTTP/1.1 200 OK\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        let home_admin = b"HTTP/1.1 302 Found\r\nLocation: /cgi-bin/luci\r\n\r\n";
        let router_portal = b"HTTP/1.1 302 Found\r\nLocation: http://192.168.1.1/captive/login\r\n\r\n";
        assert!(is_captive_portal_response(redirect, false));
        assert!(is_captive_portal_response(auth_req, false));
        assert!(is_captive_portal_response(auth_req, true));
        assert!(!is_captive_portal_response(apple_ok, false));
        assert!(!is_captive_portal_response(home_admin, true), "home router admin redirect must not false-positive");
        assert!(is_captive_portal_response(router_portal, true));

        // Real socket probe over loopback against a stand-in portal responder.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let worker = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req);
                let _ = stream.write_all(redirect);
            }
        });
        let lo = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
        assert!(probe_captive_portal(addr, lo, false, Duration::from_secs(2)));
        worker.join().unwrap();
    }
}
