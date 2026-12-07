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
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role { Gateway, Dns, Proxy }

impl Role {
    fn label(self) -> &'static str {
        match self { Role::Gateway => "VPN 网关", Role::Dns => "本地 DNS", Role::Proxy => "代理服务器" }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fix {
    /// Moved to the current router: the default route, a VPN gateway's host route.
    Change { prefix: String, router: String },
    /// Tracked by the journal: its own repoint moves it (DirectRoutes).
    Ours(String),
    /// Anyone else's dead route: deleted, the destination falls back to a live route.
    Delete(String),
}

#[derive(Debug, Default)]
pub(crate) struct Check {
    pub fixes: Vec<Fix>,
    /// One line for the log: roles and counts, never addresses.
    pub summary: String,
}

fn fix_for(hop: &Hop, gateways: &[Ipv4Addr], router: Option<&str>, ours: &dyn Fn(&str) -> bool) -> Option<Fix> {
    let prefix = hop.prefix.clone();
    if ours(&prefix) { return Some(Fix::Ours(prefix)); }
    let gateway_host = prefix.parse::<Ipv4Addr>().is_ok_and(|ip| gateways.contains(&ip));
    if hop.is_default() || gateway_host {
        // Without a live router there is nothing better to point it at.
        return router.map(|router| Fix::Change { prefix, router: router.to_owned() });
    }
    Some(Fix::Delete(prefix))
}

/// `router` is the current physical router, only when it is itself on an
/// attached network. `sweep` also repairs dead routes no critical
/// destination uses (the escalation after an unreachable gateway).
pub(crate) fn plan(table: &Table, critical: &[(Role, Ipv4Addr)], attached: &[(u32, u32)], router: Option<&str>,
                   ours: &dyn Fn(&str) -> bool, sweep: bool) -> Check {
    let router = router.filter(|r| r.parse::<Ipv4Addr>().is_ok_and(|ip| {
        let ip = u32::from(ip);
        attached.iter().any(|&(lo, hi)| lo <= ip && ip <= hi)
    }));
    let gateways: Vec<_> = critical.iter().filter(|(role, _)| *role == Role::Gateway).map(|(_, ip)| *ip).collect();
    let mut fixes: Vec<Fix> = Vec::new();
    let add = |fix: Option<Fix>, fixes: &mut Vec<Fix>| if let Some(fix) = fix { if !fixes.contains(&fix) { fixes.push(fix); } };
    let mut parts = Vec::new();
    let mut on_path: Vec<String> = Vec::new();
    for role in [Role::Gateway, Role::Dns, Role::Proxy] {
        let (mut live, mut dead, mut unknown, mut missing) = (0, 0, 0, 0);
        for (_, ip) in critical.iter().filter(|(r, _)| *r == role) {
            match table.effective(*ip) {
                None => unknown += 1,
                Some(None) => missing += 1,
                Some(Some(hop)) if hop.dead(attached) => {
                    dead += 1; on_path.push(hop.prefix.clone()); add(fix_for(&hop, &gateways, router, ours), &mut fixes);
                }
                Some(Some(_)) => live += 1,
            }
        }
        if live + dead + unknown + missing == 0 { continue; }
        let mut text = format!("{} {live} 通", role.label());
        if dead > 0 { text.push_str(&format!("、{dead} 条挂在失效下一跳上")); }
        if missing > 0 { text.push_str(&format!("、{missing} 无路由")); }
        if unknown > 0 { text.push_str(&format!("、{unknown} 未确认")); }
        parts.push(text);
    }
    // The default route is what everything else falls back to.
    if let Some(Some(hop)) = table.effective(Ipv4Addr::UNSPECIFIED) {
        if hop.is_default() && hop.dead(attached) {
            parts.push("默认路由挂在失效下一跳上".into());
            on_path.push(hop.prefix.clone());
            add(fix_for(&hop, &gateways, router, ours), &mut fixes);
        }
    }
    let dead = table.dead_routes(attached);
    if sweep {
        for hop in &dead { add(fix_for(hop, &gateways, router, ours), &mut fixes); }
    }
    let others = dead.iter().filter(|hop| !on_path.contains(&hop.prefix)).count();
    if others > 0 { parts.push(format!("另有 {others} 条无关的失效路由{}", if sweep { "" } else { "（未改）" })); }
    Check { fixes, summary: parts.join("；") }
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
}
