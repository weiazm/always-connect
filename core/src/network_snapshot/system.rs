use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::direct_routes::table::Table;

const HEADER: usize = std::mem::size_of::<libc::rt_msghdr>();
const MAX_TARGETS: usize = 24;
const READ_LIMIT: Duration = Duration::from_millis(400);

fn read(path: &str, args: &[&str]) -> crate::network_check::Output {
    crate::network_check::read_command(path, &args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>(), READ_LIMIT)
}

#[derive(Default)]
struct PathRecord {
    destination: Option<IpAddr>,
    mask: Option<IpAddr>,
    next: Option<String>,
    interface: Option<String>,
    flags: i32,
}

fn parse_header(bytes: &[u8]) -> Option<libc::rt_msghdr> {
    if bytes.len() < HEADER { return None; }
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::rt_msghdr>()) })
}

fn socket_addresses(bytes: &[u8], flags: i32) -> impl Iterator<Item = (i32, &[u8])> {
    let mut payload = bytes.get(HEADER..).unwrap_or_default();
    (0..libc::RTAX_MAX).filter_map(move |bit| {
        if flags & (1 << bit) == 0 { return None; }
        let length = *payload.first()? as usize;
        let address = payload.get(..length)?;
        payload = payload.get(length.max(1).next_multiple_of(4)..).unwrap_or_default();
        Some((1 << bit, address))
    })
}

fn address(bytes: &[u8], family: i32) -> Option<IpAddr> {
    match family {
        libc::AF_INET => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?).into()),
        libc::AF_INET6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?).into()),
        _ => None,
    }
}

fn ledger_owns(ledger: &[String], path: &PathRecord, interface: &str, via: &str) -> bool {
    let Some(IpAddr::V4(destination)) = path.destination else { return false };
    let destination = destination.to_string();
    let prefix = match path.mask {
        Some(IpAddr::V4(mask)) if mask != Ipv4Addr::BROADCAST => format!("{destination}/{}", u32::from(mask).leading_ones()),
        _ => destination.clone(),
    };
    ledger.iter().any(|line| {
        let mut fields = line.split_ascii_whitespace();
        let mut entry = fields.next();
        if entry == Some("install") { entry = fields.next(); }
        matches!(entry, Some(value) if value == prefix || value == destination || value.strip_suffix("/32") == Some(&destination))
            && fields.next() == Some(via)
    }) || crate::route_owner::observed_gateway_is_owned(ledger, &destination, interface, via)
}

fn named_link(bytes: &[u8]) -> Option<String> {
    let name = bytes.get(8..8 + *bytes.get(5)? as usize)?;
    if name.is_empty() { return None; }
    std::str::from_utf8(name).ok().filter(|value| value.bytes().all(|byte| byte.is_ascii_alphanumeric())).map(str::to_owned)
}

fn parse_path(bytes: &[u8], header: &libc::rt_msghdr, family: i32) -> PathRecord {
    let mut result = PathRecord { flags: header.rtm_flags, ..PathRecord::default() };
    for (flag, sa) in socket_addresses(bytes, header.rtm_addrs) {
        let sa_family = sa.get(1).copied().unwrap_or_default() as i32;
        match flag {
            libc::RTA_DST => result.destination = address(sa, sa_family),
            libc::RTA_NETMASK => {
                // The kernel truncates the trailing zero mask bytes.
                let mut padded = [0; 28];
                let count = sa.len().min(padded.len());
                padded[..count].copy_from_slice(&sa[..count]);
                result.mask = address(&padded, family);
            }
            libc::RTA_GATEWAY => {
                result.next = if sa_family == libc::AF_LINK {
                    named_link(sa).or_else(|| Some(format!("link#{}", u16::from_ne_bytes(sa.get(2..4)?.try_into().ok()?))))
                } else {
                    address(sa, sa_family).map(|ip| ip.to_string())
                };
            }
            libc::RTA_IFP if sa_family == libc::AF_LINK => result.interface = named_link(sa),
            _ => (),
        }
    }
    result
}

fn kernel_path(ip: IpAddr) -> Option<PathRecord> {
    let (family, destination) = match ip {
        IpAddr::V4(ip) => {
            let mut sa = vec![0; 16];
            sa[0] = 16;
            sa[1] = libc::AF_INET as u8;
            sa[4..8].copy_from_slice(&ip.octets());
            (libc::AF_INET, sa)
        }
        IpAddr::V6(ip) => {
            let mut sa = vec![0; 28];
            sa[0] = 28;
            sa[1] = libc::AF_INET6 as u8;
            sa[8..24].copy_from_slice(&ip.octets());
            (libc::AF_INET6, sa)
        }
    };
    let socket = crate::child_io::raw_socket(libc::PF_ROUTE, libc::SOCK_RAW, family).ok()?;
    let fd = socket.as_raw_fd();
    let mut msg = [0u8; 2048];
    let length = HEADER + destination.len() + 20;
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_msglen = length as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_GET as u8;
    header.rtm_addrs = libc::RTA_DST | libc::RTA_IFP;
    header.rtm_pid = unsafe { libc::getpid() };
    static SEQUENCE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    header.rtm_seq = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<libc::rt_msghdr>(), header) };
    let ifp = HEADER + destination.len();
    msg[HEADER..ifp].copy_from_slice(&destination);
    msg[ifp] = 20;
    msg[ifp + 1] = libc::AF_LINK as u8;
    if unsafe { libc::send(fd, msg.as_ptr().cast(), length, libc::MSG_DONTWAIT) } != length as isize {
        return None;
    }
    let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let until = Instant::now() + Duration::from_millis(35);
    while Instant::now() < until {
        if unsafe { libc::poll(&mut poll, 1, until.saturating_duration_since(Instant::now()).as_millis() as i32) } <= 0 {
            break;
        }
        let size = unsafe { libc::recv(fd, msg.as_mut_ptr().cast(), msg.len(), libc::MSG_DONTWAIT) };
        let bytes = msg.get(..usize::try_from(size).ok()?)?;
        let Some(reply) = parse_header(bytes) else { continue };
        if reply.rtm_seq == header.rtm_seq && reply.rtm_pid == header.rtm_pid && reply.rtm_type as i32 == libc::RTM_GET {
            return (reply.rtm_errno == 0).then(|| parse_path(bytes, &reply, family));
        }
    }
    None
}

struct Arp {
    index: u16,
    ip: Ipv4Addr,
    resolved: bool,
    reject: bool,
    expires: i64,
}

fn arp_table() -> Option<Vec<Arp>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_FLAGS, libc::RTF_LLINFO];
    let mut size = 0usize;
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0
        || size > 1024 * 1024 { return None; }
    let mut bytes = vec![0u8; size];
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, bytes.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return None;
    }
    let mut remaining = bytes.get(..size)?;
    let mut rows = Vec::new();
    while !remaining.is_empty() {
        let header = parse_header(remaining)?;
        let length = header.rtm_msglen as usize;
        if length < HEADER { return None; }
        let mut ip = None;
        let mut link = None;
        for (flag, address_bytes) in socket_addresses(remaining.get(..length)?, header.rtm_addrs) {
            match flag {
                libc::RTA_DST => ip = address(address_bytes, libc::AF_INET),
                libc::RTA_GATEWAY if address_bytes.get(1) == Some(&(libc::AF_LINK as u8)) => link = address_bytes.get(6).copied(),
                _ => (),
            }
        }
        if let (Some(IpAddr::V4(ip)), Some(alen)) = (ip, link) {
            rows.push(Arp { index: header.rtm_index, ip, resolved: alen != 0,
                reject: header.rtm_flags & libc::RTF_REJECT != 0, expires: header.rtm_rmx.rmx_expire.into() });
        }
        remaining = remaining.get(length..)?;
    }
    Some(rows)
}

pub(super) fn router_unresolved(interface: &str, router: Ipv4Addr) -> bool {
    let Some(index) = crate::route_owner::interface_index(interface) else { return false };
    arp_table().is_some_and(|rows| rows.iter()
        .any(|arp| arp.ip == router && u32::from(arp.index) == index && (arp.reject || !arp.resolved)))
}

pub(super) fn router_check(helper: bool) -> crate::network_check::Item {
    use crate::network_check::Item;
    let routes = crate::network_check::read_routes(READ_LIMIT);
    let table = routes.ok.then(|| Table::parse(&routes.text)).flatten();
    let local = interfaces();
    let router = table.as_ref().and_then(|table| {
        std::iter::once(None).chain(local.iter().filter(|(name, _)| crate::physical_path::is_physical(name))
            .map(|(name, _)| Some(name.as_str()))).filter_map(|scope| table.default_route(scope).flatten())
            .find_map(|row| {
                if !crate::physical_path::is_physical(row.interface) { return None; }
                Some((row.interface, row.gateway.parse::<Ipv4Addr>().ok()?))
            })
    });
    let Some((interface, router)) = router else {
        return Item::new("router.reachable", "路由器可达", false, "当前没有可检查的物理路由器").info();
    };
    let failures = if helper { super::read::recent_arp_failures(interface) } else { 0 };
    let index = crate::route_owner::interface_index(interface);
    let entries = arp_table();
    let arp = entries.as_ref().and_then(|entries| entries.iter().find(|arp| arp.ip == router && index == Some(u32::from(arp.index))));
    if arp.is_some_and(|arp| arp.resolved && !arp.reject) {
        return Item::new("router.reachable", "路由器可达", true, format!("路由器地址已解析，最近 10 分钟失败 {failures} 次"));
    }
    if failures > 0 || arp.is_some_and(|arp| arp.reject || !arp.resolved) {
        return Item::new("router.reachable", "路由器可达", false,
            format!("这台 Mac 暂时找不到路由器。可关开一次 Wi-Fi。最近 10 分钟失败 {failures} 次")).warn();
    }
    Item::new("router.reachable", "路由器可达", false, "当前尚未确认路由器地址").info()
}

fn interfaces() -> Vec<(String, Ipv4Addr)> {
    let mut list = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 { return Vec::new(); }
    let mut current = list;
    let mut result = Vec::new();
    while let Some(entry) = unsafe { current.as_ref() } {
        current = entry.ifa_next;
        if entry.ifa_addr.is_null() || unsafe { (*entry.ifa_addr).sa_family } as i32 != libc::AF_INET { continue; }
        let Ok(name) = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_str() else { continue };
        if !["en", "utun", "bridge"].iter().any(|prefix| name.starts_with(prefix)) { continue; }
        let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
        result.push((name.into(), Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr))));
    }
    unsafe { libc::freeifaddrs(list) };
    result
}

fn sysctl(name: &std::ffi::CStr) -> Option<i32> {
    let mut value = 0i32;
    let mut size = std::mem::size_of_val(&value);
    (unsafe { libc::sysctlbyname(name.as_ptr(), (&mut value as *mut i32).cast(), &mut size, std::ptr::null_mut(), 0) } == 0)
        .then_some(value)
}

fn recent_writes(output: &mut String) {
    let Ok(log) = File::open("/Library/Logs/AlwaysConnect/helper.log") else { return };
    recent_writes_from(log, super::now_ms() / 1000, output);
}

/// A snapshot is logged as one multi-line entry, so its own `recent-write=`
/// lines sit in helper.log without a timestamp of their own. Only lines that
/// start with a real timestamp are writes; anything else would compare above
/// every stamp and re-copy old writes into each later snapshot.
fn recent_writes_from(mut log: File, now: u64, output: &mut String) {
    let Ok(end) = log.seek(SeekFrom::End(0)) else { return };
    if log.seek(SeekFrom::Start(end.saturating_sub(128 * 1024))).is_err() { return; }
    let mut bytes = Vec::new();
    if log.take(128 * 1024).read_to_end(&mut bytes).is_err() { return; }
    let text = String::from_utf8_lossy(&bytes);
    let since = crate::relay_log::stamp(now.saturating_sub(60));
    let recent = text.lines().filter_map(|line| {
        let (stamp, message) = stamped(line)?;
        (stamp >= since.as_str() && (message.starts_with("[route] ") || message.starts_with("[guard] "))).then_some(line)
    }).rev().take(32).collect::<Vec<_>>();
    for line in recent.into_iter().rev() {
        let _ = writeln!(output, "recent-write={}", line.chars().take(256).collect::<String>());
    }
}

fn stamped(line: &str) -> Option<(&str, &str)> {
    let (stamp, message) = (line.get(..20)?, line.get(21..)?);
    let shape = |at: usize, byte: u8| stamp.as_bytes()[at] == byte;
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].iter().all(|at| stamp.as_bytes()[*at].is_ascii_digit());
    (digits && shape(4, b'-') && shape(7, b'-') && shape(10, b'T') && shape(13, b':') && shape(16, b':') && shape(19, b'Z')
        && line.as_bytes()[20] == b' ').then_some((stamp, message))
}

pub(super) fn collect(support: &Path, output: &mut String) {
    let engine = super::ENGINE_STATE.load(std::sync::atomic::Ordering::Relaxed);
    let _ = writeln!(output, "engine-state={engine}");
    std::thread::scope(|scope| {
        let firewall = scope.spawn(firewall_reads);
        collect_paths(support, output);
        if let Ok(firewall) = firewall.join() {
            append_firewall(firewall, output);
        }
    });
    let reroute = crate::reroute::status_value();
    let _ = writeln!(output, "reroute={}", reroute["last"]);
    recent_writes(output);
}

fn collect_paths(support: &Path, output: &mut String) {
    let guard = crate::network_guard::shared();
    let held = guard.as_ref().and_then(|guard| guard.held_snapshot());
    let inputs = held.as_ref().map(|held| &held.1);
    let proxy = crate::split_proxy::tunnel::active_name();
    let _ = writeln!(output, "proxy-tun={}", proxy.as_deref().unwrap_or("-"));
    let tunnel = inputs.map(|inputs| inputs.tunnel_if.as_str()).filter(|name| !name.is_empty());
    let local = interfaces();
    let physical = inputs.map(|inputs| inputs.physical_if.as_str()).filter(|name| !name.is_empty());
    for (name, ip) in local.iter().take(64) {
        let role = if proxy.as_ref() == Some(name) { "proxy" } else if tunnel == Some(name) { "vpn" } else { "other" };
        let _ = writeln!(output, "local-address if={name} ip={ip} role={role}");
    }

    let routes = crate::network_check::read_routes(READ_LIMIT);
    let table = routes.ok.then(|| Table::parse(&routes.text)).flatten();
    let scopes = local.iter().map(|(name, _)| name.as_str()).collect::<BTreeSet<_>>();
    let mut router = None;
    for scope in std::iter::once(None).chain(scopes.into_iter().take(16).map(Some)) {
        let Some(row) = table.as_ref().and_then(|table| table.default_route(scope)).flatten() else { continue };
        let _ = writeln!(output, "default scope={} if={} via={} flags={}", scope.unwrap_or("-"), row.interface, row.gateway, row.flags);
        if crate::physical_path::is_physical(row.interface) {
            if let Ok(ip) = row.gateway.parse::<Ipv4Addr>() {
                if router.is_none() || physical == Some(row.interface) { router = Some((row.interface, ip)); }
            }
        }
    }

    let ledger = crate::route_owner::observation_rows(support);
    let _ = writeln!(output, "route-ledger-rows={}", ledger.len());
    let mut targets = Vec::new();
    if let Some(inputs) = inputs {
        targets.extend(inputs.gateway_ips.iter().filter_map(|ip| ip.parse().ok()).map(|ip| ("vpn-gateway", ip)));
        targets.extend(inputs.local_dns_servers.iter().filter_map(|ip| ip.parse().ok()).map(|ip| ("local-dns", ip)));
    }
    if let Some((name, ip)) = router {
        targets.push(("router", ip.into()));
        let index = crate::route_owner::interface_index(name);
        let arp = arp_table();
        let entry = arp.as_ref().and_then(|rows| rows.iter().find(|row| row.ip == ip && index == Some(u32::from(row.index))));
        match entry {
            Some(entry) => {
                let ttl = if entry.expires == 0 { -1 } else { entry.expires.saturating_sub((super::now_ms() / 1000) as i64).max(0) };
                let _ = writeln!(output, "router-arp=present resolved={} reject={} ttl={ttl}", entry.resolved, entry.reject);
            }
            None => { let _ = writeln!(output, "router-arp={}", if arp.is_some() { "missing" } else { "unavailable" }); }
        }
    } else {
        let _ = writeln!(output, "router-arp=no-router");
    }
    targets.extend(crate::login_cache::recent_addresses(support).into_iter().map(|ip| ("cached-vpn-gateway", ip)));
    targets.extend(super::targets());
    let mut seen = BTreeSet::new();
    for (role, ip) in targets.into_iter().filter(|item| seen.insert(*item)).take(MAX_TARGETS) {
        let Some(path) = kernel_path(ip) else {
            let _ = writeln!(output, "path role={role} address={ip} result=unavailable");
            continue;
        };
        let interface = path.interface.as_deref().unwrap_or("-");
        let via = path.next.as_deref().unwrap_or("-");
        let destination = path.destination.map_or_else(|| "-".into(), |ip| ip.to_string());
        let mask = path.mask.map_or_else(|| "-".into(), |ip| ip.to_string());
        let owned = ledger_owns(&ledger, &path, interface, via);
        let _ = writeln!(output, "path role={role} address={ip} destination={destination} mask={mask} if={interface} via={via} flags={:#x} reject={} blackhole={} owned={owned}",
            path.flags, path.flags & libc::RTF_REJECT != 0, path.flags & libc::RTF_BLACKHOLE != 0);
    }

}

fn firewall_reads() -> [crate::network_check::Output; 4] {
    [
        read("/sbin/pfctl", &["-a", crate::network_guard::ANCHOR, "-s", "rules"]),
        read("/sbin/pfctl", &["-s", "Interfaces", "-v"]),
        read("/sbin/pfctl", &["-s", "info"]),
        read("/sbin/pfctl", &["-s", "Anchors"]),
    ]
}

fn append_firewall([rules, interfaces, info, anchors]: [crate::network_check::Output; 4], output: &mut String) {
    let held = crate::network_guard::shared().and_then(|guard| guard.held_snapshot());
    let inputs = held.as_ref().map(|held| &held.1);
    let status = info.text.lines().find_map(|line| line.strip_prefix("Status:")).and_then(|line| line.split_whitespace().next()).unwrap_or("unknown");
    let kind = if !rules.ok { "unavailable" } else if rules.text.trim().is_empty() { "empty" }
        else if inputs.filter(|inputs| inputs.tunnel_if.is_empty() && inputs.login_port.is_some())
            .and_then(|inputs| crate::network_guard::text(false, inputs))
            .is_some_and(|expected| crate::network_check::rules_match(&rules.text, &expected)) { "login" }
        else if rules.text.lines().any(|line| {
            let line = line.trim();
            line.starts_with("block ") && (line.contains("out quick all") || line.ends_with("out all"))
        }) { "block" } else { "connected" };
    let _ = writeln!(output, "pf status={status} kind={kind} rules={} digest={} skip={} anchors={}",
        rules.text.lines().filter(|line| !line.trim().is_empty()).count(), crate::network_log::digest(&rules.text),
        if interfaces.ok { crate::pf_listing::skipped_interfaces(&interfaces.text).into_iter().collect::<Vec<_>>().join(",") } else { "?".into() },
        if anchors.ok { crate::pf_listing::top_level_anchors(&anchors.text).into_iter().take(64).collect::<Vec<_>>().join(",") } else { "?".into() });
    let gateways: BTreeSet<_> = rules.text.lines().filter(|line| line.trim_start().starts_with("pass "))
        .flat_map(|line| line.split(|ch: char| ch.is_whitespace() || ch == ',' || ch == '{' || ch == '}'))
        .filter(|word| inputs.is_some_and(|inputs| inputs.gateway_ips.iter().any(|ip| ip == word)))
        .collect();
    let port = if kind == "login" { inputs.and_then(|inputs| inputs.login_port) } else { None };
    let _ = writeln!(output, "pf-holder={} gateways={} port={}",
        held.as_ref().map_or("-", |held| held.0.as_str()), gateways.len(),
        port.map_or_else(|| "-".into(), |port| port.to_string()));
    let _ = writeln!(output, "ip.forwarding={:?}\nip.check-interface={:?}", sysctl(c"net.inet.ip.forwarding"), sysctl(c"net.inet.ip.check_interface"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kernel_selected_loopback_path_without_modifying_routes() {
        let path = kernel_path(Ipv4Addr::LOCALHOST.into()).expect("loopback route");
        assert_eq!(path.interface.as_deref(), Some("lo0"));
        assert_eq!(path.destination, Some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(path.flags & libc::RTF_REJECT, 0);
    }

    /// Field regression (2026-12-18): each snapshot re-copied the previous
    /// snapshot's `recent-write=` lines, nesting the prefix and reporting
    /// day-old firewall flushes as written in the last minute.
    #[test]
    fn recent_writes_do_not_recopy_earlier_snapshots() {
        use std::io::Write as _;
        let now = 1_797_561_701;
        let at = |ago: u64| crate::relay_log::stamp(now - ago);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.log");
        let mut log = std::fs::File::create(&path).unwrap();
        writeln!(log, "{} [guard] flush reason=legacy-proxy result=ok", at(86_400)).unwrap();
        writeln!(log, "{} [guard] load kind=login rules=12 result=ok attempt=1", at(20)).unwrap();
        writeln!(log, "{} [route] add direct-host ok=1 attempt=1", at(10)).unwrap();
        writeln!(log, "{} [engine] exit physical=en0 attempt=1", at(5)).unwrap();
        let snapshot = |log: &std::fs::File| {
            let mut first = super::super::Snapshot::new("deadbeef".into(), now * 1000, super::super::Reason::Manual,
                                                         super::super::Reason::Manual, 0, false);
            recent_writes_from(log.try_clone().unwrap(), now, &mut first.text);
            first.finish().text
        };
        let mut previous = String::new();
        for round in 0..3 {
            let text = snapshot(&std::fs::File::open(&path).unwrap());
            let writes: Vec<_> = text.lines().filter(|line| line.starts_with("recent-write=")).collect();
            assert_eq!(writes.len(), 2, "round {round}: {text}");
            assert!(writes[0].ends_with("[guard] load kind=login rules=12 result=ok attempt=1"));
            assert!(writes[1].ends_with("[route] add direct-host ok=1 attempt=1"));
            assert!(!text.contains("recent-write=recent-write") && !text.contains("legacy-proxy"), "round {round}: {text}");
            if round > 0 { assert_eq!(text, previous); }
            log.write_all(crate::network_guard::log_entry(now - 1, &text).as_bytes()).unwrap();
            previous = text;
        }
        assert!(stamped("recent-write=2026-12-17T05:24:47Z [guard] flush").is_none());
        assert!(stamped("2026-12-17T05:24:47Z").is_none());
    }
}
