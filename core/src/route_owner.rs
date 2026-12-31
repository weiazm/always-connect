//! One durable ledger for the IPv4 routes of the self-managed connection.
//! The vpnc hook and the engine share the lock with direct-route batches.
use crate::direct_routes::{
    self,
    table::{DefaultRoute, Table},
};
use crate::physical_path::Service;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) mod local_addr;
pub(crate) mod proxy;

pub(crate) const LEDGER: &str = "route-ledger";
const TUNNEL_ROW: &str = "tunnel ";

pub(crate) fn lock(dir: &Path) -> io::Result<File> {
    let file = File::open(dir)?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn read(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        result => result,
    }
}

fn tunnel_row(rows: &[String]) -> io::Result<Option<Session>> {
    rows.iter()
        .find_map(|line| line.strip_prefix(TUNNEL_ROW))
        .map(|json| serde_json::from_str(json).map_err(io::Error::other))
        .transpose()
}

pub(crate) fn direct_gateway(
    rows: &[String],
    gateway: &str,
    interface: Option<&str>,
) -> io::Result<Option<Ipv4Addr>> {
    let Some(session) = tunnel_row(rows)? else {
        return Ok(None);
    };
    if let Some((path, interface)) = session.physical.as_ref().zip(interface) {
        if path.interface != interface || gateway.parse() != Ok(path.router) {
            return Err(invalid());
        }
    }
    Ok(session.gateway)
}

pub(crate) struct Converged {
    pub removed: bool,
    pub attempted: HashSet<String>,
}

/// Reconcile both families of direct routes in batches. The engine revokes
/// packet-filter exceptions first and supplies the targets due for retry.
pub(crate) fn converge_direct(
    routes: &direct_routes::DirectRoutes,
    wanted: &HashSet<String>,
    current: &HashSet<String>,
    ready: impl Fn(&str) -> bool,
    install: Option<(&str, &str)>,
) -> Converged {
    let gone: Vec<_> = current.difference(wanted).cloned().collect();
    let removed = routes.remove(&gone);
    let mut attempted = HashSet::new();
    // One route that will not go does not keep the others out (§134.2).
    if let Some((gateway, interface)) = install {
        let new: Vec<_> = wanted
            .difference(current)
            .filter(|target| ready(target))
            .cloned()
            .collect();
        if !new.is_empty() {
            routes.add_via(&new, gateway, Some(interface));
        }
        attempted.extend(new);
    }
    Converged { removed, attempted }
}

fn recorded_boot(text: &str) -> Option<&str> {
    text.lines()
        .next()?
        .strip_prefix("boot ")
        .filter(|boot| !boot.is_empty())
}

pub(crate) fn current_rows(path: &Path, boot: &str) -> io::Result<Vec<String>> {
    let text = read(path)?;
    if recorded_boot(&text) == Some(boot) {
        Ok(text.lines().map(str::to_owned).collect())
    } else {
        Ok(vec![format!("boot {boot}")])
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn observation_rows(dir: &Path) -> Vec<String> {
    read(&dir.join(LEDGER)).unwrap_or_default().lines().skip(1).map(str::to_owned).collect()
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn observed_gateway_is_owned(rows: &[String], dest: &str, interface: &str, via: &str) -> bool {
    tunnel_row(rows).ok().flatten().is_some_and(|session| {
        dest.parse::<Ipv4Addr>().ok() == session.gateway && session.gateway_owners.iter()
            .any(|owner| owner.interface == interface && via.parse() == Ok(owner.router))
    })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Physical {
    interface: String,
    router: Ipv4Addr,
    /// Local IPv4 assigned to `interface` when the route was installed (§149).
    /// Absent in legacy ledgers; `None` triggers one reconciliation refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local: Option<Ipv4Addr>,
}

impl Physical {
    fn parse(interface: &str, router: &str) -> Option<Self> {
        if !crate::physical_path::is_physical(interface) {
            return None;
        }
        let router = router
            .parse()
            .ok()
            .filter(|ip| direct_routes::ordinary_unicast(*ip))?;
        Some(Self {
            interface: interface.into(),
            router,
            local: None,
        })
    }

    fn with_local(mut self, local: Option<Ipv4Addr>) -> Self {
        self.local = local;
        self
    }

    /// Identity check for ledger ownership: `(interface, router, local)`.
    /// Legacy records with `local: None` fail this check once and are refreshed.
    fn identity_matches(&self, current: &Self) -> bool {
        self.interface == current.interface
            && self.router == current.router
            && match (self.local, current.local) {
                (Some(saved), Some(now)) => saved == now,
                (None, Some(_)) => false,
                (_, None) => true,
            }
    }

    fn matches(&self, route: DefaultRoute<'_>) -> bool {
        self.interface == route.interface
            && route.gateway.parse() == Ok(self.router)
            && route.flags.contains('G')
            && !route.flags.contains(['R', 'B', 'D'])
    }

    fn display(&self) -> String {
        format!("{} {}", self.interface, self.router)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Tunnel {
    name: String,
    index: u32,
    address: Ipv4Addr,
}

pub(crate) fn is_tunnel(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Identity {
    Matches,
    Gone,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Session {
    tunnel: Option<Tunnel>,
    physical: Option<Physical>,
    gateway: Option<Ipv4Addr>,
    // At most two signatures while a move is pending. A borrowed gateway
    // contributes no signature and is left to the owner who installed it.
    #[serde(default)]
    gateway_owners: Vec<Physical>,
    #[serde(default)]
    dns_tunnels: Vec<String>,
}

impl Session {
    fn new(
        tunnel: Tunnel,
        physical: Physical,
        gateway: Ipv4Addr,
        gateway_owners: Vec<Physical>,
    ) -> Self {
        Self {
            dns_tunnels: vec![tunnel.name.clone()],
            tunnel: Some(tunnel),
            physical: Some(physical),
            gateway: Some(gateway),
            gateway_owners,
        }
    }
}

type Attached = [(String, (u32, u32))];

/// The physical path by the one rule (physical_path): the services the
/// system lists, else the default routes the table shows, else the network
/// the ledger recorded. Table and ledger fallbacks require the router to be
/// on its card's own subnet; routers supplied directly by system configd do
/// not, so /32 links and NAT64 routers work (DESIGN §138, F-25).
fn choose_physical(
    table: &Table<'_>,
    preferred: Option<&Physical>,
    attached: &Attached,
    configured: Vec<Service>,
    choose: impl Fn(&[Service], &str) -> Option<usize>,
) -> Option<Physical> {
    let card_attached = |path: &Physical| {
        attached.iter().any(|(interface, _)| *interface == path.interface)
    };
    let reachable = |path: &Physical| {
        attached.iter().any(|(interface, (lo, hi))| {
            *interface == path.interface && (*lo..=*hi).contains(&u32::from(path.router))
        })
    };
    let from_table = || {
        std::iter::once(None)
            .chain(attached.iter().map(|(interface, _)| Some(interface.as_str())))
            .filter_map(|scope| table.default_route(scope).flatten())
            .filter(|route| route.flags.contains('U'))
            .filter_map(|route| Physical::parse(route.interface, route.gateway).filter(|path| path.matches(route)))
            .filter(&reachable)
            .collect::<Vec<_>>()
    };
    let mut paths: Vec<_> = configured
        .iter()
        .filter_map(|service| Physical::parse(&service.interface, &service.router))
        .filter(&card_attached)
        .collect();
    if paths.is_empty() {
        paths = from_table();
    }
    if paths.is_empty() {
        paths.extend(preferred.filter(|path| reachable(path)).cloned());
    }
    let services: Vec<_> = paths
        .iter()
        .map(|path| Service { router: path.router.to_string(), interface: path.interface.clone() })
        .collect();
    let keep = preferred.map(|path| path.router.to_string()).unwrap_or_default();
    choose(&services, &keep).map(|index| paths[index].clone())
}

trait Kernel {
    fn table(&self) -> Option<String>;
    fn interface_exists(&self, interface: &str) -> bool;
    fn identities(&self, tunnel: &Tunnel) -> Identity;
    fn physical(&self, table: &Table<'_>, preferred: Option<&Physical>) -> Option<Physical>;
    fn route(&self, args: &[&str]) -> bool;
    fn remove_dns(&self, tunnel: &str) -> bool;
    fn local_ipv4(&self, _interface: &str, _router: Option<Ipv4Addr>) -> Option<Ipv4Addr> { None }
    fn allow_refresh(&self) -> bool { true }
    fn route_ifa_health(&self, _dst: Ipv4Addr, _expected_local: Option<Ipv4Addr>, _interface: &str) -> local_addr::RouteIfaHealth {
        local_addr::RouteIfaHealth::Healthy
    }
}

struct System;

impl Kernel for System {
    fn table(&self) -> Option<String> {
        let result = crate::network_check::read_routes(Duration::from_millis(400));
        result.ok.then_some(result.text)
    }

    fn interface_exists(&self, interface: &str) -> bool {
        interface_index(interface).is_some()
    }

    fn identities(&self, tunnel: &Tunnel) -> Identity {
        use std::ffi::{CStr, CString};
        let Ok(name) = CString::new(tunnel.name.as_str()) else {
            return Identity::Unknown;
        };
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 || index != tunnel.index {
            return Identity::Gone;
        }
        let mut list = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return Identity::Unknown;
        }
        let mut at = list;
        let mut result = Identity::Unknown;
        while !at.is_null() {
            let entry = unsafe { &*at };
            at = entry.ifa_next;
            if unsafe { CStr::from_ptr(entry.ifa_name) } != name.as_c_str()
                || entry.ifa_addr.is_null()
                || unsafe { (*entry.ifa_addr).sa_family } as i32 != libc::AF_INET
            {
                continue;
            }
            let address = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
            if Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)) == tunnel.address {
                result = Identity::Matches;
                break;
            }
            result = Identity::Gone;
        }
        unsafe { libc::freeifaddrs(list) };
        result
    }

    fn physical(&self, table: &Table<'_>, preferred: Option<&Physical>) -> Option<Physical> {
        let attached = direct_routes::attached_interfaces();
        let configured = crate::physical_path::services().unwrap_or_default();
        choose_physical(table, preferred, &attached, configured, |services, keep| {
            crate::physical_path::current(services, keep)
        })
        .map(|path| {
            let local = local_addr::interface_ipv4_for_router(&path.interface, Some(path.router));
            path.with_local(local)
        })
    }

    fn route(&self, args: &[&str]) -> bool {
        direct_routes::route_in_scope(args, crate::network_log::RouteScope::Owner) == 0
    }

    fn local_ipv4(&self, interface: &str, router: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        local_addr::interface_ipv4_for_router(interface, router)
    }
    fn allow_refresh(&self) -> bool { local_addr::try_acquire_gateway_refresh() }
    fn route_ifa_health(&self, dst: Ipv4Addr, expected_local: Option<Ipv4Addr>, interface: &str) -> local_addr::RouteIfaHealth {
        local_addr::check_route_ifa(dst, expected_local, interface)
    }

    fn remove_dns(&self, tunnel: &str) -> bool {
        let mut command = std::process::Command::new(crate::child_io::system_tool("/usr/sbin/scutil"));
        let input = format!("open\nremove State:/Network/Service/{tunnel}/IPv4\nremove State:/Network/Service/{tunnel}/DNS\nclose\n");
        crate::child_io::run_bounded(&mut command, Some(input.as_bytes()), Duration::from_secs(2))
            .is_ok_and(|out| out.status.success())
    }
}

fn invalid() -> io::Error {
    io::Error::other("routing state or readback unavailable")
}

struct RouteOwner<'a, K> {
    dir: &'a Path,
    boot: &'a str,
    kernel: &'a K,
}

impl<K: Kernel> RouteOwner<'_, K> {
    fn path(&self) -> PathBuf {
        self.dir.join(LEDGER)
    }

    fn saved(&self) -> io::Result<Option<Session>> {
        tunnel_row(&current_rows(&self.path(), self.boot)?)
    }

    fn save(&self, session: Option<&Session>) -> io::Result<()> {
        let path = self.path();
        let mut rows = current_rows(&path, self.boot)?;
        if let Some(session) = session {
            let row = format!("{TUNNEL_ROW}{}", serde_json::to_string(session)?);
            if rows.get(1) == Some(&row) {
                return Ok(());
            }
            rows.retain(|line| !line.starts_with(TUNNEL_ROW));
            rows.insert(1, row);
        } else {
            rows.retain(|line| !line.starts_with(TUNNEL_ROW));
        }
        if rows.len() == 1 {
            if path.exists() {
                fs::remove_file(path)?;
            }
            return Ok(());
        }
        direct_routes::atomic_journal(&path, &(rows.join("\n") + "\n"))
    }

    fn table<T>(&self, inspect: impl FnOnce(&Table<'_>) -> Option<T>) -> io::Result<T> {
        let text = self.kernel.table().ok_or_else(invalid)?;
        inspect(&Table::parse(&text).ok_or_else(invalid)?).ok_or_else(invalid)
    }

    fn clear_old_dns(&self, session: &mut Session, keep: Option<&str>) -> io::Result<()> {
        let active = session
            .tunnel
            .as_ref()
            .map(|t| (t.name.as_str(), self.kernel.identities(t)));
        for name in &session.dns_tunnels {
            if Some(name.as_str()) == keep || !is_tunnel(name) {
                continue;
            }
            let may_remove = match active {
                Some((owned, Identity::Matches)) if owned == name => true,
                _ => !self.kernel.interface_exists(name),
            };
            if may_remove && !self.kernel.remove_dns(name) {
                return Err(invalid());
            }
        }
        session
            .dns_tunnels
            .retain(|name| Some(name.as_str()) == keep);
        Ok(())
    }

    fn retire_scope(&self, tunnel: &Tunnel) -> io::Result<()> {
        let scope = Some(tunnel.name.as_str());
        if !self.table(|table| {
            table
                .default_route(scope)
                .map(|row| row.is_some_and(|row| tunnel_route(row, tunnel)))
        })? {
            return Ok(());
        }
        match self.kernel.identities(tunnel) {
            Identity::Gone => return Ok(()),
            Identity::Unknown => return Err(invalid()),
            Identity::Matches => {}
        }
        self.kernel
            .route(&["-n", "delete", "-ifscope", &tunnel.name, "default"]);
        self.table(|table| {
            table
                .default_route(scope)
                .map(|row| !row.is_some_and(|row| tunnel_route(row, tunnel)))
        })?
        .then_some(())
        .ok_or_else(invalid)
    }

    fn reconcile(&self, desired: Desired) -> io::Result<Option<Physical>> {
        let _lock = lock(self.dir)?;
        self.migrate()?;
        let saved = self.saved()?;
        match desired {
            Desired::Restore => {
                if let Some(session) = saved {
                    self.restore(session)?;
                }
                Ok(None)
            }
            Desired::Follow {
                tunnel,
                path,
                require_tunnel,
            } => {
                let Some(mut session) = saved else {
                    return if require_tunnel {
                        Err(invalid())
                    } else {
                        Ok(None)
                    };
                };
                if tunnel.as_ref().is_some_and(|name| {
                    session
                        .tunnel
                        .as_ref()
                        .is_none_or(|current| *name != current.name)
                }) {
                    return Ok(None);
                }
                let Some(path) = path
                    .or(self.table(|t| Some(self.kernel.physical(t, session.physical.as_ref())))?)
                else {
                    return Ok(None);
                };
                self.pin_gateway(&mut session, &path)?;
                if session
                    .tunnel
                    .as_ref()
                    .is_some_and(|tunnel| self.kernel.identities(tunnel) == Identity::Matches)
                {
                    self.install_defaults(&session)?;
                } else if require_tunnel {
                    return Err(invalid());
                }
                Ok(Some(path))
            }
            Desired::Connect { tunnel, gateway } => {
                if self.kernel.identities(&tunnel) != Identity::Matches {
                    return Err(invalid());
                }
                let path = self.table(|table| {
                    self.kernel
                        .physical(table, saved.as_ref().and_then(|s| s.physical.as_ref()))
                })?;
                let mut owners = Vec::new();
                if let Some(mut old) = saved {
                    if old.tunnel.as_ref().is_some_and(|prior| *prior != tunnel) {
                        self.retire_scope(old.tunnel.as_ref().unwrap())?;
                        // A live old tunnel must finish before its successor.
                        if old
                            .tunnel
                            .as_ref()
                            .is_some_and(|prior| self.kernel.identities(prior) == Identity::Matches)
                        {
                            return Err(invalid());
                        }
                    }
                    self.clear_old_dns(&mut old, Some(&tunnel.name))?;
                    if old.gateway == Some(gateway) {
                        owners = old.gateway_owners;
                    } else {
                        self.retire_gateway(&old)?;
                    }
                }
                let mut session = Session::new(tunnel, path.clone(), gateway, owners);
                self.pin_gateway(&mut session, &path)?;
                self.install_defaults(&session)?;
                Ok(Some(path))
            }
        }
    }

    /// The gateway's route as we add it, but inside our own tunnel. The
    /// kernel looks for the router when the route is added, and while the
    /// physical network has no address yet it finds it through the tunnel.
    /// Nothing reaches the gateway then, and the route looks like someone
    /// else's: the VPN never came back (§125.16).
    fn retire_astray(
        &self,
        session: &Session,
        gateway: Ipv4Addr,
        path: &Physical,
    ) -> io::Result<()> {
        let astray = |table: &Table<'_>| {
            table.host_signature(gateway).map(|row| {
                row.is_some_and(|row| {
                    row.flags.contains('G')
                        && row.flags.contains('S')
                        && session
                            .tunnel
                            .as_ref()
                            .is_some_and(|tunnel| tunnel.name == row.interface)
                        && std::iter::once(path)
                            .chain(&session.gateway_owners)
                            .any(|known| row.gateway.parse() == Ok(known.router))
                })
            })
        };
        if self.table(astray)? {
            self.kernel
                .route(&["-n", "delete", "-host", &gateway.to_string()]);
            if self.table(astray)? {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn pin_gateway(&self, session: &mut Session, path: &Physical) -> io::Result<()> {
        let Some(gateway) = session.gateway else {
            return Ok(());
        };
        let path = if path.local.is_some() {
            path.clone()
        } else {
            path.clone().with_local(self.kernel.local_ipv4(&path.interface, Some(path.router)))
        };
        self.retire_astray(session, gateway, &path)?;
        let health = self.kernel.route_ifa_health(gateway, path.local, &path.interface);
        enum Change { Borrow, Retain, Add, Move, Refresh }
        let operation = self.table(|table| {
            let Some(row) = table.host_signature(gateway)? else { return Some(Change::Add); };
            let owned = row.flags.contains('S') && session.gateway_owners.iter().any(|old| old.matches(row));
            let identity_ok = session.gateway_owners.iter().any(|old| old.identity_matches(&path));
            if path.matches(row) && row.flags.contains('U') {
                if owned {
                    return Some(if identity_ok && !health.needs_refresh() { Change::Retain } else { Change::Refresh });
                }
                return Some(if !health.needs_refresh() { Change::Borrow } else { Change::Refresh });
            }
            if owned || table.stranded(&gateway.to_string(), &direct_routes::attached_networks()) { return Some(Change::Move); }
            None
        })?;
        session.physical = Some(path.clone());
        let gw_text = gateway.to_string();
        let router_text = path.router.to_string();
        let local_text = path.local.map(|ip| ip.to_string());
        let visible_ok = || {
            self.table(|table| {
                table.host_signature(gateway).map(|row| row.is_some_and(|row| path.matches(row) && row.flags.contains('U')))
            })
        };
        match operation {
            Change::Borrow => session.gateway_owners.clear(),
            Change::Retain => session.gateway_owners = vec![path.clone()],
            Change::Refresh => {
                if !self.kernel.allow_refresh() {
                    crate::network_guard::log("[route] gateway refresh throttled; keeping current owner until cooldown");
                    return self.save(Some(session));
                }
                if !session.gateway_owners.contains(&path) { session.gateway_owners.push(path.clone()); }
                self.save(Some(session))?;
                // Prefer in-place `-ifa` replacement so there is no gap; only
                // fall back to delete+add if the kernel keeps the stale `rt_ifa`.
                let mut acknowledged = if let Some(ref local) = local_text {
                    self.kernel.route(&["-n", "change", "-host", &gw_text, &router_text, "-ifa", local])
                } else {
                    self.kernel.route(&["-n", "change", "-host", &gw_text, &router_text])
                };
                let refreshed_in_place = visible_ok()?
                    && !self.kernel.route_ifa_health(gateway, path.local, &path.interface).needs_refresh();
                if !refreshed_in_place {
                    let _ = self.kernel.route(&["-n", "delete", "-host", &gw_text]);
                    acknowledged = if let Some(ref local) = local_text {
                        self.kernel.route(&["-n", "add", "-host", &gw_text, &router_text, "-ifa", local])
                    } else {
                        self.kernel.route(&["-n", "add", "-host", &gw_text, &router_text])
                    };
                    if !visible_ok()? || self.kernel.route_ifa_health(gateway, path.local, &path.interface).needs_refresh() {
                        self.retire_astray(session, gateway, &path)?;
                        return Err(invalid());
                    }
                }
                session.gateway_owners = if acknowledged { vec![path.clone()] } else { Vec::new() };
            }
            Change::Add | Change::Move => {
                if !session.gateway_owners.contains(&path) {
                    session.gateway_owners.push(path.clone());
                }
                self.save(Some(session))?;
                let verb = if matches!(operation, Change::Add) {
                    "add"
                } else {
                    "change"
                };
                let acknowledged = if let Some(ref local) = local_text {
                    self.kernel
                        .route(&["-n", verb, "-host", &gw_text, &router_text, "-ifa", local])
                } else {
                    self.kernel.route(&["-n", verb, "-host", &gw_text, &router_text])
                };
                if !visible_ok()? {
                    self.retire_astray(session, gateway, &path)?;
                    return Err(invalid());
                }
                session.gateway_owners = if acknowledged {
                    vec![path.clone()]
                } else {
                    Vec::new()
                };
            }
        }
        self.save(Some(session))
    }

    fn install_defaults(&self, session: &Session) -> io::Result<()> {
        let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Owner);
        let tunnel = session.tunnel.as_ref().ok_or_else(invalid)?;
        let name = tunnel.name.as_str();
        for scope in [Some(name), None] {
            let (present, ours, swappable) = self.table(|table| {
                table.default_route(scope).map(|row| {
                    (
                        row.is_some(),
                        row.is_some_and(|row| tunnel_route(row, tunnel)),
                        row.is_some_and(|row| {
                            Physical::parse(row.interface, row.gateway)
                                .is_some_and(|path| path.matches(row))
                        }),
                    )
                })
            })?;
            if ours {
                continue;
            }
            if let Some(scope) = scope {
                if present {
                    return Err(invalid());
                }
                self.kernel.route(&[
                    "-n",
                    "add",
                    "-ifscope",
                    scope,
                    "default",
                    "-interface",
                    name,
                ]);
            } else {
                if present && !swappable {
                    return Err(invalid());
                }
                if present {
                    self.kernel.route(&["-n", "delete", "default"]);
                    if !self.table(|table| table.default_route(None).map(|row| row.is_none()))? {
                        return Err(invalid());
                    }
                }
                self.kernel
                    .route(&["-n", "add", "default", "-interface", name]);
            }
            if !self.table(|table| {
                table
                    .default_route(scope)
                    .map(|row| row.is_some_and(|row| tunnel_route(row, tunnel)))
            })? {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn retire_gateway(&self, session: &Session) -> io::Result<()> {
        let Some(gateway) = session
            .gateway
            .filter(|_| !session.gateway_owners.is_empty())
        else {
            return Ok(());
        };
        let ours = |row: DefaultRoute<'_>| {
            row.flags.contains('S') && session.gateway_owners.iter().any(|path| path.matches(row))
        };
        if self.table(|table| {
            table
                .host_signature(gateway)
                .map(|row| row.is_some_and(ours))
        })? {
            self.kernel
                .route(&["-n", "delete", "-host", &gateway.to_string()]);
            if self.table(|table| {
                table
                    .host_signature(gateway)
                    .map(|row| row.is_some_and(ours))
            })? {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn restore(&self, mut session: Session) -> io::Result<()> {
        if let Some(tunnel) = &session.tunnel {
            self.retire_scope(tunnel)?;
        }
        self.clear_old_dns(&mut session, None)?;
        let (missing, ours, physical) = self.table(|table| {
            table.default_route(None).map(|row| {
                let ours = row
                    .zip(session.tunnel.as_ref())
                    .is_some_and(|(row, tunnel)| {
                        tunnel_route(row, tunnel)
                            && self.kernel.identities(tunnel) == Identity::Matches
                    });
                (
                    row.is_none(),
                    ours,
                    self.kernel.physical(table, session.physical.as_ref()),
                )
            })
        })?;
        if ours {
            self.kernel.route(&["-n", "delete", "default"]);
            if self.table(|table| {
                table.default_route(None).map(|row| {
                    row.is_some_and(|row| {
                        session
                            .tunnel
                            .as_ref()
                            .is_some_and(|t| tunnel_route(row, t))
                    })
                })
            })? {
                return Err(invalid());
            }
        }
        if (missing || ours)
            && self.table(|table| table.default_route(None).map(|row| row.is_none()))?
        {
            self.add_physical_default(physical)?;
        }
        self.retire_gateway(&session)?;
        self.save(None)
    }

    fn add_physical_default(&self, physical: Option<Physical>) -> io::Result<()> {
        let Some(path) = physical else { return Ok(()) };
        self.kernel
            .route(&["-n", "add", "default", &path.router.to_string()]);
        self.table(|table| {
            table
                .default_route(None)
                .map(|row| row.is_some_and(|row| path.matches(row) && row.flags.contains('U')))
        })?
        .then_some(())
        .ok_or_else(invalid)
    }

    fn recover_missing_default(&self) -> io::Result<()> {
        let _lock = lock(self.dir)?;
        let physical = self.table(|table| {
            table.default_route(None).map(|row| {
                if row.is_none() {
                    self.kernel.physical(table, None)
                } else {
                    None
                }
            })
        })?;
        self.add_physical_default(physical)
    }
}

fn tunnel_route(row: DefaultRoute<'_>, tunnel: &Tunnel) -> bool {
    row.interface == tunnel.name
        && row.flags.contains('S')
        && !row.flags.contains(['R', 'B', 'D'])
        && (!row.flags.contains('G') || row.gateway.parse() == Ok(tunnel.address))
}

enum Desired {
    Connect {
        tunnel: Tunnel,
        gateway: Ipv4Addr,
    },
    Follow {
        tunnel: Option<String>,
        path: Option<Physical>,
        require_tunnel: bool,
    },
    Restore,
}

pub(crate) fn interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

impl<K: Kernel> RouteOwner<'_, K> {
    fn migrate(&self) -> io::Result<()> {
        let path = self.path();
        let legacy_tunnel = self.dir.join("route-state");
        let legacy_direct = self.dir.join("direct-routes");
        let tunnel = read(&legacy_tunnel)?;
        let direct = read(&legacy_direct)?;
        if !legacy_tunnel.exists() && !legacy_direct.exists() {
            return Ok(());
        }

        let mut rows = current_rows(&path, self.boot)?;
        if !rows.iter().any(|row| row.starts_with(TUNNEL_ROW)) {
            if let Some(session) = legacy_session(&tunnel, self.boot) {
                rows.insert(
                    1,
                    format!("{TUNNEL_ROW}{}", serde_json::to_string(&session)?),
                );
            }
        }
        if recorded_boot(&direct) == Some(self.boot) {
            for line in direct
                .lines()
                .skip(1)
                .filter(|line| direct_routes::DirectRoutes::row(line).is_some())
            {
                if !rows.iter().any(|row| row == line) {
                    rows.push(line.into());
                }
            }
        }
        if rows.len() > 1 {
            direct_routes::atomic_journal(&path, &(rows.join("\n") + "\n"))?;
        }
        for old in [legacy_tunnel, legacy_direct] {
            if old.exists() {
                fs::remove_file(old)?;
            }
        }
        Ok(())
    }
}

fn legacy_session(text: &str, boot: &str) -> Option<Session> {
    let value = |key: &str| {
        text.lines().find_map(|line| {
            let (lhs, rhs) = line.split_once('=')?;
            (lhs == key).then_some(rhs.trim_matches('"'))
        })
    };
    if boot.is_empty() || value("AC_BOOT")? != boot {
        return None;
    }
    let physical = value("AC_PHYS_IF")
        .zip(value("AC_PHYS_GW"))
        .and_then(|(interface, router)| Physical::parse(interface, router));
    let tunnel = (|| {
        let name = value("AC_SCOPED_TUN").filter(|name| is_tunnel(name))?;
        let index = value("AC_SCOPED_INDEX")?
            .parse()
            .ok()
            .filter(|index| *index != 0)?;
        let address = value("AC_SCOPED_ADDR")?.parse().ok()?;
        Some(Tunnel {
            name: name.into(),
            index,
            address,
        })
    })();
    let gateway = value("AC_VPN_GW")
        .and_then(|ip| ip.parse().ok())
        .filter(|ip| direct_routes::ordinary_unicast(*ip));
    let dns_tunnels = value("AC_TUNS")
        .into_iter()
        .flat_map(str::split_whitespace)
        .chain(value("AC_TUN"))
        .filter(|name| is_tunnel(name))
        .map(str::to_owned)
        .collect();
    let gateway_owners = physical
        .clone()
        .filter(|_| gateway.is_some())
        .into_iter()
        .collect();
    Some(Session {
        tunnel,
        physical,
        gateway,
        gateway_owners,
        dns_tunnels,
    })
}

pub(crate) fn held(dir: &Path) -> bool {
    use std::io::BufRead;
    if dir.join("route-state").exists() {
        return true;
    }
    match File::open(dir.join(LEDGER)) {
        Ok(file) => std::io::BufReader::new(file)
            .lines()
            .nth(1)
            .is_some_and(|row| row.is_err() || row.is_ok_and(|row| row.starts_with(TUNNEL_ROW))),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

pub(crate) fn follow(
    dir: &Path,
    boot: &str,
    interface: &str,
    gateway: &str,
    require_tunnel: bool,
) -> bool {
    if boot.is_empty() {
        return false;
    }
    if !held(dir) {
        return !require_tunnel;
    }
    let Some(path) = Physical::parse(interface, gateway) else {
        return false;
    };
    let owner = RouteOwner {
        dir,
        boot,
        kernel: &System,
    };
    owner
        .reconcile(Desired::Follow {
            tunnel: None,
            path: Some(path),
            require_tunnel,
        })
        .is_ok()
}

pub(crate) fn restore_tunnel(dir: &Path, boot: &str, no_routes: bool) -> bool {
    if no_routes || !held(dir) {
        return true;
    }
    if boot.is_empty() {
        return false;
    }
    let owner = RouteOwner {
        dir,
        boot,
        kernel: &System,
    };
    owner.reconcile(Desired::Restore).is_ok()
}

pub(crate) fn restore_at_start(dir: &Path, boot: Option<&str>, no_routes: bool) -> String {
    let ledger = dir.join(LEDGER);
    if !held(dir) && !ledger.exists() && !dir.join("direct-routes").exists() {
        return "none".into();
    }
    let Some(boot) = boot.filter(|b| !b.is_empty()) else {
        return "pending".into();
    };
    if no_routes {
        let legacy = read(&dir.join("route-state")).unwrap_or_default();
        let current = legacy
            .lines()
            .any(|line| line.strip_prefix("AC_BOOT=") == Some(boot))
            || read(&ledger).is_ok_and(|text| recorded_boot(&text) == Some(boot));
        for file in [ledger, dir.join("route-state"), dir.join("direct-routes")] {
            match fs::remove_file(file) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return "pending".into(),
            }
        }
        return if current { "restored" } else { "dropped" }.into();
    }
    let owner = RouteOwner {
        dir,
        boot,
        kernel: &System,
    };
    let restored = owner.reconcile(Desired::Restore).is_ok();
    let direct = direct_routes::undo_at_start(&ledger, Some(boot), false);
    if direct != "none" {
        crate::network_guard::log(&format!("direct routes at start: {direct}"));
    }
    if restored && !direct.starts_with("pending") {
        "restored".into()
    } else {
        "pending".into()
    }
}

pub(crate) fn command(dir: &Path, boot: &str, action: &str, args: &str) -> Option<String> {
    if unsafe { libc::geteuid() } != 0 || boot.is_empty() {
        return None;
    }
    let owner = RouteOwner {
        dir,
        boot,
        kernel: &System,
    };
    let args: Vec<_> = args.split_whitespace().collect();
    let desired = match (action, args.as_slice()) {
        ("connect", [gateway, name, address]) if is_tunnel(name) => {
            let gateway = gateway
                .parse()
                .ok()
                .filter(|ip| direct_routes::ordinary_unicast(*ip))?;
            let tunnel = Tunnel {
                name: (*name).into(),
                index: interface_index(name)?,
                address: address.parse().ok()?,
            };
            Desired::Connect { tunnel, gateway }
        }
        ("follow", [name]) if is_tunnel(name) => Desired::Follow {
            tunnel: Some((*name).into()),
            path: None,
            require_tunnel: false,
        },
        ("restore", []) => Desired::Restore,
        ("recover", []) => {
            let result = restore_at_start(dir, Some(boot), false);
            return (result != "pending"
                && (!dir.exists() || owner.recover_missing_default().is_ok()))
            .then(String::new);
        }
        _ => return None,
    };
    if action == "restore" && !held(dir) {
        return Some(String::new());
    }
    owner
        .reconcile(desired)
        .ok()
        .map(|result| result.map_or_else(String::new, |path| path.display()))
}

/// Repair dead routes once per observed failure. Entries in the ledger are
/// moved by their owners, so this repair cannot leave their signatures stale.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PathCheckOutcome {
    pub healthy: bool,
    pub repaired: usize,
    pub failed: usize,
}

pub(crate) fn check_paths(
    direct: &direct_routes::DirectRoutes,
    support: &Path,
    boot: &str,
    critical: &[(crate::route_health::Role, Ipv4Addr)],
    router: Option<&str>,
    interface: &str,
    reason: &str,
    sweep: bool,
) -> PathCheckOutcome {
    use crate::route_health::Fix;

    let owner = RouteOwner {
        dir: support,
        boot,
        kernel: &System,
    };
    let targets: std::collections::HashSet<_> = direct.tracked_targets().into_iter().collect();
    let Ok(lock) = lock(support) else {
        return PathCheckOutcome { healthy: false, repaired: 0, failed: 1 };
    };
    let output = direct.kernel_table();
    let Some(table) = output.ok.then(|| Table::parse(&output.text)).flatten() else {
        crate::network_guard::log(&format!("path check ({reason}): routing table unreadable"));
        return PathCheckOutcome { healthy: false, repaired: 0, failed: 1 };
    };
    let attached = direct.kernel_attached();
    let check = crate::route_health::plan_with_health(
        &table,
        critical,
        &attached,
        router,
        &|prefix| targets.contains(prefix),
        sweep,
        &|ip| direct.kernel_route_ifa_stale(ip, interface, router),
    );
    let mut repaired = 0;
    let mut failed = 0;
    let mut direct_moves = 0;
    let local_ip = direct.kernel_local_ip(interface, router);
    let local_s = local_ip.map(|ip| ip.to_string());
    for fix in &check.fixes {
        let done = match fix {
            // Only dead-route §81 repairs reach `Change { prefix: "default" }`;
            // system `default` on stale_ifa is never mutated (OwnedGatewayRoute forbids it).
            Fix::Change { prefix, router } if prefix == "default" => match &local_s {
                Some(lip) => direct.kernel_command(&["-n", "change", "default", router, "-ifa", lip]),
                None => direct.kernel_command(&["-n", "change", "default", router]),
            },
            Fix::Change { prefix, router } => {
                let gateway = prefix.parse::<Ipv4Addr>().ok();
                match owner.saved() {
                    Ok(Some(mut session)) if session.gateway == gateway => {
                        Physical::parse(interface, router)
                            .map(|p| p.with_local(local_ip))
                            .is_some_and(|path| owner.pin_gateway(&mut session, &path).is_ok())
                    }
                    Ok(_) => {
                        let kind = direct_routes::kind(prefix);
                        match &local_s {
                            Some(lip) => direct.kernel_command(&["-n", "change", kind, prefix, router, "-ifa", lip]),
                            None => direct.kernel_command(&["-n", "change", kind, prefix, router]),
                        }
                    }
                    Err(_) => false,
                }
            }
            Fix::Refresh(owned) => {
                let prefix = owned.prefix();
                let router = owned.router();
                let gateway = prefix.parse::<Ipv4Addr>().ok();
                match owner.saved() {
                    Ok(Some(mut session)) if session.gateway == gateway => {
                        Physical::parse(interface, router)
                            .map(|p| p.with_local(local_ip))
                            .is_some_and(|path| owner.pin_gateway(&mut session, &path).is_ok())
                    }
                    Ok(_) => {
                        let kind = direct_routes::kind(prefix);
                        let mut ok = match &local_s {
                            Some(lip) => direct.kernel_command(&["-n", "change", kind, prefix, router, "-ifa", lip]),
                            None => direct.kernel_command(&["-n", "change", kind, prefix, router]),
                        };
                        if gateway.is_some_and(|ip| direct.kernel_route_ifa_stale(ip, interface, Some(router))) {
                            let _ = direct.kernel_command(&["-n", "delete", kind, prefix]);
                            ok = match &local_s {
                                Some(lip) => direct.kernel_command(&["-n", "add", kind, prefix, router, "-ifa", lip]),
                                None => direct.kernel_command(&["-n", "add", kind, prefix, router]),
                            };
                        }
                        ok
                    }
                    Err(_) => false,
                }
            }
            Fix::Delete(prefix) => {
                direct.kernel_command(&["-n", "delete", direct_routes::kind(prefix), prefix])
            }
            Fix::Ours(_) => {
                direct_moves += 1;
                continue;
            }
        };
        if done {
            repaired += 1;
        } else {
            failed += 1;
        }
    }
    drop(lock);
    if direct_moves > 0 {
        if router.is_some_and(|router| direct.repoint_via(router, Some(interface))) {
            repaired += direct_moves;
        } else {
            failed += direct_moves;
        }
    }
    let still_unhealthy = if check.has_unhealthy_critical || repaired > 0 {
        let after = direct.kernel_table();
        match after.ok.then(|| Table::parse(&after.text)).flatten() {
            Some(after_table) => crate::route_health::plan_with_health(
                &after_table, critical, &attached, router, &|prefix| targets.contains(prefix),
                false, &|ip| direct.kernel_route_ifa_stale(ip, interface, router),
            ).has_unhealthy_critical,
            None => true,
        }
    } else {
        false
    };
    let healthy = failed == 0 && !still_unhealthy;
    if !check.fixes.is_empty() || sweep || reason == "换网" || !healthy {
        let outcome = if check.fixes.is_empty() {
            String::new()
        } else {
            format!("；修复 {repaired} 条，{failed} 条未成")
        };
        let summary = if check.summary.is_empty() {
            "无关键目标"
        } else {
            &check.summary
        };
        crate::network_guard::log(&format!("path check ({reason}): {summary}{outcome}"));
    }
    PathCheckOutcome { healthy, repaired, failed }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LedgerSummary {
    pub ledger_present: bool,
    pub boot_matched: bool,
    pub tunnel_route: bool,
    pub direct_routes: usize,
    pub proxy_routes: usize,
    pub pending_cleanup: usize,
}

/// Read current kernel boot session UUID without spawning a child process.
#[cfg(target_os = "macos")]
pub(crate) fn current_boot_session() -> String {
    let mut size: libc::size_t = 0;
    let name = c"kern.bootsessionuuid";
    if unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size <= 1
        || size > 128
    {
        return String::new();
    }
    let mut buffer = vec![0u8; size];
    if unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return String::new();
    }
    let len = buffer.iter().position(|byte| *byte == 0).unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..len]).trim().to_owned()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn current_boot_session() -> String {
    String::new()
}

/// Read-only, zero-PII route ledger summary for the diagnostics bundle (DESIGN §100.1).
pub(crate) fn sanitized_summary(dir: &Path, boot: &str) -> LedgerSummary {
    let mut summary = LedgerSummary::default();
    let mut all_boot_matched = true;

    let legacy_pending = usize::from(dir.join("route-state").exists())
        + usize::from(dir.join("direct-routes").exists());

    if let Ok(text) = read(&dir.join(LEDGER)) {
        if !text.is_empty() {
            summary.ledger_present = true;
            if boot.is_empty() || recorded_boot(&text) != Some(boot) {
                all_boot_matched = false;
                summary.pending_cleanup += 1;
            } else {
                let rows: Vec<String> = text.lines().map(str::to_owned).collect();
                match tunnel_row(&rows) {
                    Ok(Some(session)) => {
                        summary.tunnel_route = session.tunnel.is_some();
                        let active = session.tunnel.as_ref().map(|tunnel| tunnel.name.as_str());
                        summary.pending_cleanup += session
                            .dns_tunnels
                            .iter()
                            .filter(|name| Some(name.as_str()) != active)
                            .count();
                    }
                    Ok(None) => {}
                    Err(_) => {
                        all_boot_matched = false;
                        summary.pending_cleanup += 1;
                    }
                }
                for line in rows.iter().skip(1) {
                    if let Some((kind, _, _)) = direct_routes::DirectRoutes::row(line) {
                        if kind == "retire" {
                            summary.pending_cleanup += 1;
                        } else {
                            summary.direct_routes += 1;
                        }
                    }
                }
            }
        }
    }

    if let Ok(text) = read(&dir.join("proxy-routes")) {
        if !text.is_empty() {
            summary.ledger_present = true;
            let (boot_ok, proxy_count, proxy_pending) = proxy::journal_summary(&text, boot);
            if !boot_ok {
                all_boot_matched = false;
            }
            summary.proxy_routes = proxy_count;
            summary.pending_cleanup += proxy_pending;
        }
    }

    summary.pending_cleanup += legacy_pending;
    summary.boot_matched = summary.ledger_present && all_boot_matched;
    summary
}

#[cfg(test)]
mod tests;
