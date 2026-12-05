//! Shared proxy session for the own connection and proxy-only operation.

use super::{tunnel, Pool, Routing, Table};
use crate::direct_routes::{self, DirectRoutes};
use crate::dns_forwarder::Forwarder;
use crate::network_guard::{self, Guard};
use crate::route_owner::proxy::Plan;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

// Keep previously advertised addresses tied to their names until this
// service exits. During a handover the active session itself is retained.
static RETIRED_POOL: Mutex<Option<Pool>> = Mutex::new(None);
static HANDOVER: Mutex<Option<RedirectSession>> = Mutex::new(None);

pub struct RedirectSession {
    pub routing: Arc<Routing>,
    tunnel: Option<tunnel::Supervisor>,
}

impl RedirectSession {
    pub(crate) fn snapshot(&self) -> Option<tunnel::Status> {
        self.tunnel.as_ref().map(tunnel::Supervisor::snapshot)
    }

    pub(crate) fn check_status(&self) -> Option<tunnel::Status> {
        self.tunnel.as_ref().map(tunnel::Supervisor::check_status)
    }

    pub(crate) fn protection_changed(&self) {
        if let Some(tunnel) = &self.tunnel {
            tunnel.reroute(true);
        }
    }
}

pub fn sync(
    session: &mut Option<RedirectSession>,
    table: Table,
    forwarder: &Forwarder,
    routes: &DirectRoutes,
    guard: Option<&Guard>,
    no_routes: bool,
) -> bool {
    sync_with_egress(
        session,
        table,
        forwarder,
        routes,
        guard,
        no_routes,
        None,
        false,
        Some(("", "")),
        None,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_with_egress(
    session: &mut Option<RedirectSession>,
    table: Table,
    forwarder: &Forwarder,
    routes: &DirectRoutes,
    guard: Option<&Guard>,
    no_routes: bool,
    egress: Option<crate::egress_control::RelayGate>,
    local_egress: bool,
    physical_path: Option<(&str, &str)>,
    change: Option<&'static str>,
    direct: &[String],
) -> bool {
    if table.is_empty() && !local_egress {
        stop(session, Some(forwarder), routes, guard, no_routes);
        return true;
    }
    let handover = session.is_none() && !no_routes && {
        *session = HANDOVER.lock().unwrap().take();
        session.is_some()
    };
    let plan = if no_routes {
        Plan::default()
    } else {
        let attached = direct_routes::attached_networks();
        let proxied = direct_routes::networks_to_route(&table.networks(), &attached);
        let mut endpoints = table.server_addresses();
        endpoints.extend(
            physical_path.and_then(|(_, gateway)| gateway.parse::<std::net::Ipv4Addr>().ok()),
        );
        endpoints.extend(direct_routes::assigned_ipv4().into_iter().flatten());
        Plan::new(&proxied, direct, &attached, &endpoints)
    };
    let hysteria_specs = table.hysteria_specs();
    if let Some(current) = session.as_mut() {
        current.routing.set_table(table);
    } else {
        let routing = Routing::new(table);
        if !no_routes {
            if let Some(pool) = RETIRED_POOL.lock().unwrap().take() {
                *routing.pool.lock().unwrap() = pool;
            }
        }
        *session = Some(RedirectSession {
            routing,
            tunnel: None,
        });
    }
    let state = session.as_mut().expect("current proxy session");
    state.routing.set_egress(egress, local_egress);
    forwarder.set_proxy(Some(state.routing.clone()));
    let inner = Arc::downgrade(forwarder.inner());
    let resolver: super::Resolver = Arc::new(move |name: &str| {
        inner
            .upgrade()
            .map(|inner| inner.resolve_plain(name))
            .unwrap_or_default()
    });
    state.routing.set_resolver(Some(resolver.clone()));
    let ready = if no_routes {
        true
    } else if let Some(tunnel) = &state.tunnel {
        tunnel.update(
            plan,
            if handover {
                Some(crate::reroute::PROTECTION)
            } else {
                change
            },
        )
    } else {
        let (journal, boot) = routes.location();
        match tunnel::Supervisor::start(state.routing.clone(), journal, boot, plan) {
            Ok(tunnel) => {
                let ready = tunnel.snapshot().ready;
                state.tunnel = Some(tunnel);
                ready
            }
            Err(error) => {
                network_guard::log(&format!("proxy TUN: supervisor did not start: {error}"));
                false
            }
        }
    };
    super::hysteria::shared().sync_on_path(
        hysteria_specs,
        state.routing.clone(),
        Some(resolver),
        physical_path,
    );
    ready
}

pub fn stop(
    session: &mut Option<RedirectSession>,
    forwarder: Option<&Forwarder>,
    routes: &DirectRoutes,
    guard: Option<&Guard>,
    no_routes: bool,
) {
    stop_with_handover(session, forwarder, routes, guard, no_routes, false);
}

pub fn stop_with_handover(
    session: &mut Option<RedirectSession>,
    forwarder: Option<&Forwarder>,
    _routes: &DirectRoutes,
    _guard: Option<&Guard>,
    no_routes: bool,
    handover: bool,
) {
    if let Some(f) = forwarder {
        f.set_proxy(None);
    }
    if handover && !no_routes {
        super::hysteria::shared().begin_handover();
        if let Some(state) = session.take() {
            let previous = HANDOVER.lock().unwrap().replace(state);
            drop(previous);
        }
        return;
    }
    super::hysteria::shared().stop_all();
    if let Some(state) = session.take() {
        retire(state, no_routes);
    }
    if !no_routes {
        release_handover();
    }
}

pub(crate) fn release_handover() {
    let previous = HANDOVER.lock().unwrap().take();
    if let Some(state) = previous {
        retire(state, false);
    }
    tunnel::retire_startup_parking();
}

fn retire(mut state: RedirectSession, no_routes: bool) {
    drop(state.tunnel.take());
    state.routing.set_egress(None, false);
    if !no_routes {
        *RETIRED_POOL.lock().unwrap() = Some(state.routing.retire_pool());
    }
}

/// `networks` with each of `addresses` cut out: a network holding one is
/// replaced by the at most 32 networks that cover the rest of it.
pub fn without_addresses(networks: Vec<String>, addresses: &[std::net::Ipv4Addr]) -> Vec<String> {
    let mut out = networks;
    for address in addresses {
        let ip = u32::from(*address);
        out = out
            .into_iter()
            .flat_map(|cidr| {
                let written = if cidr.contains('/') {
                    cidr.clone()
                } else {
                    format!("{cidr}/32")
                };
                let Some((lo, hi)) = crate::dns_forwarder::cidr_range(&written) else {
                    return vec![cidr];
                };
                if ip < lo || ip > hi {
                    return vec![cidr];
                }
                let Some(mut len) = written
                    .split_once('/')
                    .and_then(|(_, bits)| bits.parse::<u32>().ok())
                else {
                    return vec![cidr];
                };
                let mut base = lo;
                let mut pieces = Vec::new();
                while len < 32 {
                    len += 1;
                    let half = 1u32 << (32 - len);
                    if ip - base >= half {
                        pieces.push(format!("{}/{len}", std::net::Ipv4Addr::from(base)));
                        base += half;
                    } else {
                        pieces.push(format!("{}/{len}", std::net::Ipv4Addr::from(base + half)));
                    }
                }
                pieces
            })
            .collect();
    }
    let mut seen = HashSet::new();
    out.retain(|cidr| seen.insert(cidr.clone()));
    out
}

#[cfg(test)]
mod tests {
    use super::without_addresses;
    use std::net::Ipv4Addr;

    fn covers(pieces: &[String], ip: Ipv4Addr) -> bool {
        pieces.iter().any(|c| {
            crate::dns_forwarder::cidr_range(c)
                .is_some_and(|(lo, hi)| (lo..=hi).contains(&u32::from(ip)))
        })
    }

    #[test]
    fn a_proxy_server_inside_a_written_network_is_cut_out() {
        let server = Ipv4Addr::new(203, 0, 113, 77);
        let pieces = without_addresses(
            vec!["203.0.113.0/24".into(), "198.51.100.0/24".into()],
            &[server],
        );
        assert!(!covers(&pieces, server));
        assert!(
            pieces.contains(&"198.51.100.0/24".to_string()),
            "{pieces:?}"
        );
        // Every other address of the /24 is still routed, by 8 pieces.
        for last in (0..=255u8).filter(|n| *n != 77) {
            assert!(
                covers(&pieces, Ipv4Addr::new(203, 0, 113, last)),
                "{last} {pieces:?}"
            );
        }
        assert_eq!(pieces.len(), 1 + 8);
    }

    #[test]
    fn wide_networks_single_addresses_and_untouched_lists() {
        let server = Ipv4Addr::new(198, 51, 100, 7);
        let wide = without_addresses(vec!["198.0.0.0/8".into()], &[server]);
        assert_eq!(wide.len(), 24);
        assert!(!covers(&wide, server));
        assert!(
            covers(&wide, Ipv4Addr::new(198, 51, 100, 6))
                && covers(&wide, Ipv4Addr::new(198, 255, 0, 1))
        );
        assert!(without_addresses(vec!["198.51.100.7/32".into()], &[server]).is_empty());
        assert!(without_addresses(vec!["198.51.100.7".into()], &[server]).is_empty());
        let other = vec!["10.9.0.0/16".to_string()];
        assert_eq!(without_addresses(other.clone(), &[server]), other);
        // Two servers in one network.
        let two = without_addresses(
            vec!["203.0.113.0/24".into()],
            &[
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(203, 0, 113, 200),
            ],
        );
        assert!(
            !covers(&two, Ipv4Addr::new(203, 0, 113, 1))
                && !covers(&two, Ipv4Addr::new(203, 0, 113, 200))
        );
        assert!(
            covers(&two, Ipv4Addr::new(203, 0, 113, 2))
                && covers(&two, Ipv4Addr::new(203, 0, 113, 199))
        );
    }
}
