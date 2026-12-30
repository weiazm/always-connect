//! Shared proxy session for the own connection and proxy-only operation.

use super::{tunnel, Pool, Routing, Table};
use crate::direct_routes::{self, DirectRoutes};
use crate::dns_forwarder::Forwarder;
use crate::network_guard;
use crate::route_owner::proxy::Plan;
use crate::lock_order::{LockRank, OrderedMutex};
use std::sync::Arc;

// Keep previously advertised addresses tied to their names until this
// service exits. During a handover the active session itself is retained.
static RETIRED_POOL: OrderedMutex<Option<Pool>> = OrderedMutex::new(LockRank::SplitProxyRetiredPool, None);
static HANDOVER: OrderedMutex<Option<RedirectSession>> = OrderedMutex::new(LockRank::SplitProxyHandover, None);

pub struct RedirectSession {
    pub routing: Arc<Routing>,
    tunnel: Option<tunnel::Supervisor>,
    #[cfg(test)]
    pub(crate) dead_upstream_resets: std::sync::atomic::AtomicUsize,
}

impl RedirectSession {
    pub(crate) fn check_status(&self) -> Option<tunnel::Status> {
        self.tunnel.as_ref().map(tunnel::Supervisor::check_status)
    }

    pub(crate) fn status_checker(&self) -> Option<tunnel::StatusChecker> {
        self.tunnel.as_ref().map(tunnel::Supervisor::status_checker)
    }

    pub(crate) fn protection_changed(&self) {
        if let Some(tunnel) = &self.tunnel {
            tunnel.reroute(true);
        }
    }

    pub(crate) fn reset_dead_upstreams(&self) {
        #[cfg(test)]
        self.dead_upstream_resets
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(tunnel) = &self.tunnel {
            tunnel.reset_dead_upstreams();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sync_with_egress(
    session: &mut Option<RedirectSession>,
    table: Table,
    forwarder: &Forwarder,
    routes: &DirectRoutes,
    no_routes: bool,
    egress: Option<crate::egress_control::RelayGate>,
    local_egress: bool,
    physical_path: Option<(&str, &str)>,
    physical_local_ip: Option<&str>,
    change: Option<&'static str>,
    direct: &[String],
    vpn_tunnel_if: Option<&str>,
) -> bool {
    if table.is_empty() && !local_egress {
        if let Some(gate) = egress.as_ref() {
            gate.reconcile_proxies(&std::collections::HashSet::new(), &[]);
        }
        stop(session, Some(forwarder), no_routes);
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
    let managed_specs = table.active_managed_specs();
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
            #[cfg(test)]
            dead_upstream_resets: std::sync::atomic::AtomicUsize::new(0),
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
    super::managed::shared().sync_on_path_with_local_ip(
        managed_specs,
        state.routing.clone(),
        Some(resolver),
        physical_path,
        physical_local_ip,
        vpn_tunnel_if,
    );
    ready
}

pub fn stop(
    session: &mut Option<RedirectSession>,
    forwarder: Option<&Forwarder>,
    no_routes: bool,
) {
    stop_with_handover(session, forwarder, no_routes, false);
}

pub fn stop_with_handover(
    session: &mut Option<RedirectSession>,
    forwarder: Option<&Forwarder>,
    no_routes: bool,
    handover: bool,
) {
    if let Some(f) = forwarder {
        f.set_proxy(None);
    }
    if handover && !no_routes {
        super::managed::shared().begin_handover();
        if let Some(state) = session.take() {
            let previous = HANDOVER.lock().unwrap().replace(state);
            drop(previous);
        }
        return;
    }
    super::managed::shared().stop_all();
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
