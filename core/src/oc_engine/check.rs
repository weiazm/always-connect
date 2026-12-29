//! On-demand connection status and network checks.

use super::*;
#[derive(PartialEq, Eq)]
pub(super) struct CheckSessionKey {
    tunnel: Option<String>,
    dns_interface: Option<String>,
    physical: String,
    gateway: Option<String>,
    vpn_gateways: Vec<String>,
    dns: Vec<String>,
    split: bool,
    protection: bool,
    epoch: u64,
    hold: Option<network_guard::Record>,
}

impl CheckSessionKey {
    fn capture(core: &Core, guard: &Guard) -> Self {
        let tunnel = core.tunnel_if.clone().filter(|_| !core.tunnel_retrying && !core.recovery_suspended());
        let hold = guard.held_record().filter(|record| {
            record.blocks_own() && (tunnel.is_none() || record.inputs.tunnel_if.is_empty())
        });
        Self {
            tunnel,
            dns_interface: core.forwarder.as_ref().and_then(|f| f.bound_tunnel_interface()),
            physical: core.config.physical_if.clone(),
            gateway: core.physical_gateway.clone(),
            vpn_gateways: core.last_pf.as_ref().map(|p| p.1.clone()).unwrap_or_default(),
            dns: core.tunnel_dns.clone(),
            split: core.forwarder.is_some(),
            protection: core.config.drop_protection,
            epoch: core.forwarder.as_ref().map(|f| f.epoch()).unwrap_or(core.generation),
            hold,
        }
    }
}
impl Engine {
    pub(crate) fn candidate_dns_source(&self) -> Option<Arc<dns_forwarder::Inner>> {
        let info = self.info();
        if !info.tunnel_ready { return None; }
        info.dns_source.upgrade()
    }

    /// Site names from failed lookups belong only in the local status UI.
    pub fn split_status_json(&self) -> String {
        let info = self.info();
        let proxy = info.proxy_source.upgrade();
        let proxy_tun = info.proxy_tun.snapshot();
        let dns = info.dns_source.upgrade();
        // A proxy failure is the more actionable line (§69); same panel slot.
        let notice = proxy_tun.as_ref().is_some_and(|status| !status.ready)
            .then(|| crate::proxy_only::REDIRECT_FAILED.to_owned())
            .or_else(|| dns.as_ref().and_then(|source| source.dns_bypass_notice()).map(str::to_owned))
            .or_else(|| proxy.as_ref().and_then(|p| p.recent_notice()))
            .or_else(|| dns.as_ref().and_then(|source| source.lan_overlap_notice()))
            .or_else(|| dns.as_ref().and_then(|source| source.recent_dns_notice()));
        let names_unanswered = dns.as_ref().is_some_and(|source| source.names_unanswered());
        let dns_health = dns.map(|source| source.dns_health(proxy.as_deref(), true)).unwrap_or_default();
        serde_json::json!({
            "splitRunning": info.split_running, "splitHits": info.split_hits,
            "splitAddresses": info.split_addresses, "splitWarning": info.split_warning,
            "pfError": info.pf_error, "dnsNotice": notice, "dnsHealth": dns_health,
            "namesUnanswered": names_unanswered,
            "proxyConnections": proxy.as_ref().map(|p| p.connections()),
            "proxyBytes": proxy.as_ref().map(|p| p.traffic_json()),
            "proxyHealth": proxy.map(|p| p.health_json()),
            "proxyTun": proxy_tun,
            "reroute": crate::reroute::status_value(),
        }).to_string()
    }

    pub(super) fn check_expected(&self) -> Option<(crate::network_check::Expected, CheckSessionKey)> {
        self.ask(|shared, c| shared.check_expected(c))
    }
}

impl Shared {
    fn check_expected(&self, c: &Core) -> (crate::network_check::Expected, CheckSessionKey) {
        let key = CheckSessionKey::capture(c, &self.guard);
        if let Some(mut expected) = key.hold.as_ref().and_then(crate::network_check::held_own_expected) {
            expected.error = c.pf_error.clone();
            return (expected, key);
        }
        let mut routes = self.routes.tracked_targets();
        // Include outstanding required routes. Relinquishing a conflicting
        // route must not turn a later diagnostic green while it is still wanted.
        if !c.direct_retries.is_empty() {
            let pending = c.direct_retries.keys().map(ToString::to_string).collect();
            routes.extend(c.routable_hosts(&pending));
        }
        if c.network_routes_error.is_some() && c.tunnel_if.is_some() {
            let proxied = crate::split_proxy::Table::parse(c.config.direct_domains.as_deref().unwrap_or_default()).networks();
            let proxied: HashSet<_> = proxied.iter().filter_map(|net| dns_forwarder::cidr_range(net)).collect();
            routes.extend(direct_routes::networks_to_route(&c.direct_networks(), &direct_routes::attached_networks())
                .into_iter().filter(|net| !dns_forwarder::cidr_range(net).is_some_and(|range| proxied.contains(&range))));
        }
        routes.sort_unstable();
        routes.dedup();
        let expected = crate::network_check::Expected {
            tunnel: key.tunnel.clone(),
            dns_interface: key.dns_interface.clone(),
            physical: key.physical.clone(),
            gateway: key.gateway.clone(),
            vpn_gateways: key.vpn_gateways.clone(),
            dns: key.dns.clone(),
            split: key.split,
            protection: key.protection,
            rules: self.guard.expected_rules(), direct: self.guard.direct_addresses(),
            routes, error: c.pf_error.clone(),
            route_error: c.route_error.clone().or_else(||c.network_routes_error.clone()),
            attached: direct_routes::attached_networks(),
            epoch: key.epoch,
            local_dns: c.local_dns.clone(),
        };
        (expected, key)
    }
}

impl Engine {
    pub fn run_network_check(&self) -> String {
        self.run_network_check_with(|expected| {
            use crate::network_check::{self, Item};
            let gathered = self.ask(|_, c| {
                let routing = c.proxy.as_ref().map(|session| session.routing.clone());
                let active = routing.as_ref().map(|routing| routing.table().check_proxies())
                    .unwrap_or_else(|| crate::split_proxy::Table::parse(c.config.direct_domains.as_deref().unwrap_or_default()).check_proxies());
                let mut statuses = network_check::proxy_health(routing.as_deref(), &active);
                if c.forwarder.is_none() {
                    statuses.push(Item::new("dns.custom", "自定义 DNS", false, "本机 DNS 转发器尚未运行").info());
                } else {
                    if let Some(reason) = c.forwarder.as_ref().and_then(|f| f.inner().dns_bypass_notice()) {
                        statuses.push(Item::new("dns.system_routing", "系统实际经过本机域名转发", false, reason));
                    }
                    if let Some(reason) = c.forwarder.as_ref().and_then(|f| f.inner().lan_overlap_notice()) {
                        statuses.push(Item::new("dns.lan_overlap", "局域网与公司内网网段检查", false, reason));
                    }
                }
                (c.forwarder.as_ref().map(|f| f.dns_check_jobs(true)), statuses, c.config.egress.clone(),
                    c.proxy.as_ref().map(|proxy| proxy.status_checker()))
            });
            let Some((jobs, mut statuses, egress, proxy_check)) = gathered else { return network_check::changed() };
            statuses.extend(network_check::egress_state(egress.as_ref(), &self.egress_status()));
            std::thread::scope(|scope| {
                let dns = jobs.map(|jobs| scope.spawn(move || network_check::run_dns(jobs)));
                let proxy = proxy_check.map(|checker| scope.spawn(move || checker.and_then(|checker| checker.check())));
                let mut rows = network_check::run(expected);
                if let Some(proxy) = proxy {
                    statuses.push(network_check::proxy_tunnel(proxy.join().ok().flatten().as_ref(), true));
                }
                rows.extend(statuses);
                if let Some(dns) = dns { rows.extend(dns.join().unwrap_or_default()); }
                rows
            })
        })
    }

    pub(super) fn run_network_check_with(&self, collect: impl FnOnce(&crate::network_check::Expected) -> Vec<crate::network_check::Item>) -> String {
        let items = self.check_expected().map(|(expected, key)| (collect(&expected), key))
            // DNS answers can add direct routes without changing the session.
            .filter(|(_, key)| self.ask(|shared, c| CheckSessionKey::capture(c, &shared.guard)).as_ref() == Some(key))
            .map_or_else(crate::network_check::changed, |(items, _)| items);
        serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
    }

    /// The connections page for this session (§28.7).
    pub fn connections_json(&self) -> String {
        let info = self.info();
        let (names, proxy) = (info.dns_source.upgrade(), info.proxy_source.upgrade());
        let context = crate::connections::Context {
            gateway_ips: info.gateway_ips,
            direct_addresses: self.shared.routes.addresses(),
            direct_networks: info.direct_networks,
            names: names.as_deref(),
            proxy: proxy.as_deref(),
        };
        crate::connections::to_json(&crate::connections::list(&context))
    }
}
