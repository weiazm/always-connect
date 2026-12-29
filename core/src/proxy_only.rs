//! Proxies with Cisco off (DESIGN.md §69.20; user, 2026-11-26: "是时候考虑支持
//! 关闭公司vpn的能力，只开代理了"). The same parts as the own connection's
//! split (§69): the DNS forwarder answers proxied names with our addresses,
//! the redirect hands their connections to the proxies. What the tunnel did
//! for the split, two things do here:
//! - The system asks our forwarder: one DNS entry of our own in configd,
//!   `State:/Network/Service/AlwaysConnect-Proxy/DNS`, 127.0.0.1 for every
//!   domain (an empty supplemental match domain). No route, no other
//!   service and no setting of the user's is touched; removing the entry
//!   gives the Mac back exactly what it had (CI on a real macOS runner,
//!   2026-11-26). Rewriting the primary service's DNS left the runner
//!   without DNS after the removal, so that way is not used.
//! - Every other name is asked of the local network's own DNS servers,
//!   bound to the physical interface (never back to ourselves).
//! Everything not proxied goes straight out the local network; there is no
//! tunnel to keep traffic in. Fail closed as everywhere in §69: a proxied
//! site whose proxy cannot be reached does not open.

use crate::direct_routes::DirectRoutes;
use crate::dns_forwarder::{Forwarder, SplitRules, Upstreams};
use crate::egress_control::{Controller, EgressConfig, LocalPolicy, Observation, ProbeHook};
use crate::network_guard;
use crate::split_proxy::{redirect, RedirectSession, Table};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// Our own configd service: only a DNS dictionary, never IPv4, so it can
/// never become the primary service or carry a route.
pub const DNS_SERVICE: &str = "AlwaysConnect-Proxy";
/// The same ledger as the split session's: only one of the two owns the
/// proxied sites at a time.
const ROUTES: &str = crate::oc_engine::PROXY_ROUTES;
pub const PORT_BUSY: &str = "本机 DNS 端口 53 暂不可用，只开代理没能启动";
pub const REDIRECT_FAILED: &str = "代理转发没能接通，走代理的网站暂时打不开（不会改走直连）";
/// How the panel recognises the line above (DESIGN §112.7).
pub const REDIRECT_FAILED_LEAD: &str = "代理转发没能接通";
pub const DNS_FAILED: &str = "没能让系统经过本机的 DNS 转发，走代理的网站暂时可能直连；已停止只开代理";
pub const PAUSED_OTHER_VPN: &str = "别的 VPN 正在接管网络，分流代理已暂停；断开它后会自动恢复";
pub const PAUSED_LOOPBACK_DNS: &str = "系统 DNS 指向本机程序，分流代理已暂停；改回网络 DNS 后会自动恢复";
pub const PAUSED_NO_IPV4_DNS: &str = "当前网络没有可用的 IPv4 DNS，分流代理已暂停；网络恢复后会自动启用";

/// True when `interface` is another VPN's utun (never our own split-proxy utun).
pub fn is_foreign_vpn_utun(interface: &str) -> bool {
    interface.strip_prefix("utun")
        .is_some_and(|unit| !unit.is_empty() && unit.bytes().all(|b| b.is_ascii_digit()))
        && !crate::split_proxy::tunnel::is_proxy_interface(interface)
}

fn usable_ipv4_dns(dns: &[String]) -> (Vec<String>, bool) {
    let mut usable = Vec::new();
    let mut saw_loopback = false;
    for entry in dns {
        let host = entry.split_once(':').map_or(entry.as_str(), |(h, _)| h);
        let Ok(ip) = host.parse::<Ipv4Addr>() else { continue; };
        if ip.is_loopback() {
            saw_loopback = true;
            continue;
        }
        if ip.is_unspecified() { continue; }
        usable.push(entry.clone());
    }
    (usable, saw_loopback)
}

/// Single rule for whether proxy-only mode may take over system DNS
/// (DESIGN §138, F-20). Returns usable non-loopback IPv4 upstreams, or the
/// user-facing pause reason.
pub fn check_dns_takeover(network: &Network) -> Result<Vec<String>, &'static str> {
    if network.default_interface.as_deref().is_some_and(is_foreign_vpn_utun) {
        return Err(PAUSED_OTHER_VPN);
    }
    let (usable, saw_loopback) = usable_ipv4_dns(&network.dns);
    if network.interface.is_none() || usable.is_empty() {
        return Err(if saw_loopback { PAUSED_LOOPBACK_DNS } else { PAUSED_NO_IPV4_DNS });
    }
    Ok(usable)
}

/// Retry a busy DNS socket while standalone mode is still wanted.
pub fn startup_retry_ms(reason: &str) -> u32 {
    if reason == PORT_BUSY { 2_000 } else { 0 }
}

/// Whether the proxy-only session should run now. Only when the user wants
/// proxies and nothing else owns them: a connection's split runs them itself.
pub fn should_run(wanted: bool, engine_active: bool) -> bool {
    wanted && !engine_active
}

/// The scutil input that puts our DNS entry in place (`on`) or removes it.
pub fn dns_script(on: bool) -> String {
    let key = format!("State:/Network/Service/{DNS_SERVICE}/DNS");
    if on {
        format!("open\nd.init\nd.add ServerAddresses * 127.0.0.1\nd.add SupplementalMatchDomains * \"\"\nset {key}\nclose\n")
    } else {
        format!("open\nremove {key}\nclose\n")
    }
}

/// Applies `dns_script`; true when scutil accepted it.
pub fn set_dns(on: bool) -> bool {
    let child = crate::child_io::spawn(Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()));
    let Ok(mut child) = child else { return false };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(dns_script(on).as_bytes());
    }
    child.wait().is_ok_and(|status| status.success())
}

/// What the session needs from the Mac (the service reads it from configd).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    /// The physical interface the local DNS servers are reached on.
    pub interface: Option<String>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    /// The interface currently carrying the Mac's default IPv4 route.
    pub default_interface: Option<String>,
}

fn upstreams(interface: Option<&str>, dns: Vec<String>) -> Upstreams {
    // The "tunnel" path of the forwarder is simply the local network here:
    // every name that is not proxied is asked there, bound to its interface.
    let iface = interface.map(str::to_owned);
    Upstreams { tunnel: dns.clone(), local: dns, physical_if: iface.clone(), tunnel_if: iface }
}

type DnsWriter = Box<dyn Fn(bool) -> bool + Send + Sync>;

pub struct ProxyOnly {
    forwarder: Forwarder,
    reroute: Option<crate::reroute::Registration>,
    session: Option<RedirectSession>,
    routes: DirectRoutes,
    network: Network,
    lines: Vec<String>,
    listen: u16,
    no_routes: bool,
    dns_registered: bool,
    paused_reason: Option<&'static str>,
    dns_writer: DnsWriter,
    #[cfg(test)]
    allow_loopback_upstream: bool,
    error: Option<&'static str>,
    egress_cfg: Option<EgressConfig>,
    egress_probe: Option<ProbeHook>,
    egress: Option<Controller>,
}

impl ProxyOnly {
    /// `listen`: 53 in the service, another port in tests; `no_routes`:
    /// tests, answers only (no routes, pf or DNS entry).
    pub fn start(lines: Vec<String>, network: Network, support: &Path, boot: String, listen: u16,
                 no_routes: bool) -> Result<Self, &'static str> {
        Self::start_with_egress(lines, network, support, boot, listen, no_routes, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_egress(
        lines: Vec<String>,
        network: Network,
        support: &Path,
        boot: String,
        listen: u16,
        no_routes: bool,
        egress_cfg: Option<EgressConfig>,
        egress_probe: Option<ProbeHook>,
    ) -> Result<Self, &'static str> {
        let writer: DnsWriter = if no_routes { Box::new(|_| true) } else { Box::new(set_dns) };
        Self::start_inner(lines, network, support, boot, listen, no_routes, egress_cfg, egress_probe, writer, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        lines: Vec<String>,
        network: Network,
        support: &Path,
        boot: String,
        listen: u16,
        no_routes: bool,
        egress_cfg: Option<EgressConfig>,
        egress_probe: Option<ProbeHook>,
        dns_writer: DnsWriter,
        #[allow(unused_variables)] allow_loopback_upstream: bool,
    ) -> Result<Self, &'static str> {
        let takeover = Self::evaluate_takeover(&network, allow_loopback_upstream);
        let initial_dns = takeover.as_ref().cloned().unwrap_or_default();
        let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, listen), 53, Duration::from_secs(2),
                                       lines.clone(), upstreams(network.interface.as_deref(), initial_dns), None);
        let mut me = ProxyOnly {
            forwarder, session: None, reroute: None,
            routes: DirectRoutes::new(support.join(ROUTES), boot, no_routes),
            network, lines, listen, no_routes,
            dns_registered: false, paused_reason: None, dns_writer,
            #[cfg(test)]
            allow_loopback_upstream,
            error: None,
            egress_cfg, egress_probe, egress: None,
        };
        match takeover {
            Err(reason) => {
                me.paused_reason = Some(reason);
                network_guard::log(&format!("proxy only: paused ({reason})"));
                Ok(me)
            }
            Ok(usable_dns) => {
                me.activate(usable_dns, None, true)?;
                network_guard::log("proxy only: started");
                Ok(me)
            }
        }
    }

    fn evaluate_takeover(network: &Network, #[allow(unused_variables)] allow_loopback: bool) -> Result<Vec<String>, &'static str> {
        #[cfg(test)]
        if allow_loopback {
            return Ok(network.dns.clone());
        }
        check_dns_takeover(network)
    }

    fn activate(&mut self, usable_dns: Vec<String>, change: Option<&'static str>, initial: bool) -> Result<(), &'static str> {
        if !initial {
            self.forwarder = Forwarder::new(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.listen),
                53,
                Duration::from_secs(2),
                self.lines.clone(),
                upstreams(self.network.interface.as_deref(), usable_dns),
                None,
            );
        }
        self.forwarder.start().map_err(|_| PORT_BUSY)?;
        self.sync_all(change);
        if !(self.dns_writer)(true) {
            self.pause_active(DNS_FAILED, false);
            return Err(DNS_FAILED);
        }
        self.dns_registered = true;
        self.paused_reason = None;
        if !self.no_routes {
            self.reroute = Some(self.forwarder.register_reroute(false));
            crate::reroute::request(change.unwrap_or(crate::reroute::CONNECTION));
            // Connections opened while the proxy was off (§93.3).
            self.forwarder.warm_proxy_names();
            self.forwarder.verify_system_routing();
        }
        Ok(())
    }

    fn pause_active(&mut self, reason: &'static str, announce_reroute: bool) {
        if self.dns_registered {
            if !(self.dns_writer)(false) {
                network_guard::log("proxy only: DNS entry removal not confirmed while pausing");
            }
            self.dns_registered = false;
        }
        redirect::stop_with_handover(&mut self.session, Some(&self.forwarder), self.no_routes, false);
        let was_active = self.reroute.take().is_some();
        self.egress = None;
        self.forwarder.stop();
        self.error = None;
        self.paused_reason = Some(reason);
        if announce_reroute && was_active {
            self.request_reroute(crate::reroute::CONNECTION);
        }
        network_guard::log(&format!("proxy only: paused ({reason})"));
    }

    /// New rules from the App (the split list with the proxies in it).
    pub fn update_rules(&mut self, lines: Vec<String>) {
        let change = (self.lines != lines).then_some(crate::reroute::RULES);
        self.lines = lines;
        if self.paused_reason.is_some() { return; }
        self.sync_all(change);
        if let Some(reason) = change {
            self.request_reroute(reason);
            if !self.no_routes { self.forwarder.warm_proxy_names(); }
        }
    }

    /// Update exit-protection configuration in place (§71).
    pub fn update_egress(&mut self, cfg: Option<EgressConfig>) {
        if self.egress_cfg == cfg { return; }
        self.egress_cfg = cfg;
        if self.paused_reason.is_some() { return; }
        self.sync_all(Some(crate::reroute::PROTECTION));
        self.request_reroute(crate::reroute::PROTECTION);
    }

    /// The Mac moved to another network or its DNS servers changed.
    pub fn update_network(&mut self, network: Network) {
        if network == self.network { return; }
        self.network = network;
        #[cfg(test)]
        let allow_loopback = self.allow_loopback_upstream;
        #[cfg(not(test))]
        let allow_loopback = false;
        match Self::evaluate_takeover(&self.network, allow_loopback) {
            Err(reason) => {
                if self.paused_reason.is_none() {
                    self.pause_active(reason, true);
                } else {
                    if self.paused_reason != Some(reason) {
                        network_guard::log(&format!("proxy only: still paused ({reason})"));
                    }
                    self.paused_reason = Some(reason);
                }
            }
            Ok(usable_dns) => {
                if self.paused_reason.is_some() {
                    match self.activate(usable_dns, Some(crate::reroute::NETWORK), false) {
                        Ok(()) => network_guard::log("proxy only: resumed after network change"),
                        Err(reason) => {
                            self.paused_reason = Some(reason);
                            network_guard::log(&format!("proxy only: resume deferred ({reason})"));
                        }
                    }
                    return;
                }
                self.forwarder.set_upstreams(upstreams(self.network.interface.as_deref(), usable_dns));
                if let Some(ctl) = &self.egress {
                    ctl.invalidate();
                }
                if let Some(s) = &self.session {
                    crate::split_proxy::managed::shared().network_changed();
                    if self.network.interface.is_none() { crate::split_proxy::managed::shared().physical_network_lost(&s.routing); }
                    else { s.routing.reset_health(); }
                }
                self.sync_all(Some(crate::reroute::NETWORK));
                self.request_reroute(crate::reroute::NETWORK);
                if !self.no_routes { self.forwarder.verify_system_routing(); }
            }
        }
    }

    fn request_reroute(&self, reason: &'static str) {
        if !self.no_routes { crate::reroute::request(reason); }
    }

    fn sync_all(&mut self, change: Option<&'static str>) {
        let active_egress = self.egress_cfg.as_ref().filter(|e| e.active()).cloned();
        let protected = active_egress.as_ref().map(|e| Arc::new(e.protected_sites()));
        let rules = SplitRules::new(&self.lines).with_protection(protected);
        self.forwarder.set_parsed_rules(rules);

        let local_egress = active_egress.as_ref()
            .is_some_and(|e| e.local_policy() != LocalPolicy::Bypass);
        match active_egress {
            Some(cfg) => match &self.egress {
                Some(ctl) => ctl.update(cfg),
                None => {
                    let hook = self.egress_probe.clone()
                        .unwrap_or_else(|| Arc::new(|_: &crate::egress_control::ProbeRequest, _| None));
                    match Controller::in_process(cfg, hook) {
                        Ok(ctl) => self.egress = Some(ctl),
                        Err(e) => network_guard::log(&format!("proxy only: egress controller failed: {e}")),
                    }
                }
            },
            None => { self.egress = None; }
        }

        let table = Table::parse(&self.lines);
        crate::network_snapshot::update_targets(&self.network.dns, &table.server_addresses());
        let gate = self.egress.as_ref().map(|c| c.relay_gate());
        let ok = redirect::sync_with_egress(
            &mut self.session, table, &self.forwarder, &self.routes, self.no_routes, gate, local_egress,
            self.network.interface.as_deref().map(|interface| (interface, self.network.gateway.as_deref().unwrap_or(""))),
            change, &[], false);
        self.error = (!ok).then_some(REDIRECT_FAILED);
        if !ok { network_guard::log(REDIRECT_FAILED); }
    }

    /// Exit-protection status JSON in proxy-only mode (§71).
    pub fn egress_status(&self) -> String {
        self.egress.as_ref().map(|c| c.status_json()).unwrap_or_else(|| "{}".into())
    }

    /// Returns a recheck closure so the caller can drop the ProxyOnly lock
    /// before executing network I/O.
    pub fn recheck_egress_job(&self, group: u32) -> Option<Box<dyn FnOnce() -> bool + Send>> {
        self.egress.as_ref()?.recheck_job(group).map(|f| Box::new(f) as Box<dyn FnOnce() -> bool + Send>)
    }

    pub fn allow_egress_country(
        &mut self,
        expected: &EgressConfig,
        group: u32,
        started: f64,
        country: &str,
        evidence: &Observation,
    ) -> Option<Vec<String>> {
        let cfg = self.egress.as_ref()?.allow_country(expected, group, started, country, evidence)?;
        let countries = cfg.group(group)?.expect.clone();
        self.egress_cfg = Some(cfg);
        if let Some(session) = &self.session { session.protection_changed(); }
        self.request_reroute(crate::reroute::PROTECTION);
        Some(countries)
    }

    /// The DNS entry first (the Mac asks its own servers again at once),
    /// then the redirect, routes and forwarder.
    pub fn stop(&mut self) {
        self.stop_with_handover(false);
    }

    /// Stops proxy-only; when `handover` is true, keeps managed Hysteria2
    /// clients alive for the incoming own-connection split session.
    pub fn stop_with_handover(&mut self, handover: bool) {
        if self.dns_registered {
            if !(self.dns_writer)(false) { network_guard::log("proxy only: DNS entry removal not confirmed"); }
            self.dns_registered = false;
        }
        redirect::stop_with_handover(&mut self.session, Some(&self.forwarder), self.no_routes, handover);
        let was_active = self.reroute.take().is_some();
        self.egress = None;
        self.forwarder.stop();
        if was_active { self.request_reroute(crate::reroute::CONNECTION); }
        network_guard::log("proxy only: stopped");
    }

    pub(crate) fn network_check_job(&self) -> impl FnOnce() -> Vec<crate::network_check::Item> + Send + 'static {
        use crate::network_check::{self, Item, ProxyExpected};
        let paused = self.paused_reason;
        let config = self.egress_cfg.as_ref().filter(|c| c.active());
        let local_egress = config.is_some_and(|c| c.local_policy() != LocalPolicy::Bypass);
        let routing = self.routing();
        let active = routing.as_ref().map(|routing| routing.table().check_proxies())
            .unwrap_or_else(|| Table::parse(&self.lines).check_proxies());
        let expected = ProxyExpected {
            physical: self.network.interface.clone(),
            tun: self.session.as_ref().and_then(|session| session.check_status()),
            redirect_needed: local_egress || !active.is_empty(),
            dns_bound: self.forwarder.bound_tunnel_interface().is_some(),
        };
        let mut statuses = network_check::proxy_health(routing.as_deref(), &active);
        statuses.extend(network_check::egress_state(config, &self.egress_status()));
        if let Some(config) = config {
            statuses.extend(config.groups.iter().filter(|group| group.enabled && !group.sites.is_empty()).enumerate()
                .filter_map(|(index, group)| group.dns.as_ref().map(|_| {
                    let name = format!("自定义 DNS · 出口保护规则 {}", index + 1);
                    Item::new("dns.custom", &name, false, "规则的自定义 DNS 用于自建隧道，当前没有自建隧道").info()
                })));
        }
        let jobs = self.forwarder.dns_check_jobs(false);
        let bypassed = self.forwarder.inner().dns_bypass_notice();
        let no_live_dns_job = jobs.is_empty() && statuses.iter().any(|row| row.id == "dns.custom");
        let epoch = self.forwarder.epoch();
        let inner = self.forwarder.inner().clone();
        move || {
            if let Some(reason) = paused {
                return vec![Item::new("proxy.dns", "分流代理域名接管", false, reason)];
            }
            let mut rows = std::thread::scope(|scope| {
                let dns = (!no_live_dns_job).then(|| scope.spawn(move || network_check::run_dns(jobs)));
                let mut rows = network_check::run_proxy_only(&expected);
                if let Some(dns) = dns { rows.extend(dns.join().unwrap_or_default()); }
                rows
            });
            if let Some(reason) = bypassed {
                rows.push(Item::new("dns.system_routing", "系统实际经过本机域名转发", false, reason));
            }
            rows.extend(statuses);
            if inner.current(epoch, None) { rows } else { network_check::changed() }
        }
    }

    /// The panel's part of the split status (§69.8, §69.17), same keys.
    pub fn status_json(&self) -> String {
        if let Some(reason) = self.paused_reason {
            return serde_json::json!({
                "proxyOnly": false,
                "proxyOnlyPaused": reason,
                "splitRunning": false, "splitHits": Vec::<String>::new(), "splitAddresses": 0,
                "dnsNotice": reason,
                "dnsHealth": Vec::<serde_json::Value>::new(),
                "namesUnanswered": false,
                "reroute": crate::reroute::status_value(),
            }).to_string();
        }
        let proxy = self.session.as_ref().map(|s| s.routing.clone());
        let proxy_tun = self.session.as_ref().and_then(|session| session.snapshot());
        let notice = proxy_tun.as_ref().map(|status| (!status.ready).then_some(REDIRECT_FAILED))
            .unwrap_or(self.error).map(str::to_owned)
            .or_else(|| self.forwarder.inner().dns_bypass_notice().map(str::to_owned))
            .or_else(|| proxy.as_ref().and_then(|p| p.recent_notice()))
            .or_else(|| self.forwarder.inner().recent_dns_notice());
        serde_json::json!({
            "proxyOnly": true,
            "splitRunning": false, "splitHits": Vec::<String>::new(), "splitAddresses": 0,
            "dnsNotice": notice,
            "dnsHealth": self.forwarder.inner().dns_health(proxy.as_deref(), false),
            "namesUnanswered": self.forwarder.inner().names_unanswered(),
            "proxyConnections": proxy.as_ref().map(|p| p.connections()),
            "proxyBytes": proxy.as_ref().map(|p| p.traffic_json()),
            "proxyHealth": proxy.map(|p| p.health_json()),
            "proxyTun": proxy_tun,
            "reroute": crate::reroute::status_value(),
        }).to_string()
    }

    /// The local address the forwarder gave a proxied name (connections page).
    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> { self.forwarder.name_for(ip) }

    /// The proxied sites' table (the root check on CI marks its stand-in
    /// proxies, which live in the checking process, as apps).
    pub(crate) fn candidate_dns_source(&self) -> std::sync::Arc<crate::dns_forwarder::Inner> {
        self.forwarder.inner().clone()
    }

    pub fn routing(&self) -> Option<std::sync::Arc<crate::split_proxy::Routing>> {
        self.session.as_ref().map(|s| s.routing.clone())
    }
}

/// A service that stopped without stopping the session (crash, power) left
/// the DNS entry behind: the Mac would ask a forwarder that is not there.
/// Called when the service starts and before a connection takes over.
pub fn remove_leftover() {
    if !set_dns(false) { network_guard::log("proxy only: leftover DNS entry not confirmed removed"); }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_busy_dns_socket_retries_proxy_startup() {
        assert_eq!(super::startup_retry_ms(super::PORT_BUSY), 2_000);
        assert_eq!(super::startup_retry_ms(super::DNS_FAILED), 0);
        assert_eq!(super::startup_retry_ms(super::REDIRECT_FAILED), 0);
    }

    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

    fn query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') { q.push(label.len() as u8); q.extend_from_slice(label.as_bytes()); }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    fn ask(port: u16, name: &str) -> Option<Vec<Ipv4Addr>> {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.send_to(&query(name), ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 512];
        let n = s.recv(&mut buf).ok()?;
        Some(crate::dns_forwarder::ipv4_answers(&buf[..n]))
    }

    /// A local "network DNS" answering 203.0.113.9 for everything.
    fn upstream() -> (u16, std::sync::mpsc::Receiver<String>) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                let q = &buf[..n];
                let mut i = 12; let mut labels = Vec::new();
                while q[i] != 0 { let l = q[i] as usize; labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).to_string()); i += l + 1; }
                let _ = tx.send(labels.join("."));
                let mut out = q[..2].to_vec();
                out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                out.extend_from_slice(&q[12..i + 5]);
                out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 203, 0, 113, 9]);
                let _ = s.send_to(&out, from);
            }
        });
        (port, rx)
    }

    #[test]
    fn runs_only_when_wanted_and_nothing_else_owns_the_proxies() {
        assert!(should_run(true, false));
        assert!(!should_run(false, false));
        assert!(!should_run(true, true), "the own connection's split runs them");
    }

    #[test]
    fn the_dns_entry_is_ours_alone_and_only_dns() {
        let on = dns_script(true);
        assert!(on.contains("State:/Network/Service/AlwaysConnect-Proxy/DNS"));
        assert!(on.contains("ServerAddresses * 127.0.0.1") && on.contains("SupplementalMatchDomains * \"\""));
        assert!(!on.contains("IPv4") && !on.contains("OverridePrimary"), "never a primary service or a route");
        assert_eq!(dns_script(false), "open\nremove State:/Network/Service/AlwaysConnect-Proxy/DNS\nclose\n");
    }

    #[test]
    fn proxied_names_get_our_address_and_the_rest_ask_the_local_network() {
        // §69.20: with Cisco off, names of proxied sites never reach any
        // DNS server; every other name is asked of the local network's.
        let (upstream_port, asked) = upstream();
        let dir = std::env::temp_dir().join(format!("ac-proxy-only-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lines = vec!["proxy:0 socks5 192.0.2.5 1080".to_string(), "via:0:proxied.example".to_string()];
        let listen = 25353;
        let lo = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
        let mut session = ProxyOnly::start_inner(
            lines,
            Network { interface: Some(lo.into()), gateway: None, dns: vec![format!("127.0.0.1:{upstream_port}")], default_interface: None },
            &dir, "B1".into(), listen, true, None, None, Box::new(|_| true), true,
        ).expect("started");
        let proxied = ask(listen, "www.proxied.example").expect("answered");
        assert!(proxied.len() == 1 && crate::split_proxy::is_fake(proxied[0]), "our address: {proxied:?}");
        assert!(asked.try_recv().is_err(), "the proxied name was asked of no server");
        assert_eq!(ask(listen, "plain.example").expect("answered"), vec![Ipv4Addr::new(203, 0, 113, 9)]);
        assert_eq!(asked.recv_timeout(Duration::from_secs(2)).unwrap(), "plain.example");
        let status: serde_json::Value = serde_json::from_str(&session.status_json()).unwrap();
        assert_eq!(status["proxyOnly"], true);
        assert_eq!(status["dnsHealth"], serde_json::json!([]));
        // Rules change in place: the site is no longer proxied.
        session.update_rules(vec![]);
        assert_eq!(ask(listen, "www.proxied.example").expect("answered"), vec![Ipv4Addr::new(203, 0, 113, 9)]);
        session.stop();
        assert!(ask(listen, "plain.example").is_none(), "stopped: the port is free again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_only_pauses_without_usable_ipv4_dns_or_with_loopback_or_other_vpn() {
        // Single rule covers all three unsuitable conditions (DESIGN §138, F-20).
        let net = |iface: Option<&str>, dns: &[&str], def: Option<&str>| Network {
            interface: iface.map(Into::into),
            gateway: iface.map(|_| "192.0.2.1".into()),
            dns: dns.iter().map(|s| (*s).into()).collect(),
            default_interface: def.map(Into::into),
        };
        assert_eq!(check_dns_takeover(&net(Some("en0"), &[], Some("en0"))), Err(PAUSED_NO_IPV4_DNS));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["2001:db8::53"], Some("en0"))), Err(PAUSED_NO_IPV4_DNS));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.1"], Some("en0"))), Err(PAUSED_LOOPBACK_DNS));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.53"], Some("en0"))), Err(PAUSED_LOOPBACK_DNS));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["192.0.2.53"], Some("utun7"))), Err(PAUSED_OTHER_VPN));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.1", "192.0.2.53"], Some("en0"))), Ok(vec!["192.0.2.53".into()]));

        // Full lifecycle with a recording DNS writer: start paused -> resume ->
        // withdraw on other VPN -> stay paused on loopback -> resume again.
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let recorded = events.clone();
        let writer: DnsWriter = Box::new(move |on| { recorded.lock().unwrap().push(on); true });
        let lines = vec!["proxy:0 socks5 192.0.2.5 1080".to_string(), "via:0:proxied.example".to_string()];

        let mut session = ProxyOnly::start_inner(
            lines, net(Some("en0"), &[], Some("en0")),
            dir.path(), "B1".into(), 0, true, None, None, writer, false,
        ).expect("starts paused");
        let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };
        assert_eq!(status(&session)["proxyOnly"], false);
        assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
        assert!(events.lock().unwrap().is_empty(), "must not register DNS while paused");

        // Network gains usable IPv4 DNS: resumes automatically and registers DNS.
        session.update_network(net(Some("en0"), &["192.0.2.53"], Some("en0")));
        assert_eq!(status(&session)["proxyOnly"], true);
        assert!(status(&session)["proxyOnlyPaused"].is_null());
        assert_eq!(*events.lock().unwrap(), vec![true]);

        // Another VPN takes default route on utun8: withdraws DNS and pauses.
        session.update_network(net(Some("en0"), &["192.0.2.53"], Some("utun8")));
        assert_eq!(status(&session)["proxyOnly"], false);
        assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_OTHER_VPN);
        assert_eq!(*events.lock().unwrap(), vec![true, false]);

        // Other VPN disconnects, but system DNS is 127.0.0.1: stays paused with loopback reason.
        session.update_network(net(Some("en0"), &["127.0.0.1"], Some("en0")));
        assert_eq!(status(&session)["proxyOnly"], false);
        assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_LOOPBACK_DNS);
        assert_eq!(*events.lock().unwrap(), vec![true, false]);

        // System DNS returns to network IPv4 DNS: resumes automatically.
        session.update_network(net(Some("en0"), &["192.0.2.53"], Some("en0")));
        assert_eq!(status(&session)["proxyOnly"], true);
        assert_eq!(*events.lock().unwrap(), vec![true, false, true]);

        session.stop();
        assert_eq!(*events.lock().unwrap(), vec![true, false, true, false]);
    }
}
