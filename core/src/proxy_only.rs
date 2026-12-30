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
use crate::dns_forwarder::{Forwarder, Inner as ForwarderInner, SplitRules, Upstreams};
use crate::egress_control::{Controller, EgressConfig, LocalPolicy, Observation, ProbeHook};
use crate::network_guard;
use crate::split_proxy::{redirect, tunnel, RedirectSession, Routing, Table};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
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
pub const HOLDING_OTHER_VPN: &str = "别的 VPN 正在接管网络，出口保护仍生效中；断开别的 VPN 后分流代理可恢复正常";
pub const HOLDING_LOOPBACK_DNS: &str = "系统 DNS 指向本机程序，出口保护开着，网站暂时打不开。改回网络 DNS，或先关掉出口保护";
pub const HOLDING_NO_IPV4_DNS: &str = "当前网络没有可用的 IPv4 DNS，出口保护开着，网站暂时打不开。换一个网络，或先关掉出口保护";

/// Reason why proxy-only mode should not take over ordinary system DNS
/// (DESIGN §138, F-20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeoverIssue {
    OtherVpn,
    LoopbackDns,
    NoIpv4Dns,
}

impl TakeoverIssue {
    pub const fn paused_message(self) -> &'static str {
        match self {
            Self::OtherVpn => PAUSED_OTHER_VPN,
            Self::LoopbackDns => PAUSED_LOOPBACK_DNS,
            Self::NoIpv4Dns => PAUSED_NO_IPV4_DNS,
        }
    }

    pub const fn egress_holding_message(self) -> &'static str {
        match self {
            Self::OtherVpn => HOLDING_OTHER_VPN,
            Self::LoopbackDns => HOLDING_LOOPBACK_DNS,
            Self::NoIpv4Dns => HOLDING_NO_IPV4_DNS,
        }
    }
}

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
/// takeover issue that pauses ordinary proxy-only (or switches active exit
/// protection into fail-closed holding mode).
pub fn check_dns_takeover(network: &Network) -> Result<Vec<String>, TakeoverIssue> {
    if network.default_interface.as_deref().is_some_and(is_foreign_vpn_utun) {
        return Err(TakeoverIssue::OtherVpn);
    }
    let (usable, saw_loopback) = usable_ipv4_dns(&network.dns);
    if network.interface.is_none() || usable.is_empty() {
        return Err(if saw_loopback { TakeoverIssue::LoopbackDns } else { TakeoverIssue::NoIpv4Dns });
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

/// Applies `dns_script`; true when scutil accepted it. Bounded to 2 s so a
/// slow configd never stalls status or disconnect (§141).
pub fn set_dns(on: bool) -> bool {
    let mut command = Command::new(crate::child_io::system_tool("/usr/sbin/scutil"));
    crate::child_io::run_bounded(&mut command, Some(dns_script(on).as_bytes()), Duration::from_secs(2))
        .is_ok_and(|out| out.status.success())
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
    /// Current local IPv4 assigned to `interface` (§148.6: same-network DHCP IP change).
    pub local_ip: Option<String>,
}

fn upstreams(interface: Option<&str>, dns: Vec<String>) -> Upstreams {
    // The "tunnel" path of the forwarder is simply the local network here:
    // every name that is not proxied is asked there, bound to its interface.
    let iface = interface.map(str::to_owned);
    Upstreams { tunnel: dns.clone(), local: dns, physical_if: iface.clone(), tunnel_if: iface }
}

pub(crate) type DnsWriter = Arc<dyn Fn(bool) -> bool + Send + Sync>;

pub(crate) struct DeferredIpRefreshJob {
    pub(crate) generation: u64,
    pub(crate) network: Network,
    routes: Arc<DirectRoutes>,
    dns_writer: DnsWriter,
    route_target: Option<(String, String)>,
    dns_action: Option<bool>,
}

pub(crate) struct DeferredIpRefreshResult {
    pub(crate) generation: u64,
    pub(crate) network: Network,
    routes: Arc<DirectRoutes>,
    dns_writer: DnsWriter,
    did_repoint: bool,
    wrote_dns: Option<(bool, bool)>,
}

pub(crate) enum TakeDeferredRefresh {
    None,
    Wait(Duration),
    Run(DeferredIpRefreshJob),
}

impl DeferredIpRefreshJob {
    /// Runs blocking external route/DNS commands completely outside the
    /// `ProxyOnlyEngine` mutex so disconnect/switch never stalls behind them.
    pub(crate) fn execute(self) -> DeferredIpRefreshResult {
        let mut did_repoint = false;
        if let Some((gw, iface)) = &self.route_target {
            let _ = self.routes.repoint_via(gw, Some(iface));
            did_repoint = true;
        }
        let wrote_dns = self.dns_action.map(|on| (on, (self.dns_writer)(on)));
        DeferredIpRefreshResult {
            generation: self.generation,
            network: self.network,
            routes: self.routes,
            dns_writer: self.dns_writer,
            did_repoint,
            wrote_dns,
        }
    }
}

impl DeferredIpRefreshResult {
    /// Undoes external route/DNS writes performed by a job that was stopped or
    /// superseded before it could commit, without clobbering a new session.
    pub(crate) fn rollback(self, stopped: bool, handover: bool, current_dns_registered: bool) {
        if stopped {
            if !handover {
                if self.did_repoint {
                    let _ = self.routes.remove_all();
                }
                if self.wrote_dns.is_some_and(|(on, _)| on) {
                    let _ = (self.dns_writer)(false);
                }
            } else if self.wrote_dns.is_some_and(|(on, _)| on) {
                let _ = (self.dns_writer)(false);
            }
        } else if self.wrote_dns.is_some_and(|(on, _)| on) && !current_dns_registered {
            let _ = (self.dns_writer)(false);
        }
    }
}

struct StatusSnapshot {
    paused_reason: Option<&'static str>,
    takeover_notice: Option<&'static str>,
    error: Option<&'static str>,
    forwarder: Arc<ForwarderInner>,
    routing: Option<Arc<Routing>>,
    proxy_tun: Option<tunnel::StatusChecker>,
    egress: Option<Arc<Controller>>,
}

/// Non-blocking status reader decoupled from `ProxyOnly`'s scutil/route mutations (§141).
#[derive(Clone)]
pub struct StatusView(Arc<crate::lock_order::OrderedMutex<StatusSnapshot>>);

impl StatusView {
    pub fn status_json(&self) -> String {
        let (paused_reason, takeover_notice, error, forwarder, proxy, proxy_tun) = {
            let s = self.0.lock().unwrap();
            (
                s.paused_reason,
                s.takeover_notice,
                s.error,
                Arc::clone(&s.forwarder),
                s.routing.clone(),
                s.proxy_tun.clone(),
            )
        };
        if let Some(reason) = paused_reason {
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
        let proxy_tun = proxy_tun.and_then(|checker| checker.snapshot());
        let notice = proxy_tun.as_ref().map(|status| (!status.ready).then_some(REDIRECT_FAILED))
            .unwrap_or(error).map(str::to_owned)
            .or_else(|| takeover_notice.map(str::to_owned))
            .or_else(|| forwarder.dns_bypass_notice().map(str::to_owned))
            .or_else(|| proxy.as_ref().and_then(|p| p.recent_notice()))
            .or_else(|| forwarder.recent_dns_notice());
        serde_json::json!({
            "proxyOnly": true,
            "splitRunning": false, "splitHits": Vec::<String>::new(), "splitAddresses": 0,
            "dnsNotice": notice,
            "dnsHealth": forwarder.dns_health(proxy.as_deref(), false),
            "namesUnanswered": forwarder.names_unanswered(),
            "proxyConnections": proxy.as_ref().map(|p| p.connections()),
            "proxyBytes": proxy.as_ref().map(|p| p.traffic_json()),
            "proxyHealth": proxy.map(|p| p.health_json()),
            "proxyTun": proxy_tun,
            "reroute": crate::reroute::status_value(),
        }).to_string()
    }

    pub fn egress_status(&self) -> String {
        let ctl = self.0.lock().unwrap().egress.clone();
        ctl.as_ref().map(|c| c.status_json()).unwrap_or_else(|| "{}".into())
    }

    pub fn routing(&self) -> Option<Arc<Routing>> {
        self.0.lock().unwrap().routing.clone()
    }

    pub(crate) fn candidate_dns_source(&self) -> Arc<ForwarderInner> {
        Arc::clone(&self.0.lock().unwrap().forwarder)
    }
}

pub struct ProxyOnly {
    forwarder: Forwarder,
    reroute: Option<crate::reroute::Registration>,
    session: Option<RedirectSession>,
    routes: Arc<DirectRoutes>,
    network: Network,
    lines: Vec<String>,
    listen: u16,
    no_routes: bool,
    dns_registered: bool,
    paused_reason: Option<&'static str>,
    takeover_notice: Option<&'static str>,
    dns_writer: DnsWriter,
    #[cfg(test)]
    allow_loopback_upstream: bool,
    error: Option<&'static str>,
    egress_cfg: Option<EgressConfig>,
    egress_probe: Option<ProbeHook>,
    egress: Option<Arc<Controller>>,
    addr_refresh_budget: crate::route_owner::local_addr::RouteRefreshBudget,
    pending_ip_refresh: Option<Network>,
    view: StatusView,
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
        let writer: DnsWriter = if no_routes { Arc::new(|_| true) } else { Arc::new(set_dns) };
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
        let initial_dns = match &takeover {
            Ok(dns) => dns.clone(),
            Err(TakeoverIssue::OtherVpn) => usable_ipv4_dns(&network.dns).0,
            Err(TakeoverIssue::LoopbackDns | TakeoverIssue::NoIpv4Dns) => Vec::new(),
        };
        let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, listen), 53, Duration::from_secs(2),
                                       lines.clone(), upstreams(network.interface.as_deref(), initial_dns), None);
        let view = StatusView(Arc::new(crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyStatusView,
            StatusSnapshot {
            paused_reason: None,
            takeover_notice: None,
            error: None,
            forwarder: forwarder.inner().clone(),
            routing: None,
            proxy_tun: None,
            egress: None,
        })));
        let mut me = ProxyOnly {
            forwarder, session: None, reroute: None,
            routes: Arc::new(DirectRoutes::new(support.join(ROUTES), boot, no_routes)),
            network, lines, listen, no_routes,
            dns_registered: false, paused_reason: None, takeover_notice: None, dns_writer,
            #[cfg(test)]
            allow_loopback_upstream,
            error: None,
            egress_cfg, egress_probe, egress: None,
            addr_refresh_budget: crate::route_owner::local_addr::RouteRefreshBudget::default(),
            pending_ip_refresh: None,
            view,
        };
        match takeover {
            Err(issue) if !me.has_active_egress() => {
                let reason = issue.paused_message();
                me.paused_reason = Some(reason);
                me.publish_view();
                network_guard::log(&format!("proxy only: paused ({reason})"));
                Ok(me)
            }
            Err(issue) => {
                let notice = issue.egress_holding_message();
                let holding_dns = me.holding_upstreams(issue);
                me.takeover_notice = Some(notice);
                me.activate(holding_dns, None, true)?;
                me.publish_view();
                network_guard::log(&format!("proxy only: started with exit protection holding ({notice})"));
                Ok(me)
            }
            Ok(usable_dns) => {
                me.activate(usable_dns, None, true)?;
                me.publish_view();
                network_guard::log("proxy only: started");
                Ok(me)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn start_for_ffi_test(
        lines: Vec<String>,
        network: Network,
        support: &Path,
        boot: String,
        dns_writer: DnsWriter,
    ) -> Result<Self, &'static str> {
        Self::start_inner(lines, network, support, boot, 0, true, None, None, dns_writer, false)
    }

    #[cfg(test)]
    pub(crate) fn routes_for_test(&self) -> &DirectRoutes {
        &self.routes
    }

    #[cfg(test)]
    pub(crate) fn network_for_test(&self) -> &Network {
        &self.network
    }

    #[cfg(test)]
    pub(crate) fn force_budget_ready_for_test(&mut self) {
        self.addr_refresh_budget = crate::route_owner::local_addr::RouteRefreshBudget::default();
    }

    #[cfg(test)]
    pub(crate) fn set_pending_ip_refresh_for_test(&mut self, network: Network) {
        self.pending_ip_refresh = Some(network);
    }

    pub(crate) fn dns_registered(&self) -> bool {
        self.dns_registered
    }

    pub fn status_view(&self) -> StatusView {
        self.view.clone()
    }

    fn publish_view(&self) {
        // Drop replaced handles (especially `egress::Controller`) outside the
        // snapshot lock so `StatusView` never acquires `EgressControlState` or
        // joins background threads while held (§141, §147.2).
        let _retired = {
            let mut snap = self.view.0.lock().unwrap();
            snap.paused_reason = self.paused_reason;
            snap.takeover_notice = self.takeover_notice;
            snap.error = self.error;
            let old_forwarder = std::mem::replace(&mut snap.forwarder, self.forwarder.inner().clone());
            let old_routing = std::mem::replace(&mut snap.routing, self.session.as_ref().map(|s| s.routing.clone()));
            let old_tun = std::mem::replace(&mut snap.proxy_tun, self.session.as_ref().and_then(|s| s.status_checker()));
            let old_egress = std::mem::replace(&mut snap.egress, self.egress.clone());
            (old_forwarder, old_routing, old_tun, old_egress)
        };
    }

    fn has_active_egress(&self) -> bool {
        self.egress_cfg.as_ref().is_some_and(EgressConfig::active)
    }

    fn holding_upstreams(&self, issue: TakeoverIssue) -> Vec<String> {
        match issue {
            // Keep pre-F-20 behavior when another VPN is active alongside
            // exit protection: forward non-protected names to any usable
            // non-loopback IPv4 DNS while keeping the notice visible.
            TakeoverIssue::OtherVpn => usable_ipv4_dns(&self.network.dns).0,
            TakeoverIssue::LoopbackDns | TakeoverIssue::NoIpv4Dns => Vec::new(),
        }
    }

    fn evaluate_takeover(network: &Network, #[allow(unused_variables)] allow_loopback: bool) -> Result<Vec<String>, TakeoverIssue> {
        #[cfg(test)]
        if allow_loopback {
            return Ok(network.dns.clone());
        }
        check_dns_takeover(network)
    }

    fn activate(&mut self, usable_dns: Vec<String>, change: Option<&'static str>, initial: bool) -> Result<(), &'static str> {
        self.activate_with_dns_result(usable_dns, change, initial, None)
    }

    fn activate_with_dns_result(
        &mut self,
        usable_dns: Vec<String>,
        change: Option<&'static str>,
        initial: bool,
        pre_written_dns_ok: Option<bool>,
    ) -> Result<(), &'static str> {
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
        let dns_ok = match pre_written_dns_ok {
            Some(ok) => ok,
            None => (self.dns_writer)(true),
        };
        if !dns_ok {
            self.pause_active(DNS_FAILED, false);
            return Err(DNS_FAILED);
        }
        self.dns_registered = true;
        self.paused_reason = None;
        self.publish_view();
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
        self.pause_active_with_dns(reason, announce_reroute, false);
    }

    fn pause_active_with_dns(&mut self, reason: &'static str, announce_reroute: bool, dns_already_removed: bool) {
        if self.dns_registered {
            if !dns_already_removed && !(self.dns_writer)(false) {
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
        self.publish_view();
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
        #[cfg(test)]
        let allow_loopback = self.allow_loopback_upstream;
        #[cfg(not(test))]
        let allow_loopback = false;
        let takeover = Self::evaluate_takeover(&self.network, allow_loopback);
        if self.paused_reason.is_some() {
            if !self.has_active_egress() { return; }
            match takeover {
                Ok(usable_dns) => {
                    self.takeover_notice = None;
                    if let Err(reason) = self.activate(usable_dns, Some(crate::reroute::PROTECTION), false) {
                        self.paused_reason = Some(reason);
                        self.publish_view();
                        network_guard::log(&format!("proxy only: failed to engage for exit protection ({reason})"));
                    }
                }
                Err(issue) => {
                    let holding_dns = self.holding_upstreams(issue);
                    let notice = issue.egress_holding_message();
                    self.takeover_notice = Some(notice);
                    match self.activate(holding_dns, Some(crate::reroute::PROTECTION), false) {
                        Ok(()) => {
                            self.publish_view();
                            network_guard::log(&format!("proxy only: engaged for exit protection ({notice})"));
                        }
                        Err(reason) => {
                            self.takeover_notice = None;
                            self.paused_reason = Some(reason);
                            self.publish_view();
                            network_guard::log(&format!("proxy only: failed to engage for exit protection ({reason})"));
                        }
                    }
                }
            }
            return;
        }
        if !self.has_active_egress() {
            if let Err(issue) = takeover {
                self.takeover_notice = None;
                self.pause_active(issue.paused_message(), true);
                return;
            }
        }
        self.sync_all(Some(crate::reroute::PROTECTION));
        self.request_reroute(crate::reroute::PROTECTION);
    }

    fn apply_active_network_update(&mut self, dns: Vec<String>, run_self_probe: bool) {
        if let (Some(iface), Some(gw)) = (self.network.interface.as_deref(), self.network.gateway.as_deref()) {
            let _ = self.routes.repoint_via(gw, Some(iface));
        }
        self.apply_active_network_state(dns, run_self_probe);
    }

    fn apply_active_network_state(&mut self, dns: Vec<String>, run_self_probe: bool) {
        self.forwarder.set_upstreams(upstreams(self.network.interface.as_deref(), dns));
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
        if run_self_probe && !self.no_routes { self.forwarder.verify_system_routing(); }
    }

    /// Takes the pending deferred IP refresh and packages its blocking route /
    /// DNS external commands into a job to execute outside `ProxyOnlyEngine`.
    pub(crate) fn take_deferred_ip_refresh(&mut self, generation: u64, now: std::time::Instant) -> TakeDeferredRefresh {
        let Some(pending) = self.pending_ip_refresh.take() else {
            return TakeDeferredRefresh::None;
        };
        if pending == self.network {
            return TakeDeferredRefresh::None;
        }
        let only_local_ip_changed = pending.interface == self.network.interface
            && pending.gateway == self.network.gateway
            && pending.dns == self.network.dns
            && pending.default_interface == self.network.default_interface
            && self.network.local_ip.is_some()
            && pending.local_ip.is_some()
            && pending.local_ip != self.network.local_ip;
        if only_local_ip_changed && !self.addr_refresh_budget.try_acquire(now) {
            let wait = self.addr_refresh_budget.cooldown(now)
                .unwrap_or(Duration::from_secs(5))
                .max(Duration::from_millis(50));
            self.pending_ip_refresh = Some(pending);
            return TakeDeferredRefresh::Wait(wait);
        }
        #[cfg(test)]
        let allow_loopback = self.allow_loopback_upstream;
        #[cfg(not(test))]
        let allow_loopback = false;
        let takeover = Self::evaluate_takeover(&pending, allow_loopback);
        let (route_target, dns_action) = match takeover {
            Ok(_) => {
                if self.paused_reason.is_some() {
                    (None, Some(true))
                } else {
                    let target = pending
                        .interface
                        .as_deref()
                        .zip(pending.gateway.as_deref())
                        .map(|(iface, gw)| (gw.to_owned(), iface.to_owned()));
                    (target, None)
                }
            }
            Err(_) if self.has_active_egress() => {
                if self.paused_reason.is_some() {
                    (None, Some(true))
                } else {
                    let target = pending
                        .interface
                        .as_deref()
                        .zip(pending.gateway.as_deref())
                        .map(|(iface, gw)| (gw.to_owned(), iface.to_owned()));
                    (target, None)
                }
            }
            Err(_) => (None, self.dns_registered.then_some(false)),
        };
        TakeDeferredRefresh::Run(DeferredIpRefreshJob {
            generation,
            network: pending,
            routes: Arc::clone(&self.routes),
            dns_writer: Arc::clone(&self.dns_writer),
            route_target,
            dns_action,
        })
    }

    /// Commits a completed deferred IP-refresh job under lock once the caller
    /// has confirmed the session is still alive and on the same generation.
    pub(crate) fn commit_deferred_ip_refresh(&mut self, result: DeferredIpRefreshResult) {
        self.network = result.network;
        #[cfg(test)]
        let allow_loopback = self.allow_loopback_upstream;
        #[cfg(not(test))]
        let allow_loopback = false;
        let pre_dns_ok = result.wrote_dns.and_then(|(on, ok)| on.then_some(ok));
        let dns_already_removed = result.wrote_dns.is_some_and(|(on, _)| !on);
        match Self::evaluate_takeover(&self.network, allow_loopback) {
            Err(issue) => {
                if self.has_active_egress() {
                    let notice = issue.egress_holding_message();
                    let holding_dns = self.holding_upstreams(issue);
                    if self.paused_reason.is_some() {
                        self.takeover_notice = Some(notice);
                        match self.activate_with_dns_result(
                            holding_dns,
                            Some(crate::reroute::NETWORK),
                            false,
                            pre_dns_ok,
                        ) {
                            Ok(()) => {
                                self.publish_view();
                                network_guard::log(&format!("proxy only: holding exit protection ({notice})"));
                            }
                            Err(reason) => {
                                self.takeover_notice = None;
                                self.paused_reason = Some(reason);
                                self.publish_view();
                                network_guard::log(&format!("proxy only: holding deferred ({reason})"));
                            }
                        }
                        return;
                    }
                    if self.takeover_notice != Some(notice) {
                        network_guard::log(&format!("proxy only: holding exit protection ({notice})"));
                    }
                    self.takeover_notice = Some(notice);
                    self.apply_active_network_state(holding_dns, false);
                    return;
                }
                self.takeover_notice = None;
                let reason = issue.paused_message();
                if self.paused_reason.is_none() {
                    self.pause_active_with_dns(reason, true, dns_already_removed);
                } else {
                    if self.paused_reason != Some(reason) {
                        network_guard::log(&format!("proxy only: still paused ({reason})"));
                    }
                    self.paused_reason = Some(reason);
                    self.publish_view();
                }
            }
            Ok(usable_dns) => {
                self.takeover_notice = None;
                if self.paused_reason.is_some() {
                    match self.activate_with_dns_result(
                        usable_dns,
                        Some(crate::reroute::NETWORK),
                        false,
                        pre_dns_ok,
                    ) {
                        Ok(()) => {
                            self.publish_view();
                            network_guard::log("proxy only: resumed after network change");
                        }
                        Err(reason) => {
                            self.paused_reason = Some(reason);
                            self.publish_view();
                            network_guard::log(&format!("proxy only: resume deferred ({reason})"));
                        }
                    }
                    return;
                }
                self.apply_active_network_state(usable_dns, true);
            }
        }
    }

    /// The Mac moved to another network, changed local IPv4, or its DNS servers changed.
    pub fn update_network(&mut self, network: Network) {
        let _ = self.update_network_at(network, std::time::Instant::now());
    }

    /// Like `update_network`, returning `Some(cooldown)` when a rapid same-network
    /// local IP change was throttled and saved in `pending_ip_refresh` so the caller
    /// can schedule one deferred retry after the cooldown expires.
    pub(crate) fn update_network_at(&mut self, network: Network, now: std::time::Instant) -> Option<Duration> {
        if network == self.network {
            self.pending_ip_refresh = None;
            return None;
        }
        let only_local_ip_changed = network.interface == self.network.interface
            && network.gateway == self.network.gateway
            && network.dns == self.network.dns
            && network.default_interface == self.network.default_interface
            && self.network.local_ip.is_some()
            && network.local_ip.is_some()
            && network.local_ip != self.network.local_ip;
        if only_local_ip_changed && !self.addr_refresh_budget.try_acquire(now) {
            let wait = self.addr_refresh_budget.cooldown(now)
                .unwrap_or(Duration::from_secs(5))
                .max(Duration::from_millis(50));
            self.pending_ip_refresh = Some(network);
            network_guard::log(&format!(
                "proxy only: address-change refresh throttled, deferred {:.1}s",
                wait.as_secs_f64()
            ));
            return Some(wait);
        }
        self.pending_ip_refresh = None;
        self.apply_network_change(network);
        None
    }

    /// Applies the latest deferred local IP change once the cooldown window has
    /// elapsed. Returns `Some(remaining)` if still inside cooldown.
    pub(crate) fn flush_pending_ip_refresh(&mut self, now: std::time::Instant) -> Option<Duration> {
        let pending = self.pending_ip_refresh.take()?;
        self.update_network_at(pending, now)
    }

    fn apply_network_change(&mut self, network: Network) {
        self.network = network;
        #[cfg(test)]
        let allow_loopback = self.allow_loopback_upstream;
        #[cfg(not(test))]
        let allow_loopback = false;
        match Self::evaluate_takeover(&self.network, allow_loopback) {
            Err(issue) => {
                if self.has_active_egress() {
                    let notice = issue.egress_holding_message();
                    let holding_dns = self.holding_upstreams(issue);
                    if self.paused_reason.is_some() {
                        self.takeover_notice = Some(notice);
                        match self.activate(holding_dns, Some(crate::reroute::NETWORK), false) {
                            Ok(()) => {
                                self.publish_view();
                                network_guard::log(&format!("proxy only: holding exit protection ({notice})"));
                            }
                            Err(reason) => {
                                self.takeover_notice = None;
                                self.paused_reason = Some(reason);
                                self.publish_view();
                                network_guard::log(&format!("proxy only: holding deferred ({reason})"));
                            }
                        }
                        return;
                    }
                    if self.takeover_notice != Some(notice) {
                        network_guard::log(&format!("proxy only: holding exit protection ({notice})"));
                    }
                    self.takeover_notice = Some(notice);
                    self.apply_active_network_update(holding_dns, false);
                    return;
                }
                self.takeover_notice = None;
                let reason = issue.paused_message();
                if self.paused_reason.is_none() {
                    self.pause_active(reason, true);
                } else {
                    if self.paused_reason != Some(reason) {
                        network_guard::log(&format!("proxy only: still paused ({reason})"));
                    }
                    self.paused_reason = Some(reason);
                    self.publish_view();
                }
            }
            Ok(usable_dns) => {
                self.takeover_notice = None;
                if self.paused_reason.is_some() {
                    match self.activate(usable_dns, Some(crate::reroute::NETWORK), false) {
                        Ok(()) => {
                            self.publish_view();
                            network_guard::log("proxy only: resumed after network change");
                        }
                        Err(reason) => {
                            self.paused_reason = Some(reason);
                            self.publish_view();
                            network_guard::log(&format!("proxy only: resume deferred ({reason})"));
                        }
                    }
                    return;
                }
                self.apply_active_network_update(usable_dns, true);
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
                        Ok(ctl) => self.egress = Some(Arc::new(ctl)),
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
            change, &[], None);
        self.error = (!ok).then_some(REDIRECT_FAILED);
        self.publish_view();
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
        self.publish_view();
        if was_active { self.request_reroute(crate::reroute::CONNECTION); }
        network_guard::log("proxy only: stopped");
    }

    pub(crate) fn network_check_job(&self) -> impl FnOnce() -> Vec<crate::network_check::Item> + Send + 'static {
        use crate::network_check::{self, Item, ProxyExpected};
        let paused = self.paused_reason;
        let holding_notice = self.takeover_notice;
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
                return vec![network_check::proxy_dns_paused(reason)];
            }
            let mut rows = std::thread::scope(|scope| {
                let dns = (!no_live_dns_job).then(|| scope.spawn(move || network_check::run_dns(jobs)));
                let mut rows = network_check::run_proxy_only(&expected);
                if let Some(dns) = dns { rows.extend(dns.join().unwrap_or_default()); }
                rows
            });
            if let Some(reason) = holding_notice {
                rows.push(network_check::proxy_dns_paused(reason));
            }
            if let Some(reason) = bypassed {
                rows.push(network_check::dns_system_routing(reason));
            }
            rows.extend(statuses);
            if inner.current(epoch, None) { rows } else { network_check::changed() }
        }
    }

    /// The panel's part of the split status (§69.8, §69.17), same keys.
    pub fn status_json(&self) -> String {
        self.view.status_json()
    }

    /// The local address the forwarder gave a proxied name (connections page).
    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> { self.forwarder.name_for(ip) }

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
            Network { interface: Some(lo.into()), gateway: None, dns: vec![format!("127.0.0.1:{upstream_port}")], default_interface: None, local_ip: None },
            &dir, "B1".into(), listen, true, None, None, Arc::new(|_| true), true,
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
            local_ip: None,
        };
        assert_eq!(check_dns_takeover(&net(Some("en0"), &[], Some("en0"))), Err(TakeoverIssue::NoIpv4Dns));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["2001:db8::53"], Some("en0"))), Err(TakeoverIssue::NoIpv4Dns));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.1"], Some("en0"))), Err(TakeoverIssue::LoopbackDns));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.53"], Some("en0"))), Err(TakeoverIssue::LoopbackDns));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["192.0.2.53"], Some("utun7"))), Err(TakeoverIssue::OtherVpn));
        assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.1", "192.0.2.53"], Some("en0"))), Ok(vec!["192.0.2.53".into()]));

        // Full lifecycle with a recording DNS writer: start paused -> resume ->
        // withdraw on other VPN -> stay paused on loopback -> resume again.
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let recorded = events.clone();
        let writer: DnsWriter = Arc::new(move |on| { recorded.lock().unwrap().push(on); true });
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

    #[test]
    fn proxy_only_keeps_active_egress_closed_across_network_and_toggle_transitions() {
        use crate::egress_control::{EgressPath, Group, RelayVerdict};

        let net = |iface: Option<&str>, dns: &[&str], def: Option<&str>| Network {
            interface: iface.map(Into::into),
            gateway: iface.map(|_| "192.0.2.1".into()),
            dns: dns.iter().map(|s| (*s).into()).collect(),
            default_interface: def.map(Into::into),
            local_ip: None,
        };
        let active_egress = EgressConfig {
            enabled: true,
            groups: vec![Group {
                id: 1,
                name: "Strict".into(),
                enabled: true,
                sites: vec!["protected.example".into()],
                exceptions: None,
                expect: vec!["ZZ".into()],
                unverified: Default::default(),
                matches: None,
                exception_matches: None,
                dns: None,
            }],
            prefetch: None,
            half_life: None,
            steer: None,
            local_policy: Some(LocalPolicy::Block),
        };
        let disabled_egress = EgressConfig { enabled: false, ..active_egress.clone() };
        let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };
        let assert_protected_never_direct = |s: &ProxyOnly, phase: &str| {
            let port = s.forwarder.local_addr().expect(phase).port();
            let ips = ask(port, "protected.example").expect(phase);
            assert!(ips.len() == 1 && crate::split_proxy::is_fake(ips[0]),
                    "{phase}: protected site must resolve to proxy fake IP, got {ips:?}");
            let routing = s.routing().expect(phase);
            assert!(routing.local_egress_active(), "{phase}: local egress must stay active");
            let gate = s.egress.as_ref().expect(phase).relay_gate();
            assert_eq!(
                gate.check_connection("protected.example", &[], EgressPath::Local, None),
                Some(RelayVerdict::Block),
                "{phase}: protected site must stay blocked from direct exit"
            );
            assert!(s.egress_status().contains("\"running\":true"), "{phase}: egress controller must stay running");
        };

        // Direction 1: active with exit protection -> unsuitable networks (NoIpv4Dns,
        // LoopbackDns, OtherVpn) -> recovered usable IPv4 DNS. DNS is never withdrawn
        // and the protected site can never go direct at any point.
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let recorded = events.clone();
        let writer: DnsWriter = Arc::new(move |on| { recorded.lock().unwrap().push(on); true });
        let mut session = ProxyOnly::start_inner(
            vec![],
            net(Some("en0"), &["192.0.2.53"], Some("en0")),
            dir.path(), "B1".into(), 0, true, Some(active_egress.clone()), None, writer, false,
        ).expect("starts active with egress");
        assert_eq!(*events.lock().unwrap(), vec![true]);
        assert_protected_never_direct(&session, "initial active");

        // No IPv4 DNS: stays active & holding instead of pausing.
        session.update_network(net(Some("en0"), &[], Some("en0")));
        assert_eq!(status(&session)["proxyOnly"], true);
        assert!(status(&session)["proxyOnlyPaused"].is_null());
        assert_eq!(status(&session)["dnsNotice"], HOLDING_NO_IPV4_DNS);
        assert_eq!(*events.lock().unwrap(), vec![true], "DNS must NOT be withdrawn while egress is active");
        assert_protected_never_direct(&session, "no ipv4 dns");

        // Loopback DNS: stays active & holding with loopback notice.
        session.update_network(net(Some("en0"), &["127.0.0.1"], Some("en0")));
        assert_eq!(status(&session)["proxyOnly"], true);
        assert_eq!(status(&session)["dnsNotice"], HOLDING_LOOPBACK_DNS);
        assert_eq!(*events.lock().unwrap(), vec![true], "DNS must stay registered on loopback DNS");
        assert_protected_never_direct(&session, "loopback dns");

        // Another VPN owns default route: stays active & holding with other-VPN notice.
        session.update_network(net(Some("en0"), &["192.0.2.53"], Some("utun9")));
        assert_eq!(status(&session)["proxyOnly"], true);
        assert_eq!(status(&session)["dnsNotice"], HOLDING_OTHER_VPN);
        assert_eq!(*events.lock().unwrap(), vec![true], "DNS must stay registered with another VPN");
        assert_protected_never_direct(&session, "other vpn");
        let check_items = (session.network_check_job())();
        assert!(check_items.iter().any(|item| item.id == "proxy.dns" && item.detail == HOLDING_OTHER_VPN),
                "checkup must explain holding notice while egress stays active");

        // Network recovers: notice clears in place without tearing down DNS or egress.
        session.update_network(net(Some("en0"), &["192.0.2.53"], Some("en0")));
        assert_eq!(status(&session)["proxyOnly"], true);
        assert!(status(&session)["dnsNotice"].is_null());
        assert_eq!(*events.lock().unwrap(), vec![true], "recovery keeps DNS continuously registered");
        assert_protected_never_direct(&session, "recovered");
        session.stop();
        assert_eq!(*events.lock().unwrap(), vec![true, false]);

        // Direction 2 & 3: start paused (no egress, no IPv4 DNS) -> user turns ON
        // exit protection (immediately engages fail-closed holding) -> user turns
        // OFF exit protection (immediately transitions back to paused).
        let events2 = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let recorded2 = events2.clone();
        let writer2: DnsWriter = Arc::new(move |on| { recorded2.lock().unwrap().push(on); true });
        let mut paused = ProxyOnly::start_inner(
            vec![],
            net(Some("en0"), &[], Some("en0")),
            dir.path(), "B1".into(), 0, true, None, None, writer2, false,
        ).expect("starts paused without egress");
        assert_eq!(status(&paused)["proxyOnly"], false);
        assert_eq!(status(&paused)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
        assert!(events2.lock().unwrap().is_empty());

        // Turn ON exit protection while paused -> engages immediately.
        paused.update_egress(Some(active_egress.clone()));
        assert_eq!(status(&paused)["proxyOnly"], true);
        assert!(status(&paused)["proxyOnlyPaused"].is_null());
        assert_eq!(status(&paused)["dnsNotice"], HOLDING_NO_IPV4_DNS);
        assert_eq!(*events2.lock().unwrap(), vec![true]);
        assert_protected_never_direct(&paused, "enabled egress while paused");

        // Turn OFF exit protection while holding -> transitions immediately to paused.
        paused.update_egress(Some(disabled_egress));
        assert_eq!(status(&paused)["proxyOnly"], false);
        assert_eq!(status(&paused)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
        assert_eq!(status(&paused)["dnsNotice"], PAUSED_NO_IPV4_DNS);
        assert_eq!(*events2.lock().unwrap(), vec![true, false]);
        assert!(paused.routing().is_none(), "paused session must release proxy routing when egress is off");
        assert_eq!(paused.egress_status(), "{}");
        assert!(paused.forwarder.local_addr().is_none(), "forwarder must stop when paused without egress");

        // Starting directly on an unsuitable network WITH active egress engages immediately.
        let events3 = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let recorded3 = events3.clone();
        let writer3: DnsWriter = Arc::new(move |on| { recorded3.lock().unwrap().push(on); true });
        let mut cold_hold = ProxyOnly::start_inner(
            vec![],
            net(Some("en0"), &[], Some("en0")),
            dir.path(), "B1".into(), 0, true, Some(active_egress), None, writer3, false,
        ).expect("starts holding directly when egress is active");
        assert_eq!(status(&cold_hold)["proxyOnly"], true);
        assert_eq!(status(&cold_hold)["dnsNotice"], HOLDING_NO_IPV4_DNS);
        assert_eq!(*events3.lock().unwrap(), vec![true]);
        assert_protected_never_direct(&cold_hold, "started directly with active egress");
        cold_hold.stop();
        assert_eq!(*events3.lock().unwrap(), vec![true, false]);
    }

    #[test]
    fn status_view_does_not_wait_for_slow_network_update() {
        // Regression (§141): while update_network holds the ProxyOnly mutex
        // during a slow scutil/DNS write, StatusView::status_json returns at once.
        let dir = tempfile::tempdir().unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_writer = Arc::clone(&calls);
        let writer: DnsWriter = Arc::new(move |_on| {
            if calls_writer.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4));
            }
            true
        });
        let net = |dns: &[&str]| Network {
            interface: Some("en0".into()),
            gateway: Some("192.0.2.1".into()),
            dns: dns.iter().map(|s| (*s).into()).collect(),
            default_interface: Some("en0".into()),
            local_ip: None,
        };
        let session = ProxyOnly::start_inner(
            vec!["proxy:0 socks5 192.0.2.5 1080".into(), "via:0:proxied.example".into()],
            net(&[]),
            dir.path(), "B1".into(), 0, true, None, None, writer, false,
        ).expect("starts paused");
        let view = session.status_view();
        let handle = Arc::new(Mutex::new(session));
        let worker_handle = Arc::clone(&handle);
        let worker = std::thread::spawn(move || {
            worker_handle.lock().unwrap().update_network(net(&["192.0.2.53"]));
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).expect("dns writer entered");

        let started = std::time::Instant::now();
        let json: serde_json::Value = serde_json::from_str(&view.status_json()).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(json["proxyOnly"], false);
        assert!(elapsed < Duration::from_millis(300), "StatusView waited {:?}", elapsed);
        let _ = release_tx.send(());
        worker.join().unwrap();
        let after: serde_json::Value = serde_json::from_str(&view.status_json()).unwrap();
        assert_eq!(after["proxyOnly"], true);
        handle.lock().unwrap().stop();
    }
}
