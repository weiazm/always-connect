//! DNS forwarding, route ownership and network transitions.

use super::*;
use std::io::Write;
use std::os::fd::AsRawFd;
impl Core {
    pub(super) fn request_reroute(&self, reason: &'static str) {
        #[cfg(test)]
        self.reroute_log.lock().unwrap().push(reason);
        if !self.config.no_routes && !self.config.test_active {
            crate::reroute::request(reason);
        }
    }

    pub(super) fn request_reroute_protection(&self, filter: crate::reroute::ProtectionFilter) {
        if !self.config.no_routes && !self.config.test_active {
            crate::reroute::request_protection(filter);
        }
    }

    pub(super) fn direct_retry_ready(&self,ip:&Ipv4Addr,now:Instant)->bool { self.direct_retries.ready(ip,now) }
    /// What the session depends on, by role (§81): the VPN gateway, the
    /// physical network's DNS servers, proxy servers given by address.
    fn critical_paths(&self) -> Vec<(crate::route_health::Role, Ipv4Addr)> {
        use crate::route_health::Role;
        let mut out: Vec<(Role, Ipv4Addr)> = Vec::new();
        let mut push = |role, text: &str| {
            let host = text.strip_suffix("/32").unwrap_or(text);
            if let Ok(ip) = host.parse::<Ipv4Addr>() { if !out.contains(&(role, ip)) { out.push((role, ip)); } }
        };
        for gateway in self.config.login_gateways.iter().chain(self.last_pf.iter().flat_map(|p| p.1.iter()))
            .chain(self.config.relay.iter().map(|r| &r.gateway_ip)) { push(Role::Gateway, gateway); }
        for server in &self.local_dns { push(Role::Dns, server); }
        for network in self.config.allow_networks.iter().filter(|n| !n.contains('/') || n.ends_with("/32")) { push(Role::Proxy, network); }
        out
    }
    /// Firewall first, then the split's routes; networks are reported by
    /// their own path.
    pub(super) fn problem(&self) -> Option<&str> { self.pf_error.as_deref().or(self.route_error.as_deref()) }
    pub(super) fn reset_direct_retries(&mut self) {
        self.direct_retries.clear();self.direct_retry_warning=None;self.network_retries.clear();
    }
    fn record_direct_retries(&mut self,policy:&crate::split_policy::SplitPolicy,intended:&HashSet<String>,attempted:&HashSet<Ipv4Addr>,now:Instant) {
        let pending:HashSet<Ipv4Addr>=intended.difference(&self.split_addresses).filter_map(|ip|ip.parse().ok()).collect();
        self.direct_retries.record(&pending,attempted,now);
        if pending.is_empty() {self.direct_retry_warning=None;return;}
        let name=pending.iter().min().and_then(|ip|policy.direct_name(ip)).unwrap_or("部分网站");
        self.direct_retry_warning=Some(format!("直连网站「{name}」暂时不可达，已限制重试频率；其他域名不受影响。可移出直连名单或重新连接后重试。"));
    }
    /// Host routes needed in addition to connected subnets and static routes.
    pub(super) fn routable_hosts(&self, desired: &HashSet<String>) -> HashSet<String> {
        let gateways: HashSet<_> = self.last_pf.as_ref().map(|p| p.1.iter().cloned().collect()).unwrap_or_default();
        let lans = direct_routes::attached_networks();
        let explicit = dns_forwarder::SplitRules::new(&self.direct_networks().iter().map(|n| format!("ipcidr:{n}")).collect::<Vec<_>>());
        desired.iter().filter(|ip| !gateways.contains(*ip))
            .filter(|ip| dns_forwarder::ipv4(ip).is_some_and(|v| !lans.iter().any(|l| l.0 <= v && v <= l.1)))
            .filter(|ip| !ip.parse().is_ok_and(|ip| explicit.contains(ip)))
            .cloned().collect()
    }
    pub(super) fn direct_networks(&self) -> Vec<String> {
        let mut out = self.config.allow_networks.clone();
        for n in &self.gateway_lan_excludes {
            if !out.contains(n) {
                out.push(n.clone());
            }
        }
        out
    }

    /// PF allowlist for the tunnel rule set. Routerless local VM/container
    /// networks (`bridge*`, `vmenet*`, `vmnet*`) are included only when
    /// connected and 本地局域网直连 is on; drop-protection holds keep §25.3.
    pub(super) fn pf_allow_networks(&self, lan_open: bool, vm_networks: &[String]) -> Vec<String> {
        let mut out = self.direct_networks();
        if lan_open && self.tunnel_if.is_some() && !self.tunnel_retrying && !self.recovery_suspended() {
            for net in vm_networks {
                if !out.contains(net) {
                    out.push(net.clone());
                }
            }
        }
        out
    }

    /// The router or its card changed: every route has to move, now.
    pub(super) fn need_repoint(&mut self) {
        self.routes_need_repoint = true;
        self.repair = Repair::default();
    }

    /// Which network to ask for (§134.2, §135.1). Only a session has an
    /// address worth keeping: before the first tunnel, and once the gateway
    /// no longer answers here, the Mac's other network may take over.
    fn network_wish(&self) -> String {
        match self.physical_gateway.as_deref() {
            Some(router) if self.dead_router.as_deref() == Some(router) => format!("{}{router}", crate::physical_path::LEAVE),
            Some(router) if self.holds_session() => router.to_owned(),
            _ => String::new(),
        }
    }

    fn holds_session(&self) -> bool { self.hook_fired || self.in_drop_episode }

    /// The session's tunnel is down and only this Mac's side can help.
    fn looks_for_a_way(&self) -> bool {
        self.holds_session() && (self.tunnel_retrying || !self.hook_fired) && !self.stop_requested && !self.finished
    }

    /// Something is left undone and its next try is due (Shared::schedule_repair).
    fn take_repair_turn(&mut self, now: Instant) -> bool {
        let due = self.repair.next.is_none_or(|at| now >= at);
        if due { self.repair.next = None; }
        due
    }

    /// The tunnel of this live child is there but not confirmed for use.
    fn tunnel_unconfirmed(&self) -> bool {
        self.tunnel_lease.is_some() && self.tunnel_if.is_none() && self.hook_fired && !self.tunnel_retrying && !self.recovery_suspended()
    }

    fn route_audit_due(&self) -> bool {
        self.route_audit_pending && self.hook_fired && !self.stop_requested && !self.recovery_suspended() && !self.tunnel_retrying
            && self.tunnel_if.is_some() && !self.routes_need_repoint && !self.pf_needs_load
            && self.last_route_audit.elapsed() >= Duration::from_secs(60)
    }

    fn pf_audit_due(&self) -> bool {
        self.config.drop_protection && !self.stop_requested && !self.pf_needs_load
            && self.last_pf_audit.elapsed() >= Duration::from_secs(60)
    }

    pub(super) fn split_rules(&self) -> dns_forwarder::SplitRules {
        dns_forwarder::SplitRules::new(self.config.direct_domains.as_deref().unwrap_or_default())
            .with_protection(self.protected_sites.clone())
    }

    /// Whether this session owns split DNS forwarding (independent of whether
    /// a client-certificate relay is used).
    pub(super) fn manages_split_dns(&self) -> bool {
        self.forwarder.is_some() || self.config.direct_domains.is_some()
    }

    pub(super) fn install_dns_rules(&mut self, rules: &dns_forwarder::SplitRules) {
        let Some(forwarder) = &self.forwarder else { return };
        if self.config.drop_protection && self.last_pf.is_some()
            && rules.plain_tunnel_dns() != forwarder.plain_tunnel_dns()
        {
            self.pf_needs_load = true;
        }
        forwarder.set_parsed_rules(rules.clone());
    }
}
impl Shared {
    // MARK: Split (§26.5)

    pub(super) fn start_forwarder(self: &Arc<Self>, c: &mut Core) {
        let Some(domains) = c.config.direct_domains.clone() else { return };
        // Unit tests that just exercise engine state do not share a listener
        // port with the test that sends real loopback DNS queries.
        #[cfg(test)]
        let test_port = c.config.test_dns_port;
        #[cfg(not(test))]
        let test_port = 0;
        let port = if c.config.test_active { test_port } else { 53 };
        let weak = Arc::downgrade(self);
        let hook: dns_forwarder::AnswerHook = Box::new(move |answer, current| {
            let Some(me) = weak.upgrade() else { return false };
            me.gate.commit(answer, current, || me.send(Event::Converge))
        });
        let forwarder = Forwarder::with_answer_hook(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_secs(2), domains,
            Upstreams { tunnel: Vec::new(), local: Vec::new(), physical_if: None, tunnel_if: None }, None, Some(hook));
        if c.protected_sites.is_some() { forwarder.set_parsed_rules(c.split_rules()); }
        // Protected names answer with entries whose exit was verified (§66.28).
        let weak = Arc::downgrade(self);
        forwarder.set_protected_answer_hook(Some(Box::new(move |name, answer| {
            let engine = weak.upgrade()?;
            let controller = engine.egress.try_lock().ok()?;
            controller.as_ref()?.steer(name, answer)
        })));
        match forwarder.start() {
            Ok(()) => {
                if !c.config.no_routes && !c.config.test_active {
                    c.reroute = Some(forwarder.register_reroute(true));
                }
                c.forwarder = Some(forwarder);
                self.sync_proxy(c);
            }
            Err(_) => {
                let e = "本机 53 端口被其他程序占用，暂时不能按域名分流（全部走 VPN）".to_string();
                c.last_error = Some(e.clone());
                self.report(c, &e);
            }
        }
    }

    /// Proxy rules (§69) follow the split list: started with the first,
    /// updated in place, stopped with the last. Answers start before the
    /// redirect is in place: until then (or when it fails) a proxied site
    /// cannot be reached at all, never reached another way.
    pub(super) fn sync_proxy(&self, c: &mut Core) {
        self.sync_proxy_for_change(c, None);
    }

    pub(super) fn sync_proxy_for_change(&self, c: &mut Core, change: Option<&'static str>) {
        let table = crate::split_proxy::Table::parse(c.config.direct_domains.as_deref().unwrap_or_default());
        crate::network_snapshot::update_targets(&c.local_dns, &table.server_addresses());
        let Some(forwarder) = c.forwarder.as_ref() else { self.stop_proxy(c); return; };
        let gate = self.egress.lock().expect("egress").as_ref().map(|ctl| ctl.relay_gate());
        let path = c.physical_gateway.as_deref().filter(|_| c.proxy_routes_ready && !c.recovery_suspended())
            .map(|gateway| (c.config.physical_if.as_str(), gateway));
        let mut direct = c.direct_networks();
        direct.extend(self.routes.addresses());
        let vpn_tunnel_if = (!c.recovery_suspended()).then(|| c.tunnel_if.as_deref()).flatten();
        let local_ip_str = c.physical_local_ip.map(|ip| ip.to_string());
        let redirected = crate::split_proxy::redirect::sync_with_egress(
            &mut c.proxy, table, forwarder, &self.proxy_routes, c.config.no_routes, gate, false, path,
            local_ip_str.as_deref(), change, &direct, vpn_tunnel_if);
        if !redirected {
            c.last_error = Some(PROXY_START_ERROR.into());
            self.report(c, PROXY_START_ERROR);
        } else if c.last_error.as_deref() == Some(PROXY_START_ERROR) {
            c.last_error = None;
        }
    }

    pub(super) fn stop_proxy(&self, c: &mut Core) {
        // Handover grace: if proxy-only starts right after Cisco disconnects,
        // unchanged Hysteria2 processes stay alive; otherwise HelperDaemon stops them.
        crate::split_proxy::redirect::stop_with_handover(&mut c.proxy, c.forwarder.as_ref(), c.config.no_routes, true);
        if c.last_error.as_deref() == Some(PROXY_START_ERROR) { c.last_error = None; }
    }

    pub(super) fn sync_split_routes(&self, c: &mut Core) -> bool {
        c.split_needs_sync = true;
        match self.try_sync_split_routes(c) {
            SplitSync::Complete=>true,
            SplitSync::PendingAdditions=>false,
            SplitSync::Blocked=>{self.suspend_dynamic_direct(c);false}
        }
    }

    /// One round for every DNS answer that asked for a change since the last.
    pub(super) fn converge_direct_names(&self, c: &mut Core) {
        let revision = self.gate.begin();
        if self.is_stopping(c) || c.recovery_suspended() || c.forwarder.is_none() { return; }
        let now = Instant::now();
        // What failed as a whole waits for its turn, whoever asks.
        let broken = c.pf_needs_load || c.routes_need_repoint;
        if broken && !c.take_repair_turn(now) { return; }
        let due = c.split_needs_sync && c.direct_retries.values().any(|retry| now >= retry.until);
        if broken || due || revision != c.split_revision { self.sync_split_routes(c); }
    }

    /// After every event: whatever is left undone gets one next turn, later
    /// each time (§134.2). The events our own changes cause do not count.
    pub(super) fn schedule_repair(self: &Arc<Self>, c: &mut Core) {
        let undone = !c.stop_requested && !c.finished
            && (c.pf_needs_load || c.split_needs_sync || c.routes_need_repoint || c.network_routes_error.is_some() || c.tunnel_unconfirmed());
        if !undone { c.repair = Repair::default(); return; }
        if c.repair.next.is_some() { return; }
        c.repair.failures = c.repair.failures.saturating_add(1);
        let pause = Repair::pause(c.repair.failures);
        if c.repair.failures == 4 { network_guard::log("[engine] unfinished route or firewall work, trying less often"); }
        c.repair.next = Some(Instant::now() + pause);
        self.after(pause.as_secs_f64(), Event::NetWatch { gateway_routes: false });
    }

    pub(super) fn suspend_dynamic_direct(&self, c: &mut Core) -> bool {
        if !c.config.drop_protection || c.stop_requested { return true; }
        match self.guard.set_direct_blocked(&self.holder, true) {
            network_guard::DirectToggleOutcome::NoRecord => c.last_pf.is_none(),
            network_guard::DirectToggleOutcome::OtherHolder => { c.pf_needs_load = true; false }
            network_guard::DirectToggleOutcome::NoChange | network_guard::DirectToggleOutcome::Applied(None) => true,
            network_guard::DirectToggleOutcome::Applied(Some(error)) => {
                c.pf_needs_load = true;
                c.pf_error = Some(error.clone());
                self.report(c, &error);
                false
            }
        }
    }

    pub(super) fn try_sync_split_routes(&self, c: &mut Core) -> SplitSync {
        if self.is_stopping(c) { return SplitSync::Complete; }
        let recovering=c.pf_error.is_some()||c.route_error.is_some();
        if c.pf_needs_load && !self.apply_base_pf(c) { return SplitSync::Blocked; }
        if self.is_stopping(c) { return SplitSync::Complete; }
        let suspended = c.recovery_suspended();
        if !suspended && !self.repoint_routes(c) { return SplitSync::Blocked; }
        if self.is_stopping(c) { return SplitSync::Complete; }
        if !self.routes.reconcile_metadata(){
            let error="路由退休记录尚未持久化；基础保护保持";c.route_error=Some(error.into());self.report(c,error);return SplitSync::Blocked;
        }
        let (mut desired, revision) = self.gate.wanted();
        c.split_revision = revision;
        if !desired.is_empty() && !suspended {
            let Some(own)=direct_routes::assigned_ipv4() else {
                let error="本机地址未确认，直连例外未更新；可使用恢复网络";
                c.route_error=Some(error.into()); self.report(c,error); return SplitSync::Blocked;
            };
            desired.retain(|value|value.parse().is_ok_and(|ip|direct_routes::ordinary_unicast(ip)&&!own.contains(&ip)));
        }
        let intended=desired.clone();
        let now=Instant::now();
        let attempting:HashSet<Ipv4Addr>=intended.iter().filter_map(|ip|ip.parse().ok()).filter(|ip|c.direct_retry_ready(ip,now)).collect();
        let actual: HashSet<_> = self.guard.direct_addresses_locked().into_iter().collect();
        let gone: Vec<_> = actual.difference(&desired).cloned().collect();
        // Close the firewall exception before removing its route; never grant
        // an exception until the corresponding route is installed.
        let firewall_ok = self.guard.remove_direct(&gone);
        let routable = c.routable_hosts(&desired);
        let routed: HashSet<_> = self.routes.addresses().into_iter().filter(|e| !direct_routes::is_network(e)).collect();
        // Revocations and mandatory base work must run while paused or
        // waiting for exit. Route/table additions and rearm wait for a new
        // usable session; retain the deferred convergence intent.
        let install = c.physical_gateway.as_deref().filter(|_| !suspended).map(|gateway| (gateway, c.config.physical_if.as_str()));
        let step = crate::route_owner::converge_direct(&self.routes, &routable, &routed, |ip| ip.parse().is_ok_and(|ip| attempting.contains(&ip)), install);
        if !firewall_ok {
            let e = "直连例外清理失败，网络保护状态未确认；可使用恢复网络".to_string();
            c.pf_error = Some(e.clone());
            self.report(c, &e);
            return SplitSync::Blocked;
        }
        if suspended {
            c.split_addresses.retain(|ip| desired.contains(ip));
            c.split_needs_sync = true;
            return SplitSync::PendingAdditions;
        }
        let new = step.attempted;
        let persisted=self.routes.reconcile_metadata();
        let installed:HashSet<_>=self.routes.addresses().into_iter().collect();
        let mut additions_ok=persisted&&new.iter().all(|ip|installed.contains(ip));
        let mut unconfirmed=HashSet::new();
        if !persisted {unconfirmed.extend(new);}
        desired.retain(|ip|!unconfirmed.contains(ip)&&(!routable.contains(ip)||installed.contains(ip))&&ip.parse().is_ok_and(|ip|attempting.contains(&ip)));
        let lost: Vec<_> = actual.intersection(&routable).filter(|ip| !installed.contains(*ip)).cloned().collect();
        if !lost.is_empty() && !self.guard.remove_direct(&lost) {
            return SplitSync::Blocked;
        }
        let fresh:Vec<_>=desired.difference(&actual).cloned().collect();
        // Table additions are optional too: one failure must not poison
        // unrelated VPN DNS, nor authorise an unrouted direct address.
        if !self.guard.add_direct(&fresh) {
            // A command may mutate the kernel and then report failure. First
            // disable the table, then rearm through an exact full replacement.
            if !self.suspend_dynamic_direct(c) {return SplitSync::Blocked;}
            let known:HashSet<_>=self.guard.direct_addresses_locked().into_iter().collect();
            desired.retain(|address|known.contains(address));
            additions_ok=false;
        }
        c.split_addresses=desired;
        additions_ok&=intended.is_subset(&c.split_addresses);
        let rearmed=self.rearm_direct_after_sync(c);
        c.split_needs_sync=!rearmed||!additions_ok;
        if !rearmed {return SplitSync::Blocked;}
        c.record_direct_retries(&self.gate.ledger().policy,&intended,&attempting,now);
        if !step.removed {
            // The address is closed in the firewall and no VPN name answers
            // with it (direct_gate); the other sites go on (§134.2).
            let error="有直连路由未能撤销，对应网站暂不可用；其他网站不受影响";
            c.route_error=Some(error.into());c.split_needs_sync=true;self.report(c,error);return SplitSync::PendingAdditions;
        }
        if !additions_ok {
            let error="部分直连路由安装失败；受影响网站等待重试，其余 DNS 正常，基础保护保持";
            c.route_error=Some(error.into());self.report(c,error);return SplitSync::PendingAdditions;
        }
        c.pf_error=None;c.route_error=None;
        if recovering {
            let detail=c.network_routes_error.as_deref().or(c.last_error.as_deref()).unwrap_or("直连例外已恢复同步");
            self.report(c,detail);
        }
        SplitSync::Complete
    }

    pub(super) fn update_forwarder(&self, c: &Core) {
        if let Some(f) = &c.forwarder {
            let tunnel_if = c.tunnel_if.clone().filter(|_| !c.recovery_suspended());
            let verify = tunnel_if.is_some() && !c.config.no_routes && !c.config.test_active;
            let index=c.tunnel_lease.as_ref().filter(|lease|tunnel_if.as_ref()==Some(&lease.name)&&lease.generation==c.generation).map(|lease|lease.index);
            f.set_pinned_upstreams(Upstreams {
                tunnel: c.tunnel_dns.clone(), local: c.local_dns.clone(),
                physical_if: if c.config.no_routes { None } else { Some(c.config.physical_if.clone()) },
                tunnel_if,
            }, index, &c.tunnel_dns_domains);
            if verify {
                f.verify_system_routing();
            }
        }
    }

    pub(super) fn update_drop_protection(self: &Arc<Self>, c: &mut Core, on: bool) {
        // Rapid on->off->on or off->on->off toggles: skip stale intermediate
        // events so a superseded `false` never tears down a re-enabled hold
        // and a superseded `true` never reloads PF (§144.4).
        if self.drop_protection_epoch.load(Ordering::SeqCst) > 0
            && self.drop_protection_desired.load(Ordering::SeqCst) != on
        {
            return;
        }
        // When an earlier `false` was skipped (on->off->on), HelperDaemon already
        // flushed PF under the guard lock while c.config.drop_protection stayed true;
        // re-load PF when `on` is true and the guard is not currently holding.
        let needs_reload = on && !self.guard.is_holding_locked();
        if c.config.drop_protection == on && !needs_reload {
            return;
        }
        c.config.drop_protection = on;
        if on {
            if !c.stop_requested {
                if let Some((tun, gws)) = c.last_pf.clone() {
                    let allow = if c.in_drop_episode { false } else { c.last_allow_direct_egress };
                    self.load_pf(c, Some(tun), gws, allow);
                } else if c.config.login_port.is_some() && !c.config.login_gateways.is_empty() {
                    let _ = self.require_login_hold(c);
                }
            }
        } else {
            self.guard.release(Some(&self.holder), network_guard::reason::USER);
            c.split_needs_sync = true;
            c.pf_error = None;
            c.pf_needs_load = false;
            if c.in_drop_episode && (c.child.is_none() || c.still_signing_in()) {
                c.gave_back_in_login = c.child.is_some();
                self.give_back_local_network(c);
            } else {
                self.hand_back(c);
            }
        }
        c.request_reroute(crate::reroute::DROP_PROTECTION);
        // A toggle can change the hold while the connection is still retrying.
        let detail = self.last_report.lock().unwrap().as_ref().map(|(_, detail, _)| detail.clone());
        if let Some(detail) = detail { self.report(c, &detail); }
    }

    /// Drop protection off, tunnel down (§26.19): no pf set, the saved
    /// default route and local DNS back.
    pub(super) fn give_back_local_network(&self, c: &Core) {
        self.guard.release(Some(&self.holder), network_guard::reason::USER);
        self.restore_tunnel_routes(c);
    }

    pub(super) fn restore_tunnel_routes(&self, c: &Core) -> bool {
        let restored = crate::route_owner::restore_tunnel(&c.support(), &c.config.boot_session, c.config.no_routes || c.config.test_active);
        if !restored {
            network_guard::log("CLIOrchestrator: tunnel route cleanup remains pending");
        }
        restored
    }

    /// The direct networks (the App's list, the local network, the
    /// gateway's own private excludes) go via the physical router
    /// whenever the session knows it — the domain split's forwarder
    /// or not (§40.1): a split that could not start must not send the
    /// local router into the tunnel.
    /// The route the kernel would really use for each critical destination,
    /// whoever wrote it (§81): one table read, repairs, one log line. `sweep`
    /// also repairs dead routes no critical destination uses.
    pub(super) fn check_paths(&self, c: &mut Core, reason: &str, sweep: bool) -> crate::route_owner::PathCheckOutcome {
        if !self.routes.kernel_live() || (reason != "断开" && self.is_stopping(c)) {
            return crate::route_owner::PathCheckOutcome { healthy: true, repaired: 0, failed: 0 };
        }
        c.last_path_check = Some(Instant::now());
        crate::route_owner::check_paths(
            &self.routes, &c.support(), &c.config.boot_session, &c.critical_paths(),
            c.physical_gateway.as_deref(), &c.config.physical_if, reason, sweep,
        )
    }

    /// After attempts that never reached the connect hook: does the gateway
    /// answer over the physical interface at all? Off the engine thread.
    /// Without drop protection and a login certificate no gateway address is
    /// known here; the router is asked then, so that a lost one is still named.
    pub(super) fn probe_gateway_path(self: &Arc<Self>, c: &mut Core) {
        if c.path_probe.is_some() || c.physical_gateway.is_none() || !self.routes.kernel_live() { return; }
        let gateway = c.critical_paths().into_iter().find(|(role, _)| *role == crate::route_health::Role::Gateway).map(|(_, ip)| ip);
        let router = c.physical_gateway.as_deref().and_then(|r| r.parse::<std::net::Ipv4Addr>().ok());
        let Some((target, is_gateway)) = path_probe_target(gateway, router) else { return; };
        let port = c.config.login_port.unwrap_or(443);
        let interface = c.config.physical_if.clone();
        #[cfg(test)]
        let override_target = c.config.captive_probe;
        #[cfg(not(test))]
        let override_target = None;
        let token = self.timer_seq.fetch_add(1, Ordering::SeqCst) + 1;
        c.path_probe = Some(token);
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("ac-path-probe".into()).stack_size(64 * 1024).spawn(move || {
            let reachable = crate::route_health::probe(target, port, &interface, Duration::from_secs(3));
            // The probe just asked the kernel for the router: an entry still
            // unresolved means the login cannot leave this Mac (§116).
            let router_lost = !reachable && router.is_some_and(|r| crate::network_snapshot::router_unresolved(&interface, r));
            let captive_portal = !reachable && !router_lost && is_gateway
                && crate::route_health::detect_captive_portal(gateway, port, router, &interface, override_target, false);
            if !reachable && is_gateway {
                use crate::event_history::{record, Code, Detail};
                record(Code::GatewayUnreachable, Some(Detail::VpnGateway), None);
                crate::network_snapshot::request(crate::network_snapshot::Reason::GatewayProbe);
            }
            // A router that refuses the connection is there all the same.
            let reachable = is_gateway.then_some(reachable);
            if let Some(me) = weak.upgrade() { me.send(Event::PathProbe { token, reachable, router_lost, captive_portal }); }
        });
    }

    /// When TLS certificate verification fails while the router is reachable,
    /// run one card-bound probe to tell a hotel/airport portal from a real
    /// certificate error (DESIGN §138, F-22). Never opens pf automatically.
    pub(super) fn probe_captive_on_rejection(self: &Arc<Self>, c: &mut Core) {
        if c.path_probe.is_some() || c.physical_gateway.is_none() || c.router_lost { return; }
        #[cfg(test)]
        let override_target = c.config.captive_probe;
        #[cfg(not(test))]
        let override_target = None;
        if !self.routes.kernel_live() && override_target.is_none() { return; }
        let gateway = c.critical_paths().into_iter().find(|(role, _)| *role == crate::route_health::Role::Gateway).map(|(_, ip)| ip);
        let router = c.physical_gateway.as_deref().and_then(|r| r.parse::<std::net::Ipv4Addr>().ok());
        let port = c.config.login_port.unwrap_or(443);
        let interface = c.config.physical_if.clone();
        let token = self.timer_seq.fetch_add(1, Ordering::SeqCst) + 1;
        c.path_probe = Some(token);
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("ac-portal-probe".into()).stack_size(64 * 1024).spawn(move || {
            let router_lost = override_target.is_none()
                && router.is_some_and(|r| crate::network_snapshot::router_unresolved(&interface, r));
            let captive_portal = !router_lost
                && crate::route_health::detect_captive_portal(gateway, port, router, &interface, override_target, true);
            if let Some(me) = weak.upgrade() {
                me.send(Event::PathProbe { token, reachable: None, router_lost, captive_portal });
            }
        });
    }

    /// The tunnel is down and this Mac has another network: find out whether
    /// the one the session holds on to still leads anywhere (§135.1).
    pub(super) fn question_network(self: &Arc<Self>, c: &mut Core) {
        if c.looks_for_a_way() && c.dead_router.is_none() && self.other_network(c) { self.probe_gateway_path(c); }
    }

    fn other_network(&self, c: &Core) -> bool {
        c.physical_gateway.as_deref().is_some_and(|router| {
            (self.hooks.physical_network)(&format!("{}{router}", crate::physical_path::LEAVE)).is_some_and(|(other, _)| other != router)
        })
    }

    /// Two unanswered probes in a row and somewhere else to go. The other
    /// network may cost a phone approval; staying costs the connection.
    fn leave_dead_network(self: &Arc<Self>, c: &mut Core) -> bool {
        if !c.looks_for_a_way() || !self.other_network(c) { return false; }
        if c.dead_probes < 2 {
            self.probe_gateway_path(c);
            return false;
        }
        let left = c.physical_gateway.clone();
        c.dead_router = left.clone();
        self.refresh_network(c);
        if c.physical_gateway == left { return false; }
        network_guard::log("path check (网关探测): 这个网络连不上 VPN 网关，改用这台 Mac 的另一个网络");
        if !c.child_alive() { self.respawn_after(c, 0.5); }
        true
    }

    pub(super) fn path_probed(self: &Arc<Self>, c: &mut Core, token: u64, reachable: Option<bool>, router_lost: bool, captive_portal: bool) {
        if c.path_probe != Some(token) { return; }
        c.path_probe = None;
        if reachable == Some(true) {
            c.dead_probes = 0;
            c.dead_router = None;
            c.captive_portal = false;
        } else if reachable == Some(false) || router_lost {
            c.dead_probes = c.dead_probes.saturating_add(1);
            if self.leave_dead_network(c) { return; }
        }
        let was_lost = std::mem::replace(&mut c.router_lost, router_lost && !c.hook_fired);
        let was_portal = std::mem::replace(&mut c.captive_portal, captive_portal && !router_lost && !c.hook_fired);
        if c.router_lost != was_lost {
            network_guard::log(if c.router_lost {
                "path check (网关探测): 路由器地址解析不到，这台 Mac 找不到路由器，登录发不出去"
            } else {
                "path check (网关探测): 路由器地址已能解析"
            });
        }
        if c.captive_portal != was_portal && c.captive_portal {
            network_guard::log("path check (门户探测): 检测到网页登录门户，等待用户点恢复直连登录后再连接");
        }
        if c.router_lost && !c.stop_requested && !c.finished {
            // Say it now rather than at the next exit: the phone will not
            // ring until the router answers again.
            c.last_error = Some(LOGIN_NO_ROUTER.to_owned());
            self.report(c, LOGIN_NO_ROUTER);
        } else if c.captive_portal && !c.stop_requested && !c.finished {
            c.last_error = Some(CAPTIVE_PORTAL_NOTICE.to_owned());
            self.report(c, CAPTIVE_PORTAL_NOTICE);
        }
        let Some(reachable) = reachable else { return; };
        let changed = c.last_probe_reachable.replace(reachable) != Some(reachable);
        if reachable {
            if changed { network_guard::log("path check (网关探测): 经物理网卡能连上 VPN 网关，失败不是本机路由造成的"); }
            return;
        }
        // The automatic equivalent of switching Wi-Fi off and on: every dead
        // static route on a physical interface, at most once a minute. The
        // firewall is untouched (§81).
        if c.last_path_sweep.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
            if changed { network_guard::log("path check (网关探测): 经物理网卡连不上 VPN 网关；一分钟内已清理过"); }
            return;
        }
        c.last_path_sweep = Some(Instant::now());
        self.check_paths(c, "网关探测不通", true);
    }

    pub(super) fn route_networks_direct(&self, c: &mut Core) {
        if self.is_stopping(c) { return; }
        let suspended = c.recovery_suspended();
        let repointed = suspended || self.repoint_routes(c);
        // The proxies need the physical path and the move to the current
        // router, not every direct network: a network that cannot be routed
        // (another owner's route) no longer holds them back (§80). A proxy
        // server's own address is still confirmed by its resolver.
        let was_ready = c.proxy_routes_ready;
        c.proxy_routes_ready = !suspended && repointed && c.physical_gateway.is_some() && c.hook_fired
            && !c.tunnel_retrying && !c.pf_needs_load;
        if !repointed {
            if was_ready && c.proxy.is_some() { self.sync_proxy(c); }
            return;
        }
        // A network the proxy rules also wrote goes to the proxy (§69).
        let proxied=crate::split_proxy::Table::parse(c.config.direct_domains.as_deref().unwrap_or_default()).networks();
        let proxied:HashSet<_>=proxied.iter().filter_map(|net|dns_forwarder::cidr_range(net)).collect();
        let wanted:HashSet<String>=direct_routes::networks_to_route(&c.direct_networks(),&direct_routes::attached_networks())
            .into_iter().filter(|net|!dns_forwarder::cidr_range(net).is_some_and(|range|proxied.contains(&range))).collect();
        let actual:HashSet<String>=self.routes.managed_addresses().into_iter().filter(|s|direct_routes::is_network(s)).collect();
        let now=Instant::now();
        // Withdraw obsolete routes without needing a usable router. New
        // routes/repoints stay pending until the replacement session.
        // A more-specific direct route may have the exact prefix of a
        // proxy forwarding half. Replan first so the direct add can win
        // in this update rather than in the retry cycle.
        if !suspended && c.physical_gateway.is_some() && c.proxy.is_some() { self.sync_proxy(c); }
        let install=c.physical_gateway.as_deref().filter(|_|!suspended).map(|gateway|(gateway,c.config.physical_if.as_str()));
        let step=crate::route_owner::converge_direct(&self.routes, &wanted,&actual,|n|c.network_retries.ready(&n.to_owned(),now),install);
        if suspended {
            let persisted = self.routes.reconcile_metadata();
            c.routed_networks=self.routes.addresses().into_iter().filter(|s|direct_routes::is_network(s)).collect();
            if !step.removed || !persisted {
                c.network_routes_error=Some("直连网段清理未确认；基础断线保护保持".into());
            }
            return;
        }
        if install.is_none() {return;}
        c.routed_networks=self.routes.addresses().into_iter().filter(|s|direct_routes::is_network(s)).collect();
        let pending:HashSet<String>=wanted.difference(&c.routed_networks).cloned().collect();
        c.network_retries.record(&pending,&step.attempted,now);
        if !step.removed || c.routed_networks!=wanted {
            let error="直连网段尚未同步完成；基础断线保护保持，可重试恢复网络";
            c.network_routes_error=Some(error.into());self.report(c,error);
        } else {c.network_routes_error=None;}
        // The Mac's LAN may have changed which proxy networks are routed.
        if c.proxy.is_some() { self.sync_proxy(c); }
    }

    pub(super) fn repoint_routes(&self, c: &mut Core) -> bool {
        if !c.routes_need_repoint { return true; }
        if !c.physical_gateway.as_ref().is_some_and(|gateway| {
            self.follow_gateway(c, gateway, &c.config.physical_if)
                && self.routes.repoint_via(gateway, Some(&c.config.physical_if))
        }) {
            let error="路由仍待切换到当前网关；基础保护保持";
            c.network_routes_error=Some(error.into()); self.report(c,error); return false;
        }
        c.routes_need_repoint=false;
        true
    }

    pub(super) fn follow_gateway(&self, c: &Core, gateway: &str, interface: &str) -> bool {
        c.config.no_routes || c.config.test_active
            || crate::route_owner::follow(&c.support(), &c.config.boot_session, interface, gateway, false)
    }

    /// When the Mac's physical network changes, the session follows it,
    /// tunnel up or not (§28.1, §30.2). The kernel says when routes or
    /// addresses change (§32.15: no 5 s polling); a check every 60 s
    /// remains as the fallback.
    pub(super) fn watch_physical_network(self: &Arc<Self>, c: &mut Core) {
        if c.config.no_routes {
            return;
        }
        c.watching = true;
        let Ok((read_end, write_end)) = crate::child_io::pipe() else { return };
        c.watch_stop = Some(write_end);
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("ac-engine-netwatch".into()).stack_size(64 * 1024).spawn(move || {
            let watch = crate::route_watch::RouteWatch::new();
            loop {
                let wake = if let Some(watch) = &watch {
                    watch.wait(Duration::from_secs(60), Duration::from_millis(500), Some(read_end.as_raw_fd()))
                } else {
                    // A failed routing socket must not remove the fallback.
                    let mut stop = libc::pollfd { fd: read_end.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    unsafe { libc::poll(&mut stop, 1, 60_000) };
                    if stop.revents != 0 { crate::route_watch::Wake::Stopped } else { crate::route_watch::Wake::Timeout }
                };
                match wake {
                    crate::route_watch::Wake::Stopped => return,
                    _ => match weak.upgrade() {
                        Some(me) => {
                            me.send(Event::Availability((me.hooks.network_available)()));
                            let gateway_routes = matches!(wake, crate::route_watch::Wake::Changed { gateway_routes: true }) || watch.is_none();
                            me.send(Event::NetWatch { gateway_routes });
                        }
                        None => return,
                    },
                }
            }
        });
    }

    /// The trusted gate program and a running controller (§66.5). Errors are
    /// user-facing: egress protection never falls back to an unchecked tunnel.
    pub(super) fn start_egress(self: &Arc<Self>, c: &mut Core) -> Result<String, String> {
        let gate = if c.config.test_active {
            c.config.test_gate.clone().filter(|g| !g.is_empty()).ok_or_else(|| "出口保护组件缺失".to_string())?
        } else {
            let g = format!("{BUNDLED_DIR}/bin/alwaysconnect-gate");
            if !c.config.gate_signature_verified || !bundled_is_trusted(&g) {
                return Err("出口保护组件缺失或不可信，请重新安装后台服务".into());
            }
            g
        };
        let cfg = c.config.egress.clone().unwrap_or_default();
        let mut slot = self.egress.lock().expect("egress");
        match slot.as_ref() {
            Some(ctl) => ctl.update(cfg),
            None => {
                let hook = self.egress_probe.lock().expect("probe").clone().unwrap_or_else(|| std::sync::Arc::new(|_: &crate::egress_control::ProbeRequest, _| None));
                let support = c.support();
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let private = std::fs::symlink_metadata(&support).is_ok_and(|meta|
                        meta.is_dir() && (c.config.test_active || meta.uid() == 0));
                    if !private || std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o700)).is_err() {
                        return Err("出口保护需要后台服务的私有目录，请重新安装后台服务".into());
                    }
                }
                let ctl = crate::egress_control::Controller::start(&egress_socket(&support), cfg, hook).map_err(|e| format!("出口保护无法启动：{e}"))?;
                *slot = Some(ctl);
            }
        }
        let generation = c.generation + 1;
        let engine = Arc::downgrade(self);
        let ctl = slot.as_ref().expect("controller installed");
        ctl.watch_next_launch(Box::new(move || {
            if let Some(engine) = engine.upgrade() { engine.send(Event::EgressGateLost(generation)); }
        }));
        if let Some(proxy) = &c.proxy {
            proxy.routing.set_egress(Some(ctl.relay_gate()), false);
        }
        Ok(gate)
    }

    pub(super) fn recover_lost_gate(self: &Arc<Self>, c: &mut Core, generation: u64) {
        if generation != c.generation || c.stop_requested || c.recovery_suspended() || !c.child_alive()
            || self.egress.lock().expect("egress").as_ref().is_none_or(|ctl| ctl.has_peer()) {
            return;
        }
        let pid = c.child.as_ref().expect("live child").pid;
        c.gate_lost = true;
        c.tunnel_if = None;
        self.update_forwarder(c);
        if c.config.drop_protection {
            if let Some((tun, gateways)) = c.last_pf.clone() {
                self.load_pf(c, Some(tun), gateways, false);
            }
        }
        self.report(c, "出口保护闸门已停止，正在重新连接");
        // HUP preserves the VPN cookie. The regular child-exit path owns the
        // retry and backoff. A manual stop still takes precedence.
        unsafe { libc::kill(pid, libc::SIGHUP) };
        self.after(2.0, Event::StopKill { pid, generation });
    }

    pub(super) fn egress_invalidate(&self) {
        if let Some(ctl) = self.egress.lock().expect("egress").as_ref() {
            ctl.invalidate();
        }
    }

    pub(super) fn stop_split(&self, c: &mut Core) {
        c.watching = false;
        if let Some(stop) = c.watch_stop.take() {
            unsafe { libc::write(stop.as_raw_fd(), [1u8].as_ptr() as *const libc::c_void, 1) };
        }
        c.routed_networks.clear();
        c.network_routes_error=None;
        self.stop_proxy(c);
        c.reroute.take();
        if let Some(f) = c.forwarder.take() {
            f.stop();
        }
        if !self.routes.remove_all() {
            let error="直连路由清理未确认；可重试恢复网络";
            c.route_error=Some(error.into());self.report(c,error);
        }
        c.split_addresses.clear();
        c.tunnel_lease = None;
        self.gate.forget();
        c.reset_direct_retries();
        if c.last_error.as_deref()==Some(SPLIT_CAPACITY_ERROR) {c.last_error=None;}
        c.split_needs_sync = false;
    }

    /// OpenConnect keeps the script-tun device and does not call either
    /// reconnect hook. The old device alone is no proof of a live transport.
    pub(super) fn begin_script_tun_reconnect(&self, c: &mut Core) {
        let _ = self.settle_tunnel_stability(c);
        self.retire_datagram(c);
        c.cstp_dns = Default::default();
        c.tunnel_retrying = true;
        c.proxy_routes_ready = false;
        c.tunnel_if = None;
        c.tunnel_dns.clear();
        self.egress_invalidate();
        self.apply_base_pf(c);
        self.update_forwarder(c);
        if c.proxy.is_some() {
            self.sync_proxy(c);
        }
        self.report(c, "隧道断了，正在重连…");
        c.request_reroute(crate::reroute::CONNECTION);
    }

    pub(super) fn finish_script_tun_reconnect(&self, c: &mut Core) {
        c.tunnel_retrying = false;
        c.pf_needs_load |= c.config.drop_protection;
        if (c.config.no_routes || c.physical_gateway.is_some()) && self.reconfirm_tunnel(c) {
            if let Some((tun, gateways)) = c.last_pf.clone() {
                self.load_pf(c, Some(tun), gateways, c.last_allow_direct_egress);
            }
            self.route_networks_direct(c);
        } else {
            self.update_forwarder(c);
        }
        if c.tunnel_if.is_some() {
            let _ = self.settle_tunnel_stability(c);
            c.cookie_fallback_used = false;
            c.force_password_once = false;
            c.transient_password_in_flight = false;
            c.captured_cookie_in_attempt = false;
            c.transient_password_attempted_at = None;
            c.silent_since = None;
            c.transient_since = None;
            c.transient_attempts = 0;
            c.tunnel_connected_at_ms = Some(self.now_ms());
            c.server_disconnected = false;
            c.server_disconnect_reason = None;
            c.request_reroute(crate::reroute::CONNECTION);
        }
        let detail = if c.tunnel_if.is_some() { "tunnel up" } else { TUNNEL_NEGOTIATED };
        self.report(c, c.problem().unwrap_or(detail));
    }

    pub(super) fn handle_hook(self: &Arc<Self>, c: &mut Core, payload: &str) {
        let mut parts = payload.split(' ').filter(|p| !p.is_empty());
        let Some(event) = parts.next() else { return };
        let pairs: Vec<(&str, &str)> = parts.filter_map(|p| p.split_once('=')).collect();
        match event {
            "connect" => {
                self.cancel(c, Timer::ConnectHook);
                c.connect_hook_deadline_ms = None;
                if self.lost_routes_in_login(c) { return; }
                let hook_start = Instant::now();
                c.unhooked_attempts = 0;
                c.silent_since = None;
                self.egress_invalidate();
                c.tunnel_dns.clear();
                c.tunnel_dns_domains.clear();
                let mut tun = None;
                let mut gateway = None;
                for (k, v) in &pairs {
                    match *k {
                        "tun" => tun = Some(v.to_string()),
                        "gateway" => gateway = Some(v.to_string()),
                        "phys" if !v.is_empty() => {
                            if c.config.physical_if != *v { c.need_repoint(); }
                            c.config.physical_if = v.to_string();
                        }
                        "dns" => c.tunnel_dns = v.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect(),
                        "dnsdomains" => c.tunnel_dns_domains = dns_domains(v),
                        "lanex" => {
                            c.gateway_lan_excludes =
                                v.split(',').filter(|x| crate::network_guard::is_cidr(x)).map(str::to_string).collect();
                            self.guard.note_gateway_networks(&self.holder, &c.gateway_lan_excludes);
                        }
                        "physgw" if is_ipv4(v) => {
                            let previous = c.physical_gateway.replace(v.to_string());
                            // A fresh connect on a different network: this
                            // session's routes still point at the old router.
                            if previous.as_deref() != Some(*v) {
                                c.need_repoint();
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(ip) = self.physical_local_ip(&c.config.physical_if, c.physical_gateway.as_deref()) {
                    c.physical_local_ip = Some(ip);
                }
                if c.config.login_port.is_some() {
                    let peer = c.config.relay.as_ref().map(|relay| relay.gateway_ip.clone()).or_else(|| gateway.clone());
                    let Some(peer) = peer.filter(|ip| network_guard::is_ip(ip)
                        && (!c.config.drop_protection || c.config.login_gateways.contains(ip))) else {
                        c.tunnel_if = None;
                        c.tunnel_retrying = true;
                        self.require_login_hold(c);
                        self.report(c, "网关地址未获准，登录保护保持");
                        return;
                    };
                    if !c.config.login_gateways.contains(&peer) { c.config.login_gateways.push(peer.clone()); }
                    if !c.config.no_routes && !c.config.test_active && tun.as_deref().is_some_and(|t| t.starts_with("utun")) {
                        if let Err(error) = crate::login_cache::remember(&c.support(), &c.config.login_host,
                            c.config.login_port.unwrap(), &peer) {
                            let _ = writeln!(std::io::stderr(), "gateway cache write failed: {:?}", error.kind());
                        }
                    }
                    gateway = Some(peer);
                }
                self.log_path(c, "tunnel", tun.as_deref());
                c.hook_fired = true;
                c.connect_hook_timeouts = 0;
                c.router_lost = false;
                c.cookie_fallback_used = false;
                c.force_password_once = false;
                c.transient_password_in_flight = false;
                c.captured_cookie_in_attempt = false;
                c.transient_password_attempted_at = None;
                c.silent_since = None;
                c.transient_since = None;
                c.transient_attempts = 0;
                if c.last_error.as_deref().and_then(login_failure_detail).is_some() {
                    c.last_error = None;
                }
                if let Some(servers) = c.cstp_dns.accepted() {
                    c.tunnel_dns = servers.to_vec();
                }
                c.tunnel_retrying = false;
                if c.manages_split_dns() {
                    c.local_dns = if c.config.no_routes { Vec::new() } else { (self.hooks.local_dns)(&c.config.physical_if) };
                }
                c.tunnel_if = tun.clone();
                self.remember_tunnel(c);
                self.update_forwarder(c);
                self.cancel(c, Timer::ApprovalTimeout);
                self.cancel(c, Timer::ApprovalUnanswered);
                c.approval_probe_deadline_ms = None;
                c.approval_unanswered_armed = false;
                c.credential_sent_awake_ms = None;
                c.unanswered_since_ms = None;
                c.expired_approvals = 0;
                c.declined_approvals = 0;
                c.episode_retries = 0;
                c.in_drop_episode = false;
                c.tunnel_connected_at_ms = Some(self.now_ms());
                c.driver.on_connected_keeping_backoff();
                let allow = c.config.allow_direct_egress_when_connected;
                let guard_start = Instant::now();
                self.load_pf(c, tun, gateway.into_iter().collect(), allow);
                if c.tunnel_if.is_some() && !(c.config.drop_protection && c.pf_needs_load) {
                    c.direct_certificate_error = None;
                }
                network_guard::log(&format!("connect hook: preparation_ms={} guard_and_split_ms={}",
                    guard_start.duration_since(hook_start).as_millis(), guard_start.elapsed().as_millis()));
                self.retire_datagram(c);
                self.report(c, c.problem().unwrap_or("tunnel up"));
                crate::skywalk_residuals::refresh_async(true);
                self.route_networks_direct(c);
                c.request_reroute(crate::reroute::CONNECTION);
                if c.protected_sites.is_some() {
                    c.request_reroute(crate::reroute::PROTECTION);
                }
            }
            "attempt-reconnect" => {
                // openconnect is retrying inside the same process (§28.1).
                let _ = self.settle_tunnel_stability(c);
                c.proxy_routes_ready = false;
                let repeated = std::mem::replace(&mut c.tunnel_retrying, true);
                self.tunnel_broke(c, repeated);
                if c.proxy.is_some() { self.sync_proxy(c); }
                c.cstp_dns = Default::default();
                c.tunnel_if = None;
                self.require_login_hold(c);
                self.update_forwarder(c);
                let phys = pairs.iter().find(|(k, v)| *k == "phys" && !v.is_empty()).map(|(_, v)| v.to_string());
                let gw = pairs.iter().find(|(k, v)| *k == "physgw" && is_ipv4(v)).map(|(_, v)| v.to_string());
                if let (Some(gw), Some(phys)) = (gw, phys) {
                    if Some(&gw) != c.physical_gateway.as_ref() || phys != c.config.physical_if {
                        self.follow_network(c, &gw, &phys, false);
                    }
                }
                if !c.config.no_routes { self.refresh_network(c); }
                self.question_network(c);
                self.report(c, "隧道断了，正在重连…");
                c.request_reroute(crate::reroute::CONNECTION);
            }
            "reconnect" => {
                c.tunnel_retrying = false;
                if !c.config.no_routes { self.refresh_network(c); }
                c.tunnel_if = pairs.iter().find(|(k,v)| *k == "tun" && !v.is_empty()).map(|(_,v)| v.to_string())
                    .or_else(|| c.last_pf.as_ref().map(|p| p.0.clone()));
                if let Some(servers) = c.cstp_dns.for_reconnect_hook() {
                    c.tunnel_dns = servers.to_vec();
                } else if let Some((_, dns)) = pairs.iter().find(|(k,_)| *k == "dns") {
                    c.tunnel_dns = dns.split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect();
                }
                c.tunnel_dns_domains = pairs.iter().find(|(key, _)| *key == "dnsdomains")
                    .map_or_else(Vec::new, |(_, domains)| dns_domains(domains));
                self.remember_tunnel(c);
                if !self.confirm_routes(c) {
                    c.tunnel_if = None;
                    self.require_login_hold(c);
                    self.update_forwarder(c);
                    self.report(c, "隧道已重连，正在核对路由；断线保护保持");
                    return;
                }
                self.update_forwarder(c);
                if let Some((_, gateways)) = c.last_pf.clone() {
                    let allow = c.last_allow_direct_egress;
                    self.load_pf(c, c.tunnel_if.clone(), gateways, allow);
                }
                if c.tunnel_if.is_some() && !(c.config.drop_protection && c.pf_needs_load) {
                    c.direct_certificate_error = None;
                }
                self.route_networks_direct(c);
                c.tunnel_connected_at_ms = Some(self.now_ms());
                c.server_disconnected = false;
                c.server_disconnect_reason = None;
                self.report(c, "tunnel up");
                crate::skywalk_residuals::refresh_async(true);
                c.request_reroute(crate::reroute::CONNECTION);
            }
            _ => {}
        }
    }

    // MARK: pf and manual stop

    pub(super) fn load_pf(&self, c: &mut Core, tunnel_if: Option<String>, gateway_ips: Vec<String>, allow_direct_egress: bool) {
        if self.is_stopping(c) {return;}
        let Some(tun)=tunnel_if.filter(|_|!gateway_ips.is_empty()) else {
            let error="pf 兜底未生效：缺少隧道接口或网关 IP";c.pf_error=Some(error.into());self.report(c,error);return;
        };
        // Keep the current intent even when an OS operation fails, so later
        // events can retry without relying on another connect hook.
        c.last_pf=Some((tun.clone(),gateway_ips.clone()));
        c.last_allow_direct_egress=allow_direct_egress && !c.recovery_suspended();
        if !self.apply_base_pf(c) {return;}
        if c.forwarder.is_some() && !self.sync_split_routes(c) {return;}
        c.pf_error=None;
    }

    /// Retryable mandatory work, separate from optional split convergence so
    /// either network refresh or DNS acknowledgement can recover it safely.
    pub(super) fn apply_base_pf(&self, c: &mut Core) -> bool {
        if self.is_stopping(c) {return false;}
        if c.config.drop_protection && c.config.login_port.is_some()
            && (c.tunnel_retrying || c.tunnel_if.is_none() || c.recovery_suspended()) {
            c.pf_needs_load = !self.require_login_hold(c);
            return !c.pf_needs_load;
        }
        if !c.config.drop_protection {c.pf_needs_load=false;c.pf_error=None;return true;}
        let Some((tun,gateway_ips))=c.last_pf.clone() else {return false;};
        c.pf_needs_load=true;
        let split=c.forwarder.is_some();
        let own_dns=c.manages_split_dns();
        let connected=c.last_allow_direct_egress&&!own_dns&&!c.recovery_suspended();
        let mut tunnel_dns_servers = c.tunnel_dns.clone();
        if let Some(forwarder) = &c.forwarder { tunnel_dns_servers.extend(forwarder.plain_tunnel_dns()); }
        let allow_networks = c.pf_allow_networks(!self.guard.is_lan_closed_locked(), &direct_routes::local_vm_networks());
        let inputs=Inputs {tunnel_if:tun,gateway_ips,physical_if:c.config.physical_if.clone(),allow_networks,local_dns_servers:c.local_dns.clone(),tunnel_dns_servers,direct_table:split,strict_dns:own_dns,block_direct:split,login_port:c.config.login_port,..Inputs::default()};
        // The base guard is mandatory. Optional routing, journaling and table
        // failures may disable bypasses, never the physical blocking policy.
        if let Some(error)=self.guard.apply(&self.holder,connected,&inputs) {c.pf_error=Some(error.clone());self.report(c,&error);return false;}
        c.pf_needs_load=false;
        c.last_pf_audit=Instant::now();
        if split {c.split_needs_sync=true;}
        c.pf_error=None;true
    }

    pub(super) fn rearm_direct_after_sync(&self,c:&mut Core)->bool {
        if !c.config.drop_protection || self.is_stopping(c) {return true;}
        if c.config.login_port.is_some() && (c.tunnel_if.is_none() || c.tunnel_retrying) { return true; }
        // Route/PF cleanup may converge while offline; only restoration may
        // reopen optional bypasses. Mandatory base protection still retries.
        if c.recovery_suspended() {return true;}
        match self.guard.set_direct_blocked(&self.holder, false) {
            network_guard::DirectToggleOutcome::NoRecord => c.last_pf.is_none(),
            network_guard::DirectToggleOutcome::OtherHolder
            | network_guard::DirectToggleOutcome::NoChange
            | network_guard::DirectToggleOutcome::Applied(None) => true,
            network_guard::DirectToggleOutcome::Applied(Some(error)) => {
                c.pf_error = Some(error.clone());
                self.report(c, &error);
                false
            }
        }
    }

    pub(super) fn remember_tunnel(&self, c: &mut Core) {
        if c.tunnel_if.is_some() {
            if let Some(live) = self.child_pid.lock().unwrap().as_mut() {
                if live.generation == c.generation { live.has_tunnel = true; }
            }
        }
        c.tunnel_lease = c.tunnel_if.as_ref().and_then(|name| interface_index(name)
            .map(|index| TunnelLease { name: name.clone(), index, generation: c.generation, confirmed_at: Instant::now() }));
        if c.tunnel_lease.is_some() && c.last_error.as_deref()==Some(TUNNEL_RECONFIRM_ERROR) { c.last_error=None; }
    }

    /// A short physical outage need not make openconnect reconnect. Re-arm
    /// only the exact interface previously confirmed by this live child.
    pub(super) fn reconfirm_tunnel(&self, c: &mut Core) -> bool {
        if c.recovery_suspended() || c.stop_requested || c.tunnel_retrying || !c.hook_fired { return false; }
        let Some(lease) = &c.tunnel_lease else { return false };
        if !c.child.as_ref().is_some_and(|child| child.alive.load(Ordering::SeqCst)
            && child.generation == lease.generation && c.generation == lease.generation)
            || interface_index(&lease.name) != Some(lease.index) {
            c.tunnel_if=None;
            self.update_forwarder(c);
            if c.last_error.as_deref()!=Some(TUNNEL_RECONFIRM_ERROR) {
                c.last_error=Some(TUNNEL_RECONFIRM_ERROR.into()); self.report(c,TUNNEL_RECONFIRM_ERROR);
            }
            return false;
        }
        if c.tunnel_if.as_ref() == Some(&lease.name) { return false; }
        if !self.confirm_routes(c) { return false; }
        c.tunnel_if = Some(lease.name.clone());
        if c.last_error.as_deref()==Some(TUNNEL_RECONFIRM_ERROR) { c.last_error=None; }
        self.update_forwarder(c);
        true
    }

    pub(super) fn confirm_routes(&self, c: &Core) -> bool {
        c.config.no_routes || c.config.test_active || c.physical_gateway.as_ref()
            .is_some_and(|gateway| crate::route_owner::follow(
                &c.support(), &c.config.boot_session, &c.config.physical_if, gateway, true,
            ))
    }

    /// Use the existing network watcher and fallback, never a packet or DNS
    /// worker. A correct route costs no write. If another owner replaced it,
    /// withdraw our dynamic permission before retrying an exclusive install.
    pub(super) fn audit_direct_routes(&self, c: &mut Core, gateway: &str, interface: &str) {
        if self.is_stopping(c) || !c.route_audit_due() { return; }
        c.last_route_audit = Instant::now();
        let Some(stale) = self.routes.drift(gateway, interface) else { return; };
        c.route_audit_pending = false;
        if stale.is_empty() { return; }
        let affected: Vec<_> = stale.iter().filter(|ip| c.split_addresses.contains(*ip)).cloned().collect();
        if !self.guard.remove_direct(&affected) {
            self.suspend_dynamic_direct(c);
            c.split_needs_sync = true;
            return;
        }
        for ip in &affected { c.split_addresses.remove(ip); }
        if !self.routes.repoint_entries(&stale, gateway, Some(interface)) {
            c.routes_need_repoint = true;
            c.split_needs_sync = true;
            c.network_routes_error = Some("直连路由仍待核对当前网关".into());
            self.suspend_dynamic_direct(c);
            return;
        }
        self.sync_split_routes(c);
        self.route_networks_direct(c);
    }

    /// Configd can change DNS without a routing event or a different router.
    /// All watchers feed this one reducer path. It reads the facts; only news,
    /// a repair whose turn has come or the minute's route audit goes further.
    pub(super) fn physical_local_ip(&self, interface: &str, router: Option<&str>) -> Option<std::net::Ipv4Addr> {
        #[cfg(test)]
        if let Some(hook) = self.local_ip_hook.lock().unwrap().clone() {
            return hook(interface);
        }
        let router_ip = router.and_then(|r| r.parse::<std::net::Ipv4Addr>().ok());
        crate::route_owner::local_addr::interface_ipv4_for_router(interface, router_ip)
    }

    pub(super) fn refresh_network(&self, c: &mut Core) {
        if self.is_stopping(c) { return; }
        let path = (self.hooks.physical_network)(&c.network_wish());
        let observed_local_ip = path.as_ref().and_then(|(gateway, interface)| self.physical_local_ip(interface, Some(gateway)));
        // Preserve the last known local IP when DHCP renewal briefly leaves
        // the same (gateway, interface) without an IPv4 address so the new IP
        // still triggers `same_net_ip_changed` (R2-2B).
        let local_ip = observed_local_ip.or_else(|| {
            path.as_ref()
                .filter(|(gateway, interface)| {
                    c.physical_gateway.as_ref() == Some(gateway) && c.config.physical_if == *interface
                })
                .and_then(|_| c.physical_local_ip)
        });
        let dns = path.as_ref().filter(|_| c.manages_split_dns()).map(|(_, interface)| (self.hooks.local_dns)(interface)).unwrap_or_default();
        let tunnel_present = c.tunnel_lease.as_ref().is_some_and(|lease| interface_index(&lease.name) == Some(lease.index));
        let facts = NetworkFacts { path: path.clone(), local_ip, dns: dns.clone(), tunnel_present };
        let followed = match &path {
            Some((gateway, interface)) => c.physical_gateway.as_ref() == Some(gateway) && c.config.physical_if == *interface
                && c.physical_local_ip == local_ip
                && (!c.manages_split_dns() || c.local_dns == dns),
            None => c.physical_gateway.is_none() && c.physical_local_ip.is_none() && c.tunnel_if.is_none() && c.local_dns.is_empty(),
        };
        if c.network_facts.as_ref() != Some(&facts) || !followed {
            c.network_facts = Some(facts);
            c.repair = Repair::default();
        } else if c.take_repair_turn(Instant::now()) {
            let astray = self.routes.astray();
            if !c.routes_need_repoint && !astray.is_empty() { self.routes.remove(&astray); }
        } else if !c.route_audit_due() && !c.pf_audit_due() { return; }
        // Watcher/fallback events are protection retry opportunities even
        // without fresh physical facts. Optional work has its own gates.
        let mut tried_pf = false;
        if c.pf_needs_load {
            tried_pf = true;
            self.apply_base_pf(c);
        }
        if c.pf_audit_due() {
            c.last_pf_audit = Instant::now();
            if let Some(error) = self.guard.audit_pf(&self.holder) {
                c.pf_needs_load = true;
                c.pf_error = Some(error.clone());
                self.report(c, &error);
            }
        }
        if c.recovery_suspended() {
            if c.split_needs_sync { self.sync_split_routes(c); }
            if c.network_routes_error.is_some() || c.routes_need_repoint { self.route_networks_direct(c); }
        }
        let Some((gateway, interface)) = path else {
            if c.physical_gateway.is_some() || c.physical_local_ip.is_some() || c.tunnel_if.is_some() || !c.local_dns.is_empty() {
                c.proxy_routes_ready = false;
                c.physical_gateway = None;
                c.physical_local_ip = None;
                if let Some(proxy) = &c.proxy {
                    proxy.reset_dead_upstreams();
                    crate::split_proxy::managed::shared().physical_network_lost(&proxy.routing);
                }
                c.tunnel_if = None;
                c.local_dns.clear();
                self.update_forwarder(c);
                if let Some((tun, gws)) = c.last_pf.clone() {
                    self.load_pf(c, Some(tun), gws, false);
                }
                self.report(c, "正在重新确认网络；断线保护保持");
                c.request_reroute(crate::reroute::NETWORK);
            }
            return;
        };
        let path_changed = c.physical_gateway.as_ref() != Some(&gateway) || c.config.physical_if != interface;
        let same_net_ip_changed = !path_changed && c.physical_local_ip.is_some() && local_ip.is_some() && c.physical_local_ip != local_ip;
        if path_changed || same_net_ip_changed {
            if same_net_ip_changed {
                let now = Instant::now();
                if !c.addr_refresh_budget.try_acquire(now) {
                    let wait = c.addr_refresh_budget.cooldown(now).unwrap_or(Duration::from_secs(5)).max(Duration::from_secs(1));
                    network_guard::log(&format!("[route] address-change refresh throttled on {interface}, cooldown {:.0}s", wait.as_secs_f64()));
                    // Leave `physical_local_ip` at the prior value and mark
                    // `routes_need_repoint` so the existing repair backoff retries
                    // once the flapping settles without spawning extra timers.
                    c.need_repoint();
                    return;
                }
            }
            c.physical_local_ip = local_ip;
            self.follow_network(c, &gateway, &interface, true);
            if let Some(proxy) = &c.proxy { proxy.reset_dead_upstreams(); }
            c.request_reroute(crate::reroute::NETWORK);
            return;
        }
        if let Some(ip) = local_ip {
            if c.physical_local_ip != Some(ip) {
                c.physical_local_ip = Some(ip);
                c.need_repoint();
            }
        }
        let reconfirmed = self.reconfirm_tunnel(c);
        self.audit_direct_routes(c, &gateway, &interface);
        if reconfirmed {
            if let Some((tun, gateways)) = c.last_pf.clone() {
                self.load_pf(c, Some(tun), gateways, c.last_allow_direct_egress);
            }
        } else if c.pf_needs_load && !tried_pf {
            self.apply_base_pf(c);
        }
        if c.split_needs_sync {self.sync_split_routes(c);}
        if c.network_routes_error.is_some() || c.routes_need_repoint ||
            (!c.proxy_routes_ready && c.hook_fired && !c.tunnel_retrying && !c.pf_needs_load && !c.recovery_suspended()) {
            self.route_networks_direct(c);
        }
        if c.manages_split_dns() {
            if dns != c.local_dns {
                c.local_dns = dns;
                self.update_forwarder(c);
                if let Some((tun, gws)) = c.last_pf.clone() {
                    let allow = c.last_allow_direct_egress;
                    self.load_pf(c, Some(tun), gws, allow);
                }
                c.request_reroute(crate::reroute::NETWORK);
            }
        }
        if reconfirmed {
            self.report(c, c.problem().unwrap_or("网络已恢复，继续使用当前 VPN"));
            c.request_reroute(crate::reroute::CONNECTION);
        }
    }

    /// The physical network changed under a live session (§28.1).
    pub(super) fn follow_network(&self, c: &mut Core, gateway: &str, interface: &str, move_gateway_route: bool) {
        if self.is_stopping(c) { return; }
        c.cstp_dns.retire_listener();
        self.retire_datagram(c);
        c.reset_direct_retries();
        network_guard::log(&format!("network changed: now via {interface}"));
        c.dead_probes = 0;
        c.dead_router = None;
        c.physical_gateway = Some(gateway.to_string());
        c.config.physical_if = interface.to_string();
        if move_gateway_route && c.recovery_suspended() && !self.follow_gateway(c, gateway, interface) {
            network_guard::log("CLIOrchestrator: gateway route move remains pending");
        }
        if self.is_stopping(c) { return; }
        // The session's direct routes (the split's addresses and the
        // direct networks, §40.1) go via the new router.
        c.proxy_routes_ready = false;
        c.need_repoint();
        if let Some(proxy) = &c.proxy {
            crate::split_proxy::managed::shared().physical_network_lost(&proxy.routing);
        }
        c.tunnel_if = None;
        if c.manages_split_dns() {
            c.local_dns = if c.config.no_routes { Vec::new() } else { (self.hooks.local_dns)(interface) };
        }
        if self.is_stopping(c) { return; }
        self.reconfirm_tunnel(c);
        if self.is_stopping(c) { return; }
        self.update_forwarder(c);
        if self.is_stopping(c) { return; }
        self.sync_split_routes(c);
        if self.is_stopping(c) { return; }
        self.route_networks_direct(c);
        if self.is_stopping(c) { return; }
        if let Some((tun, gws)) = c.last_pf.clone() {
            // pf passes the gateway on the physical interface.
            let allow = c.last_allow_direct_egress;
            self.load_pf(c, Some(tun), gws, allow);
        }
        if self.is_stopping(c) { return; }
        let check = self.check_paths(c, "换网", false);
        if self.is_stopping(c) { return; }
        if !check.healthy {
            c.stale_route_failures = c.stale_route_failures.saturating_add(1);
            if c.stale_route_failures >= 3 {
                let msg = "当前网络路由未能自动修复，可重新连接或点击恢复网络";
                c.last_error = Some(msg.to_owned());
                self.report(c, msg);
            } else {
                c.need_repoint();
                self.report(c, "网络已更新，路由仍在重建；断线保护保持");
            }
            return;
        }
        c.stale_route_failures = 0;
        self.report(c, if c.tunnel_if.is_some() { "网络已更新，继续使用当前 VPN" } else { "网络已更新，等待确认 VPN 接口；断线保护保持" });
    }
}
