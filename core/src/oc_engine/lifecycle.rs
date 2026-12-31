//! Session events, retries and shutdown.

use super::*;
use direct_gate::Access;

mod process;

impl Core {
    pub(super) fn retry_now_allowed(&self) -> bool {
        self.respawn_waiting && !self.stop_requested && self.child.is_none() && !self.finished && !self.network.paused
    }

    /// A cancelled child is unavailable even after the physical path returns.
    /// Mandatory protection/retirement continues; optional permissions do not.
    pub(super) fn recovery_suspended(&self) -> bool {
        self.network.paused || self.resume_after_exit || self.gate_lost
    }

    pub(super) fn support(&self) -> PathBuf {
        PathBuf::from(&self.config.support_dir)
    }

    pub(super) fn manual_flag_path(&self) -> PathBuf {
        self.support().join("manual-disconnect")
    }

    pub(super) fn child_alive(&self) -> bool {
        self.child.as_ref().is_some_and(|c| c.alive.load(Ordering::SeqCst))
    }

    pub(super) fn approval_unanswered_after_sleep_secs(&self) -> f64 {
        self.config.approval_unanswered_secs.filter(|v| *v > 0.0).unwrap_or(APPROVAL_UNANSWERED_AFTER_SLEEP_SECS)
    }

    pub(super) fn approval_unanswered_awake_secs(&self) -> f64 {
        self.config.approval_unanswered_awake_secs.filter(|v| *v > 0.0).unwrap_or(APPROVAL_UNANSWERED_AWAKE_SECS)
    }

    pub(super) fn connect_hook_timeout_secs(&self) -> f64 {
        self.config.connect_hook_timeout_secs.filter(|v| *v > 0.0).unwrap_or(CONNECT_HOOK_TIMEOUT_SECS)
    }

    pub(super) fn stable_tunnel_secs(&self) -> f64 {
        self.config.stable_tunnel_secs.filter(|v| *v > 0.0).unwrap_or(STABLE_TUNNEL_SECS)
    }
}

impl Shared {
    pub(super) fn now_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = self.clock.lock().unwrap().as_ref() {
            return clock();
        }
        sleep_clock_ms()
    }

    pub(super) fn awake_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = self.awake_clock.lock().unwrap().as_ref() {
            return clock();
        }
        awake_clock_ms()
    }
    pub(super) fn stop_kill_grace(c: &Core) -> f64 {
        if c.hook_fired || c.tunnel_if.is_some() { 3.0 } else { 1.0 }
    }

    pub(super) fn is_stopping(&self, c: &Core) -> bool {
        c.stop_requested || self.stopping.load(Ordering::SeqCst)
    }

    pub(super) fn install_manual_flag_file(&self) -> bool {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(dir) = self.manual_flag_path.parent() {
            let _ = std::fs::create_dir_all(dir);
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        std::fs::OpenOptions::new()
            .write(true).create(true).truncate(true).mode(0o600)
            .open(&self.manual_flag_path)
            .is_ok()
    }

    pub(super) fn signal_child_stop(self: &Arc<Self>, keep_session: bool) {
        let target = {
            let mut slot = self.child_pid.lock().unwrap();
            let Some(live) = slot.as_mut() else { return };
            if !live.alive.load(Ordering::SeqCst) || live.stop_signaled { return; }
            live.stop_signaled = true;
            (live.pid, live.generation, Arc::clone(&live.alive), live.has_tunnel)
        };
        let (pid, generation, alive, has_tunnel) = target;
        unsafe { libc::kill(pid, if keep_session { libc::SIGHUP } else { libc::SIGTERM }) };
        let grace = if has_tunnel { 3.0 } else { 1.0 };
        let started = crate::threads::start("ac-stop-kill", 32 * 1024, move || {
            let deadline = Instant::now() + Duration::from_secs_f64(grace);
            while Instant::now() < deadline {
                if !alive.load(Ordering::SeqCst) { return; }
                std::thread::sleep(Duration::from_millis(50));
            }
            if alive.load(Ordering::SeqCst) {
                Engine::kill_child_group(pid);
            }
        });
        if started.is_err() {
            if let Some(live) = self.child_pid.lock().unwrap().as_mut().filter(|l| l.generation == generation) {
                live.kill_unarmed = true;
            }
        }
    }

    pub(super) fn publish(&self, c: &Core) {
        let tunnel_ready = c.tunnel_if.is_some() && !c.tunnel_retrying && !c.recovery_suspended() && !c.stop_requested;
        let (split_hits, saturated) = {
            let ledger = self.gate.ledger();
            (if c.forwarder.is_some() { ledger.hits.clone() } else { Vec::new() }, ledger.policy.is_saturated())
        };
        let info = Info {
            tunnel_if: c.last_pf.as_ref().map(|p| p.0.clone()),
            gateway_ips: c.last_pf.as_ref().map(|p| p.1.clone()).unwrap_or_default(),
            physical_if: c.config.physical_if.clone(),
            tunnel_dns: c.tunnel_dns.clone(),
            episode_retries: c.episode_retries,
            last_error: c.last_error.clone(),
            pf_error: c.pf_error.clone().or_else(||c.route_error.clone()).or_else(||c.network_routes_error.clone()),
            last_terminal: c.last_terminal.map(|t| t as i32),
            split_running: c.forwarder.is_some(),
            dns_source: c.forwarder.as_ref().map(|f| Arc::downgrade(f.inner())).unwrap_or_default(),
            proxy_source: c.proxy.as_ref().map(|p| Arc::downgrade(&p.routing)).unwrap_or_default(),
            proxy_tun: c.proxy.as_ref().and_then(|p| p.status_checker()).unwrap_or_default(),
            tunnel_ready,
            child_alive: c.child_alive(),
            verified_incident: (tunnel_ready && c.hook_fired && c.child_alive() && !c.finished && c.direct_certificate_error.is_none()
                && c.driver.state == SessionStatus::Connected && !(c.config.drop_protection && c.pf_needs_load))
                .then_some(c.certificate_incident),
            retry_allowed: c.retry_now_allowed(),
            split_hits,
            split_warning: if saturated {Some(SPLIT_CAPACITY_ERROR.into())}else{c.direct_retry_warning.clone()},
            split_addresses: if c.forwarder.is_some() { c.split_addresses.len() } else { 0 },
            direct_networks: c.direct_networks(),
            tail: c.tail.clone(),
            challenge: c.challenge.pending.clone(),
        };
        *self.info.lock().unwrap() = info;
    }

    pub(super) fn send(&self, e: Event) {
        self.inbox.send(e);
    }

    pub(super) fn timer(self: &Arc<Self>, c: &mut Core, timer: Timer, after: f64) {
        let token = self.timer_seq.fetch_add(1, Ordering::SeqCst) + 1;
        c.tokens[timer as usize] = token;
        self.timers.schedule(
            self,
            timer::TimerKey::Named(timer),
            after,
            Event::Fire { timer, token },
        );
    }

    pub(super) fn cancel(&self, c: &mut Core, timer: Timer) {
        c.tokens[timer as usize] = 0;
        self.timers.cancel(timer::TimerKey::Named(timer), &self.inbox);
    }

    pub(super) fn after(self: &Arc<Self>, secs: f64, event: Event) {
        let key = match &event {
            Event::OfflineDeadline(_) => timer::TimerKey::OfflineDeadline,
            Event::NetWatch { .. } => timer::TimerKey::NetWatch,
            Event::StopKill { pid, generation } => timer::TimerKey::StopKill {
                pid: *pid,
                generation: *generation,
            },
            _ => self.timers.next_once_key(),
        };
        self.timers.schedule(self, key, secs, event);
    }

    pub(super) fn run(self: Arc<Self>) {
        let mut last_notice = None;
        loop {
            self.timers.deliver_due_fallback(&self.inbox);
            let deadline = self.timers.fallback_next_due();
            let Some((event, waited)) = self.inbox.recv_until(deadline) else {
                continue;
            };
            // The thread has fallen behind: said once a minute, so that the
            // next such incident can be read from the log (§134.3).
            if waited > Duration::from_secs(2) && last_notice.is_none_or(|at: Instant| at.elapsed() > Duration::from_secs(60)) {
                last_notice = Some(Instant::now());
                network_guard::log(&format!("[engine] behind: an event waited {:.1} s", waited.as_secs_f64()));
                crate::event_history::record(crate::event_history::Code::EngineBehind, None, None);
            }
            let mut c = self.core.lock().unwrap();
            #[cfg(test)]
            if let Event::Barrier(done) = event {
                self.publish(&c);
                self.settle_gate(&c);
                let _ = done.send(());
                continue;
            }
            self.handle(&mut c, event);
            self.note_capacity(&mut c);
            self.schedule_repair(&mut c);
            self.publish(&c);
            self.settle_gate(&c);
            if c.released && c.finished && !c.child_alive() {
                self.timers.shutdown();
                return;
            }
        }
    }

    pub(super) fn handle(self: &Arc<Self>, c: &mut Core, event: Event) {
        match event {
            Event::Start => {
                // A stop asked for meanwhile has gone ahead of it.
                if c.stop_requested { return; }
                c.network.start();
                self.begin(c);
            }
            Event::Availability(available) => self.network_event(c, None, available),
            Event::OfflineDeadline(token) => self.network_event(c, Some(token), (self.hooks.network_available)()),
            Event::OfflineRecheck(epoch) => {
                if epoch == c.offline_recheck_epoch && c.network.paused && !c.stop_requested && !c.finished {
                    if (self.hooks.network_available)() { self.network_event(c, None, true); }
                    else { self.schedule_offline_recheck(c, false); }
                }
            }
            Event::Stop { keep_session, notify } => self.stop(c, keep_session, notify),
            Event::Output { generation, stdout, bytes, read_at_ms, read_at_awake_ms } => {
                if generation == c.generation && c.child.is_some() && !c.recovery_suspended() {
                    self.consume(c, stdout, &bytes, read_at_ms, read_at_awake_ms);
                }
            }
            Event::Exited { generation } => {
                if generation == c.generation && c.child.is_some() {
                    self.child_exited(c);
                }
            }
            Event::NetWatch { gateway_routes } => {
                c.route_audit_pending |= gateway_routes;
                if c.watching && !c.stop_requested { self.refresh_network(c); self.question_network(c); }
            }
            Event::Fire { timer, token } => {
                if c.tokens[timer as usize] == token {
                    c.tokens[timer as usize] = 0;
                    self.fire(c, timer);
                }
            }
            Event::StopKill { pid, generation } => {
                if c.child.as_ref().is_some_and(|ch| ch.generation == generation && ch.pid == pid) && c.child_alive() {
                    Engine::kill_child_group(pid);
                }
            }
            Event::Woke => {
                self.egress_invalidate();
                if let Some(proxy) = &c.proxy { proxy.reset_dead_upstreams(); }
                self.recheck_deadlines(c, true);
                if c.network.paused && !c.stop_requested && !c.finished && (self.hooks.network_available)() {
                    self.network_event(c, None, true);
                }
            }
            Event::NetworkChanged => {
                c.route_audit_pending = true;
                self.egress_invalidate();
                if let Some(proxy) = &c.proxy { proxy.reset_dead_upstreams(); }
                self.recheck_deadlines(c, false);
                if c.network.paused && !c.stop_requested && !c.finished && (self.hooks.network_available)() {
                    self.network_event(c, None, true);
                }
                if c.watching && !c.stop_requested { self.refresh_network(c); self.question_network(c); }
            }
            Event::Datagram(flow) => {
                if !c.hook_fired && c.child_alive() && !c.stop_requested && !c.recovery_suspended() {
                    if c.datagram_started || c.datagram.as_ref() == Some(&flow) { return; }
                    self.retire_datagram(c);
                    c.datagram = Some(flow);
                    self.prepare_datagram(c);
                }
            }
            Event::DirectDomains(d) => {
                if !c.manages_split_dns() { return; }
                let change = (c.config.direct_domains.as_ref() != Some(&d)).then_some(crate::reroute::RULES);
                c.config.direct_domains = Some(d);
                c.reset_direct_retries();
                let rules = c.split_rules();
                c.install_dns_rules(&rules);
                self.gate.revalidate(&rules);
                self.sync_split_routes(c);
                self.sync_proxy_for_change(c, change);
                if let Some(reason) = change { c.request_reroute(reason); }
            }
            Event::DropProtection(on) => self.update_drop_protection(c, on),
            Event::EgressGateLost(generation) => self.recover_lost_gate(c, generation),
            Event::Egress(cfg) => {
                if c.config.egress.as_ref() == Some(&cfg) { return; }
                let old_egress = c.config.egress.clone();
                if let Some(ctl) = self.egress.lock().expect("egress").as_ref() {
                    ctl.update(cfg.clone());
                }
                c.config.egress = Some(cfg);
                let was_active = c.protected_sites.is_some();
                c.protected_sites = egress_active(&c.config)
                    .then(|| Arc::new(c.config.egress.as_ref().expect("active").protected_sites()));
                if was_active || c.protected_sites.is_some() {
                    // Protected sites stay in the VPN and lose their ECH configs (§66.25).
                    let rules = c.split_rules();
                    c.install_dns_rules(&rules);
                    self.gate.revalidate(&rules);
                    c.reset_direct_retries();
                    self.sync_split_routes(c);
                    self.sync_proxy_for_change(c, Some(crate::reroute::PROTECTION));
                    let diff = Arc::new(crate::egress_control::ProtectionDiff::between(
                        old_egress.as_ref(),
                        c.config.egress.as_ref(),
                    ));
                    let forwarder = c.forwarder.as_ref().map(|f| Arc::downgrade(f.inner()));
                    c.request_reroute_protection(Arc::new(move |ip| {
                        let host = forwarder.as_ref()
                            .and_then(|w| w.upgrade())
                            .and_then(|inner| inner.name_for(ip))
                            .unwrap_or_default();
                        diff.changed_for_tunnel(&host, std::net::IpAddr::V4(ip))
                    }));
                }
            }
            Event::EgressAllowed(cfg) => {
                let old_egress = c.config.egress.clone();
                c.config.egress = Some(cfg);
                self.sync_proxy_for_change(c, Some(crate::reroute::PROTECTION));
                let diff = Arc::new(crate::egress_control::ProtectionDiff::between(
                    old_egress.as_ref(),
                    c.config.egress.as_ref(),
                ));
                let forwarder = c.forwarder.as_ref().map(|f| Arc::downgrade(f.inner()));
                c.request_reroute_protection(Arc::new(move |ip| {
                    let host = forwarder.as_ref()
                        .and_then(|w| w.upgrade())
                        .and_then(|inner| inner.name_for(ip))
                        .unwrap_or_default();
                    diff.changed_for_tunnel(&host, std::net::IpAddr::V4(ip))
                }));
            }
            Event::AllowNetworks(n) => {
                let networks: Vec<_> = n.iter().map(|x| x.trim().to_string())
                    .filter(|x| network_guard::is_cidr(x)).collect();
                let changed = c.config.allow_networks != networks;
                if let Some(error) = self.guard.note_allow_networks(&networks) { network_guard::log(&error); }
                c.reset_direct_retries();
                c.config.allow_networks = networks;
                self.sync_split_routes(c);
                self.route_networks_direct(c);
                if let Some((tun, gws)) = c.last_pf.clone() {
                    let allow = c.last_allow_direct_egress;
                    self.load_pf(c, Some(tun), gws, allow);
                }
                if changed { c.request_reroute(crate::reroute::DROP_PROTECTION); }
            }
            Event::Converge => self.converge_direct_names(c),
            Event::Ask(work) => work(self, c),
            Event::Respawn(epoch) => {
                if epoch == c.respawn_epoch && !c.stop_requested {
                    c.respawn_waiting = false;
                    c.respawn_deadline_ms = None;
                    self.spawn_next(c);
                }
            }
            Event::RetryNow => {
                if c.retry_now_allowed() {
                    c.respawn_epoch += 1;
                    c.respawn_waiting = false;
                    c.respawn_deadline_ms = None;
                    self.timers.cancel(timer::TimerKey::Respawn, &self.inbox);
                    self.report(c, "retry requested by the user");
                    self.spawn_next(c);
                }
            }
            #[cfg(test)]
            Event::Barrier(_) => unreachable!("answered by the loop"),
            Event::Release => c.released = true,
            Event::PathProbe { token, reachable, router_lost, captive_portal } => {
                self.path_probed(c, token, reachable, router_lost, captive_portal);
            }
        }
    }

    /// What DNS answers may count on from here (direct_gate).
    fn settle_gate(&self, c: &Core) {
        let access = if c.stop_requested || c.finished || c.recovery_suspended() || c.forwarder.is_none() { Access::Closed }
            else if c.pf_needs_load { Access::Unknown } else { Access::Open };
        let parsed = |list: Vec<String>| list.iter().filter_map(|ip| ip.parse::<Ipv4Addr>().ok()).collect::<HashSet<_>>();
        let (dynamic_enabled, guard_direct) = self.guard.direct_gate_state_locked(&self.holder);
        let in_force = !c.config.drop_protection || dynamic_enabled;
        let granted = if in_force { parsed(c.split_addresses.iter().cloned().collect()) } else { HashSet::new() };
        let mut live = parsed(self.routes.tracked_targets());
        live.extend(parsed(guard_direct));
        self.gate.settle(access, granted, live);
    }

    fn note_capacity(&self, c: &mut Core) {
        let shown = c.last_error.as_deref() == Some(SPLIT_CAPACITY_ERROR);
        let full = c.forwarder.is_some() && self.gate.ledger().policy.is_saturated();
        if full && !shown {
            c.last_error = Some(SPLIT_CAPACITY_ERROR.into());
            self.report(c, SPLIT_CAPACITY_ERROR);
        } else if !full && shown {
            c.last_error = None;
            self.report(c, "分流已恢复");
        }
    }

    /// Availability changes never traverse stop(), the manual-release path.
    pub(super) fn network_event(self: &Arc<Self>, c: &mut Core, token: Option<u64>, available: bool) {
        let actions = match token {
            Some(token) => c.network.deadline(token, available),
            None => c.network.observe(available),
        };
        for action in actions {
            match action {
                crate::offline::Action::Deadline(token) => {
                    self.after(2.0, Event::OfflineDeadline(token))
                }
                crate::offline::Action::Cancel => {
                    if c.hook_fired && c.child_alive() {
                        // An established session rides the outage out on
                        // openconnect's own reconnect, exactly as before
                        // (§64.2): a SIGTERM would log it off and cost a new
                        // approval, and automatic VPN disconnects must be
                        // opt-in (AGENTS.md). Only its exit, if still offline,
                        // pauses the engine (child_exited).
                        c.network.hold();
                        continue;
                    }
                    self.suspend_offline(c);
                }
                crate::offline::Action::Resume => {
                    self.cancel_offline_recheck(c);
                    if !c.stop_requested && !c.finished {
                        // Reaped is not yet retired: buffered output/Exited may
                        // still be queued for this cancelled generation.
                        if c.child.is_some() { c.resume_after_exit = true; } else { self.spawn_next(c); }
                    }
                }
            }
        }
    }

    fn cancel_offline_recheck(&self, c: &mut Core) {
        c.offline_recheck_epoch = c.offline_recheck_epoch.wrapping_add(1);
        c.offline_recheck_step = 0;
        self.timers.cancel(timer::TimerKey::OfflineRecheck, &self.inbox);
    }

    fn schedule_offline_recheck(self: &Arc<Self>, c: &mut Core, immediate: bool) {
        const DELAYS: [f64; 4] = [1.5, 3.0, 6.0, 10.0];
        c.offline_recheck_epoch = c.offline_recheck_epoch.wrapping_add(1);
        if !c.network.paused || c.stop_requested || c.finished {
            c.offline_recheck_step = 0;
            self.timers.cancel(timer::TimerKey::OfflineRecheck, &self.inbox);
            return;
        }
        let delay = if immediate { 0.05 } else {
            let d = DELAYS[(c.offline_recheck_step as usize).min(DELAYS.len() - 1)];
            c.offline_recheck_step = c.offline_recheck_step.saturating_add(1);
            d
        };
        let epoch = c.offline_recheck_epoch;
        self.timers.schedule(self, timer::TimerKey::OfflineRecheck, delay, Event::OfflineRecheck(epoch));
    }

    /// Pause for a lost physical network: a login still in progress is
    /// cancelled; protection stays (tightened to blocking) and no respawn
    /// runs until the network returns. Never the manual-release path.
    #[cold]
    fn suspend_offline(self: &Arc<Self>, c: &mut Core) {
        c.respawn_epoch = c.respawn_epoch.wrapping_add(1);
        c.respawn_waiting = false;
        c.respawn_deadline_ms = None;
        self.timers.cancel(timer::TimerKey::Respawn, &self.inbox);
        c.cstp_dns.retire_listener();
        self.retire_datagram(c);
        // Preserve the guard and its owner. A normal (non-manual)
        // openconnect exit leaves drop protection in place.
        c.in_drop_episode |= c.hook_fired;
        // Retire both the pinned interface and in-flight answers
        // before attempting PF work, which may itself fail.
        c.tunnel_if = None;
        self.update_forwarder(c);
        if c.config.drop_protection {
            if let Some((tunnel, gateways)) = c.last_pf.clone() {
                self.load_pf(c, Some(tunnel), gateways, false);
            }
        }
        c.driver.on_drop(false);
        self.cancel(c, Timer::ApprovalTimeout);
        self.cancel(c, Timer::ApprovalProbe);
        self.cancel(c, Timer::ApprovalUnanswered);
        self.cancel(c, Timer::ConnectHook);
        c.approval_probe_deadline_ms = None;
        c.approval_unanswered_armed = false;
        c.credential_sent_awake_ms = None;
        c.connect_hook_deadline_ms = None;
        // The login being cancelled can take no answer any more (§126).
        self.close_login_input(c);
        if let Some(child) = c.child.as_ref().filter(|_| c.child_alive()) {
            let (pid, generation) = (child.pid, child.generation);
            unsafe { libc::kill(pid, libc::SIGTERM) };
            self.after(Self::stop_kill_grace(c), Event::StopKill { pid, generation });
        }
        self.report(c, "等待网络恢复");
        // Re-check once after arming pause and keep a bounded fallback timer.
        c.offline_recheck_step = 0;
        let ready_now = !c.stop_requested && !c.finished && (self.hooks.network_available)();
        self.schedule_offline_recheck(c, ready_now);
    }

    pub(super) fn reject_certificate(self: &Arc<Self>, c: &mut Core, incident: u64, direct: bool) -> bool {
        c.cstp_dns = Default::default();
        self.retire_datagram(c);
        if c.stop_requested || self.guard.was_superseded_locked(&self.holder) { return false; }
        if c.finished {
            // The TLS refusal and child exit can arrive in either order.
            // A terminal engine can attest only to its still-installed hold.
            return c.config.drop_protection && c.config.login_port.is_some() && self.guard.verify_login(&self.holder).is_ok();
        }
        c.certificate_incident = incident;
        c.tunnel_retrying = true;
        c.tunnel_if = None;
        self.update_forwarder(c);
        let held = c.config.drop_protection && c.config.login_port.is_some() && self.require_login_hold(c);
        if direct { c.direct_certificate_error = Some(held); }
        self.report(c, "Cisco 网关证书校验失败");
        self.probe_captive_on_rejection(c);
        held
    }

    pub(super) fn report(&self, c: &Core, detail: &str) {
        if c.stop_requested && c.last_terminal.is_none() {
            // Disconnect is not externally complete until the child, DNS,
            // tunnel routes and firewall have finished winding down.
            self.publish(c);
            return;
        }
        let mut state = c.driver.state;
        if c.recovery_suspended() && !c.stop_requested && !c.finished {
            state = SessionStatus::Reconnecting;
        }
        if (c.tunnel_retrying || (c.config.login_port.is_some() && c.config.drop_protection && c.pf_needs_load)
            || (c.hook_fired && (c.script_tun || c.forwarder.is_some()) && c.tunnel_if.is_none()))
            && state == SessionStatus::Connected {
            state = SessionStatus::Reconnecting;
        }
        // Re-authenticating inside a drop episode is, to the user, still
        // "dropped, network blocked, reconnecting"; approval waits stay
        // visible as such (they need the phone).
        if c.in_drop_episode && matches!(state, SessionStatus::Connecting | SessionStatus::Authenticating) {
            state = SessionStatus::Reconnecting;
        }
        self.publish(c);
        let detail = match c.direct_certificate_error.filter(|_| !c.stop_requested) {
            Some(true) if c.config.drop_protection && c.pf_error.is_none() => "Cisco 网关证书校验失败，网络已拦截",
            Some(_) => "Cisco 网关证书校验失败",
            None => detail,
        };
        let code = state_code(state);
        let holding = !matches!(state, SessionStatus::Connected | SessionStatus::Disconnected) && self.guard.is_blocking_own_snapshot();
        crate::network_snapshot::engine_state(code);
        {
            let mut last = self.last_report.lock().unwrap();
            if last.as_ref().is_some_and(|(c, d, h)| *c == code && d == detail && *h == holding) { return; }
            if last.as_ref().is_none_or(|(prior, _, _)| *prior != code) {
                use crate::event_history::{record, Code};
                match state {
                    SessionStatus::AwaitingApproval => record(Code::ApprovalWaiting, None, None),
                    SessionStatus::Connected => {
                        if last.as_ref().is_some_and(|(prior, _, _)| *prior == 3) {
                            record(Code::ApprovalAccepted, None, None);
                        }
                        record(if c.in_drop_episode { Code::Recovered } else { Code::TunnelReady }, None, None);
                    }
                    SessionStatus::Reconnecting if c.in_drop_episode => record(Code::Dropped, None, None),
                    _ => (),
                }
            }
            *last = Some((code, detail.to_owned(), holding));
        }
        (self.hooks.state)(code, detail);
    }

    // MARK: Lifecycle

    fn begin(self: &Arc<Self>, c: &mut Core) {
        c.driver.start();
        self.log_path(c, "start", None);
        if c.config.login_port.is_none() { self.take_over_held_set(c); }
        self.report(c, "starting");
        // Cheap preflight before starting the listeners. Only spawn_next
        // authorizes a root launch, with the live signature check.
        let root = unsafe { libc::geteuid() } == 0;
        if Self::executable(&c.config, root, || bundled_is_trusted(BUNDLED_OPENCONNECT)).is_none() {
            self.spawn_next(c);
            return;
        }
        self.start_forwarder(c);
        self.watch_physical_network(c);
        self.spawn_next(c);
    }

    pub(super) fn log_path(&self, c: &Core, action: &str, tunnel: Option<&str>) {
        let physical = c.config.physical_if.as_str();
        let router = c.physical_gateway.as_deref().unwrap_or("-");
        let tunnel = tunnel.or(c.tunnel_if.as_deref()).unwrap_or("-");
        network_guard::log(&format!("[engine] {action} physical={physical} router={router} tunnel={tunnel}"));
    }

    /// A set already held when this engine starts (§30.1) is taken over
    /// at once, blocking as before, with this session's gateway let
    /// through. With drop protection off the set goes.
    pub(super) fn take_over_held_set(self: &Arc<Self>, c: &mut Core) {
        let relay_gateway = c.config.relay.as_ref().map(|relay| relay.gateway_ip.as_str());
        let allow_networks = c.direct_networks();
        match self.guard.take_over_held_set(&self.holder, c.config.drop_protection, relay_gateway, allow_networks) {
            network_guard::TakeOverOutcome::None => {}
            network_guard::TakeOverOutcome::Released { prior_holder } => {
                network_guard::log(&format!("engine start: 断线保护 off, released the set left by {prior_holder}"));
            }
            network_guard::TakeOverOutcome::TakenOver { prior_holder, tunnel_if, gateway_ips, error } => {
                c.last_pf = Some((tunnel_if, gateway_ips));
                c.last_allow_direct_egress = false;
                if let Some(problem) = error {
                    c.pf_needs_load = true;
                    c.pf_error = Some(problem);
                    network_guard::log("engine start: taking over the held set failed");
                    return;
                }
                c.pf_needs_load = false;
                c.in_drop_episode = true;
                network_guard::log(&format!("engine start: took over the set held by {prior_holder}"));
            }
        }
    }

    fn stop(self: &Arc<Self>, c: &mut Core, keep_session: bool, notify: bool) {
        self.retire_datagram(c);
        if notify {
            // A replacement waiting for this engine (HelperDaemon.startEngine)
            // must hear "stopped" even when its request arrives after the
            // engine already finished; it used to wait out the fallback (§80).
            if c.finished { (self.hooks.stopped)(); } else { c.pending_stop_notices += 1; }
        }
        if c.stop_requested {
            return;
        }
        c.stop_requested = true;
        c.network.stop();
        self.cancel_offline_recheck(c);
        c.respawn_waiting = false;
        c.respawn_deadline_ms = None;
        c.approval_probe_deadline_ms = None;
        c.approval_unanswered_armed = false;
        c.credential_sent_awake_ms = None;
        c.connect_hook_deadline_ms = None;
        self.cancel(c, Timer::ApprovalTimeout);
        self.cancel(c, Timer::ApprovalProbe);
        self.cancel(c, Timer::ApprovalUnanswered);
        self.cancel(c, Timer::ConnectHook);
        self.cancel(c, Timer::ForceKill);
        self.timers.cancel_all(&self.inbox);
        self.close_login_input(c);
        c.driver.on_manual_disconnect();
        self.publish(c);
        // Flag file first: the script's disconnect path reads it.
        self.install_manual_flag(c);
        if c.child_alive() {
            self.signal_child_stop(keep_session);
            // No thread to end a child that ignores the signal: the engine does (§169).
            let unarmed = self.child_pid.lock().unwrap().as_ref()
                .filter(|l| l.kill_unarmed).map(|l| (l.pid, l.generation));
            if let Some((pid, generation)) = unarmed {
                self.after(Self::stop_kill_grace(c), Event::StopKill { pid, generation });
            }
        } else {
            self.finish_manual_stop(c);
        }
    }

    pub(super) fn finish_terminal(&self, c: &mut Core, reason: Terminal, detail: &str) {
        use crate::event_history::{record, Code};
        match reason {
            Terminal::AuthFailure | Terminal::CredentialsRejected | Terminal::ApprovalDeclined => {
                record(Code::AuthenticationRejected, None, None)
            }
            _ => (),
        }
        // Retire the offline intent before guard cleanup and terminal callbacks:
        // queued network events must not revive a completed engine.
        c.network.stop();
        self.cancel_offline_recheck(c);
        self.egress.lock().expect("egress").take();
        self.guard.own_engine_finished(&self.holder);
        c.last_terminal = Some(reason);
        c.in_drop_episode = false;
        self.report(c, detail);
        self.publish(c);
        self.timers.stop_worker(&self.inbox);
        (self.hooks.terminal)(reason as i32);
        c.finished = true;
    }

    // MARK: Timers

    pub(super) fn fire(self: &Arc<Self>, c: &mut Core, timer: Timer) {
        match timer {
            Timer::ForceKill => {
                if c.child_alive() {
                    unsafe { libc::kill(c.child.as_ref().unwrap().pid, libc::SIGTERM) };
                }
            }
            Timer::ApprovalProbe => {
                // Still no answer to the password: the gateway waits for
                // the phone (§30.9).
                c.approval_probe_deadline_ms = None;
                if c.credential_sent_at_ms.is_some() && !c.stop_requested && c.child_alive() {
                    self.handle_approval_signal(c);
                }
            }
            Timer::ApprovalUnanswered => self.check_approval_unanswered(c, true),
            Timer::ConnectHook => self.connect_hook_timed_out(c),
            Timer::HandBack => self.hand_back(c),
            Timer::Challenge => {
                c.challenge.deadline_ms = None;
                self.challenge_timer(c);
            }
            Timer::ApprovalTimeout => {
                crate::event_history::record(crate::event_history::Code::ApprovalTimeout, None, None);
                // openconnect still waits: the request is the gateway's to
                // expire; ApprovalUnanswered bounds a truly silent peer (§136.1).
                if c.child_alive() {
                    return;
                }
                if let DriverAction::Reauthenticate { delay } = c.driver.on_approval_timeout() {
                    self.respawn_after(c, delay.as_secs_f64());
                }
            }

        }
    }

    pub(super) fn check_approval_unanswered(self: &Arc<Self>, c: &mut Core, rearm: bool) {
        if !c.approval_unanswered_armed || c.stop_requested || !c.child_alive() || c.approval_unanswered_expired {
            return;
        }
        let (Some(sent_real), Some(sent_awake)) = (c.credential_sent_at_ms, c.credential_sent_awake_ms) else {
            return;
        };
        let real_elapsed = self.now_ms().saturating_sub(sent_real);
        let awake_elapsed = self.awake_ms().saturating_sub(sent_awake);
        match approval_wait_remaining(
            real_elapsed,
            awake_elapsed,
            c.approval_unanswered_after_sleep_secs(),
            c.approval_unanswered_awake_secs(),
        ) {
            None => self.expire_unanswered_approval(c),
            Some(left) if rearm => self.timer(c, Timer::ApprovalUnanswered, left),
            Some(_) => {}
        }
    }

    pub(super) fn expire_unanswered_approval(self: &Arc<Self>, c: &mut Core) {
        if c.credential_sent_at_ms.is_none() || c.stop_requested || !c.child_alive() || c.approval_unanswered_expired {
            return;
        }
        c.approval_unanswered_expired = true;
        c.approval_probe_deadline_ms = None;
        c.approval_unanswered_armed = false;
        c.credential_sent_awake_ms = None;
        self.cancel(c, Timer::ApprovalProbe);
        self.cancel(c, Timer::ApprovalTimeout);
        self.cancel(c, Timer::ApprovalUnanswered);
        crate::event_history::record(crate::event_history::Code::ApprovalTimeout, None, None);
        network_guard::log("[engine] no gateway reply after password within limit; expiring approval");
        self.close_login_input(c);
        if let Some(child) = c.child.as_ref().filter(|_| c.child_alive()) {
            let (pid, generation) = (child.pid, child.generation);
            unsafe { libc::kill(pid, libc::SIGTERM) };
            self.after(Self::stop_kill_grace(c), Event::StopKill { pid, generation });
        }
    }

    pub(super) fn arm_connect_hook_timer(self: &Arc<Self>, c: &mut Core) {
        if c.connect_hook_deadline_ms.is_some() {
            return;
        }
        let limit = c.connect_hook_timeout_secs();
        c.connect_hook_deadline_ms = Some(self.now_ms().saturating_add(secs_to_ms(limit)));
        self.timer(c, Timer::ConnectHook, limit);
    }

    pub(super) fn connect_hook_timed_out(self: &Arc<Self>, c: &mut Core) {
        if c.hook_fired || c.stop_requested || c.recovery_suspended() || !c.child_alive() || c.connect_hook_timed_out {
            return;
        }
        c.connect_hook_timed_out = true;
        c.connect_hook_deadline_ms = None;
        self.cancel(c, Timer::ConnectHook);
        c.connect_hook_timeouts = c.connect_hook_timeouts.saturating_add(1);
        let detail = if c.connect_hook_timeouts >= 2 { LOGIN_CONFIG_REPEATED } else { LOGIN_CONFIG_TIMEOUT };
        c.last_error = Some(detail.to_owned());
        network_guard::log(&format!(
            "[engine] connect script did not report within {:.0} s (consecutive={}); retrying on saved session",
            c.connect_hook_timeout_secs(), c.connect_hook_timeouts
        ));
        self.report(c, detail);
        if let Some(child) = c.child.as_ref().filter(|_| c.child_alive()) {
            let (pid, generation) = (child.pid, child.generation);
            // SIGHUP preserves the gateway session so the saved cookie retries without phone approval (§136.2).
            unsafe { libc::kill(pid, libc::SIGHUP) };
            self.after(2.0, Event::StopKill { pid, generation });
        }
    }

    /// Re-check sleep-inclusive deadlines after wake (or network change):
    /// expired ones fire at once instead of waiting out paused sleep threads;
    /// remaining ones are re-armed for the time actually left (§136.1).
    pub(super) fn recheck_deadlines(self: &Arc<Self>, c: &mut Core, woke: bool) {
        if c.stop_requested || c.finished {
            return;
        }
        let now = self.now_ms();
        self.check_approval_unanswered(c, woke);
        if let Some(deadline) = c.approval_probe_deadline_ms {
            if now >= deadline {
                c.approval_probe_deadline_ms = None;
                self.cancel(c, Timer::ApprovalProbe);
                if c.credential_sent_at_ms.is_some() && c.child_alive() {
                    self.handle_approval_signal(c);
                }
            } else if woke {
                let left = deadline.saturating_sub(now) as f64 / 1000.0;
                self.timer(c, Timer::ApprovalProbe, left);
            }
        }
        if let Some(deadline) = c.connect_hook_deadline_ms {
            if now >= deadline {
                self.connect_hook_timed_out(c);
            } else if woke {
                let left = deadline.saturating_sub(now) as f64 / 1000.0;
                self.timer(c, Timer::ConnectHook, left);
            }
        }
        if let Some(deadline) = c.challenge.deadline_ms {
            if now >= deadline {
                c.challenge.deadline_ms = None;
                self.cancel(c, Timer::Challenge);
                self.challenge_timer(c);
            } else if woke {
                let left = deadline.saturating_sub(now) as f64 / 1000.0;
                self.timer(c, Timer::Challenge, left);
            }
        }
        if c.respawn_waiting && !c.network.paused && c.child.is_none() {
            if let Some(deadline) = c.respawn_deadline_ms {
                if now >= deadline {
                    c.respawn_epoch = c.respawn_epoch.wrapping_add(1);
                    c.respawn_waiting = false;
                    c.respawn_deadline_ms = None;
                    self.timers.cancel(timer::TimerKey::Respawn, &self.inbox);
                    self.spawn_next(c);
                } else if woke {
                    c.respawn_epoch = c.respawn_epoch.wrapping_add(1);
                    let left = deadline.saturating_sub(now) as f64 / 1000.0;
                    self.respawn_at(c, deadline, left);
                }
            }
        }
    }

    /// A respawn that no-ops when a manual stop landed first.
    pub(super) fn respawn_after(self: &Arc<Self>, c: &mut Core, delay: f64) {
        let delay = delay.max(0.0);
        let deadline = self.now_ms().saturating_add(secs_to_ms(delay));
        self.respawn_at(c, deadline, delay);
    }

    fn respawn_at(self: &Arc<Self>, c: &mut Core, deadline_ms: u64, delay: f64) {
        c.respawn_waiting = true;
        c.respawn_deadline_ms = Some(deadline_ms);
        let epoch = c.respawn_epoch;
        self.timers.schedule(
            self,
            timer::TimerKey::Respawn,
            delay,
            Event::Respawn(epoch),
        );
    }

    // MARK: Approval wait (§30.9, §136.1)

    pub(super) fn credential_sent(self: &Arc<Self>, c: &mut Core, sent_real_ms: u64, sent_awake_ms: u64) {
        c.credential_sent_at_ms = Some(sent_real_ms);
        c.credential_sent_awake_ms = Some(sent_awake_ms);
        c.credential_sent_in_attempt = true;
        c.last_credential_wait = 0.0;
        c.approval_waited = false;
        c.approval_unanswered_armed = false;
        c.approval_unanswered_expired = false;
        if !c.code_answered() {
            let quiet = c.config.approval_quiet_secs;
            let deadline = sent_real_ms.saturating_add(secs_to_ms(quiet));
            c.approval_probe_deadline_ms = Some(deadline);
            let left = deadline.saturating_sub(self.now_ms()) as f64 / 1000.0;
            self.timer(c, Timer::ApprovalProbe, left);
            c.approval_unanswered_armed = true;
            let awake_limit = c.approval_unanswered_awake_secs();
            self.timer(c, Timer::ApprovalUnanswered, awake_limit);
        }
    }

    pub(super) fn credential_answered(self: &Arc<Self>, c: &mut Core, answered_real_ms: u64) {
        if let Some(sent) = c.credential_sent_at_ms.take() {
            c.last_credential_wait = answered_real_ms.saturating_sub(sent) as f64 / 1000.0;
        }
        // If the reply arrived after the quiet window (§30.9, §43), the gateway
        // already held the password for the phone even when Timer::ApprovalProbe
        // lost the race or the engine loop was busy (§136.3).
        if c.approval_probe_deadline_ms.is_some_and(|deadline| answered_real_ms >= deadline) {
            c.approval_waited = true;
        }
        c.credential_sent_awake_ms = None;
        c.approval_probe_deadline_ms = None;
        c.approval_unanswered_armed = false;
        self.cancel(c, Timer::ApprovalProbe);
        self.cancel(c, Timer::ApprovalUnanswered);
        let detail = if c.cstp_dns.accepted().is_some() { TUNNEL_NEGOTIATED } else { "approval answered" };
        self.leave_approval_wait(c, detail);
    }

    /// Back to Authenticating, so the outcome that follows is classified
    /// as usual.
    fn leave_approval_wait(&self, c: &mut Core, detail: &str) {
        if c.driver.state != SessionStatus::AwaitingApproval {
            return;
        }
        self.cancel(c, Timer::ApprovalTimeout);
        c.driver.on_approval_timeout();
        self.report(c, detail);
    }

    pub(super) fn handle_approval_signal(self: &Arc<Self>, c: &mut Core) {
        if c.driver.state != SessionStatus::Authenticating {
            return;
        }
        if let DriverAction::WaitApproval { timeout } = c.driver.on_auth_outcome(AuthOutcome::NeedsApproval) {
            c.approval_waited = true;
            self.report(c, "awaiting approval");
            self.timer(c, Timer::ApprovalTimeout, timeout.as_secs_f64());
        }
    }

    // MARK: Child exit

    pub(super) fn child_exited(self: &Arc<Self>, c: &mut Core) {
        self.log_path(c, "exit", None);
        self.retire_datagram(c);
        // This intent belongs to the exiting child, even when another offline
        // episode currently prevents its requested restart.
        if !c.stop_requested && c.hook_fired && c.config.drop_protection && c.config.login_port.is_some() {
            c.tunnel_if = None;
            self.require_login_hold(c);
        }
        let resume_after_exit = std::mem::take(&mut c.resume_after_exit);
        let gate_lost = std::mem::take(&mut c.gate_lost);
        let exit_real = self.now_ms();
        let exit_awake = self.awake_ms();
        // Partial trailing lines.
        for stdout in [true, false] {
            if c.network.paused || resume_after_exit || gate_lost {
                break;
            }
            let rest = std::mem::take(if stdout { &mut c.out_buffer } else { &mut c.err_buffer });
            if !rest.is_empty() {
                let line = String::from_utf8_lossy(&rest).trim_matches(|ch| ch == '\n' || ch == '\r').to_string();
                self.handle_line_at(c, &line, stdout, exit_real, exit_awake);
            }
        }
        c.child = None;
        *self.child_pid.lock().unwrap() = None;
        self.cancel(c, Timer::ForceKill);
        self.cancel(c, Timer::ApprovalProbe);
        self.cancel(c, Timer::ApprovalUnanswered);
        self.cancel(c, Timer::ConnectHook);
        if c.approval_probe_deadline_ms.is_some_and(|deadline| exit_real >= deadline) {
            c.approval_waited = true;
        }
        c.approval_probe_deadline_ms = None;
        c.approval_unanswered_armed = false;
        c.credential_sent_awake_ms = None;
        c.connect_hook_deadline_ms = None;
        let connect_hook_timed_out = std::mem::take(&mut c.connect_hook_timed_out);
        let challenge_end = self.challenge_exit(c);
        if let Some(sent) = c.credential_sent_at_ms.take() {
            c.last_credential_wait = exit_real.saturating_sub(sent) as f64 / 1000.0;
        }
        self.leave_approval_wait(c, "openconnect exited");
        if c.stop_requested {
            self.finish_manual_stop(c);
            return;
        }
        if c.network.held() {
            // The session kept through the outage ended: pause now if the
            // network is still gone, otherwise retry as usual.
            if (self.hooks.network_available)() {
                c.network.observe(true);
            } else {
                c.network.release_hold();
                self.suspend_offline(c);
                return;
            }
        }
        if c.network.paused {
            self.report(c, "等待网络恢复");
            return;
        }
        if resume_after_exit {
            self.spawn_next(c);
            return;
        }
        if let Some(e) = challenge_end {
            // The gateway's extra question decided it (§126): a refused or
            // unanswered code needs the user again, never an automatic retry.
            c.driver.on_auth_outcome(AuthOutcome::Rejected);
            c.last_error = Some(e.to_owned());
            self.report(c, e);
            self.finish_terminal(c, Terminal::AuthFailure, e);
            return;
        }
        if std::mem::take(&mut c.approval_unanswered_expired) && !c.hook_fired {
            // Password waited past the real-time limit without any gateway
            // answer (e.g. lid closed during phone confirmation, §136.1).
            self.reinitiate_expired_approval(c);
            return;
        }
        let refused = c.saw_login_failed || c.saw_password_reprompt;
        if refused && c.last_credential_wait >= c.config.approval_expiry_minimum {
            // The password waited for the phone that long, then failed:
            // the approval expired. Ask again later instead of stopping.
            self.reinitiate_expired_approval(c);
            return;
        }
        if refused && c.approval_waited {
            // The gateway held the password for the phone, so the password
            // was right; the confirmation failed before it could expire —
            // declined, or the phone off the network (a router restart
            // takes both down, §43). Ask once more, then stop: never a
            // stream of pushes after a real "decline".
            c.saw_login_failed = false;
            c.saw_password_reprompt = false;
            c.approval_waited = false;
            if c.declined_approvals == 0 {
                c.declined_approvals += 1;
                let delay = c.config.push_backoff.first().copied().unwrap_or(DECLINED_RETRY) * jitter();
                self.report(c, &format!("手机上的登录确认没有通过，{} 秒后重新发起", delay.round() as i64));
                self.respawn_after(c, delay);
                return;
            }
            c.driver.on_auth_outcome(AuthOutcome::Rejected);
            let e = "手机上的登录确认没有通过，已停止重连。确认手机能上网后点「重新连接」".to_string();
            c.last_error = Some(e.clone());
            self.report(c, &e);
            self.finish_terminal(c, Terminal::ApprovalDeclined, &e);
            return;
        }
        if c.saw_login_failed {
            // Explicit credential rejection: stop and pause automatic retries (anti-lockout, §136.3).
            c.driver.on_auth_outcome(AuthOutcome::Rejected);
            let e = "账号或密码被拒绝，请检查凭据".to_string();
            c.last_error = Some(e.clone());
            self.report(c, &e);
            self.finish_terminal(c, Terminal::CredentialsRejected, &e);
            return;
        }
        if c.saw_password_reprompt {
            // Gateway returned the password form again without "Login failed." (§136.3).
            c.driver.on_auth_outcome(AuthOutcome::Rejected);
            c.last_error = Some(LOGIN_REJECTED_OR_EXTRA.to_owned());
            self.report(c, LOGIN_REJECTED_OR_EXTRA);
            self.finish_terminal(c, Terminal::CredentialsRejected, LOGIN_REJECTED_OR_EXTRA);
            return;
        }
        if let Some(err) = c.auth_error {
            c.driver.on_auth_outcome(AuthOutcome::Rejected);
            c.last_error = Some(err.to_owned());
            self.report(c, err);
            self.finish_terminal(c, Terminal::AuthFailure, err);
            return;
        }
        if c.saw_stdin_eof && c.fed == Credential::Password && !c.hook_fired && !gate_lost {
            if !c.credential_sent_in_attempt {
                c.driver.on_auth_outcome(AuthOutcome::Rejected);
                c.last_error = Some(LOGIN_EXTRA_INPUT.to_owned());
                self.report(c, LOGIN_EXTRA_INPUT);
                self.finish_terminal(c, Terminal::AuthFailure, LOGIN_EXTRA_INPUT);
                return;
            }
            if !c.approval_waited && c.last_credential_wait < c.config.approval_expiry_minimum {
                c.driver.on_auth_outcome(AuthOutcome::Rejected);
                c.last_error = Some(LOGIN_REJECTED_OR_EXTRA.to_owned());
                self.report(c, LOGIN_REJECTED_OR_EXTRA);
                self.finish_terminal(c, Terminal::AuthFailure, LOGIN_REJECTED_OR_EXTRA);
                return;
            }
        }
        let mut transient_unavailable = false;
        let retry_after_delay = c.gateway_retry_after;
        let was_transient_probe = std::mem::take(&mut c.transient_password_in_flight);
        if c.fed == Credential::Cookie && !c.hook_fired && !gate_lost && !connect_hook_timed_out {
            match c.evaluate_cookie_failure() {
                hand_back::CookieOutcome::DropForRelogin { server_unavailable } => {
                    // Explicit 401/403 or silent timeout: invalidate session.json
                    // now and fall back to password once (§125.1).
                    // Transient server-unavailable cap (§151, review-a #1): keep
                    // old session.json intact on disk until a fresh cookie is
                    // actually saved, and try password once via `force_password_once`.
                    if server_unavailable {
                        c.last_error = Some(LOGIN_SERVER_UNAVAILABLE.to_owned());
                        self.report(c, LOGIN_SERVER_UNAVAILABLE);
                        if !c.cookie_fallback_used {
                            c.force_password_once = true;
                            c.transient_password_in_flight = true;
                            if let Some(delay) = retry_after_delay.filter(|d| *d > 0.0) {
                                self.respawn_after(c, delay);
                            } else {
                                self.spawn_next(c);
                            }
                            return;
                        }
                    } else {
                        if !c.cookie_fallback_used {
                            let _ = std::fs::remove_file(&c.config.cookie_store_path);
                            c.cookie_fallback_used = true;
                            self.spawn_next(c);
                            return;
                        }
                        let _ = std::fs::remove_file(&c.config.cookie_store_path);
                    }
                }
                hand_back::CookieOutcome::KeepTransient => {
                    transient_unavailable = true;
                }
                hand_back::CookieOutcome::KeepSilent => {}
            }
        } else if !c.hook_fired && !gate_lost && !connect_hook_timed_out {
            if was_transient_probe {
                if c.captured_cookie_in_attempt || c.approval_waited {
                    // Either auth succeeded and atomically replaced session.json
                    // with a new cookie, or phone approval was already triggered:
                    // never prompt for password/phone a second time in this episode.
                    c.cookie_fallback_used = true;
                } else {
                    // Login endpoint itself failed before issuing a new session or
                    // ringing the phone: old session.json is still on disk, so
                    // resume cookie retries under backoff and cap password probes
                    // to at most once every 10 minutes.
                    c.transient_password_attempted_at = Some(Instant::now());
                    c.transient_attempts = 0;
                    c.transient_since = None;
                }
            }
            if c.gateway_reply == hand_back::GatewayReply::Transient {
                transient_unavailable = true;
            }
        }
        c.tunnel_if = None;
        self.update_forwarder(c);
        if c.hook_fired {
            let _lived_long = self.settle_tunnel_stability(c);
            let server_kicked = std::mem::take(&mut c.server_disconnected);
            let kick_reason = c.server_disconnect_reason.take();
            if server_kicked {
                c.consecutive_server_disconnects = c.consecutive_server_disconnects.saturating_add(1);
                network_guard::log(&format!(
                    "[engine] server disconnected tunnel (consecutive={}/{}): {}",
                    c.consecutive_server_disconnects,
                    SERVER_DISCONNECT_LIMIT,
                    kick_reason.as_deref().unwrap_or("no reason stated")
                ));
                if c.consecutive_server_disconnects >= SERVER_DISCONNECT_LIMIT {
                    if !c.config.drop_protection {
                        self.stop_split(c);
                        self.give_back_local_network(c);
                    } else if let Some((tun, gws)) = c.last_pf.clone() {
                        self.load_pf(c, Some(tun), gws, false);
                    }
                    c.request_reroute(crate::reroute::CONNECTION);
                    let _ = c.driver.on_drop(false);
                    c.driver.on_auth_outcome(AuthOutcome::Rejected);
                    let msg = match kick_reason {
                        Some(reason) => format!(
                            "VPN 网关连续断开连接（原因：{reason}），已停止重连。可能是账号已在其他设备登录或被管理员下线，确认后点「重新连接」"
                        ),
                        None => "VPN 网关连续断开连接，已停止重连。可能是账号已在其他设备登录或被管理员下线，确认后点「重新连接」".to_string(),
                    };
                    c.last_error = Some(msg.clone());
                    self.finish_terminal(c, Terminal::ServerDisconnected, &msg);
                    return;
                }
            } else {
                c.consecutive_server_disconnects = 0;
            }
            if let DriverAction::Reauthenticate { delay } = c.driver.on_drop(false) {
                c.in_drop_episode = true;
                let detail = if server_kicked {
                    let msg = match kick_reason {
                        Some(reason) => format!("VPN 网关主动断开连接（原因：{reason}），正在重连"),
                        None => "VPN 网关主动断开连接，正在重连".to_string(),
                    };
                    c.last_error = Some(msg.clone());
                    msg
                } else {
                    "dropped, retrying".to_string()
                };
                self.report(c, &detail);
                if !c.config.drop_protection {
                    self.give_back_local_network(c);
                } else if let Some((tun, gws)) = c.last_pf.clone() {
                    // The drop window is fail-closed again (§17.5).
                    self.load_pf(c, Some(tun), gws, false);
                }
                c.request_reroute(crate::reroute::CONNECTION);
                self.respawn_after(c, delay.as_secs_f64());
                return;
            }
        }
        c.unhooked_attempts = c.unhooked_attempts.saturating_add(1);
        let mut detail = "child exited without connect hook";
        if connect_hook_timed_out {
            detail = if c.connect_hook_timeouts >= 2 { LOGIN_CONFIG_REPEATED } else { LOGIN_CONFIG_TIMEOUT };
            c.last_error = Some(detail.to_owned());
        } else if transient_unavailable {
            detail = LOGIN_SERVER_UNAVAILABLE;
            c.last_error = Some(detail.to_owned());
        } else if !c.hook_fired && c.direct_certificate_error.is_none() && !gate_lost {
            detail = login_exit_detail(c.router_lost, c.captive_portal, c.transport_error);
            c.last_error = Some(detail.to_owned());
            crate::event_history::record(crate::event_history::Code::LoginTransportFailed,
                Some(crate::event_history::Detail::VpnGateway), None);
        }
        // From the first failed attempt (§116): a Mac that cannot find its
        // router should say so while the user is still watching.
        self.probe_gateway_path(c);
        self.handle_post_auth_failure_with_delay(
            c,
            detail,
            transient_unavailable.then_some(retry_after_delay).flatten(),
        );
    }

    pub(super) fn settle_tunnel_stability(&self, c: &mut Core) -> bool {
        let Some(connected_at) = c.tunnel_connected_at_ms.take() else {
            return false;
        };
        let lived_secs = self.now_ms().saturating_sub(connected_at) as f64 / 1000.0;
        if lived_secs >= c.stable_tunnel_secs() {
            c.driver.reset_backoff();
            c.consecutive_server_disconnects = 0;
            true
        } else {
            false
        }
    }

    pub(super) fn reinitiate_expired_approval(self: &Arc<Self>, c: &mut Core) {
        let now = self.now_ms();
        let since = *c.unanswered_since_ms.get_or_insert(now);
        let backoff = if c.config.push_backoff.is_empty() { vec![30.0, 60.0, 120.0, 300.0] } else { c.config.push_backoff.clone() };
        let mut delay = backoff[c.expired_approvals.min(backoff.len() - 1)];
        if now.saturating_sub(since) as f64 / 1000.0 >= QUIET_AFTER {
            delay = QUIET_INTERVAL;
        }
        c.expired_approvals += 1;
        delay *= jitter();
        c.saw_login_failed = false;
        c.saw_password_reprompt = false;
        let when = if delay < 90.0 { format!("{} 秒", delay.round() as i64) } else { format!("{} 分钟", (delay / 60.0).round() as i64) };
        self.report(c, &format!("手机上的批准已超时，{when}后重新发起批准"));
        self.respawn_after(c, delay);
    }

    fn handle_post_auth_failure(self: &Arc<Self>, c: &mut Core, detail: &str) {
        self.handle_post_auth_failure_with_delay(c, detail, None);
    }

    fn handle_post_auth_failure_with_delay(
        self: &Arc<Self>,
        c: &mut Core,
        detail: &str,
        override_delay: Option<f64>,
    ) {
        if c.in_drop_episode && !c.config.drop_protection {
            self.give_back_local_network(c);
        }
        let combine = |delay: Duration| -> f64 {
            #[allow(unused_mut)]
            let mut base = delay.as_secs_f64();
            #[cfg(test)]
            if let Some(cap) = c.config.test_backoff_cap {
                base = base.min(cap);
            }
            override_delay.map_or(base, |d| base.max(d))
        };
        if let DriverAction::Reauthenticate { delay } = c.driver.on_auth_outcome(AuthOutcome::Transient) {
            self.report(c, detail);
            self.respawn_after(c, combine(delay));
        } else if let DriverAction::Reauthenticate { delay } = c.driver.on_drop(false) {
            self.report(c, detail);
            self.respawn_after(c, combine(delay));
        } else {
            self.finish_terminal(c, Terminal::AttemptsExhausted, detail);
        }
    }

    pub(super) fn remove_manual_flag(&self, c: &mut Core) {
        let _ = std::fs::remove_file(c.manual_flag_path());
        c.manual_flag_installed = false;
    }

    pub(super) fn install_manual_flag(&self, c: &mut Core) {
        if self.install_manual_flag_file() {
            c.manual_flag_installed = true;
        } else {
            network_guard::log("CLIOrchestrator: manual flag install failed");
        }
    }

    pub(super) fn finish_manual_stop(&self, c: &mut Core) {
        if self.abandoned.load(Ordering::SeqCst)
            || self.guard.has_other_active_owner_locked(&self.holder)
        {
            // Forced timeout recovery or a newer session already owns the
            // network: only wind down this engine's in-process handles without
            // touching shared routes, PF, reroute, or the manual-disconnect flag.
            c.watching = false;
            if let Some(stop) = c.watch_stop.take() {
                unsafe { libc::write(std::os::fd::AsRawFd::as_raw_fd(&stop), [1u8].as_ptr() as *const libc::c_void, 1) };
            }
            c.routed_networks.clear();
            c.network_routes_error = None;
            c.reroute.take();
            if let Some(f) = c.forwarder.take() {
                f.stop();
            }
            c.proxy = None;
            c.split_addresses.clear();
            c.tunnel_lease = None;
            self.gate.forget();
            c.reset_direct_retries();
            c.last_pf = None;
            c.pf_needs_load = false;
            c.last_error = None;
            self.finish_terminal(c, Terminal::StoppedManual, "");
            for _ in 0..std::mem::take(&mut c.pending_stop_notices) {
                (self.hooks.stopped)();
            }
            return;
        }
        let check_paths = c.hook_fired || c.tunnel_if.is_some() || c.last_pf.is_some()
            || crate::route_owner::held(&c.support()) || !self.routes.tracked_targets().is_empty();
        // The split's own changes first: the forwarder, then the routes.
        self.stop_split(c);
        // Idempotent restore (a child stopped between retries never ran
        // the script's manual path).
        let restored = self.restore_tunnel_routes(c);
        let still_holding = self.guard.release(Some(&self.holder), network_guard::reason::USER);
        // Disconnected means the local network works: nothing dead in front
        // of DNS or the default route (§81).
        if check_paths { self.check_paths(c, "断开", false); }
        c.request_reroute(crate::reroute::CONNECTION);
        c.last_pf = None;
        c.pf_needs_load = false;
        c.last_error = None;
        self.remove_manual_flag(c);
        let detail = if restored && !still_holding {
            ""
        } else {
            "本地网络恢复未确认，可点「恢复网络」"
        };
        self.finish_terminal(c, Terminal::StoppedManual, detail);
        for _ in 0..std::mem::take(&mut c.pending_stop_notices) {
            (self.hooks.stopped)();
        }
    }
}
fn jitter() -> f64 {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    0.8 + (n % 1_000_000) as f64 / 1_000_000.0 * 0.4
}
