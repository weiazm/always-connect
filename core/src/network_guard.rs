//! The network gate (DESIGN.md §25.2, §25.8, §30.1; moved from Swift to
//! Rust in §32.12): the only code that writes pf.
//!
//! - Holders (one per connection engine) only ask: `apply` a set, or
//!   `release` theirs. A replaced engine is stale: its
//!   late applies and releases are ignored (holder "own:<generation>").
//! - One record on disk (guard.json): this boot's session id, the pf
//!   enable token, the holder and the inputs. A restart in the same boot
//!   adopts it (blocking set, token taken over, nothing leaked); a record
//!   from another boot is dropped and nothing is blocked — never block at
//!   boot (§23.12).
//! - A hold needs an owner: an attached App. When the last App goes the
//!   hold lasts at most the grace period; then the service releases
//!   everything as on a quit and keeps the reason for the App.
//! - The direct-address table `<ac_direct>` (§25.8): addresses the DNS
//!   forwarder sends out the local network, in pf before `add_direct`
//!   returns.
//!
//! pfctl runs as before: `-E` once for a reference-counted enable (its
//! token kept and released with `-X`), `-a com.apple/300.AlwaysConnect
//! -f -` (rules on stdin), `-F rules` / `-F Tables`, `-t ac_direct -T add|delete|flush`.

use crate::pf;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use crate::lock_order::{LockRank, OrderedCondvar, OrderedMutex, OrderedMutexGuard};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

mod login_deadline;
mod login_networks;
mod pfctl;
pub use login_deadline::LoginDeadlineStatus;
use login_deadline::LoginDeadline;
use login_networks::{lan_left_out, own_lan_addresses, LoginNetworks};
use pfctl::{PfStatus, Pfctl, PFCTL_UNLOAD_LIMIT};

pub const ANCHOR: &str = "com.apple/300.AlwaysConnect";
/// Budget for the whole-table fallback of the pre-login cleanup (§94.2).
const OLD_STATE_FLUSH_LIMIT: Duration = Duration::from_secs(3);
pub const DIRECT_TABLE: &str = "ac_direct";
/// Panel line when `guard.json` could not be persisted (disk full / EACCES)
/// while PF rules were still loaded (§145.3).
pub const PERSIST_NOTICE: &str = "断线保护已生效，但无法写入状态记录，后台服务重启后可能无法自动接管";
pub const UNCONFIRMED_ERROR: &str = "断线保护状态未确认，正在重试确认";

pub mod reason {
    pub const USER: &str = "user";
    pub const APP_GONE: &str = "app-gone";
    pub const REBOOT: &str = "reboot";
    pub const UPGRADE: &str = "upgrade";
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Inputs {
    pub tunnel_if: String,
    pub gateway_ips: Vec<String>,
    pub physical_if: String,
    pub allow_networks: Vec<String>,
    /// Port 53 passes to these only (plan v2, §25.8).
    #[serde(rename = "localDNSServers", default)]
    pub local_dns_servers: Vec<String>,
    #[serde(rename = "tunnelDNSServers", default)]
    pub tunnel_dns_servers: Vec<String>,
    /// Declare and pass `<ac_direct>`.
    #[serde(default)]
    pub direct_table: bool,
    #[serde(rename = "strictDNS", default)]
    pub strict_dns: bool,
    #[serde(default)]
    pub block_direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_port: Option<u16>,
    /// Valid only for a live socket. Crash recovery starts with the ordinary login policy.
    #[serde(skip)]
    pub negotiated_flow: Option<crate::relay::DatagramFlow>,
    #[serde(default)]
    pub login_generation: u64,
}

impl Inputs {
    pub fn login(physical: &str, gateways: Vec<String>, port: u16) -> Self {
        Self { physical_if: physical.to_owned(), gateway_ips: gateways, allow_networks: LoginNetworks::default().on(physical),
            login_port: Some(port), strict_dns: true, ..Self::default() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub boot_session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub holder: String,
    /// Connected set (physical egress open) vs blocking set.
    pub connected: bool,
    pub inputs: Inputs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<Vec<String>>,
}

impl Record {
    pub(crate) fn blocks_own(&self) -> bool {
        !self.connected
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayLookupContext {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Inputs>,
}

impl GatewayLookupContext {
    pub fn disabled() -> Self { Self { status: "disabled", context: None } }
    pub fn blocked() -> Self { Self { status: "blocked", context: None } }
    pub fn allowed(context: Option<Inputs>) -> Self { Self { status: "allowed", context } }
    pub fn is_blocked(&self) -> bool { self.status == "blocked" }
}

pub enum TakeOverOutcome {
    None,
    Released { prior_holder: String },
    TakenOver {
        prior_holder: String,
        tunnel_if: String,
        gateway_ips: Vec<String>,
        error: Option<String>,
    },
}

pub enum DirectToggleOutcome {
    NoRecord,
    OtherHolder,
    NoChange,
    Applied(Option<String>),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Release {
    pub reason: String,
    pub at: String,
}

pub struct Settings {
    pub support_dir: PathBuf,
    pub boot: Option<String>,
    pub grace: Duration,
    /// None: no pfctl on this host (every load fails, never a silent pass).
    pub pfctl: Option<String>,
}

pub fn log(line: &str) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = std::io::stderr().write_all(log_entry(now, line).as_bytes());
}

/// One helper.log entry: a multi-line text gets a single stamp on its first line.
pub(crate) fn log_entry(now: u64, line: &str) -> String {
    let suffix = if line.contains('\n') { String::new() } else { crate::event_history::suffix() };
    format!("{} {}{suffix}\n", crate::relay_log::stamp(now), line)
}

pub fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// IPv4 "a.b.c.d/n" (as the App's isValidCIDR: four numbers 0-255, n 0-32).
pub fn is_cidr(s: &str) -> bool {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() != 2 || !parts[1].parse::<u32>().is_ok_and(|b| b <= 32) {
        return false;
    }
    let octets: Vec<&str> = parts[0].split('.').collect();
    octets.len() == 4 && octets.iter().all(|o| o.parse::<u32>().is_ok_and(|n| n <= 255))
}

/// The anchor text for a set (core/src/pf.rs), or None when refused.
pub fn text(connected: bool, i: &Inputs) -> Option<String> {
    let proxy = crate::split_proxy::tunnel::active_name();
    if let Some(port) = i.login_port.filter(|_| !connected && i.tunnel_if.is_empty()) {
        return pf::login_rules_with_proxy(&i.physical_if, &i.gateway_ips, port, &i.allow_networks, i.negotiated_flow.as_ref(), proxy.as_deref());
    }
    // As the comma-separated C call did: entries trimmed, empty ones dropped.
    let clean = |v: &Vec<String>| -> Vec<String> {
        v.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty() && !x.contains(',')).collect()
    };
    pf::generate_with_proxy(&pf::PfInput {
        physical_if: i.physical_if.clone(),
        tunnel_if: i.tunnel_if.clone(),
        gateway_ips: clean(&i.gateway_ips),
        allow_networks: clean(&i.allow_networks),
        allow_direct_egress: connected,
        dns_servers: clean(&i.local_dns_servers),
        tunnel_dns_servers: clean(&i.tunnel_dns_servers),
        direct_table: i.direct_table,
        strict_dns: i.strict_dns,
        block_direct: i.block_direct,
    }, proxy.as_deref())
    .ok()
}

// MARK: - The gate

struct State {
    record: Option<Record>,
    /// True only once PF is confirmed enabled and our anchor rules are active.
    /// False mid-first-load or when `pfctl -s info` is unreadable (`Unknown`),
    /// so UI/status never report "已拦住" without confirmation (§145.3).
    confirmed: bool,
    login: LoginNetworks,
    own_generation: u64,
    /// Own holders `own:<g>` with `g <= suppressed_own_generation` are blocked
    /// from loading PF because drop protection was turned off (DESIGN §144.4).
    suppressed_own_generation: u64,
    active_own: Option<String>,
    owner_present: bool,
    /// Grace clock: Some(generation) while one runs.
    grace: Option<u64>,
    grace_generation: u64,
    dtls_flow_generation: u64,
    login_deadline: Option<LoginDeadline>,
    login_deadline_needs_recovery: bool,
    direct: BTreeSet<String>,
    pf: Pfctl,
}

/// Read-only view published after every state mutation (never locked during
/// `pfctl` or disk I/O), so status queries never wait behind slow firewall
/// commands (§141).
#[derive(Clone, Default)]
struct Snapshot {
    record: Option<Record>,
    confirmed: bool,
    direct: BTreeSet<String>,
    has_pending_login_deadline: bool,
}

pub struct Guard {
    settings: Settings,
    state: OrderedMutex<State>,
    snapshot: OrderedMutex<Snapshot>,
    grace_wake: OrderedCondvar,
    login_wake: OrderedCondvar,
    dtls_wake: OrderedCondvar,
    on_grace_expired: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Set when old connections could not all be cleared before a login
    /// that went ahead anyway (§94.2); shown on the panel until the next
    /// clean check, a connected tunnel or a release.
    old_state_notice: Mutex<Option<String>>,
    /// Set when `guard.json` could not be written to disk (disk full / EACCES)
    /// even though PF rules were loaded (§145.3).
    persist_notice: Mutex<Option<String>>,
}

/// Panel line when the pre-login cleanup could not confirm a clean table.
pub const OLD_STATE_NOTICE: &str = "掉线前的部分旧连接没能清除，已继续登录；断线保护仍在拦截";

static GUARD: OnceLock<Arc<Guard>> = OnceLock::new();

/// The process's gate (set up once by the service at start).
pub fn init(settings: Settings) -> Arc<Guard> {
    GUARD.get_or_init(|| Arc::new(Guard::new(settings))).clone()
}

pub fn shared() -> Option<Arc<Guard>> {
    GUARD.get().cloned()
}

impl Guard {
    pub fn new(settings: Settings) -> Guard {
        let pf = Pfctl {
            path: settings.pfctl.clone(),
            token: None,
            #[cfg(test)]
            bounded_load_attempts: 0,
            #[cfg(test)]
            audit_child_timed_out: std::cell::Cell::new(false),
        };
        Guard {
            settings,
            state: OrderedMutex::new(LockRank::NetworkGuardState, State {
                record: None,
                confirmed: false,
                login: LoginNetworks::default(),
                own_generation: 0,
                suppressed_own_generation: 0,
                active_own: None,
                owner_present: false,
                grace: None,
                grace_generation: 0,
                dtls_flow_generation: 0,
                login_deadline: None,
                login_deadline_needs_recovery: false,
                direct: BTreeSet::new(),
                pf,
            }),
            snapshot: OrderedMutex::new(LockRank::NetworkGuardSnapshot, Snapshot::default()),
            grace_wake: OrderedCondvar::new(),
            login_wake: OrderedCondvar::new(),
            dtls_wake: OrderedCondvar::new(),
            old_state_notice: Mutex::new(None),
            persist_notice: Mutex::new(None),
            on_grace_expired: Mutex::new(None),
        }
    }

    /// Remove the previous transport's anchor and PF enable reference once
    /// at startup. Normal proxy forwarding no longer calls PF.
    fn clear_legacy_proxy_at_start(&self) {
        const LEGACY_ANCHOR: &str = "com.apple/301.AlwaysConnectProxy";
        let path = self.settings.support_dir.join("proxy-pf-token");
        let state = self.state.lock().unwrap();
        let nat = state.pf.run(&["-a", LEGACY_ANCHOR, "-F", "nat"]);
        let rules = state.pf.run(&["-a", LEGACY_ANCHOR, "-F", "rules"]);
        log(&format!("[guard] flush reason=legacy-proxy result={}",
            if nat.is_ok() && rules.is_ok() { "ok" } else { "failed" }));
        if let Ok(token) = std::fs::read_to_string(&path) {
            let token = token.trim();
            if nat.is_ok() && rules.is_ok() && !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit())
                && state.pf.run(&["-X", token]).is_ok() {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    pub fn set_on_grace_expired(&self, f: Arc<dyn Fn() + Send + Sync>) {
        *self.on_grace_expired.lock().unwrap() = Some(f);
    }

    fn record_path(&self) -> PathBuf {
        self.settings.support_dir.join("guard.json")
    }

    fn release_token_path(&self) -> PathBuf {
        self.settings.support_dir.join("pf-release-token")
    }

    fn release_path(&self) -> PathBuf {
        self.settings.support_dir.join("last-release.json")
    }

    fn publish_snapshot(&self, s: &State) {
        let mut snap = self.snapshot.lock().unwrap();
        snap.record = s.record.clone();
        snap.confirmed = s.confirmed;
        snap.direct = s.direct.clone();
        snap.has_pending_login_deadline = self.has_pending_deadline_locked(s);
    }

    /// A new own-connection engine: every earlier one becomes stale.
    pub fn new_own_holder(&self) -> String {
        let mut s = self.state.lock().unwrap();
        self.clear_login_deadline(&mut s);
        s.own_generation += 1;
        s.login.gateway.clear();
        self.publish_snapshot(&s);
        format!("own:{}", s.own_generation)
    }

    fn is_stale(s: &State, holder: &str) -> bool {
        match holder.strip_prefix("own:").and_then(|g| g.parse::<u64>().ok()) {
            Some(gen) => gen != s.own_generation,
            None => false,
        }
    }

    fn is_suppressed(s: &State, holder: &str) -> bool {
        match holder.strip_prefix("own:").and_then(|g| g.parse::<u64>().ok()) {
            Some(gen) => gen <= s.suppressed_own_generation,
            None => false,
        }
    }

    pub(crate) fn was_superseded_locked(&self, holder: &str) -> bool {
        Self::is_stale(&self.state.lock().unwrap(), holder)
    }

    fn own_generation(holder: &str) -> Option<u64> {
        holder.strip_prefix("own:").and_then(|g| g.parse::<u64>().ok())
    }

    fn is_newer_owner(other: &str, holder: &str) -> bool {
        if other == holder {
            return false;
        }
        match (Self::own_generation(other), Self::own_generation(holder)) {
            // Only a strictly newer own-generation holder is a successor owner.
            // Earlier own:<gen> records (pre-login preparation or restart adoption)
            // belong to the predecessor handed off to this engine, not a newer session.
            (Some(other_gen), Some(my_gen)) => other_gen > my_gen,
            _ => true,
        }
    }

    /// True when a strictly newer engine or login preparation now owns the guard,
    /// so a late wind-down from a wedged superseded engine must not touch shared
    /// routes, PF, reroute, or manual-disconnect markers.
    pub(crate) fn has_other_active_owner_locked(&self, holder: &str) -> bool {
        let s = self.state.lock().unwrap();
        s.active_own.as_deref().is_some_and(|h| Self::is_newer_owner(h, holder))
            || s.record.as_ref().is_some_and(|r| Self::is_newer_owner(&r.holder, holder))
            || s.login_deadline.as_ref().is_some_and(|t| Self::is_newer_owner(&t.holder, holder))
    }

    /// Atomically suppress PF loads for all current own holders and release any
    /// active hold under the same state lock (DESIGN §144.4). Prevents queued
    /// engine events from reloading PF after drop protection is turned off.
    pub fn disable_drop_protection_and_release(self: &Arc<Self>, why: &str) -> bool {
        let mut s = self.state.lock().unwrap();
        s.suppressed_own_generation = s.suppressed_own_generation.max(s.own_generation);
        self.clear_old_state_notice();
        self.release_locked(&mut s, why);
        s.record.is_some()
    }

    /// Re-allow PF loads for active own holders under the state lock (DESIGN §144.4).
    pub fn enable_drop_protection(&self) {
        let mut s = self.state.lock().unwrap();
        s.suppressed_own_generation = 0;
    }

    pub fn install_login(self: &Arc<Self>, holder: &str, inputs: &Inputs) -> Result<(), String> {
        if inputs.login_port.is_none() || !inputs.tunnel_if.is_empty() { return Err("登录保护规则无效".into()); }
        let mut state = self.state.lock().unwrap();
        if Self::is_stale(&state, holder) { return Err("连接请求已过期".into()); }
        if Self::is_suppressed(&state, holder) { return Ok(()); }
        crate::dns_forwarder::GatewayPermit::invalidate_all();
        self.clear_login_deadline(&mut state);
        let mut next = inputs.clone();
        next.allow_networks = state.login.on(&inputs.physical_if);
        next.login_generation = state.own_generation;
        if let Some(error) = self.apply_locked(&mut state, holder, false, &next) { return Err(error); }
        Ok(())
    }

    /// Single-lock login install + verify for the engine: returns `Ok(false)` when
    /// drop protection was turned off under the guard lock (skip without error
    /// or retry), `Ok(true)` when installed and verified (DESIGN §144.4).
    pub(crate) fn install_and_verify_login(self: &Arc<Self>, holder: &str, inputs: &Inputs) -> Result<bool, String> {
        if inputs.login_port.is_none() || !inputs.tunnel_if.is_empty() { return Err("登录保护规则无效".into()); }
        let mut state = self.state.lock().unwrap();
        if Self::is_stale(&state, holder) { return Err("连接请求已过期".into()); }
        if Self::is_suppressed(&state, holder) { return Ok(false); }
        crate::dns_forwarder::GatewayPermit::invalidate_all();
        self.clear_login_deadline(&mut state);
        let mut next = inputs.clone();
        next.allow_networks = state.login.on(&inputs.physical_if);
        next.login_generation = state.own_generation;
        if let Some(error) = self.apply_locked(&mut state, holder, false, &next) { return Err(error); }
        self.verify_login_locked(&state, holder, Instant::now() + Duration::from_secs(2))?;
        Ok(true)
    }

    /// Keep the login policy current even before a login holder exists.
    pub(crate) fn update_login_networks(self: &Arc<Self>, rules: &str) -> Option<String> {
        let networks = login_networks::of_rules(rules);
        let mut state = self.state.lock().unwrap();
        state.login.rules = networks;
        self.login_networks_changed(state)
    }

    /// The App's allowlist, pushed on every change of the switch or of the
    /// network: the login set follows 本地局域网直连 like the tunnel's sets.
    pub(crate) fn note_allow_networks(self: &Arc<Self>, networks: &[String]) -> Option<String> {
        self.note_allow_networks_with_own(networks, &own_lan_addresses())
    }

    fn note_allow_networks_with_own(self: &Arc<Self>, networks: &[String], own: &[u32]) -> Option<String> {
        self.close_lan(lan_left_out(networks, own)?)
    }

    fn close_lan(self: &Arc<Self>, closed: bool) -> Option<String> {
        let mut state = self.state.lock().unwrap();
        if std::mem::replace(&mut state.login.lan_closed, closed) == closed { return None; }
        self.publish_snapshot(&state);
        self.login_networks_changed(state)
    }

    pub(crate) fn is_lan_closed_locked(&self) -> bool {
        self.state.lock().unwrap().login.lan_closed
    }

    /// What the gateway left out of the VPN, for the login set of a later
    /// drop; the tunnel's set has it from the engine.
    pub(crate) fn note_gateway_networks(&self, holder: &str, networks: &[String]) {
        let mut state = self.state.lock().unwrap();
        if !Self::is_stale(&state, holder) { state.login.gateway = networks.to_vec(); }
    }

    fn login_networks_changed(self: &Arc<Self>, mut guarded: OrderedMutexGuard<'_, State>) -> Option<String> {
        let state = &mut *guarded;
        if let Some(task) = state.login_deadline.as_mut() { task.update_networks(&state.login); }
        // Only the login set (no tunnel yet, as text() decides) uses the
        // login allowlist. A split connection's tunnel set also blocks and
        // keeps its login port; its allowlist comes from the engine (§115).
        let Some(record) = state.record.as_ref().filter(|record| {
            !record.connected && record.inputs.login_port.is_some() && record.inputs.tunnel_if.is_empty()
        }) else { return None };
        let allow_networks = state.login.on(&record.inputs.physical_if);
        if record.inputs.allow_networks == allow_networks { return None; }
        let removed = record.inputs.allow_networks.iter().any(|network| !allow_networks.contains(network));
        let holder = record.holder.clone();
        let next = Inputs { allow_networks, ..record.inputs.clone() };
        if let Some(error) = self.apply_locked(state, &holder, false, &next) {
            return Some(error);
        }
        let error = if removed {
            // Existing PF states can outlive a rules reload. Keep states
            // still allowed by the new policy and never flush them all here.
            let deadline = Instant::now() + Duration::from_secs(2);
            let policy = crate::pf_verify::BlockingPolicy::new(&next.physical_if, &next.gateway_ips,
                next.login_port.unwrap(), &next.allow_networks);
            policy.and_then(|policy| crate::pf_verify::clear_states(&policy, |args| state.pf.audit(args, deadline)))
                .err().map(|_| "放行规则已更新，旧连接清理未确认".to_owned())
        } else { None };
        drop(guarded);
        crate::reroute::request(crate::reroute::RULES);
        error
    }

    /// Whether the currently loaded tunnel DNS allowlist excludes a picker candidate.
    pub(crate) fn excludes_tunnel_dns_snapshot(&self, interface: &str, ip: std::net::Ipv4Addr) -> bool {
        let snap = self.snapshot.lock().unwrap();
        snap.record.as_ref().is_some_and(|record| {
            let inputs = &record.inputs;
            inputs.tunnel_if == interface && (inputs.strict_dns || inputs.direct_table)
                && !inputs.tunnel_dns_servers.iter().any(|server| server.parse::<std::net::Ipv4Addr>() == Ok(ip))
        })
    }

    pub(crate) fn held_record_snapshot(&self) -> Option<Record> {
        self.snapshot.lock().unwrap().record.clone()
    }

    /// Only amend the narrow login policy of this exact engine. Returning to
    /// TCP-only must never overwrite a newer normal tunnel or another owner.
    pub(crate) fn allow_login_flow(self: &Arc<Self>, holder: &str, flow: &crate::relay::DatagramFlow) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(record) = state.record.as_ref() else { return false; };
        if !state.owner_present || record.holder != holder || Self::is_stale(&state, holder)
            || Self::is_suppressed(&state, holder) || record.connected ||
            !record.inputs.tunnel_if.is_empty() || record.inputs.login_port.is_none() {
            return false;
        }
        if record.inputs.negotiated_flow.as_ref() == Some(flow) { return true; }
        let mut next = record.inputs.clone();
        next.negotiated_flow = Some(flow.clone());
        if text(false, &next).is_none() { return false; }
        // Arm expiry before loading; wakes immediately via `dtls_wake` when
        // the tunnel connects, disconnects, or replaces the login flow (§158).
        state.dtls_flow_generation = state.dtls_flow_generation.wrapping_add(1);
        let gen = state.dtls_flow_generation;
        self.dtls_wake.notify_all();
        let (guard, expiry_holder, flow) = (Arc::downgrade(self), holder.to_owned(), flow.clone());
        if std::thread::Builder::new().name("ac-dtls-bootstrap".into()).stack_size(64 * 1024).spawn(move || {
            let still = |s: &State| s.dtls_flow_generation == gen && s.record.as_ref().is_some_and(|r| r.holder == expiry_holder && r.inputs.negotiated_flow.as_ref() == Some(&flow));
            let deadline = Instant::now() + Duration::from_secs(15);
            while let Some(guard) = guard.upgrade() {
                let s = guard.state.lock().unwrap();
                if !still(&s) { return; }
                let Some(left) = deadline.checked_duration_since(Instant::now()) else { break; };
                let _ = guard.dtls_wake.wait_timeout(s, left);
            }
            while let Some(guard) = guard.upgrade() {
                if guard.expire_login_flow(&expiry_holder, &flow) { return; }
                let s = guard.state.lock().unwrap();
                if !still(&s) { return; }
                let _ = guard.dtls_wake.wait_timeout(s, Duration::from_secs(1));
            }
        }).is_err() { return false; }
        self.apply_locked(&mut state, holder, false, &next).is_none()
    }

    pub(crate) fn expire_login_flow(self: &Arc<Self>, holder: &str, flow: &crate::relay::DatagramFlow) -> bool {
        let mut s = self.state.lock().unwrap();
        let Some(record) = s.record.as_ref() else { return true; };
        if record.holder != holder || record.inputs.negotiated_flow.as_ref() != Some(flow) { return true; }
        let mut inputs = record.inputs.clone();
        inputs.negotiated_flow = None;
        self.apply_locked(&mut s, holder, false, &inputs).is_none()
    }

    pub fn verify_login(&self, holder: &str) -> Result<(), String> {
        let state = self.state.lock().unwrap();
        self.verify_login_locked(&state, holder, Instant::now() + Duration::from_secs(2))
    }

    fn verify_login_locked(&self, state: &State, holder: &str, deadline: Instant) -> Result<(), String> {
        let record = state.record.as_ref().ok_or("登录保护未装载")?;
        let inputs = &record.inputs;
        if record.holder != holder || record.connected || inputs.login_port.is_none()
            || !inputs.tunnel_if.is_empty() || Self::is_stale(&state, holder) {
            return Err("登录保护已变化".into());
        }
        let rules = text(false, inputs).ok_or("登录保护规则无效")?;
        let path = self.settings.pfctl.as_deref().ok_or("系统防火墙不可用")?;
        crate::network_check::confirm_login_rules(path, &rules)?;
        crate::pf_verify::verify_rule_chain(|args| state.pf.audit(args, deadline))
            .map_err(|_| "防火墙调用顺序未确认，已停止登录")?;
        let policy = crate::pf_verify::BlockingPolicy::new(&inputs.physical_if, &inputs.gateway_ips,
            inputs.login_port.unwrap(), &inputs.allow_networks).map_err(|_| "登录保护规则无效")?;
        // Exact cleanup first: it keeps allowed LAN and gateway states. When
        // it cannot finish (unfamiliar rows such as a VM's NAT, ambiguous
        // address pairs, a short deadline), clear the whole table outside
        // loopback. If even that is unconfirmed, the strict rules stay
        // loaded and login goes ahead with a notice: stopping here left the
        // network blocked with no login at all (§94.1).
        let notice = match crate::pf_verify::clear_states(&policy, |args| state.pf.audit(args, deadline)) {
            Ok(()) => None,
            Err(exact) => {
                let flush_deadline = Instant::now() + OLD_STATE_FLUSH_LIMIT;
                match crate::pf_verify::flush_states(|args| state.pf.audit(args, flush_deadline)) {
                    Ok(()) => {
                        log(&format!("guard: old connections cleared as a whole ({exact:?})"));
                        None
                    }
                    Err(flush) => {
                        log(&format!("guard: old connections not all cleared ({exact:?}, {flush:?}); login continues"));
                        Some(OLD_STATE_NOTICE.to_owned())
                    }
                }
            }
        };
        *self.old_state_notice.lock().unwrap() = notice;
        Ok(())
    }

    /// The panel's notice about old connections left by the last pre-login
    /// cleanup (§94.2), or a guard.json persistence failure (§145.3).
    pub fn old_state_notice(&self) -> Option<String> {
        self.old_state_notice
            .lock()
            .unwrap()
            .clone()
            .or_else(|| self.persist_notice.lock().unwrap().clone())
    }

    fn clear_old_state_notice(&self) {
        *self.old_state_notice.lock().unwrap() = None;
    }

    fn clear_persist_notice(&self) {
        *self.persist_notice.lock().unwrap() = None;
    }

    /// Minute-level check: if another program disabled pf (`pfctl -d`) or
    /// cleared our anchor, re-enable pf and reload only our own anchor
    /// (DESIGN §138, F-18). Never touches foreign rules.
    pub fn audit_pf(self: &Arc<Self>, holder: &str) -> Option<String> {
        let mut state = self.state.lock().unwrap();
        if Self::is_stale(&state, holder) || Self::is_suppressed(&state, holder) { return None; }
        let Some(record) = state.record.clone() else { return None; };
        if record.holder != holder { return None; }
        let status = state.pf.pf_status();
        let enabled = status == PfStatus::Enabled;
        let expected_active = text(record.connected, &record.inputs)
            .is_some_and(|rules| Pfctl::has_active_rules(&rules));
        let loaded = !expected_active || state.pf.anchor_loaded();
        if enabled && loaded {
            if !state.confirmed {
                state.confirmed = true;
                self.publish_snapshot(&state);
            }
            return None;
        }
        log(&format!(
            "guard: periodic pf check found enabled={enabled} anchor_loaded={loaded}; restoring our anchor"
        ));
        if status == PfStatus::Disabled {
            state.pf.token = None;
        }
        self.apply_locked(&mut state, &record.holder, record.connected, &record.inputs)
    }

    /// Load the connected or blocking set for `holder`. None on success
    /// (or when the holder is stale), else the panel's red pf line.
    pub fn apply(self: &Arc<Self>, holder: &str, connected: bool, inputs: &Inputs) -> Option<String> {
        let mut s = self.state.lock().unwrap();
        if Self::is_stale(&s, holder) || Self::is_suppressed(&s, holder) {
            return None;
        }
        self.clear_login_deadline(&mut s);
        self.apply_locked(&mut s,holder,connected,inputs)
    }

    pub(crate) fn refresh_proxy_interface(self: &Arc<Self>) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(record) = state.record.clone() else { return true; };
        self.apply_locked(&mut state, &record.holder, record.connected, &record.inputs).is_none()
    }

    fn apply_locked(self:&Arc<Self>,s:&mut State,holder:&str,connected:bool,inputs:&Inputs)->Option<String> {
        if connected { self.clear_old_state_notice(); }
        let Some(anchor)=text(connected,inputs) else {return Some("pf 兜底未生效：规则生成被拒".into())};
        if inputs.direct_table && !inputs.block_direct {
            let mut base=inputs.clone();base.block_direct=true;
            let staged=s.record.as_ref().is_some_and(|r|r.holder==holder&&r.connected==connected&&r.inputs==base);
            if !staged {
                let Some(base_text)=text(connected,&base) else {return Some("基础保护规则被拒".into())};
                if self.load_and_persist(s, holder, connected, &base, &base_text).is_err() {
                    return Some("基础断线保护未能装载".into());
                }
            }
            let all:Vec<_>=s.direct.iter().cloned().collect();
            let op=if all.is_empty(){"flush"}else{"replace"};
            if s.pf.table(op,&all).is_err(){return Some("基础保护保持，直连表尚未就绪".into());}
        }
        if self.load_and_persist(s, holder, connected, inputs, &anchor).is_err() {
            return Some("pf 兜底未生效，断线时无法封网".into());
        }
        match s.pf.confirm_active(&anchor) {
            Ok(()) => {
                s.confirmed = true;
                self.publish_snapshot(s);
                self.dtls_wake.notify_all();
            }
            Err(unconfirmed) => {
                log(&format!("guard: {}", unconfirmed.log_reason()));
                s.confirmed = false;
                if s.pf.token.is_none() {
                    if let Some(record) = s.record.as_mut() { record.token = None; }
                    let _ = self.persist(s);
                }
                self.publish_snapshot(s);
                return Some(unconfirmed.user_error().into());
            }
        }
        // A persist declaration normally retains its table. Re-establish the
        // exact contents after load too, so either kernel behaviour is safe.
        if inputs.direct_table && !inputs.block_direct {
            let all:Vec<_>=s.direct.iter().cloned().collect();
            let op=if all.is_empty(){"flush"}else{"replace"};
            if s.pf.table(op,&all).is_err() {
                let mut base=inputs.clone();base.block_direct=true;
                if let Some(rules)=text(connected,&base) {
                    if s.pf.load(&rules,connected,&base).is_ok() {
                        let confirmed = s.pf.confirm_active(&rules).is_ok();
                        self.record_applied(s,holder,connected,&base,confirmed);
                    }
                }
                return Some("直连表重载未确认；已尝试保留基础保护".into());
            }
        }
        None
    }

    /// Persists `guard.json` (with token) atomically before `pfctl -f -` so a
    /// crash mid-load adopts protection + token instead of flushing via
    /// `startup-no-record` (§145.3). If writing `guard.json` fails (disk full /
    /// EACCES), PF rules are still loaded and a notice is surfaced.
    fn load_and_persist(
        self: &Arc<Self>, s: &mut State, holder: &str, connected: bool, inputs: &Inputs, anchor: &str,
    ) -> Result<(), String> {
        s.pf.acquire_enable()?;
        let candidate = Record {
            boot_session: self.settings.boot.clone().unwrap_or_default(),
            token: s.pf.token.clone(),
            holder: holder.into(),
            connected,
            inputs: inputs.clone(),
            direct: Some(s.direct.iter().cloned().collect()),
        };
        if self.persist_record(&candidate).is_ok() {
            let _ = std::fs::remove_file(self.release_token_path());
        }
        let result = s.pf.load_rules_only(anchor, connected, inputs);
        if result.is_err() {
            if let Some(prior) = s.record.as_mut() {
                prior.token = s.pf.token.clone();
                let _ = self.persist_record(prior);
                self.publish_snapshot(s);
            } else {
                let _ = std::fs::remove_file(self.record_path());
                self.clear_persist_notice();
                if s.pf.unload("load-failed").is_err() {
                    log("guard: unload after failed initial load also failed; partial anchor rules may remain");
                    s.pf.release_enable_timeout(PFCTL_UNLOAD_LIMIT);
                }
                if s.pf.token.is_none() {
                    let _ = std::fs::remove_file(self.release_token_path());
                } else if let Some(token) = s.pf.token.as_deref() {
                    let _ = self.atomic_write(&self.release_token_path(), token.as_bytes(), Some(0o600));
                }
            }
            return result;
        }
        s.record = Some(candidate);
        self.publish_snapshot(s);
        if !s.owner_present { self.start_grace(s); }
        Ok(())
    }

    fn record_applied(self: &Arc<Self>, s: &mut State, holder: &str, connected: bool, inputs: &Inputs, confirmed: bool) {
        s.record = Some(Record {
            boot_session: self.settings.boot.clone().unwrap_or_default(),
            token: s.pf.token.clone(),
            holder: holder.into(),
            connected,
            inputs: inputs.clone(),
            direct: Some(s.direct.iter().cloned().collect()),
        });
        s.confirmed = confirmed;
        self.publish_snapshot(s);
        let _ = self.persist(s);
        if !s.owner_present { self.start_grace(s); }
    }

    /// Let go of `holder`'s set; None = whatever is held. A stale or
    /// non-matching holder changes nothing. Returns whether the gate is
    /// still holding under the same lock.
    pub fn release(self: &Arc<Self>, holder: Option<&str>, why: &str) -> bool {
        let mut s = self.state.lock().unwrap();
        if let Some(h) = holder {
            if Self::is_stale(&s, h) {
                return s.record.is_some();
            }
            if s.record.as_ref().is_some_and(|r| r.holder != h) {
                return true;
            }
            if s.record.is_none() && s.login_deadline.as_ref().is_some_and(|task| task.holder != h) {
                return false;
            }
        }
        self.clear_old_state_notice();
        self.release_locked(&mut s, why);
        s.record.is_some()
    }

    // ---- Non-blocking snapshot readers (UI, status XPC, diagnostics only; §141, §144) ----

    pub fn is_holding_snapshot(&self) -> bool {
        self.snapshot.lock().unwrap().record.is_some()
    }

    pub(crate) fn is_blocking_own_snapshot(&self) -> bool {
        self.snapshot.lock().unwrap().record.as_ref().is_some_and(Record::blocks_own)
    }

    /// True when no hold exists or the active hold's PF status was confirmed
    /// active (`Status: Enabled` + anchor readback). False only when a hold is
    /// recorded while PF status is unconfirmed (`PfStatus::Unknown`), so UI
    /// and CLI show "正在确认" instead of "已拦住" without hiding the hold or
    /// the restore-direct escape hatch (§145.3).
    pub fn is_confirmed_snapshot(&self) -> bool {
        let snap = self.snapshot.lock().unwrap();
        snap.record.is_none() || snap.confirmed
    }

    pub fn held_snapshot(&self) -> Option<(String, Inputs)> {
        self.snapshot.lock().unwrap().record.as_ref().map(|r| (r.holder.clone(), r.inputs.clone()))
    }

    pub fn expected_rules_snapshot(&self) -> Option<String> {
        self.snapshot.lock().unwrap().record.as_ref().and_then(|r| text(r.connected, &r.inputs))
    }

    pub fn direct_addresses_snapshot(&self) -> Vec<String> {
        self.snapshot.lock().unwrap().direct.iter().cloned().collect()
    }

    // ---- Locked decision readers & atomic operations (§144) ----

    pub fn is_holding_locked(&self) -> bool {
        self.state.lock().unwrap().record.is_some()
    }

    pub fn held_locked(&self) -> Option<(String, Inputs)> {
        self.state.lock().unwrap().record.as_ref().map(|r| (r.holder.clone(), r.inputs.clone()))
    }

    pub fn holder_locked(&self) -> Option<String> {
        self.state.lock().unwrap().record.as_ref().map(|r| r.holder.clone())
    }

    pub fn direct_addresses_locked(&self) -> Vec<String> {
        self.state.lock().unwrap().direct.iter().cloned().collect()
    }

    pub(crate) fn direct_gate_state_locked(&self, holder: &str) -> (bool, Vec<String>) {
        let s = self.state.lock().unwrap();
        let enabled = s.record.as_ref().is_some_and(|r| r.holder == holder && r.inputs.direct_table && !r.inputs.block_direct);
        let direct = s.direct.iter().cloned().collect();
        (enabled, direct)
    }

    #[cfg(test)]
    pub fn direct_contains(&self, address: &str) -> bool {
        self.state.lock().unwrap().direct.contains(address)
    }

    /// Atomically inspect and either release (drop protection off) or take over
    /// (drop protection on) any already-held set under a single state lock (§144).
    pub(crate) fn take_over_held_set(
        self: &Arc<Self>,
        holder: &str,
        drop_protection: bool,
        relay_gateway: Option<&str>,
        allow_networks: Vec<String>,
    ) -> TakeOverOutcome {
        let mut s = self.state.lock().unwrap();
        let Some(current) = s.record.clone() else { return TakeOverOutcome::None; };
        let prior_holder = current.holder;
        if !drop_protection {
            self.clear_old_state_notice();
            self.release_locked(&mut s, reason::USER);
            return TakeOverOutcome::Released { prior_holder };
        }
        if Self::is_stale(&s, holder) || Self::is_suppressed(&s, holder) {
            return TakeOverOutcome::None;
        }
        self.clear_login_deadline(&mut s);
        let mut inputs = current.inputs;
        if let Some(gw) = relay_gateway {
            inputs.gateway_ips = vec![gw.to_owned()];
        }
        inputs.allow_networks = allow_networks;
        // This session has not reconciled the previous engine's DNS policy.
        // Preserve its base guard, never re-enable its dynamic bypasses.
        inputs.block_direct = inputs.direct_table;
        let tunnel_if = inputs.tunnel_if.clone();
        let gateway_ips = inputs.gateway_ips.clone();
        let error = self.apply_locked(&mut s, holder, false, &inputs);
        TakeOverOutcome::TakenOver { prior_holder, tunnel_if, gateway_ips, error }
    }

    /// Atomically toggle `block_direct` for `holder` under the state lock so
    /// concurrent `allow_networks` / DNS updates or opposite toggles cannot race (§144).
    pub(crate) fn set_direct_blocked(self: &Arc<Self>, holder: &str, block_direct: bool) -> DirectToggleOutcome {
        let mut s = self.state.lock().unwrap();
        if Self::is_stale(&s, holder) || Self::is_suppressed(&s, holder) {
            return DirectToggleOutcome::NoChange;
        }
        let Some(record) = s.record.as_ref() else { return DirectToggleOutcome::NoRecord; };
        if record.holder != holder {
            return DirectToggleOutcome::OtherHolder;
        }
        if !record.inputs.direct_table || record.inputs.block_direct == block_direct {
            return DirectToggleOutcome::NoChange;
        }
        let mut inputs = record.inputs.clone();
        inputs.block_direct = block_direct;
        self.clear_login_deadline(&mut s);
        DirectToggleOutcome::Applied(self.apply_locked(&mut s, holder, false, &inputs))
    }

    /// An engine is being replaced while a set is held (§30.1): every own
    /// engine so far goes stale; the record stays.
    pub fn supersede_own_holders(&self) {
        let mut state = self.state.lock().unwrap();
        self.clear_login_deadline(&mut state);
        state.own_generation += 1;
        self.publish_snapshot(&state);
    }

    pub fn own_engine_started(&self,holder:&str) {
        let mut s=self.state.lock().unwrap();
        if !Self::is_stale(&s,holder) {
            self.clear_login_deadline(&mut s);
            s.active_own=Some(holder.into());
            self.publish_snapshot(&s);
        }
    }
    pub fn own_engine_finished(&self,holder:&str) {
        let mut s=self.state.lock().unwrap();
        if s.active_own.as_deref()==Some(holder) {
            s.active_own=None;
            self.publish_snapshot(&s);
        }
    }

    /// Atomically decide whether a pre-login block forbids direct gateway DNS
    /// resolution, and otherwise return the active engine's bootstrap context (§144).
    pub fn gateway_lookup_context_locked(&self) -> GatewayLookupContext {
        let s = self.state.lock().unwrap();
        if s.record.as_ref().is_some_and(|r| r.inputs.login_port.is_some() && r.inputs.tunnel_if.is_empty()) {
            return GatewayLookupContext::blocked();
        }
        let context = s.record.as_ref().and_then(|current| {
            (s.active_own.as_deref() == Some(current.holder.as_str()) && !Self::is_stale(&s, &current.holder))
                .then(|| current.inputs.clone())
        });
        GatewayLookupContext::allowed(context)
    }

    /// The App's networks changed while a set is held. Returns whether a
    /// pre-login hold (blocking port 53) is active under the same lock.
    pub fn update_held_allow_networks(self:&Arc<Self>, networks: &[String]) -> bool {
        if let Some(error) = self.note_allow_networks(networks) { log(&error); }
        let mut s = self.state.lock().unwrap();
        let Some(mut current) = s.record.clone() else { return false };
        let login_held = current.inputs.login_port.is_some();
        if login_held || current.inputs.allow_networks == networks {
            return login_held;
        }
        current.inputs.allow_networks = networks.to_vec();
        let _=self.apply_locked(&mut s,&current.holder,current.connected,&current.inputs);
        false
    }

    /// The gateway resolver runs before a replacement engine exists. Refresh
    /// only its root DNS whitelist from current physical system facts; never
    /// relax the blocking policy.
    pub fn refresh_bootstrap_dns(self:&Arc<Self>, physical: &str, servers: &[String]) -> bool {
        let mut s = self.state.lock().unwrap();
        let Some(mut current) = s.record.clone() else { return true };
        if current.inputs.login_port.is_some() && current.inputs.tunnel_if.is_empty() { return false; }
        if current.inputs.login_port.is_some() || !(current.inputs.strict_dns || current.inputs.direct_table) { return true; }
        if s.active_own.as_deref()==Some(current.holder.as_str())&&!Self::is_stale(&s,&current.holder) {
            return current.inputs.physical_if==physical&&current.inputs.local_dns_servers==servers;
        }
        if current.inputs.physical_if == physical && current.inputs.local_dns_servers == servers { return true; }
        current.inputs.physical_if = physical.into(); current.inputs.local_dns_servers = servers.to_vec();
        self.apply_locked(&mut s,&current.holder,current.connected,&current.inputs).is_none()
    }

    /// Addresses that may leave outside the tunnel. When this returns
    /// true pf already passes them. Invalid entries fail the whole call.
    pub fn add_direct(&self, ips: &[String]) -> bool {
        let mut s = self.state.lock().unwrap();
        if !ips.iter().all(|i| is_ip(i)) {
            return false;
        }
        let new: Vec<String> = ips.iter().filter(|i| !s.direct.contains(*i)).cloned().collect();
        if new.is_empty() {
            return true;
        }
        if s.record.as_ref().is_some_and(|r| r.inputs.direct_table) && s.pf.table("add", &new).is_err() {
            return false;
        }
        s.direct.extend(new);
        let all: Vec<String> = s.direct.iter().cloned().collect();
        if let Some(r) = s.record.as_mut() {
            r.direct = Some(all);
        }
        self.publish_snapshot(&s);
        let _ = self.persist(&s);
        true
    }

    pub fn remove_direct(&self, ips: &[String]) -> bool {
        let mut s = self.state.lock().unwrap();
        let gone: Vec<String> = ips.iter().filter(|i| s.direct.contains(*i)).cloned().collect();
        if gone.is_empty() { return true; }
        if s.record.as_ref().is_some_and(|r| r.inputs.direct_table) && s.pf.table("delete", &gone).is_err() {
            log("guard: direct table removal failed");
            return false;
        }
        for g in &gone {
            s.direct.remove(g);
        }
        let all: Vec<String> = s.direct.iter().cloned().collect();
        if let Some(r) = s.record.as_mut() {
            r.direct = Some(all);
        }
        self.publish_snapshot(&s);
        let _ = self.persist(&s);
        true
    }

    pub fn flush_direct(&self) {
        let mut s = self.state.lock().unwrap();
        if s.record.as_ref().is_some_and(|r| r.inputs.direct_table) {
            let _ = s.pf.table("flush", &[]);
        }
        s.direct.clear();
        if let Some(r) = s.record.as_mut() {
            r.direct = Some(Vec::new());
        }
        self.publish_snapshot(&s);
        let _ = self.persist(&s);
    }

    fn reload_direct(s: &State) {
        if s.direct.is_empty() {
            return;
        }
        let all: Vec<String> = s.direct.iter().cloned().collect();
        if s.pf.table("add", &all).is_err() {
            log("guard: direct table reload failed");
        }
    }

    pub fn last_release(&self) -> Option<Release> {
        let data = std::fs::read(self.release_path()).ok()?;
        serde_json::from_slice(&data).ok()
    }

    // MARK: Owner

    pub fn owner_attached(&self) {
        let mut s = self.state.lock().unwrap();
        s.owner_present = true;
        s.grace = None;
        s.grace_generation += 1;
        self.grace_wake.notify_all();
    }

    /// `session_active`: an engine still runs or retries with no pf hold
    /// yet — with no App it gets the grace period too. Returns whether the
    /// service is holding a set or has an active session (so the caller
    /// decides whether to relaunch the App under the same lock).
    pub fn owner_lost(self: &Arc<Self>, session_active: bool) -> bool {
        let mut s = self.state.lock().unwrap();
        if let Some(record) = s.record.as_ref().filter(|r| r.inputs.negotiated_flow.is_some()).cloned() {
            let mut inputs = record.inputs;
            inputs.negotiated_flow = None;
            self.apply_locked(&mut s, &record.holder, false, &inputs);
        }
        s.owner_present = false;
        let should_hold = s.record.is_some() || session_active;
        if should_hold {
            self.start_grace(&mut s);
        }
        should_hold
    }

    // MARK: Service start

    /// Same boot: adopt the record (blocking set, token) and start the
    /// grace clock. Another boot: drop it, block nothing. Files of older
    /// builds (pf-state.json) are dropped too.
    pub fn adopt_at_start(self: &Arc<Self>) {
        self.clear_legacy_proxy_at_start();
        let mut s = self.state.lock().unwrap();
        let legacy = self.settings.support_dir.join("pf-state.json");
        if legacy.exists() {
            let _ = std::fs::remove_file(&legacy);
            let _ = s.pf.unload(reason::UPGRADE);
            self.write_release(reason::UPGRADE);
            log("guard: dropped an older build's pf-state; network direct");
        }
        let saved: Option<Record> = std::fs::read(self.record_path()).ok().and_then(|d| serde_json::from_slice(&d).ok());
        let Some(mut saved) = saved else {
            let _ = std::fs::remove_file(self.record_path());
            let mut stale_boot_token = false;
            if s.pf.token.is_none() {
                match self.read_release_token_state() {
                    ReleaseToken::Current(token) => s.pf.token = Some(token),
                    ReleaseToken::StaleBoot => {
                        stale_boot_token = true;
                        let _ = std::fs::remove_file(self.release_token_path());
                    }
                    ReleaseToken::Empty => {}
                }
            }
            // No record, nothing may be held: a crash between a load and
            // its record (or mid-release after guard.json removal) must not
            // leave an invisible block or leaked PF enable token.
            let _ = s.pf.unload("startup-no-record");
            if s.pf.token.is_none() && !stale_boot_token {
                let _ = std::fs::remove_file(self.release_token_path());
            }
            return;
        };
        let current = matches!(&self.settings.boot, Some(b) if *b == saved.boot_session);
        if !current {
            // pf, its references and our routes did not survive the
            // reboot; only the file did.
            let _ = std::fs::remove_file(self.record_path());
            let _ = std::fs::remove_file(self.release_token_path());
            let _ = s.pf.unload(reason::REBOOT);
            self.write_release(reason::REBOOT);
            log("guard: record from an earlier boot dropped; network direct");
            return;
        }
        if s.pf.token.is_none() {
            s.pf.token = saved.token.clone();
        }
        s.direct = saved.direct.clone().unwrap_or_default().into_iter().collect();
        // No owner yet and the tunnel's fate unknown: fail closed. Always load
        // the complete blocking rules from `saved` so crashes right after
        // writing guard.json (initial load or server/allowlist reload) install
        // the exact new blocking policy rather than an empty or stale anchor (§145.3).
        let confirmed = if let Some(port) = saved.inputs.login_port {
            s.own_generation = s.own_generation.max(saved.inputs.login_generation);
            saved.inputs = Inputs::login(&saved.inputs.physical_if, saved.inputs.gateway_ips.clone(), port);
            saved.inputs.login_generation = s.own_generation;
            saved.connected = false;
            saved.direct = None;
            s.direct.clear();
            let loaded = text(false, &saved.inputs).is_some_and(|rules| {
                s.pf.load(&rules, false, &saved.inputs).is_ok() && s.pf.confirm_active(&rules).is_ok()
            });
            if !loaded {
                log("guard: restored login policy could not be confirmed");
            }
            loaded
        } else {
            if saved.inputs.direct_table { saved.inputs.block_direct = true; }
            saved.connected = false;
            text(false, &saved.inputs).is_some_and(|anchor| {
                s.pf.load(&anchor, false, &saved.inputs).is_ok() && s.pf.confirm_active(&anchor).is_ok()
            })
        };
        if saved.inputs.direct_table {
            Self::reload_direct(&s);
        }
        saved.token = s.pf.token.clone();
        let holder = saved.holder.clone();
        s.record = Some(saved);
        s.confirmed = confirmed;
        self.publish_snapshot(&s);
        let _ = self.persist(&s);
        self.start_grace(&mut s);
        log(&format!("guard: adopted {holder} hold after a restart; {} s for an App", self.settings.grace.as_secs()));
    }

    // MARK: Internals

    fn release_locked(self: &Arc<Self>, s: &mut State, why: &str) {
        self.clear_login_deadline(s);
        s.grace = None;
        s.grace_generation += 1;
        s.dtls_flow_generation = s.dtls_flow_generation.wrapping_add(1);
        self.grace_wake.notify_all();
        self.dtls_wake.notify_all();
        if s.record.is_none() && !self.record_path().exists() {
            // Nothing recorded; still make sure our anchor is empty and any
            // deferred release token is returned.
            if s.pf.unload(why).is_ok() {
                s.login_deadline_needs_recovery = false;
                if s.pf.token.is_none() {
                    let _ = std::fs::remove_file(self.release_token_path());
                }
            }
            return;
        }
        // Invalidate the persisted record BEFORE clearing PF rules (§145.3):
        // save any active PF enable token to a separate `pf-release-token`
        // file first so a SIGKILL between removing guard.json and finishing
        // `pfctl -X` keeps the network open on restart AND still returns the
        // kernel PF token without leaking it.
        if let Some(token) = s.pf.token.as_deref() {
            let _ = self.write_release_token(token);
        }
        let _ = std::fs::remove_file(self.record_path());
        if s.pf.unload(why).is_err() {
            // Still alive and PF flush failed: re-persist so disk and memory
            // stay truthful ("still holding") and the grace clock retries.
            // Keep `pf-release-token` if re-persisting guard.json also fails
            // (e.g. disk full) so a subsequent crash can still return the token.
            if self.persist(s).is_ok() {
                let _ = std::fs::remove_file(self.release_token_path());
            }
            log("guard: pf unload failed, still holding");
            if !s.owner_present {
                self.start_grace(s);
            }
            return;
        }
        if s.pf.token.is_none() {
            let _ = std::fs::remove_file(self.release_token_path());
        }
        s.record = None;
        s.confirmed = false;
        s.login_deadline_needs_recovery = false;
        s.direct.clear();
        self.clear_persist_notice();
        self.publish_snapshot(s);
        if why != reason::USER {
            self.write_release(why);
        }
        crate::network_snapshot::guard_released();
        let detail = Self::release_detail(why);
        crate::event_history::record(crate::event_history::Code::GuardRelease, Some(detail), None);
        log(&format!("guard: released ({why})"));
    }

    fn release_detail(why: &str) -> crate::event_history::Detail {
        match why {
            reason::USER => crate::event_history::Detail::User,
            reason::APP_GONE => crate::event_history::Detail::AppGone,
            reason::REBOOT => crate::event_history::Detail::Reboot,
            reason::UPGRADE => crate::event_history::Detail::Upgrade,
            _ => crate::event_history::Detail::Other,
        }
    }

    fn start_grace(self: &Arc<Self>, s: &mut State) {
        if s.grace.is_some() {
            return;
        }
        s.grace_generation += 1;
        let generation = s.grace_generation;
        s.grace = Some(generation);
        let me = Arc::clone(self);
        let grace = self.settings.grace;
        let _ = std::thread::Builder::new().name("ac-guard-grace".into()).stack_size(64 * 1024).spawn(move || {
            let deadline = std::time::Instant::now() + grace;
            let mut st = me.state.lock().unwrap();
            loop {
                if st.grace != Some(generation) {
                    return; // cancelled or replaced
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                st = me.grace_wake.wait_timeout(st, left).unwrap().0;
            }
            st.grace = None;
            if st.owner_present {
                return;
            }
            drop(st);
            log(&format!("guard: no App for {} s, releasing", grace.as_secs()));
            let hook = me.on_grace_expired.lock().unwrap().clone();
            if let Some(hook) = hook {
                std::thread::spawn(move || hook());
            }
        });
    }

    fn ensure_dir(&self) {
        let _ = std::fs::create_dir_all(&self.settings.support_dir);
        let _ = std::fs::set_permissions(&self.settings.support_dir, std::fs::Permissions::from_mode(0o700));
    }

    fn atomic_write(&self, path: &Path, data: &[u8], mode: Option<u32>) -> std::io::Result<()> {
        self.ensure_dir();
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, data)?;
        if let Some(m) = mode {
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(m));
        }
        std::fs::rename(&tmp, path)
    }

    fn persist_record(&self, record: &Record) -> std::io::Result<()> {
        let data = serde_json::to_vec(record)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let res = self.atomic_write(&self.record_path(), &data, Some(0o600));
        match &res {
            Ok(()) => self.clear_persist_notice(),
            Err(err) => {
                log(&format!("guard: failed to persist guard.json ({err}); PF rules remain active"));
                *self.persist_notice.lock().unwrap() = Some(PERSIST_NOTICE.to_owned());
            }
        }
        res
    }

    fn persist(&self, s: &State) -> std::io::Result<()> {
        let Some(record) = &s.record else { return Ok(()) };
        self.persist_record(record)
    }

    fn write_release_token(&self, token: &str) -> std::io::Result<()> {
        // Line 1 stays a bare decimal token so shell recovery scripts
        // (`reset-network.sh`, `uninstall.sh`) can read it with `IFS= read -r`;
        // optional line 2 records `boot=<uuid>` so `adopt_at_start` drops
        // expired tokens from an earlier boot without poisoning `s.pf.token` (R2-1A).
        let body = match self.settings.boot.as_deref() {
            Some(boot) if !boot.is_empty() => format!("{token}\nboot={boot}\n"),
            _ => format!("{token}\n"),
        };
        self.atomic_write(&self.release_token_path(), body.as_bytes(), Some(0o600))
    }

    fn read_release_token_state(&self) -> ReleaseToken {
        let Ok(raw) = std::fs::read_to_string(self.release_token_path()) else {
            return ReleaseToken::Empty;
        };
        let mut lines = raw.lines();
        let token = lines.next().unwrap_or("").trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return ReleaseToken::Empty;
        }
        if let Some(boot_line) = lines.next().map(str::trim) {
            if let Some(saved_boot) = boot_line.strip_prefix("boot=") {
                if !matches!(self.settings.boot.as_deref(), Some(cur) if cur == saved_boot) {
                    return ReleaseToken::StaleBoot;
                }
            }
        }
        ReleaseToken::Current(token.to_owned())
    }

    #[cfg(test)]
    fn read_release_token(&self) -> Option<String> {
        match self.read_release_token_state() {
            ReleaseToken::Current(token) => Some(token),
            ReleaseToken::Empty | ReleaseToken::StaleBoot => None,
        }
    }

    fn write_release(&self, why: &str) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let release = Release { reason: why.to_string(), at: crate::relay_log::stamp(now) };
        let Ok(data) = serde_json::to_vec(&release) else { return };
        let _ = self.atomic_write(&self.release_path(), &data, None);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReleaseToken {
    Empty,
    Current(String),
    StaleBoot,
}

#[cfg(test)]
mod tests;
