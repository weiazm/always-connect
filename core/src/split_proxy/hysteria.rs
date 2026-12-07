//! Managed Hysteria2 proxy support (DESIGN.md §七十, docs/hysteria2-plan.md).
//!
//! Hysteria2 is the third proxy type in 分流代理. Rather than reimplementing
//! QUIC + Brutal + Salamander/Gecko in-process, the background service runs
//! the bundled, signature-verified official Hysteria2 client as an unprivileged
//! child (`nobody` when root) exposing a loopback-only SOCKS5 endpoint with
//! random per-run credentials. All rule matching, DNS synthetic addressing,
//! pf redirection, TCP/UDP forwarding, and fail-closed guarantees are reused
//! directly from `split_proxy`.
//!
//! All resident logic — URI parsing, rule-line encoding/decoding, client JSON
//! generation, log error classification, secret redaction, process supervision
//! (backoff, generation tracking, handover across Cisco/proxy-only switches),
//! and on-demand probing — lives here in Rust.

mod logs;
mod probe;
mod process;
mod uri;

use super::{Kind, Routing, Server};
use crate::network_guard;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use process::{
    free_loopback_port, nobody_ids, random_hex, resolve_verified_binary, spawn_hysteria,
    terminate_child, PrivateConfigDir,
};

pub use logs::{classify_error, parse_log_line, redact_log_line, redact_uris, LogEvent};
pub use probe::{probe_hysteria, probe_saved};
pub use process::{clean_runtime_dir, configure_binary, Verifier, BUNDLED_BIN, RUNTIME_DIR};
pub use uri::{
    normalize_pin_sha256, parse_ports, parse_uri, percent_encode, port_in_spec, HysteriaSpec,
    ParsedUri,
};

const BACKOFF_SECS: &[u64] = &[1, 2, 5, 10, 20, 30];
const HANDOVER_GRACE: Duration = Duration::from_secs(15);
const STALLED_AUTH_TIMEOUT: Duration = Duration::from_millis(1800);
const STALLED_AUTH_REUSE: Duration = Duration::from_secs(2);
// The caller also waits for private config setup, child spawn, and reaping.
// The 1.8 s authentication limit starts when the child has actually spawned.
pub(super) const STALLED_AUTH_WAIT: Duration = Duration::from_secs(3);
#[cfg(test)]
pub(super) static STALLED_AUTH_TEST_SETUP_DELAY_MS: AtomicU64 = AtomicU64::new(0);

// MARK: - Pure supervisor state machine (unit-tested without processes)

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotAction {
    Start { index: usize, generation: u64 },
    Stop { index: usize, generation: u64 },
}

#[derive(Clone, Debug)]
struct SlotRecord {
    spec: HysteriaSpec,
    resolved_ip: Option<Ipv4Addr>,
    generation: u64,
    backoff_step: usize,
    next_retry_at: Option<Instant>,
    running: bool,
    last_error: Option<String>,
}

/// Pure supervisor planner: decides which Hysteria2 slots to start, keep,
/// restart, backoff-retry, or stop during handover/teardown.
#[derive(Default)]
pub struct SupervisorPlan {
    slots: BTreeMap<usize, SlotRecord>,
    next_gen: u64,
    handover_until: Option<Instant>,
}

impl SupervisorPlan {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconciles desired specs (and their resolved IPs) against active slots.
    /// Unchanged slots stay alive without restart (including across handover).
    pub fn sync(
        &mut self,
        desired: &BTreeMap<usize, (HysteriaSpec, Option<Ipv4Addr>)>,
    ) -> Vec<SlotAction> {
        self.handover_until = None;
        let mut actions = Vec::new();
        let existing_keys: Vec<usize> = self.slots.keys().copied().collect();
        for idx in existing_keys {
            match desired.get(&idx) {
                Some((spec, ip)) => {
                    let slot = &self.slots[&idx];
                    if slot.spec == *spec && slot.resolved_ip == *ip {
                        continue; // Keep running across rule updates or handover!
                    }
                    let old_gen = slot.generation;
                    actions.push(SlotAction::Stop { index: idx, generation: old_gen });
                    self.slots.remove(&idx);
                }
                None => {
                    if let Some(old) = self.slots.remove(&idx) {
                        actions.push(SlotAction::Stop { index: idx, generation: old.generation });
                    }
                }
            }
        }
        for (&idx, (spec, ip)) in desired {
            if !self.slots.contains_key(&idx) {
                self.next_gen += 1;
                let gen = self.next_gen;
                self.slots.insert(
                    idx,
                    SlotRecord {
                        spec: spec.clone(),
                        resolved_ip: *ip,
                        generation: gen,
                        backoff_step: 0,
                        next_retry_at: None,
                        running: true,
                        last_error: None,
                    },
                );
                actions.push(SlotAction::Start { index: idx, generation: gen });
            }
        }
        actions
    }

    pub fn on_ready(&mut self, index: usize, generation: u64) {
        if let Some(slot) = self.slots.get_mut(&index) {
            if slot.generation == generation {
                slot.backoff_step = 0;
                slot.last_error = None;
                slot.next_retry_at = None;
            }
        }
    }

    /// Returns the backoff delay before restarting an unexpectedly exited child.
    pub fn on_exit(
        &mut self,
        index: usize,
        generation: u64,
        reason: Option<String>,
        now: Instant,
    ) -> Option<Duration> {
        let slot = self.slots.get_mut(&index)?;
        if slot.generation != generation {
            return None;
        }
        slot.running = false;
        if let Some(r) = reason {
            slot.last_error = Some(r);
        }
        let secs = BACKOFF_SECS[slot.backoff_step.min(BACKOFF_SECS.len() - 1)];
        slot.backoff_step = (slot.backoff_step + 1).min(BACKOFF_SECS.len() - 1);
        let delay = Duration::from_secs(secs);
        slot.next_retry_at = Some(now + delay);
        Some(delay)
    }

    /// Returns slots whose backoff timer has elapsed.
    pub fn due_retries(&mut self, now: Instant) -> Vec<SlotAction> {
        let mut actions = Vec::new();
        for (&idx, slot) in self.slots.iter_mut() {
            if !slot.running && slot.next_retry_at.is_some_and(|t| now >= t) {
                self.next_gen += 1;
                slot.generation = self.next_gen;
                slot.running = true;
                slot.next_retry_at = None;
                actions.push(SlotAction::Start { index: idx, generation: slot.generation });
            }
        }
        actions
    }

    /// Marks handover: existing slots stay alive until `now + grace`.
    pub fn begin_handover(&mut self, now: Instant, grace: Duration) {
        if !self.slots.is_empty() {
            self.handover_until = Some(now + grace);
        }
    }

    /// If handover expired without a new owner calling `sync`, stops all slots.
    pub fn expire_handover(&mut self, now: Instant) -> Vec<SlotAction> {
        if self.handover_until.is_some_and(|t| now >= t) {
            return self.stop_all();
        }
        Vec::new()
    }

    pub fn stop_all(&mut self) -> Vec<SlotAction> {
        self.handover_until = None;
        let mut actions = Vec::new();
        for (idx, slot) in std::mem::take(&mut self.slots) {
            actions.push(SlotAction::Stop { index: idx, generation: slot.generation });
        }
        actions
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

// MARK: - Live Managed Client Process & Manager

struct LiveProcess {
    spec: HysteriaSpec,
    resolved_ip: Ipv4Addr,
    local_server: Server,
    generation: u64,
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    ready: Arc<AtomicBool>,
    stalled_auth: Option<Arc<StalledPeerCheck>>,
}

impl LiveProcess {
    fn terminate(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(mut child) = self.child.lock().unwrap().take() {
            terminate_child(&mut child);
        }
    }
}

pub type HostResolver = Arc<dyn Fn(&str) -> Vec<Ipv4Addr> + Send + Sync>;

fn resolve_host_ipv4(host: &str, resolver: Option<&HostResolver>) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if let Some(res) = resolver {
        return res(host).into_iter().find(|ip| !super::is_fake(*ip));
    }
    (host, 443)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(ip) if !super::is_fake(ip) => Some(ip),
            _ => None,
        })
}

/// Process-wide manager of running Hysteria2 client children, shared across
/// `ProxyOnly` and `oc_engine` so handover keeps unchanged tunnels alive.
pub struct HysteriaManager {
    inner: Arc<Mutex<ManagerInner>>,
    next_gen: AtomicU64,
}

#[derive(Default)]
struct ManagerInner {
    routing: Option<Arc<Routing>>,
    resolver: Option<HostResolver>,
    specs: BTreeMap<usize, HysteriaSpec>,
    live: HashMap<usize, LiveProcess>,
    backoff_steps: HashMap<usize, usize>,
    handover_token: u64,
    // Reserved before DNS/spawn and through backoff. A replaced worker cannot
    // publish readiness or wake up and take ownership of the replacement.
    attempts: HashMap<usize, u64>,
    last_path: Option<(String, String)>,
    path_ready: bool,
}

static MANAGER: OnceLock<HysteriaManager> = OnceLock::new();

pub fn shared() -> &'static HysteriaManager {
    MANAGER.get_or_init(|| HysteriaManager {
        inner: Arc::new(Mutex::new(ManagerInner::default())),
        next_gen: AtomicU64::new(1),
    })
}

/// One demand-driven authentication per live client. Closing the pipe's
/// writer wakes all waiting streams, each of which can also read its own
/// upstream while this check is running.
pub(super) struct StalledPeerCheck(Mutex<StalledPeerState>);

enum StalledPeerState {
    Pending(Arc<OwnedFd>),
    Complete(Instant, Option<&'static str>),
}

impl StalledPeerCheck {
    pub(super) fn completion(&self) -> Option<Arc<OwnedFd>> {
        match &*self.0.lock().unwrap() {
            StalledPeerState::Pending(reader) => Some(reader.clone()),
            StalledPeerState::Complete(..) => None,
        }
    }

    fn reusable(&self) -> bool {
        match &*self.0.lock().unwrap() {
            StalledPeerState::Pending(_) => true,
            StalledPeerState::Complete(at, _) => at.elapsed() < STALLED_AUTH_REUSE,
        }
    }

    pub(super) fn failure(&self, routing: &Arc<Routing>, index: usize, backend: &Server) -> Option<&'static str> {
        let StalledPeerState::Complete(_, Some(reason)) = *self.0.lock().unwrap() else { return None };
        let mut state = shared().inner.lock().unwrap();
        let process = state.current_backend(routing, index, backend)?;
        process.stalled_auth.as_deref().filter(|check| std::ptr::eq(*check, self))?;
        Some(reason)
    }
}

impl ManagerInner {
    fn current_backend(&mut self, routing: &Arc<Routing>, index: usize, backend: &Server) -> Option<&mut LiveProcess> {
        if !self.path_ready || !self.routing.as_ref().is_some_and(|r| Arc::ptr_eq(r, routing)) {
            return None;
        }
        self.live.get_mut(&index).filter(|process| {
            &process.local_server == backend && process.ready.load(Ordering::Acquire)
        })
    }
}

pub(super) fn start_stalled_peer_check(routing: &Arc<Routing>, index: usize, backend: &Server) -> Option<Arc<StalledPeerCheck>> {
    let mut state = shared().inner.lock().unwrap();
    let process = state.current_backend(routing, index, backend)?;
    if let Some(check) = process.stalled_auth.as_ref().filter(|check| check.reusable()) {
        return Some(check.clone());
    }
    let (completion, writer) = crate::child_io::pipe().ok()?;
    let check = Arc::new(StalledPeerCheck(Mutex::new(StalledPeerState::Pending(Arc::new(completion)))));
    let task = check.clone();
    let spec = process.spec.clone();
    let address = process.resolved_ip;
    std::thread::Builder::new().name("ac-hy2-auth".into()).spawn(move || {
        let reason = authenticate_stalled_peer(&spec, address);
        *task.0.lock().unwrap() = StalledPeerState::Complete(Instant::now(), reason);
        drop(writer);
    }).ok()?;
    process.stalled_auth = Some(check.clone());
    Some(check)
}

/// A healthy peer or an inconclusive local setup failure leaves the original
/// request alone. Only a failed attempt to authenticate ends the request.
fn authenticate_stalled_peer(spec: &HysteriaSpec, address: Ipv4Addr) -> Option<&'static str> {
    use std::os::unix::process::CommandExt;
    let bin = resolve_verified_binary().ok()?;
    let ids = nobody_ids();
    // The pinned client authenticates before applying the two skip flags;
    // no SOCKS listener or transfer to a target is opened in this command.
    let config = spec.client_config_json(address, 0, "", "");
    let dir = PrivateConfigDir::create(&config, ids).ok()?;
    let mut command = Command::new(bin);
    command.args(["speedtest", "-c"]).arg(&dir.config_file)
        .args(["--skip-download", "--skip-upload", "--disable-update-check", "--log-format", "json"])
        .env_clear().current_dir("/")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    if let Some((uid, gid)) = ids {
        command.uid(uid).gid(gid);
    }
    crate::reset_child_signals(&mut command);
    #[cfg(test)]
    {
        let delay = STALLED_AUTH_TEST_SETUP_DELAY_MS.load(Ordering::Relaxed);
        if delay != 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
    }
    let mut child = crate::child_io::spawn(&mut command).ok()?;
    let deadline = Instant::now() + STALLED_AUTH_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return None,
            Ok(Some(_)) => {
                let mut log = String::new();
                child.stderr.take()?.take(4096).read_to_string(&mut log).ok()?;
                return authentication_failure(&log);
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                return outcome.is_ok().then_some(super::protocol::PROXY_TIMEOUT);
            }
        }
    }
}

fn authentication_failure(log: &str) -> Option<&'static str> {
    log.lines().find_map(|line| {
        let event: serde_json::Value = serde_json::from_str(line).ok()?;
        if event.get("msg")?.as_str()? != "failed to initialize client" { return None; }
        classify_error(event.get("error")?.as_str()?)
    })
}

impl HysteriaManager {
    /// Brings running Hysteria2 processes in line with `specs` for `routing`.
    /// Unchanged entries stay running and are immediately re-bound into
    /// `routing`. Never waits for DNS: a server named by a domain is looked
    /// up again on a background thread, and its client is restarted only if
    /// the address changed (a network switch, a dynamic-DNS server).
    pub fn sync(
        &self,
        specs: BTreeMap<usize, HysteriaSpec>,
        routing: Arc<Routing>,
        resolver: Option<HostResolver>,
    ) {
        self.sync_on_path(specs, routing, resolver, Some(("", "")));
    }

    pub fn sync_on_path(
        &self, specs: BTreeMap<usize, HysteriaSpec>, routing: Arc<Routing>,
        resolver: Option<HostResolver>, path: Option<(&str, &str)>,
    ) {
        // Ordinary SOCKS5/HTTP needs only the resolver for editor probes.
        // Keep the process supervisor and its code off this common path.
        if specs.is_empty() {
            let mut st = self.inner.lock().unwrap();
            if st.specs.is_empty() {
                st.handover_token = st.handover_token.wrapping_add(1);
                st.routing = None;
                st.resolver = resolver;
                return;
            }
        }
        self.reconcile(specs, routing, resolver, path);
    }

    #[inline(never)]
    fn reconcile(
        &self, specs: BTreeMap<usize, HysteriaSpec>, routing: Arc<Routing>,
        resolver: Option<HostResolver>, path: Option<(&str, &str)>,
    ) {
        let mut to_stop = Vec::new();
        let mut to_start = Vec::new();
        let mut recheck = Vec::new();
        {
            let mut st = self.inner.lock().unwrap();
            st.handover_token = st.handover_token.wrapping_add(1);
            st.routing = Some(routing.clone());
            st.resolver = resolver.clone();
            let changed = path.is_some_and(|(interface, gateway)| st.last_path.as_ref()
                .is_some_and(|(old_if, old_gw)| old_if != interface || old_gw != gateway));
            st.path_ready = path.is_some();
            if let Some((interface, gateway)) = path.filter(|_| !specs.is_empty()) {
                if changed || st.last_path.is_none() {
                    st.last_path = Some((interface.to_owned(), gateway.to_owned()));
                }
            }

            let reserved: Vec<_> = st.attempts.keys().copied().collect();
            for idx in reserved {
                let ready = st.live.get(&idx).is_some_and(|p| p.ready.load(Ordering::Acquire));
                if changed || specs.get(&idx) != st.specs.get(&idx) || (path.is_none() && !ready) {
                    st.attempts.remove(&idx);
                    st.backoff_steps.remove(&idx);
                    if let Some(proc) = st.live.remove(&idx) { to_stop.push(proc); }
                }
            }
            st.specs = specs.clone();
            for (idx, spec) in specs {
                if path.is_none() {
                    routing.set_managed_unavailable(idx, "正在等本地网络就绪".into());
                } else if let Some(proc) = st.live.get(&idx) {
                    if proc.spec.host.parse::<Ipv4Addr>().is_err() {
                        recheck.push((idx, proc.spec.clone(), proc.resolved_ip, proc.generation));
                    }
                    if proc.ready.load(Ordering::Acquire) {
                        routing.set_managed_ready(idx, proc.local_server.clone(), proc.resolved_ip, spec.ports);
                    }
                } else if !st.attempts.contains_key(&idx) {
                    routing.set_managed_unavailable(idx, "正在连接 Hysteria2 代理".into());
                    let gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                    st.attempts.insert(idx, gen);
                    to_start.push((idx, spec, gen));
                }
            }
        }

        for proc in to_stop {
            proc.terminate();
        }
        for (idx, spec, gen) in to_start {
            self.launch_slot(idx, spec, gen, resolver.clone());
        }
        if !recheck.is_empty() {
            let inner = self.inner.clone();
            std::thread::Builder::new()
                .name("ac-hy2-recheck".into())
                .spawn(move || Self::recheck_addresses(inner, recheck, resolver))
                .ok();
        }
    }

    /// Restarts a running client whose server name now resolves to another
    /// address; the same process, untouched in the meantime, only.
    fn recheck_addresses(
        inner: Arc<Mutex<ManagerInner>>,
        running: Vec<(usize, HysteriaSpec, Ipv4Addr, u64)>,
        resolver: Option<HostResolver>,
    ) {
        for (idx, spec, old_ip, gen) in running {
            let Some(ip) = resolve_host_ipv4(&spec.host, resolver.as_ref()) else { continue };
            if ip == old_ip {
                continue;
            }
            let (stale, resolver, next_gen) = {
                let mut st = inner.lock().unwrap();
                if st.specs.get(&idx) != Some(&spec) || !st.live.get(&idx).is_some_and(|p| p.generation == gen) {
                    continue;
                }
                let Some(routing) = st.routing.clone() else { continue };
                st.backoff_steps.remove(&idx);
                if !st.path_ready { continue; }
                let next = shared().next_gen.fetch_add(1, Ordering::Relaxed);
                st.attempts.insert(idx, next);
                routing.set_managed_unavailable(idx, "正在连接 Hysteria2 代理".into());
                (st.live.remove(&idx), st.resolver.clone(), next)
            };
            network_guard::log(&format!("hysteria2[{idx}]: server address changed, restarting the client"));
            if let Some(stale) = stale {
                stale.terminate();
            }
            shared().launch_slot(idx, spec, next_gen, resolver);
        }
    }

    /// A confirmed loss of the physical network retires even a ready UDP
    /// socket. The returning Wi-Fi may have the same router and interface.
    pub fn physical_network_lost(&self, routing: &Arc<Routing>) {
        routing.reset_health();
        let stopped: Vec<_> = {
            let mut st = self.inner.lock().unwrap();
            if !st.routing.as_ref().is_some_and(|owner| Arc::ptr_eq(owner, routing)) { return; }
            st.path_ready = false;
            st.last_path = None;
            st.attempts.clear();
            st.backoff_steps.clear();
            for index in st.specs.keys() {
                routing.set_managed_unavailable(*index, "正在等本地网络就绪".into());
            }
            st.live.drain().map(|(_, process)| process).collect()
        };
        for process in stopped { process.terminate(); }
    }

    /// Keeps running clients alive for `HANDOVER_GRACE` while ownership switches
    /// between `ProxyOnly` and `oc_engine`. If no new owner claims them in time,
    /// stops all of them.
    pub fn begin_handover(&self) {
        let token = {
            let mut st = self.inner.lock().unwrap();
            if st.live.is_empty() && st.specs.is_empty() {
                return;
            }
            st.handover_token = st.handover_token.wrapping_add(1);
            st.handover_token
        };
        let inner = self.inner.clone();
        std::thread::Builder::new()
            .name("ac-hy2-handover".into())
            .spawn(move || {
                std::thread::sleep(HANDOVER_GRACE);
                let to_stop: Vec<LiveProcess> = {
                    let mut st = inner.lock().unwrap();
                    if st.handover_token != token {
                        return;
                    }
                    st.routing = None;
                    st.resolver = None;
                    st.specs.clear();
                    st.attempts.clear();
                    st.last_path = None;
                    st.path_ready = false;
                    st.backoff_steps.clear();
                    st.live.drain().map(|(_, p)| p).collect()
                };
                for p in to_stop {
                    p.terminate();
                }
            })
            .ok();
    }

    /// Stops all managed Hysteria2 clients immediately.
    pub fn stop_all(&self) {
        let to_stop: Vec<LiveProcess> = {
            let mut st = self.inner.lock().unwrap();
            st.handover_token = st.handover_token.wrapping_add(1);
            st.routing = None;
            st.resolver = None;
            st.specs.clear();
            st.attempts.clear();
            st.last_path = None;
            st.path_ready = false;
            st.backoff_steps.clear();
            st.live.drain().map(|(_, p)| p).collect()
        };
        for p in to_stop {
            p.terminate();
        }
    }

    /// Returns the active forwarder's plain resolver, if a redirect session is running.
    pub fn active_resolver(&self) -> Option<HostResolver> {
        self.inner.lock().unwrap().resolver.clone()
    }

    /// If an identical Hysteria2 spec is already running and ready, returns its
    /// local SOCKS5 server so health checks can reuse it with zero extra processes.
    pub fn running_socks_for(&self, spec: &HysteriaSpec) -> Option<Server> {
        let st = self.inner.lock().unwrap();
        if !st.path_ready { return None; }
        st.live.values().find_map(|p| {
            (p.spec == *spec && p.ready.load(Ordering::Acquire)).then(|| p.local_server.clone())
        })
    }

    fn launch_slot(
        &self,
        idx: usize,
        spec: HysteriaSpec,
        gen: u64,
        resolver: Option<HostResolver>,
    ) {
        let inner = self.inner.clone();
        std::thread::Builder::new()
            .name(format!("ac-hy2-{idx}"))
            .spawn(move || {
                let inner_retry = inner.clone();
                let spec_retry = spec.clone();
                let fail_and_retry = move |reason: String| {
                    let delay = {
                        let mut st = inner_retry.lock().unwrap();
                        if st.attempts.get(&idx) != Some(&gen) {
                            return;
                        }
                        if let Some(r) = &st.routing {
                            r.set_managed_unavailable(idx, reason.clone());
                            r.record(idx, Some(&reason));
                        }
                        if st.live.get(&idx).is_some_and(|p| p.generation == gen) {
                            st.live.remove(&idx);
                        }
                        if !st.path_ready {
                            st.attempts.remove(&idx);
                            return;
                        }
                        let step = st.backoff_steps.entry(idx).or_insert(0);
                        let secs = BACKOFF_SECS[(*step).min(BACKOFF_SECS.len() - 1)];
                        *step = (*step + 1).min(BACKOFF_SECS.len() - 1);
                        Duration::from_secs(secs)
                    };
                    std::thread::sleep(delay);
                    let next = {
                        let st = inner_retry.lock().unwrap();
                        if st.attempts.get(&idx) != Some(&gen) || !st.path_ready {
                            return;
                        }
                        st.resolver.clone()
                    };
                    shared().launch_slot(idx, spec_retry, gen, next);
                };

                let bin = match resolve_verified_binary() {
                    Ok(b) => b,
                    Err(msg) => {
                        network_guard::log(&format!("hysteria2[{idx}]: {msg}"));
                        fail_and_retry(msg.to_string());
                        return;
                    }
                };
                let Some(resolved_ip) = resolve_host_ipv4(&spec.host, resolver.as_ref()) else {
                    network_guard::log(&format!("hysteria2[{idx}]: could not resolve server host"));
                    fail_and_retry("服务器地址无法解析".to_string());
                    return;
                };
                if super::is_fake(resolved_ip) || super::tunnel::routes_address(resolved_ip) == Some(true) {
                    fail_and_retry("代理地址本身命中了代理规则，请把它从规则里去掉".to_string());
                    return;
                }
                let Ok(port) = free_loopback_port() else {
                    fail_and_retry("无法分配本机端口".to_string());
                    return;
                };
                let (Ok(user), Ok(pass)) = (random_hex(12), random_hex(16)) else {
                    fail_and_retry("无法生成临时凭据".to_string());
                    return;
                };
                let cfg_json = spec.client_config_json(resolved_ip, port, &user, &pass);
                let as_nobody = nobody_ids();
                let cfg_dir = match PrivateConfigDir::create(&cfg_json, as_nobody) {
                    Ok(d) => d,
                    Err(e) => {
                        network_guard::log(&format!("hysteria2[{idx}]: config dir failed: {e}"));
                        fail_and_retry("无法准备 Hysteria2 临时配置".to_string());
                        return;
                    }
                };
                let mut child = match spawn_hysteria(&bin, &cfg_dir.config_file, as_nobody) {
                    Ok(c) => c,
                    Err(e) => {
                        network_guard::log(&format!("hysteria2[{idx}]: spawn failed: {e}"));
                        fail_and_retry("Hysteria2 客户端启动失败".to_string());
                        return;
                    }
                };
                let stderr = child.stderr.take();
                let stop = Arc::new(AtomicBool::new(false));
                let ready = Arc::new(AtomicBool::new(false));
                let last_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
                let local_server = Server {
                    kind: Kind::Socks5,
                    host: "127.0.0.1".into(),
                    port,
                    auth: Some((user.clone(), pass.clone())),
                };
                let child_slot = Arc::new(Mutex::new(Some(child)));
                {
                    let mut st = inner.lock().unwrap();
                    // Gone from the wanted list, or another launch for this
                    // slot (a retry racing a sync) got there first: one
                    // client per slot, never an orphan.
                    if st.attempts.get(&idx) != Some(&gen) || st.live.contains_key(&idx) {
                        drop(st);
                        if let Some(mut c) = child_slot.lock().unwrap().take() {
                            terminate_child(&mut c);
                        }
                        return;
                    }
                    st.live.insert(
                        idx,
                        LiveProcess {
                            spec: spec.clone(),
                            resolved_ip,
                            local_server: local_server.clone(),
                            generation: gen,
                            stop: stop.clone(),
                            child: child_slot.clone(),
                            ready: ready.clone(),
                            stalled_auth: None,
                        },
                    );
                }

                // Read stderr until EOF (child exits).
                let secrets: Vec<String> = [
                    Some(spec.auth.clone()),
                    spec.obfs_password.clone(),
                    Some(user.clone()),
                    Some(pass.clone()),
                ]
                .into_iter()
                .flatten()
                .collect();
                let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

                if let Some(err_stream) = stderr {
                    let reader = BufReader::new(err_stream);
                    for line in reader.lines().map_while(Result::ok) {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        match parse_log_line(&line) {
                            LogEvent::Ready => {
                                cfg_dir.remove_file_only();
                                let mut st = inner.lock().unwrap();
                                if st.attempts.get(&idx) != Some(&gen) { break; }
                                ready.store(true, Ordering::Release);
                                st.backoff_steps.insert(idx, 0);
                                if let Some(r) = st.routing.as_ref().filter(|_| st.path_ready) {
                                    r.set_managed_ready(idx, local_server.clone(), resolved_ip, spec.ports.clone());
                                }
                            }
                            LogEvent::Failure(reason) => {
                                let st = inner.lock().unwrap();
                                if st.attempts.get(&idx) != Some(&gen) { break; }
                                if reason == "UDP 出不去" {
                                    crate::network_snapshot::request(crate::network_snapshot::Reason::ProxyUnreachable);
                                }
                                *last_reason.lock().unwrap() = Some(reason.to_string());
                                if let Some(r) = &st.routing {
                                    if !ready.load(Ordering::Acquire) {
                                        r.set_managed_unavailable(idx, reason.to_string());
                                    }
                                    r.record(idx, Some(reason));
                                }
                                drop(st);
                                let clean = redact_log_line(&line, &secret_refs);
                                network_guard::log(&format!("hysteria2[{idx}]: {reason} ({clean})"));
                            }
                            LogEvent::Ignore => {}
                        }
                    }
                }

                // Reap child
                // A superseded reader can leave before EOF. Its owner terminates
                // and reaps the child; do not race it to a blocking wait.
                if !stop.load(Ordering::Acquire) && inner.lock().unwrap().attempts.get(&idx) == Some(&gen) {
                    let child = child_slot.lock().unwrap().take();
                    if let Some(mut child) = child { let _ = child.wait(); }
                }
                drop(cfg_dir);

                if stop.load(Ordering::Acquire) {
                    return;
                }
                let reason = last_reason
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "服务器没回应".to_string());
                fail_and_retry(reason);
            })
            .ok();
    }
}

#[cfg(test)]
mod tests;
