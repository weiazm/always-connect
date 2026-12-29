//! Shared minimal sing-box engine supervisor for all seven managed proxy
//! protocols: Trojan, Hysteria2, VLESS-Reality, AnyTLS, Shadowsocks 2022,
//! TUIC v5, and VMess-WS (spec/sing-box-proxy.md §2–§5).
//!
//! One steady-state unprivileged child process serves all active managed nodes
//! over unique loopback SOCKS5 entrances with per-run random credentials.
//! Unchanged node sets never restart; generations swap atomically and old
//! generations stay alive only until their remaining in-flight streams close.

pub mod config;
pub mod probe;
pub mod process;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use crate::network_guard;
use crate::split_proxy::{Kind, Routing, Server};

pub use config::{build_engine_config, BuiltEntrance, ManagedKind, ManagedSpec};
pub use probe::{probe_saved, probe_spec};
pub use process::{
    clean_legacy_runtime_dir, configure_binary, ActiveStreamGuard, GenerationLease, Verifier,
    BUNDLED_BIN, LEGACY_HYSTERIA_RUNTIME_DIR,
};

const BACKOFF_SECS: &[u64] = &[1, 2, 5, 10, 20, 30];
const HANDOVER_GRACE: Duration = Duration::from_secs(15);
/// After a Trojan connection succeeds via the own-connection tunnel, prefer
/// the tunnel road for this long (§117 / spec §5).
const TUNNEL_PREFER_FOR: Duration = Duration::from_secs(60);
/// Retire the shared engine process back to zero-child Standby after this long
/// with zero active TCP streams, UDP flows, or probes (just past Trojan's 30s
/// spare TLS lifetime so active browsing keeps warm pre-connections).
const DEFAULT_IDLE_RELEASE_AFTER: Duration = Duration::from_secs(35);

pub type HostResolver = Arc<dyn Fn(&str) -> Vec<Ipv4Addr> + Send + Sync>;

/// Resolved active entrances for one proxy index inside a live generation.
#[derive(Clone)]
pub struct NodeEntrance {
    pub local: Server,
    pub tunnel: Option<Server>,
    pub server_ip: Ipv4Addr,
    pub ports: String,
    pub lease: Arc<GenerationLease>,
}

/// Canonical desired snapshot of one node used to detect whether the shared
/// engine process actually needs a new generation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeFingerprint {
    spec: ManagedSpec,
    resolved_ip: Ipv4Addr,
    tunnel_if: Option<String>,
}

#[derive(Default)]
struct LiveGeneration {
    generation: u64,
    fingerprints: BTreeMap<usize, NodeFingerprint>,
    entrances: HashMap<usize, NodeEntrance>,
    lease: Option<Arc<GenerationLease>>,
    stop_monitor: Arc<AtomicBool>,
}

struct ManagerInner {
    routing: Option<Arc<Routing>>,
    resolver: Option<HostResolver>,
    specs: BTreeMap<usize, ManagedSpec>,
    /// Monotonic revision incremented on every desired change or stop.
    desired_rev: u64,
    /// Revision currently being reconciled (single-flight guard for on-demand start).
    reconciling_rev: Option<u64>,
    handover_token: u64,
    last_path: Option<(String, String)>,
    path_ready: bool,
    current: Option<LiveGeneration>,
    /// Previous generations still draining unchanged in-flight streams; terminated
    /// immediately on stop_all or physical_network_lost so nothing outlives stop.
    draining: Vec<Weak<GenerationLease>>,
    /// Nodes that failed validation or DNS resolution in the latest sync.
    unavailable: HashMap<usize, String>,
    /// Nodes whose server name had no address: when their next use may ask
    /// again, and how often it was in vain (§135.2). Nothing runs meanwhile.
    unresolved: HashMap<usize, (Instant, usize)>,
    /// The last address of every server name, for a moment without DNS.
    known_ips: HashMap<String, Ipv4Addr>,
    /// When a node's address was last asked again because nothing opened.
    doubted: HashMap<usize, Instant>,
    /// Trojan per-node tunnel preference deadline (60s after a tunnel success).
    tunnel_until: HashMap<usize, Instant>,
    /// Whether the active session allows Trojan via-own-tunnel retry.
    allow_vpn_tunnel: bool,
    backoff_step: usize,
    idle_watcher_active: bool,
    idle_notify_epoch: u64,
    idle_release_after: Duration,
    /// Optional override for tests (replaces live VPN utun lookup).
    #[cfg(test)]
    test_tunnel_if: Option<String>,
    /// Deterministic interleaving hooks for idle-reaper concurrency tests.
    #[cfg(test)]
    test_before_idle_wait: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    test_after_retire_before_term: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for ManagerInner {
    fn default() -> Self {
        Self {
            routing: None,
            resolver: None,
            specs: BTreeMap::new(),
            desired_rev: 0,
            reconciling_rev: None,
            handover_token: 0,
            last_path: None,
            path_ready: false,
            current: None,
            draining: Vec::new(),
            unavailable: HashMap::new(),
            unresolved: HashMap::new(),
            known_ips: HashMap::new(),
            doubted: HashMap::new(),
            tunnel_until: HashMap::new(),
            allow_vpn_tunnel: false,
            backoff_step: 0,
            idle_watcher_active: false,
            idle_notify_epoch: 0,
            idle_release_after: DEFAULT_IDLE_RELEASE_AFTER,
            #[cfg(test)]
            test_tunnel_if: None,
            #[cfg(test)]
            test_before_idle_wait: None,
            #[cfg(test)]
            test_after_retire_before_term: None,
        }
    }
}

pub struct ManagedManager {
    inner: Arc<Mutex<ManagerInner>>,
    ready_cv: Arc<Condvar>,
    idle_cv: Arc<Condvar>,
    next_gen: AtomicU64,
}

static MANAGER: OnceLock<ManagedManager> = OnceLock::new();

pub fn shared() -> &'static ManagedManager {
    MANAGER.get_or_init(|| ManagedManager {
        inner: Arc::new(Mutex::new(ManagerInner::default())),
        ready_cv: Arc::new(Condvar::new()),
        idle_cv: Arc::new(Condvar::new()),
        next_gen: AtomicU64::new(1),
    })
}

pub(crate) fn resolve_host_ipv4(host: &str, resolver: Option<&HostResolver>) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return (!crate::split_proxy::is_fake(ip)).then_some(ip);
    }
    if let Some(res) = resolver {
        return res(host)
            .into_iter()
            .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip));
    }
    (host, 443)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(ip)
                if crate::direct_routes::ordinary_unicast(ip) && !crate::split_proxy::is_fake(ip) =>
            {
                Some(ip)
            }
            _ => None,
        })
}

/// Returns the active own-connection VPN tunnel interface name (never the proxy
/// utun, never official Cisco, never in proxy-only mode).
fn active_vpn_tunnel_if(inner: &ManagerInner) -> Option<String> {
    #[cfg(test)]
    if let Some(iface) = &inner.test_tunnel_if {
        return (!iface.is_empty()).then(|| iface.clone());
    }
    let _ = inner;
    let held = crate::network_guard::shared()
        .and_then(|guard| guard.held())
        .map(|(_, inputs)| inputs.tunnel_if)
        .filter(|name| !name.is_empty());
    let name = held.or_else(|| crate::connections::route_interface("192.0.2.1"))?;
    if name.starts_with("utun") && !crate::split_proxy::tunnel::is_proxy_interface(&name) {
        Some(name)
    } else {
        None
    }
}

fn log_folded(proxy: usize, reason: &str) {
    if let Some(folded) = process::REPEATS.admit(proxy, reason, Instant::now()) {
        if folded > 0 {
            network_guard::log(&format!(
                "managed proxy[{proxy}]: {reason}（此前 10 分钟内合并了 {folded} 次相同失败）"
            ));
        } else {
            network_guard::log(&format!("managed proxy[{proxy}]: {reason}"));
        }
    }
}

impl ManagedManager {
    pub fn sync_on_path(
        &self,
        specs: BTreeMap<usize, ManagedSpec>,
        routing: Arc<Routing>,
        resolver: Option<HostResolver>,
        physical_path: Option<(&str, &str)>,
        allow_vpn_tunnel: bool,
    ) {
        let mut state = self.inner.lock().unwrap();
        state.handover_token = state.handover_token.wrapping_add(1);
        state.routing = Some(routing.clone());
        state.resolver = resolver.clone();
        state.allow_vpn_tunnel = allow_vpn_tunnel;

        let next_path = physical_path.map(|(iface, gw)| (iface.to_owned(), gw.to_owned()));
        let path_changed = state.last_path.is_some() && next_path.is_some() && state.last_path != next_path;
        if next_path.is_some() {
            state.last_path = next_path.clone();
        }
        state.path_ready = next_path.is_some();

        if specs.is_empty() {
            if path_changed {
                routing.clear_failover();
            } else if !allow_vpn_tunnel {
                routing.clear_tunnel_failover();
            }
            state.specs.clear();
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.reconciling_rev = None;
            state.unavailable.clear();
            state.tunnel_until.clear();
            state.backoff_step = 0;
            let old_lease = state.current.take().and_then(|old| {
                old.stop_monitor.store(true, Ordering::Release);
                old.lease
            });
            drop(state);
            self.ready_cv.notify_all();
            self.idle_cv.notify_all();
            if let Some(lease) = old_lease {
                // Stop immediately when all managed proxies are disabled.
                lease.terminate_now();
            }
            return;
        }

        if !state.path_ready {
            state.specs = specs.clone();
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.reconciling_rev = None;
            state.tunnel_until.clear();
            for &idx in specs.keys() {
                let msg = "本地网络暂不可用，等待恢复…".to_owned();
                state.unavailable.insert(idx, msg.clone());
                routing.set_managed_unavailable(idx, msg);
            }
            // Keep the running process parked across a brief handover; if the
            // same network path returns within HANDOVER_GRACE it is reused
            // immediately without restarting, otherwise the grace timer stops it.
            let token = state.handover_token;
            if state.current.is_some() {
                let inner = self.inner.clone();
                let idle_cv = self.idle_cv.clone();
                std::thread::Builder::new()
                    .name("ac-proxy-handover".into())
                    .spawn(move || {
                        let deadline = Instant::now() + HANDOVER_GRACE;
                        while Instant::now() < deadline {
                            if inner.lock().unwrap().handover_token != token {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        let old_lease = {
                            let mut st = inner.lock().unwrap();
                            if st.handover_token == token && !st.path_ready {
                                st.current.take().and_then(|old| {
                                    old.stop_monitor.store(true, Ordering::Release);
                                    old.lease
                                })
                            } else {
                                None
                            }
                        };
                        if let Some(lease) = old_lease {
                            idle_cv.notify_all();
                            lease.terminate_now();
                        }
                    })
                    .ok();
            }
            drop(state);
            self.ready_cv.notify_all();
            return;
        }

        state.unresolved.clear();
        state.doubted.clear();
        if path_changed {
            state.tunnel_until.clear();
            state.backoff_step = 0;
            routing.clear_failover();
        }

        // Match reusable live entrances by (spec, tunnel_if) regardless of list
        // position so reordering proxies or resuming a handover reuses the
        // running process without restarting. Any removed/changed node is
        // revoked immediately so a failed restart can never serve old credentials.
        let tunnel_if = allow_vpn_tunnel.then(|| active_vpn_tunnel_if(&state)).flatten();
        if tunnel_if.is_none() {
            state.tunnel_until.clear();
            routing.clear_tunnel_failover();
        }
        let has_live_process = state
            .current
            .as_ref()
            .and_then(|c| c.lease.as_ref())
            .is_some_and(|l| l.is_alive());

        if let Some(cur) = &mut state.current {
            if !path_changed && cur.lease.as_ref().is_some_and(|l| l.is_alive()) {
                let mut pool: Vec<(NodeFingerprint, NodeEntrance)> = cur
                    .fingerprints
                    .iter()
                    .filter_map(|(old_idx, fp)| {
                        cur.entrances
                            .get(old_idx)
                            .map(|ent| (fp.clone(), ent.clone()))
                    })
                    .collect();
                let mut remapped_fp: BTreeMap<usize, NodeFingerprint> = BTreeMap::new();
                let mut remapped_ent: HashMap<usize, NodeEntrance> = HashMap::new();
                for (&new_idx, spec) in &specs {
                    let want_if = spec.allows_via_cisco().then(|| tunnel_if.clone()).flatten();
                    if let Some(pos) = pool
                        .iter()
                        .position(|(fp, _)| fp.spec == *spec && fp.tunnel_if == want_if)
                    {
                        let (fp, ent) = pool.remove(pos);
                        remapped_fp.insert(new_idx, fp);
                        remapped_ent.insert(new_idx, ent);
                    }
                }
                if remapped_ent.len() == specs.len() && pool.is_empty() {
                    // Exact same set of nodes (possibly reordered or resumed after handover).
                    cur.fingerprints = remapped_fp;
                    cur.entrances = remapped_ent;
                    let entries: Vec<(usize, NodeEntrance)> =
                        cur.entrances.iter().map(|(&idx, ent)| (idx, ent.clone())).collect();
                    state.specs = specs;
                    state.unavailable.clear();
                    for (idx, ent) in entries {
                        routing.set_managed_ready_entrance(idx, ent);
                    }
                    drop(state);
                    self.ready_cv.notify_all();
                    return;
                }
                // Partial change while running: keep only unchanged indices live while
                // reconciling; revoke changed/added indices immediately.
                cur.fingerprints = remapped_fp;
                cur.entrances = remapped_ent;
                for &idx in specs.keys() {
                    if !cur.entrances.contains_key(&idx) {
                        routing.set_managed_unavailable(idx, "正在应用新的代理配置…".into());
                    }
                }
            } else {
                // Its connections belong to the path before. Forget the
                // fingerprints as well: with them, the same addresses looked
                // like nothing to do and no entrance ever came back (§135.2).
                cur.entrances.clear();
                cur.fingerprints.clear();
                for &idx in specs.keys() {
                    routing.set_managed_unavailable(idx, "正在应用新的代理配置…".into());
                }
            }
        }

        // Lazy on-demand startup (DESIGN §121.7): when no engine process is
        // currently running, park configured nodes in zero-child Standby until
        // the first matching connection, exit probe, or connectivity test arrives.
        if !has_live_process {
            state.current = None;
            state.specs = specs.clone();
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.reconciling_rev = None;
            state.unavailable.clear();
            state.backoff_step = 0;
            for &idx in specs.keys() {
                routing.set_managed_standby(idx);
            }
            drop(state);
            self.ready_cv.notify_all();
            self.idle_cv.notify_all();
            return;
        }

        state.specs = specs.clone();
        state.desired_rev = state.desired_rev.wrapping_add(1);
        let rev = state.desired_rev;
        state.reconciling_rev = Some(rev);
        drop(state);
        self.ready_cv.notify_all();

        self.spawn_reconcile(rev, specs, routing, resolver, tunnel_if);
    }

    /// Ensures the shared engine is running and returns the entrance for `index`
    /// along with an atomically acquired `ActiveStreamGuard` (preventing any
    /// idle shutdown while this stream or probe is in progress).
    /// Concurrent callers during a cold start or post-idle resume coalesce on
    /// one single-flight `reconcile_worker` via `ready_cv` (0 polling).
    pub fn ensure_ready_for(
        &self,
        index: usize,
        timeout: Duration,
    ) -> Result<(NodeEntrance, ActiveStreamGuard), String> {
        self.ensure_ready_for_spec(index, None, timeout)
    }

    /// Like `ensure_ready_for`, additionally enforcing that `index` still maps
    /// to `expected_spec` (preventing stale streams from binding to a replaced
    /// node or rotated credentials at the same index).
    pub fn ensure_ready_for_spec(
        &self,
        index: usize,
        expected_spec: Option<&ManagedSpec>,
        timeout: Duration,
    ) -> Result<(NodeEntrance, ActiveStreamGuard), String> {
        let deadline = Instant::now() + timeout;
        let mut state = self.inner.lock().unwrap();
        loop {
            if !state.path_ready {
                return Err("本地网络暂不可用，等待恢复…".to_owned());
            }
            let Some(current_spec) = state.specs.get(&index) else {
                return Err("规则指向的代理不存在或已停用".to_owned());
            };
            if let Some(want) = expected_spec {
                if current_spec != want {
                    return Err("代理配置已更改，请重新连接".to_owned());
                }
            }
            if let Some(cur) = &state.current {
                if cur.lease.as_ref().is_some_and(|l| l.is_alive()) {
                    let spec_ok = cur
                        .fingerprints
                        .get(&index)
                        .is_some_and(|fp| expected_spec.is_none_or(|want| &fp.spec == want));
                    if spec_ok {
                        if let Some(ent) = cur.entrances.get(&index) {
                            if let Some((guard, was_zero)) = ent.lease.try_acquire_stream_raw() {
                                let ent_clone = ent.clone();
                                if was_zero {
                                    state.idle_notify_epoch = state.idle_notify_epoch.wrapping_add(1);
                                    self.idle_cv.notify_all();
                                }
                                return Ok((ent_clone, guard));
                            }
                        }
                    }
                }
            }
            let rev = state.desired_rev;
            let reconciling = state.reconciling_rev == Some(rev);
            if !reconciling {
                let due = state.unresolved.get(&index).is_some_and(|(at, _)| Instant::now() >= *at);
                if let Some(reason) = state.unavailable.get(&index).filter(|_| !due) {
                    return Err(reason.clone());
                }
                // Trigger single-flight on-demand engine startup.
                let Some(routing) = state.routing.clone() else {
                    return Err("代理转发尚未就绪".to_owned());
                };
                let specs = state.specs.clone();
                let resolver = state.resolver.clone();
                let tunnel_if = state
                    .allow_vpn_tunnel
                    .then(|| active_vpn_tunnel_if(&state))
                    .flatten();
                state.reconciling_rev = Some(rev);
                drop(state);
                self.spawn_reconcile(rev, specs, routing, resolver, tunnel_if);
                state = self.inner.lock().unwrap();
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                if let Some(reason) = state.unavailable.get(&index) {
                    return Err(reason.clone());
                }
                return Err("代理组件启动超时".to_owned());
            }
            let (guard, _) = self.ready_cv.wait_timeout(state, left).unwrap();
            state = guard;
        }
    }

    pub fn physical_network_lost(&self, routing: &Arc<Routing>) {
        routing.clear_failover();
        let (old_lease, draining) = {
            let mut state = self.inner.lock().unwrap();
            state.path_ready = false;
            state.last_path = None;
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.reconciling_rev = None;
            state.tunnel_until.clear();
            let keys: Vec<usize> = state.specs.keys().copied().collect();
            for idx in keys {
                let msg = "本地网络暂不可用，等待恢复…".to_owned();
                state.unavailable.insert(idx, msg.clone());
                routing.set_managed_unavailable(idx, msg);
            }
            let old_lease = state.current.take().and_then(|old| {
                old.stop_monitor.store(true, Ordering::Release);
                old.lease
            });
            let draining: Vec<Arc<GenerationLease>> = state
                .draining
                .drain(..)
                .filter_map(|w| w.upgrade())
                .collect();
            (old_lease, draining)
        };
        self.ready_cv.notify_all();
        self.idle_cv.notify_all();
        if let Some(lease) = old_lease {
            lease.terminate_now();
        }
        for lease in draining {
            lease.terminate_now();
        }
    }

    pub fn network_changed(&self) {
        let routing = {
            let mut state = self.inner.lock().unwrap();
            state.tunnel_until.clear();
            state.routing.clone()
        };
        if let Some(routing) = routing {
            routing.clear_failover();
        }
    }

    pub fn begin_handover(&self) {
        let (token, inner, idle_cv) = {
            let mut state = self.inner.lock().unwrap();
            if state.current.is_none() {
                return;
            }
            state.handover_token = state.handover_token.wrapping_add(1);
            (state.handover_token, self.inner.clone(), self.idle_cv.clone())
        };
        std::thread::Builder::new()
            .name("ac-proxy-handover".into())
            .spawn(move || {
                std::thread::sleep(HANDOVER_GRACE);
                let old_lease = {
                    let mut state = inner.lock().unwrap();
                    if state.handover_token != token {
                        return;
                    }
                    state.desired_rev = state.desired_rev.wrapping_add(1);
                    state.reconciling_rev = None;
                    state.specs.clear();
                    state.unavailable.clear();
                    state.tunnel_until.clear();
                    state.current.take().and_then(|old| {
                        old.stop_monitor.store(true, Ordering::Release);
                        old.lease
                    })
                };
                if let Some(lease) = old_lease {
                    idle_cv.notify_all();
                    lease.terminate_now();
                }
            })
            .ok();
    }

    pub fn stop_all(&self) {
        let (old_lease, draining) = {
            let mut state = self.inner.lock().unwrap();
            state.handover_token = state.handover_token.wrapping_add(1);
            state.desired_rev = state.desired_rev.wrapping_add(1);
            state.reconciling_rev = None;
            state.specs.clear();
            state.unavailable.clear();
            state.tunnel_until.clear();
            state.backoff_step = 0;
            let old_lease = state.current.take().and_then(|old| {
                old.stop_monitor.store(true, Ordering::Release);
                old.lease
            });
            let draining: Vec<Arc<GenerationLease>> = state
                .draining
                .drain(..)
                .filter_map(|w| w.upgrade())
                .collect();
            (old_lease, draining)
        };
        self.ready_cv.notify_all();
        self.idle_cv.notify_all();
        if let Some(lease) = old_lease {
            lease.terminate_now();
        }
        for lease in draining {
            lease.terminate_now();
        }
    }

    pub fn prefer_tunnel(&self, index: usize) -> bool {
        self.inner
            .lock()
            .unwrap()
            .tunnel_until
            .get(&index)
            .is_some_and(|until| Instant::now() < *until)
    }

    pub fn mark_tunnel_succeeded(&self, index: usize) {
        self.inner
            .lock()
            .unwrap()
            .tunnel_until
            .insert(index, Instant::now() + TUNNEL_PREFER_FOR);
    }

    /// Nothing opens at the address this node's server had: ask its name
    /// again, now and then, and start over with the new one (§135.2).
    pub(crate) fn address_in_doubt(&self, index: usize) {
        const EVERY: Duration = Duration::from_secs(15);
        let (host, known, rev, resolver) = {
            let mut state = self.inner.lock().unwrap();
            let Some(fp) = state.current.as_ref().and_then(|cur| cur.fingerprints.get(&index)) else { return; };
            let (host, known) = (fp.spec.host().to_owned(), fp.resolved_ip);
            if host.parse::<Ipv4Addr>().is_ok() || state.doubted.get(&index).is_some_and(|at| at.elapsed() < EVERY) { return; }
            state.doubted.insert(index, Instant::now());
            (host, known, state.desired_rev, state.resolver.clone())
        };
        let _ = std::thread::Builder::new().name("ac-proxy-address".into()).stack_size(64 * 1024).spawn(move || {
            if resolve_host_ipv4(&host, resolver.as_ref()).is_none_or(|ip| ip == known) { return; }
            let manager = shared();
            let (specs, routing, resolver, tunnel_if) = {
                let mut state = manager.inner.lock().unwrap();
                if state.desired_rev != rev || state.reconciling_rev.is_some() || !state.path_ready { return; }
                let Some(routing) = state.routing.clone() else { return; };
                let tunnel_if = state.allow_vpn_tunnel.then(|| active_vpn_tunnel_if(&state)).flatten();
                state.reconciling_rev = Some(rev);
                (state.specs.clone(), routing, state.resolver.clone(), tunnel_if)
            };
            log_folded(index, "代理服务器换了地址，按新地址重新连接");
            manager.spawn_reconcile(rev, specs, routing, resolver, tunnel_if);
        });
    }

    #[cfg(test)]
    pub(crate) fn forget_doubt_for_test(&self, index: usize) { self.inner.lock().unwrap().doubted.remove(&index); }

    pub fn clear_tunnel_preference(&self, index: usize) {
        self.inner.lock().unwrap().tunnel_until.remove(&index);
    }

    pub fn active_resolver(&self) -> Option<HostResolver> {
        self.inner.lock().unwrap().resolver.clone()
    }

    /// Returns the active own-connection VPN tunnel interface when tunnel
    /// fallback is permitted (never in proxy-only mode or when disconnected).
    pub fn active_tunnel_interface(&self) -> Option<String> {
        let state = self.inner.lock().unwrap();
        if !state.allow_vpn_tunnel {
            return None;
        }
        active_vpn_tunnel_if(&state)
    }

    pub(super) fn acquire_entrances_for_probe(
        &self,
        health_key: &str,
        timeout: Duration,
    ) -> Result<(Server, Option<Server>, bool, ActiveStreamGuard), Option<String>> {
        let wanted = health_key.replace('-', "").to_ascii_lowercase();
        let idx = {
            let state = self.inner.lock().unwrap();
            let Some(routing) = state.routing.as_ref() else {
                return Err(None);
            };
            let Some(idx) = routing.table().index_for_health_key(&wanted) else {
                return Err(None);
            };
            if !state.specs.contains_key(&idx) {
                return Err(state.unavailable.get(&idx).cloned());
            }
            idx
        };
        // Someone is looking: no waiting for the next turn.
        if let Some((at, _)) = self.inner.lock().unwrap().unresolved.get_mut(&idx) { *at = Instant::now(); }
        let (ent, guard) = self.ensure_ready_for(idx, timeout).map_err(Some)?;
        let prefer_tunnel = self.prefer_tunnel(idx);
        Ok((ent.local, ent.tunnel, prefer_tunnel, guard))
    }

    fn spawn_reconcile(
        &self,
        rev: u64,
        specs: BTreeMap<usize, ManagedSpec>,
        routing: Arc<Routing>,
        resolver: Option<HostResolver>,
        tunnel_if: Option<String>,
    ) {
        let inner = self.inner.clone();
        let ready_cv = self.ready_cv.clone();
        let idle_cv = self.idle_cv.clone();
        let gen_id = self.next_gen.fetch_add(1, Ordering::AcqRel);
        std::thread::Builder::new()
            .name("ac-proxy-reconcile".into())
            .spawn(move || {
                reconcile_worker(
                    inner,
                    ready_cv,
                    idle_cv,
                    rev,
                    gen_id,
                    specs,
                    routing,
                    resolver,
                    tunnel_if,
                );
            })
            .ok();
    }

    pub fn running_socks_for(&self, spec: &ManagedSpec) -> Option<Server> {
        let state = self.inner.lock().unwrap();
        if !state.path_ready {
            return None;
        }
        let cur = state.current.as_ref()?;
        if !cur.lease.as_ref().is_some_and(|l| l.is_alive()) {
            return None;
        }
        let (&idx, _) = cur.fingerprints.iter().find(|(_, fp)| fp.spec == *spec)?;
        cur.entrances.get(&idx).map(|ent| ent.local.clone())
    }

    pub fn running_process_count(&self) -> usize {
        let state = self.inner.lock().unwrap();
        state
            .current
            .as_ref()
            .and_then(|c| c.lease.as_ref())
            .filter(|l| l.is_alive())
            .map_or(0, |_| 1)
    }

    pub fn running_pid(&self) -> Option<i32> {
        let state = self.inner.lock().unwrap();
        let lease = state.current.as_ref()?.lease.as_ref()?;
        lease.is_alive().then(|| lease.pid()).filter(|&p| p > 0)
    }

    pub fn engine_status(&self) -> (bool, usize) {
        let state = self.inner.lock().unwrap();
        let running = state
            .current
            .as_ref()
            .and_then(|c| c.lease.as_ref())
            .is_some_and(|l| l.is_alive());
        let nodes = if running {
            state.current.as_ref().map_or(0, |c| c.entrances.len())
        } else {
            state.specs.len()
        };
        (running, nodes)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn set_test_tunnel_if(&self, iface: Option<String>) {
        self.inner.lock().unwrap().test_tunnel_if = iface;
    }

    #[cfg(test)]
    pub(crate) fn set_idle_release_for_test(&self, delay: Duration) {
        let mut st = self.inner.lock().unwrap();
        st.idle_release_after = delay;
        st.idle_notify_epoch = st.idle_notify_epoch.wrapping_add(1);
        self.idle_cv.notify_all();
    }

    #[cfg(test)]
    pub(crate) fn set_idle_hooks_for_test(
        &self,
        before_wait: Option<Arc<dyn Fn() + Send + Sync>>,
        after_retire_before_term: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        let mut st = self.inner.lock().unwrap();
        st.test_before_idle_wait = before_wait;
        st.test_after_retire_before_term = after_retire_before_term;
    }

    #[cfg(test)]
    pub(crate) fn install_test_lease(&self, idx: usize, spec: ManagedSpec, lease: Arc<GenerationLease>) {
        let idle_inner = self.inner.clone();
        let idle_cv = self.idle_cv.clone();
        lease.set_on_idle(Arc::new(move || {
            let mut st = idle_inner.lock().unwrap();
            st.idle_notify_epoch = st.idle_notify_epoch.wrapping_add(1);
            idle_cv.notify_all();
        }));
        lease.touch_activity();
        let mut st = self.inner.lock().unwrap();
        st.path_ready = true;
        st.desired_rev = st.desired_rev.wrapping_add(1);
        st.specs.insert(idx, spec.clone());
        let mut fps = BTreeMap::new();
        fps.insert(idx, NodeFingerprint { spec, resolved_ip: Ipv4Addr::LOCALHOST, tunnel_if: None });
        let mut ents = HashMap::new();
        ents.insert(idx, NodeEntrance {
            local: Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: 1, auth: None, via_cisco: false, bind_interface: None },
            tunnel: None,
            server_ip: Ipv4Addr::LOCALHOST,
            ports: "1".into(),
            lease: lease.clone(),
        });
        st.current = Some(LiveGeneration {
            generation: self.next_gen.fetch_add(1, Ordering::AcqRel),
            fingerprints: fps,
            entrances: ents,
            lease: Some(lease),
            stop_monitor: Arc::new(AtomicBool::new(true)),
        });
        ensure_idle_watcher_locked(&mut st, &self.inner, &self.idle_cv);
        st.idle_notify_epoch = st.idle_notify_epoch.wrapping_add(1);
        self.idle_cv.notify_all();
    }
}

struct ReconcileGuard {
    inner: Arc<Mutex<ManagerInner>>,
    ready_cv: Arc<Condvar>,
    rev: u64,
}

impl Drop for ReconcileGuard {
    fn drop(&mut self) {
        let mut st = self.inner.lock().unwrap();
        if st.reconciling_rev == Some(self.rev) {
            st.reconciling_rev = None;
        }
        drop(st);
        self.ready_cv.notify_all();
    }
}

fn ensure_idle_watcher_locked(
    state: &mut ManagerInner,
    inner: &Arc<Mutex<ManagerInner>>,
    idle_cv: &Arc<Condvar>,
) {
    if state.idle_watcher_active {
        return;
    }
    state.idle_watcher_active = true;
    let inner = inner.clone();
    let idle_cv = idle_cv.clone();
    std::thread::Builder::new()
        .name("ac-proxy-idle".into())
        .spawn(move || {
            loop {
                let mut st = inner.lock().unwrap();
                let Some(cur) = st.current.as_ref() else {
                    st.idle_watcher_active = false;
                    return;
                };
                let Some(lease) = cur.lease.clone() else {
                    st.idle_watcher_active = false;
                    return;
                };
                if !lease.is_alive() {
                    st.idle_watcher_active = false;
                    return;
                }
                let limit = st.idle_release_after;
                // Lock order is strictly ManagerInner -> Lease.activity (never reversed).
                // Because `on_idle` also acquires ManagerInner before calling `notify_all`,
                // any drop from 1 -> 0 after `try_retire_if_idle` is serialized after
                // `idle_cv.wait(st)` releases ManagerInner, eliminating lost wakeups.
                match lease.try_retire_if_idle(limit) {
                    Ok(()) => {
                        let old = st.current.take();
                        #[cfg(test)]
                        let after_retire = st.test_after_retire_before_term.take();
                        if let Some(old) = old {
                            old.stop_monitor.store(true, Ordering::Release);
                            if st.path_ready && st.reconciling_rev.is_none() {
                                if let Some(routing) = st.routing.clone() {
                                    for &idx in st.specs.keys().filter(|idx| !st.unavailable.contains_key(idx)) {
                                        routing.set_managed_standby(idx);
                                    }
                                }
                            }
                            st.idle_watcher_active = false;
                            drop(st);
                            #[cfg(test)]
                            if let Some(hook) = after_retire {
                                hook();
                            }
                            if let Some(old_lease) = old.lease {
                                old_lease.terminate_now();
                            }
                            return;
                        }
                        st.idle_watcher_active = false;
                        return;
                    }
                    Err(None) => {
                        #[cfg(test)]
                        if let Some(hook) = st.test_before_idle_wait.take() {
                            hook();
                        }
                        // 0 Hz wait while any TCP stream, UDP flow, or probe is active.
                        let _guard = idle_cv.wait(st).unwrap();
                    }
                    Err(Some(wait_for)) => {
                        let (_guard, _) = idle_cv.wait_timeout(st, wait_for).unwrap();
                    }
                }
            }
        })
        .ok();
}

#[allow(clippy::too_many_arguments)]
fn reconcile_worker(
    inner: Arc<Mutex<ManagerInner>>,
    ready_cv: Arc<Condvar>,
    idle_cv: Arc<Condvar>,
    rev: u64,
    gen_id: u64,
    specs: BTreeMap<usize, ManagedSpec>,
    routing: Arc<Routing>,
    resolver: Option<HostResolver>,
    tunnel_if: Option<String>,
) {
    let _reconcile_guard = ReconcileGuard {
        inner: inner.clone(),
        ready_cv: ready_cv.clone(),
        rev,
    };
    let is_stale = || {
        let state = inner.lock().unwrap();
        state.desired_rev != rev || !state.path_ready
    };
    if is_stale() {
        return;
    }

    let bin = match process::resolve_verified_binary() {
        Ok(b) => b,
        Err(reason) => {
            let mut state = inner.lock().unwrap();
            if state.desired_rev != rev {
                return;
            }
            for &idx in specs.keys() {
                state.unavailable.insert(idx, reason.to_owned());
                routing.set_managed_unavailable(idx, reason.to_owned());
            }
            log_folded(0, reason);
            return;
        }
    };

    // Resolve every node independently so a bad node never prevents healthy
    // nodes in the same process from starting (spec §3).
    let mut fingerprints: BTreeMap<usize, NodeFingerprint> = BTreeMap::new();
    let mut bad_nodes: HashMap<usize, String> = HashMap::new();
    for (idx, spec) in &specs {
        if is_stale() {
            return;
        }
        let found = resolve_host_ipv4(spec.host(), resolver.as_ref());
        let known = {
            let mut state = inner.lock().unwrap();
            if let Some(ip) = found { state.known_ips.insert(spec.host().to_owned(), ip); }
            state.known_ips.get(spec.host()).copied()
        };
        // No answer right now: the address it had is the best guess, and
        // address_in_doubt corrects it when nothing opens there.
        match found.or(known) {
            Some(ip) => {
                let want_if = spec.allows_via_cisco().then(|| tunnel_if.clone()).flatten();
                fingerprints.insert(
                    *idx,
                    NodeFingerprint { spec: spec.clone(), resolved_ip: ip, tunnel_if: want_if },
                );
            }
            None => {
                let reason = "解析不了代理服务器地址".to_owned();
                bad_nodes.insert(*idx, reason.clone());
                log_folded(*idx, &reason);
            }
        }
    }

    if is_stale() {
        return;
    }

    // If all nodes resolved to the exact same fingerprints as the live
    // generation (e.g., DNS returned the same IP), keep the live generation!
    {
        let mut state = inner.lock().unwrap();
        if state.desired_rev != rev {
            return;
        }
        for (&idx, reason) in &bad_nodes {
            let vain = state.unresolved.get(&idx).map_or(0, |(_, vain)| vain + 1);
            let again = Instant::now() + Duration::from_secs(BACKOFF_SECS[vain.min(BACKOFF_SECS.len() - 1)]);
            state.unresolved.insert(idx, (again, vain));
            state.unavailable.insert(idx, reason.clone());
            routing.set_managed_unavailable_until(idx, reason.clone(), Some(again));
        }
        for idx in fingerprints.keys() { state.unresolved.remove(idx); }
        if fingerprints.is_empty() {
            if let Some(old) = state.current.take() {
                old.stop_monitor.store(true, Ordering::Release);
                if let Some(lease) = old.lease {
                    lease.terminate_now();
                }
            }
            return;
        }
        if let Some(cur) = &state.current {
            if cur.fingerprints == fingerprints {
                let entries: Vec<(usize, NodeEntrance)> =
                    cur.entrances.iter().map(|(&idx, ent)| (idx, ent.clone())).collect();
                for (idx, ent) in entries {
                    state.unavailable.remove(&idx);
                    routing.set_managed_ready_entrance(idx, ent);
                }
                return;
            }
        }
    }

    // Start the new shared process with up to 3 attempts on port conflict.
    let ids = match process::nobody_ids() {
        Ok(ids) => ids,
        Err(reason) => {
            let mut state = inner.lock().unwrap();
            if state.desired_rev != rev {
                return;
            }
            for &idx in fingerprints.keys() {
                state.unavailable.insert(idx, reason.to_owned());
                routing.set_managed_unavailable(idx, reason.to_owned());
            }
            log_folded(0, reason);
            return;
        }
    };
    let mut last_fail: &'static str = "代理组件未能启动";
    let mut started: Option<(
        Arc<GenerationLease>,
        HashMap<usize, NodeEntrance>,
        Arc<Mutex<Option<&'static str>>>,
    )> = None;

    for _attempt in 0..3 {
        if is_stale() {
            return;
        }
        let entrance_count: usize = fingerprints
            .values()
            .map(|fp| if fp.tunnel_if.is_some() { 2 } else { 1 })
            .sum();
        let Ok(ports) = process::free_loopback_ports(entrance_count) else {
            last_fail = "无法分配本机回环端口";
            break;
        };
        let mut port_iter = ports.into_iter();
        let mut built = Vec::with_capacity(entrance_count);
        let mut verify_list = Vec::with_capacity(entrance_count);
        let mut index_layout: Vec<(usize, Server, Option<Server>, Ipv4Addr, String)> = Vec::new();
        let mut cred_ok = true;

        for (&idx, fp) in &fingerprints {
            let (Ok(u1), Ok(p1)) = (process::random_hex(8), process::random_hex(16)) else {
                cred_ok = false;
                break;
            };
            let local_port = port_iter.next().unwrap();
            built.push(BuiltEntrance {
                inbound_tag: format!("in-{idx}-local"),
                outbound_tag: format!("out-{idx}-local"),
                listen_port: local_port,
                username: u1.clone(),
                password: p1.clone(),
                resolved_ip: fp.resolved_ip,
                bind_interface: None,
                spec: fp.spec.clone(),
            });
            verify_list.push((local_port, u1.clone(), p1.clone()));
            let local_server = Server {
                kind: Kind::Socks5,
                host: Ipv4Addr::LOCALHOST.to_string(),
                port: local_port,
                auth: Some((u1, p1)),
                via_cisco: false,
                bind_interface: None,
            };

            let tunnel_server = if let Some(iface) = &fp.tunnel_if {
                let (Ok(u2), Ok(p2)) = (process::random_hex(8), process::random_hex(16)) else {
                    cred_ok = false;
                    break;
                };
                let tun_port = port_iter.next().unwrap();
                built.push(BuiltEntrance {
                    inbound_tag: format!("in-{idx}-tunnel"),
                    outbound_tag: format!("out-{idx}-tunnel"),
                    listen_port: tun_port,
                    username: u2.clone(),
                    password: p2.clone(),
                    resolved_ip: fp.resolved_ip,
                    bind_interface: Some(iface.clone()),
                    spec: fp.spec.clone(),
                });
                verify_list.push((tun_port, u2.clone(), p2.clone()));
                Some(Server {
                    kind: Kind::Socks5,
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port: tun_port,
                    auth: Some((u2, p2)),
                    via_cisco: false,
                    bind_interface: None,
                })
            } else {
                None
            };
            index_layout.push((idx, local_server, tunnel_server, fp.resolved_ip, fp.spec.port_spec()));
        }

        if !cred_ok {
            last_fail = "无法生成随机凭据";
            break;
        }

        let config_json = build_engine_config(&built);
        let mut child = match process::spawn_engine(&bin, &config_json, ids) {
            Ok(c) => c,
            Err(_) => {
                last_fail = "无法启动代理组件";
                break;
            }
        };
        let last_err = Arc::new(Mutex::new(None));
        if let Some(stderr) = child.stderr.take() {
            process::drain_stderr(stderr, last_err.clone());
        }
        let lease = GenerationLease::new(gen_id, child);
        match process::verify_entrances_ready(&lease, &verify_list, &last_err, Duration::from_secs(5)) {
            Ok(()) => {
                let mut entrances = HashMap::new();
                for (idx, local, tunnel, ip, ports) in index_layout {
                    entrances.insert(
                        idx,
                        NodeEntrance { local, tunnel, server_ip: ip, ports, lease: lease.clone() },
                    );
                }
                started = Some((lease, entrances, last_err));
                break;
            }
            Err("port-conflict") => {
                lease.terminate_now();
                last_fail = "代理组件端口冲突";
                continue;
            }
            Err(reason) => {
                lease.terminate_now();
                last_fail = reason;
                break;
            }
        }
    }

    let Some((lease, entrances, last_err)) = started else {
        let retry_delay = {
            let mut state = inner.lock().unwrap();
            if state.desired_rev != rev {
                return;
            }
            for &idx in fingerprints.keys() {
                state.unavailable.insert(idx, last_fail.to_owned());
                routing.set_managed_unavailable(idx, last_fail.to_owned());
            }
            log_folded(0, last_fail);
            let secs = BACKOFF_SECS[state.backoff_step.min(BACKOFF_SECS.len() - 1)];
            state.backoff_step = (state.backoff_step + 1).min(BACKOFF_SECS.len() - 1);
            Duration::from_secs(secs)
        };
        schedule_retry(inner, ready_cv, idle_cv, rev, retry_delay, specs, routing, resolver, tunnel_if);
        return;
    };

    // Atomically install the new generation. Old generation's lease is dropped
    // from ManagerInner; if no in-flight streams hold a clone of its Arc, the
    // old process terminates immediately; otherwise it retires when its last
    // unchanged stream finishes (spec §3).
    let stop_monitor = Arc::new(AtomicBool::new(false));
    let idle_inner_hook = inner.clone();
    let idle_cv_hook = idle_cv.clone();
    lease.set_on_idle(Arc::new(move || {
        // Lock ManagerInner before notify_all so idle_watcher can never miss
        // the 1 -> 0 transition between `try_retire_if_idle` and `idle_cv.wait`.
        let mut st = idle_inner_hook.lock().unwrap();
        st.idle_notify_epoch = st.idle_notify_epoch.wrapping_add(1);
        idle_cv_hook.notify_all();
    }));
    lease.touch_activity();
    let terminate_old: Option<Arc<GenerationLease>>;
    {
        let mut state = inner.lock().unwrap();
        if state.desired_rev != rev || !state.path_ready {
            drop(state);
            lease.terminate_now();
            return;
        }
        state.backoff_step = 0;
        let old = state.current.replace(LiveGeneration {
            generation: gen_id,
            fingerprints: fingerprints.clone(),
            entrances: entrances.clone(),
            lease: Some(lease.clone()),
            stop_monitor: stop_monitor.clone(),
        });
        terminate_old = old.and_then(|old| {
            old.stop_monitor.store(true, Ordering::Release);
            let old_lease = old.lease?;
            old_lease.wake_monitor();
            // Only keep old lease alive via in-flight stream Arc clones if at least
            // one unchanged node existed; otherwise force immediate shutdown.
            let any_unchanged = old.fingerprints.values().any(|old_fp| {
                fingerprints.values().any(|new_fp| new_fp == old_fp)
            });
            if any_unchanged {
                state.draining.retain(|w| w.strong_count() > 0);
                state.draining.push(Arc::downgrade(&old_lease));
                None
            } else {
                Some(old_lease)
            }
        });
        for (&idx, ent) in &entrances {
            state.unavailable.remove(&idx);
            routing.set_managed_ready_entrance(idx, ent.clone());
        }
        if state.reconciling_rev == Some(rev) {
            state.reconciling_rev = None;
        }
        ensure_idle_watcher_locked(&mut state, &inner, &idle_cv);
    }
    ready_cv.notify_all();
    idle_cv.notify_all();
    if let Some(old_lease) = terminate_old {
        old_lease.terminate_now();
    }

    // Monitor the shared process for unexpected exit with 0 Hz idle wakeups
    // (kqueue EVFILT_PROC on macOS). Dynamically reads current `routing` and
    // `desired_rev` so handover reuse and proxy reordering never break recovery.
    let mon_inner = inner.clone();
    let mon_ready = ready_cv.clone();
    let mon_idle = idle_cv.clone();
    std::thread::Builder::new()
        .name("ac-proxy-watch".into())
        .spawn(move || {
            lease.wait_for_exit_or_stop(&stop_monitor);
            if stop_monitor.load(Ordering::Acquire) {
                return;
            }
            if lease.try_exited().is_none() {
                return;
            }
            let retry = {
                let mut state = mon_inner.lock().unwrap();
                let still_current = state
                    .current
                    .as_ref()
                    .is_some_and(|c| c.generation == gen_id);
                if !still_current {
                    return;
                }
                state.current = None;
                state.tunnel_until.clear();
                let cur_routing = state.routing.clone().unwrap_or_else(|| routing.clone());
                let reason = last_err
                    .lock()
                    .unwrap()
                    .unwrap_or("代理组件意外退出，正在重启");
                let keys: Vec<usize> = state.specs.keys().copied().collect();
                for idx in keys {
                    state.unavailable.insert(idx, reason.to_owned());
                    cur_routing.set_managed_unavailable(idx, reason.to_owned());
                }
                log_folded(0, reason);
                if !state.path_ready || state.specs.is_empty() {
                    drop(state);
                    mon_ready.notify_all();
                    mon_idle.notify_all();
                    return;
                }
                let secs = BACKOFF_SECS[state.backoff_step.min(BACKOFF_SECS.len() - 1)];
                state.backoff_step = (state.backoff_step + 1).min(BACKOFF_SECS.len() - 1);
                let cur_tunnel_if = state
                    .allow_vpn_tunnel
                    .then(|| active_vpn_tunnel_if(&state))
                    .flatten();
                (
                    state.desired_rev,
                    Duration::from_secs(secs),
                    state.specs.clone(),
                    cur_routing,
                    state.resolver.clone(),
                    cur_tunnel_if,
                )
            };
            mon_ready.notify_all();
            mon_idle.notify_all();
            schedule_retry(
                mon_inner,
                mon_ready,
                mon_idle,
                retry.0,
                retry.1,
                retry.2,
                retry.3,
                retry.4,
                retry.5,
            );
        })
        .ok();
}

#[allow(clippy::too_many_arguments)]
fn schedule_retry(
    inner: Arc<Mutex<ManagerInner>>,
    ready_cv: Arc<Condvar>,
    idle_cv: Arc<Condvar>,
    rev: u64,
    delay: Duration,
    specs: BTreeMap<usize, ManagedSpec>,
    routing: Arc<Routing>,
    resolver: Option<HostResolver>,
    tunnel_if: Option<String>,
) {
    std::thread::Builder::new()
        .name("ac-proxy-retry".into())
        .spawn(move || {
            let deadline = Instant::now() + delay;
            while Instant::now() < deadline {
                if inner.lock().unwrap().desired_rev != rev {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            {
                let mut st = inner.lock().unwrap();
                if st.desired_rev != rev || !st.path_ready {
                    return;
                }
                st.reconciling_rev = Some(rev);
            }
            let gen_id = shared().next_gen.fetch_add(1, Ordering::AcqRel);
            reconcile_worker(
                inner, ready_cv, idle_cv, rev, gen_id, specs, routing, resolver, tunnel_if,
            );
        })
        .ok();
}
